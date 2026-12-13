/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * pam_cloison_totp : second facteur TOTP (RFC 6238, HMAC-SHA-256/512) et codes
 * de secours à usage unique, pour la console (ADR-0029) et le banc (sshd).
 *
 * Options :
 *   dir=<chemin>       répertoire des graines (défaut /var/db/cloison/totp)
 *   window=<0..2>      tolérance en périodes de part et d'autre (défaut 1)
 *   max_failures=<n>   échecs consécutifs avant verrouillage (défaut 5)
 *   lockout=<s>        durée du verrouillage en secondes (défaut 300)
 *   console            affiche l'heure UTC et l'état NTP, rappelle le pavé
 *                      numérique, affiche la saisie (dispositions de clavier)
 *
 * Échoue fermé : sans graine ni code de secours, l'authentification est refusée.
 * Un code de secours remplace le TOTP (jamais le mot de passe) : chaque usage
 * est journalisé en LOG_ALERT, le code est retiré avant d'accepter.
 */
#include <sys/types.h>
#include <sys/timex.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <syslog.h>
#include <time.h>

#define PAM_SM_AUTH
#include <security/pam_appl.h>
#include <security/pam_modules.h>
#include <security/openpam.h>

#include "totp.h"

struct opts {
	const char	*dir;
	unsigned	 window;
	unsigned	 max_failures;
	unsigned	 lockout;
	int		 console;
};

static void
parse_opts(int argc, const char *argv[], struct opts *o)
{
	int i;

	o->dir = TOTP_DIR_DEFAULT;
	o->window = 1;
	o->max_failures = 5;
	o->lockout = 300;
	o->console = 0;
	for (i = 0; i < argc; i++) {
		if (strncmp(argv[i], "dir=", 4) == 0)
			o->dir = argv[i] + 4;
		else if (strncmp(argv[i], "window=", 7) == 0)
			o->window = (unsigned)strtoul(argv[i] + 7, NULL, 10);
		else if (strncmp(argv[i], "max_failures=", 13) == 0)
			o->max_failures = (unsigned)strtoul(argv[i] + 13, NULL, 10);
		else if (strncmp(argv[i], "lockout=", 8) == 0)
			o->lockout = (unsigned)strtoul(argv[i] + 8, NULL, 10);
		else if (strcmp(argv[i], "console") == 0)
			o->console = 1;
		else
			syslog(LOG_AUTH | LOG_WARNING,
			    "pam_cloison_totp: option inconnue %s", argv[i]);
	}
	if (o->window > 2)
		o->window = 2;
	if (o->max_failures == 0)
		o->max_failures = 5;
}

/* Heure UTC et état de synchronisation du noyau (PLL NTP) : l'heure n'est pas un secret. */
static void
show_clock(pam_handle_t *pamh, time_t now)
{
	struct timex tx;
	struct tm tm;
	char ts[32];
	int st, synced;

	memset(&tx, 0, sizeof(tx));
	st = ntp_adjtime(&tx);
	synced = st != -1 && st != TIME_ERROR && (tx.status & STA_UNSYNC) == 0;
	gmtime_r(&now, &tm);
	strftime(ts, sizeof(ts), "%Y-%m-%d %H:%M:%S UTC", &tm);
	pam_info(pamh, "Heure système (system time) : %s, NTP : %s", ts,
	    synced ? "synchronisée (synchronized)" :
	    "NON synchronisée (NOT synchronized)");
	if (!synced)
		pam_info(pamh, "Si le code TOTP est refusé, utilisez un code de "
		    "secours. (If the TOTP code fails, use a recovery code.)");
}

static void
count_failure(const struct opts *o, const char *user, struct totp_state *st,
    time_t now, const char *what)
{
	if (st->fails == 0)
		st->since = now;
	st->fails++;
	(void)totp_state_save(o->dir, user, st);
	syslog(LOG_AUTH | LOG_NOTICE, "pam_cloison_totp: %s refusé pour %s (%u)",
	    what, user, st->fails);
}

PAM_EXTERN int
pam_sm_authenticate(pam_handle_t *pamh, int flags __unused, int argc,
    const char *argv[])
{
	struct totp_seed seed;
	struct totp_state st;
	struct opts o;
	const char *user = NULL;
	char *resp = NULL, code[RECOVERY_LEN + 1];
	uint64_t matched = 0;
	time_t now;
	int rc, has_seed, nrec, left;

	parse_opts(argc, argv, &o);
	if (pam_get_user(pamh, &user, NULL) != PAM_SUCCESS ||
	    !totp_valid_user(user))
		return (PAM_USER_UNKNOWN);

	has_seed = totp_seed_load(o.dir, user, &seed) == 0;
	nrec = recovery_count(o.dir, user);
	if (!has_seed && nrec < 0) {
		syslog(LOG_AUTH | LOG_NOTICE, "pam_cloison_totp: ni graine valide "
		    "ni code de secours pour %s", user);
		return (PAM_AUTH_ERR);
	}
	if (totp_state_load(o.dir, user, &st) != 0) {
		explicit_bzero(&seed, sizeof(seed));
		syslog(LOG_AUTH | LOG_ERR,
		    "pam_cloison_totp: état illisible pour %s", user);
		return (PAM_AUTH_ERR);
	}

	now = time(NULL);
	if (st.fails >= o.max_failures && now - st.since < (time_t)o.lockout) {
		explicit_bzero(&seed, sizeof(seed));
		syslog(LOG_AUTH | LOG_WARNING,
		    "pam_cloison_totp: %s verrouillé (%u échecs)", user, st.fails);
		pam_info(pamh, "Second facteur verrouillé temporairement. "
		    "Second factor temporarily locked.");
		return (PAM_MAXTRIES);
	}
	if (st.fails >= o.max_failures)
		st.fails = 0;		/* verrouillage expiré */

	if (o.console)
		show_clock(pamh, now);
	rc = pam_prompt(pamh, o.console ? PAM_PROMPT_ECHO_ON : PAM_PROMPT_ECHO_OFF,
	    &resp, o.console ?
	    "Code TOTP (pavé numérique) ou code de secours\n"
	    "TOTP code (numeric keypad) or recovery code: " :
	    "Code TOTP (TOTP code): ");
	if (rc != PAM_SUCCESS || resp == NULL) {
		explicit_bzero(&seed, sizeof(seed));
		return (PAM_CONV_ERR);
	}

	if (recovery_normalize(resp, code) == 0) {
		rc = nrec < 0 ? 0 : recovery_consume(o.dir, user, code, &left);
		if (rc == 1) {
			st.fails = 0;
			st.since = 0;
			rc = totp_state_save(o.dir, user, &st) == 0 ?
			    PAM_SUCCESS : PAM_AUTH_ERR;
			syslog(LOG_AUTH | LOG_ALERT, "pam_cloison_totp: code de "
			    "secours utilisé par %s, %d restant(s)", user, left);
			pam_info(pamh, "Code de secours accepté ; il reste %d code(s). "
			    "Régénérez-les : cloison-totp recovery %s", left, user);
			pam_info(pamh, "Recovery code accepted; %d left.", left);
		} else {
			if (rc < 0)
				syslog(LOG_AUTH | LOG_ERR, "pam_cloison_totp: "
				    "codes de secours illisibles pour %s", user);
			count_failure(&o, user, &st, now, "code de secours");
			rc = PAM_AUTH_ERR;
		}
	} else if (has_seed &&
	    totp_verify(&seed, &st, resp, now, o.window, &matched)) {
		st.last = matched;
		st.fails = 0;
		st.since = 0;
		rc = totp_state_save(o.dir, user, &st) == 0 ?
		    PAM_SUCCESS : PAM_AUTH_ERR;	/* sans anti-rejeu, on refuse */
		syslog(LOG_AUTH | (rc == PAM_SUCCESS ? LOG_INFO : LOG_ERR),
		    "pam_cloison_totp: %s %s", user,
		    rc == PAM_SUCCESS ? "accepté" : "état non enregistré, refusé");
	} else {
		count_failure(&o, user, &st, now, "code");
		rc = PAM_AUTH_ERR;
	}

	explicit_bzero(code, sizeof(code));
	explicit_bzero(resp, strlen(resp));
	free(resp);
	explicit_bzero(&seed, sizeof(seed));
	return (rc);
}

PAM_EXTERN int
pam_sm_setcred(pam_handle_t *pamh __unused, int flags __unused,
    int argc __unused, const char *argv[] __unused)
{
	return (PAM_SUCCESS);
}

PAM_MODULE_ENTRY("pam_cloison_totp");
