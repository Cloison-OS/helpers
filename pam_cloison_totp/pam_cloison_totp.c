/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * pam_cloison_totp : second facteur TOTP (RFC 6238, HMAC-SHA-256/512) pour sshd.
 *
 * Options :
 *   dir=<chemin>       répertoire des graines (défaut /var/db/cloison/totp)
 *   window=<0..2>      tolérance en périodes de part et d'autre (défaut 1)
 *   max_failures=<n>   échecs consécutifs avant verrouillage (défaut 5)
 *   lockout=<s>        durée du verrouillage en secondes (défaut 300)
 *
 * Échoue fermé : sans graine valide, l'authentification est refusée.
 */
#include <sys/types.h>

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
};

static void
parse_opts(int argc, const char *argv[], struct opts *o)
{
	int i;

	o->dir = TOTP_DIR_DEFAULT;
	o->window = 1;
	o->max_failures = 5;
	o->lockout = 300;
	for (i = 0; i < argc; i++) {
		if (strncmp(argv[i], "dir=", 4) == 0)
			o->dir = argv[i] + 4;
		else if (strncmp(argv[i], "window=", 7) == 0)
			o->window = (unsigned)strtoul(argv[i] + 7, NULL, 10);
		else if (strncmp(argv[i], "max_failures=", 13) == 0)
			o->max_failures = (unsigned)strtoul(argv[i] + 13, NULL, 10);
		else if (strncmp(argv[i], "lockout=", 8) == 0)
			o->lockout = (unsigned)strtoul(argv[i] + 8, NULL, 10);
		else
			syslog(LOG_AUTH | LOG_WARNING,
			    "pam_cloison_totp: option inconnue %s", argv[i]);
	}
	if (o->window > 2)
		o->window = 2;
	if (o->max_failures == 0)
		o->max_failures = 5;
}

PAM_EXTERN int
pam_sm_authenticate(pam_handle_t *pamh, int flags __unused, int argc,
    const char *argv[])
{
	struct totp_seed seed;
	struct totp_state st;
	struct opts o;
	const char *user = NULL;
	char *resp = NULL;
	uint64_t matched = 0;
	time_t now;
	int rc;

	parse_opts(argc, argv, &o);
	if (pam_get_user(pamh, &user, NULL) != PAM_SUCCESS ||
	    !totp_valid_user(user))
		return (PAM_USER_UNKNOWN);

	if (totp_seed_load(o.dir, user, &seed) != 0) {
		syslog(LOG_AUTH | LOG_NOTICE,
		    "pam_cloison_totp: aucune graine valide pour %s", user);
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

	rc = pam_prompt(pamh, PAM_PROMPT_ECHO_OFF, &resp,
	    "Code TOTP (TOTP code): ");
	if (rc != PAM_SUCCESS || resp == NULL) {
		explicit_bzero(&seed, sizeof(seed));
		return (PAM_CONV_ERR);
	}

	if (totp_verify(&seed, &st, resp, now, o.window, &matched)) {
		st.last = matched;
		st.fails = 0;
		st.since = 0;
		rc = totp_state_save(o.dir, user, &st) == 0 ?
		    PAM_SUCCESS : PAM_AUTH_ERR;	/* sans anti-rejeu, on refuse */
		syslog(LOG_AUTH | (rc == PAM_SUCCESS ? LOG_INFO : LOG_ERR),
		    "pam_cloison_totp: %s %s", user,
		    rc == PAM_SUCCESS ? "accepté" : "état non enregistré, refusé");
	} else {
		if (st.fails == 0)
			st.since = now;
		st.fails++;
		(void)totp_state_save(o.dir, user, &st);
		syslog(LOG_AUTH | LOG_NOTICE,
		    "pam_cloison_totp: code refusé pour %s (%u)", user, st.fails);
		rc = PAM_AUTH_ERR;
	}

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
