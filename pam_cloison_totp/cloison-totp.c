/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * cloison-totp : enrôlement TOTP d'un compte local et codes de secours
 * (ADR-0018, ADR-0026, ADR-0029).
 *
 *   cloison-totp enroll [-q] [-a sha256|sha512] [-d 6|8] <utilisateur>
 *   cloison-totp recovery <utilisateur>   nouveau jeu de codes de secours
 *   cloison-totp status <utilisateur>
 *   cloison-totp unlock <utilisateur>
 *   cloison-totp remove <utilisateur>
 *
 * La graine est générée ici (arc4random), affichée une seule fois, puis
 * activée seulement après saisie d'un premier code valide. Les codes de
 * secours sont générés à l'activation, affichés une seule fois, et seule leur
 * empreinte Argon2id est conservée.
 *
 * -q : la graine est d'abord affichée en QR code texte (demi-blocs Unicode,
 * 23 lignes pour une URI courante), seule à l'écran d'une console 80 × 24 ;
 * Entrée affiche ensuite la graine en base32 et demande le premier code.
 *
 * Journal (LOG_AUTH, format event=… clé=valeur) : enrôlement, codes refusés,
 * abandon, nouveau jeu de codes de secours, retrait. Jamais de graine ni de code.
 */
#include <sys/stat.h>

#include <err.h>
#include <errno.h>
#include <limits.h>
#include <pwd.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <syslog.h>
#include <time.h>
#include <unistd.h>

#include "qr.h"
#include "totp.h"

static const char *dir = TOTP_DIR_DEFAULT;

static void
usage(void)
{
	fprintf(stderr,
	    "usage: cloison-totp enroll [-q] [-a sha256|sha512] [-d 6|8] utilisateur\n"
	    "       cloison-totp recovery|status|unlock|remove utilisateur\n");
	exit(2);
}

static void
check_user(const char *user)
{
	if (!totp_valid_user(user) || getpwnam(user) == NULL)
		errx(1, "utilisateur inconnu : %s", user);
}

static void
path_of(char *buf, size_t sz, const char *user, const char *suffix)
{
	if (snprintf(buf, sz, "%s/%s%s", dir, user, suffix) >= (int)sz)
		errx(1, "chemin trop long");
}

/* Génère, enregistre (empreintes) puis affiche un jeu de codes de secours. */
static void
new_recovery_codes(const char *user)
{
	char codes[RECOVERY_COUNT][RECOVERY_LEN + 1];
	char shown[RECOVERY_COUNT][RECOVERY_SHOWN];
	size_t i;

	for (i = 0; i < RECOVERY_COUNT; i++)
		recovery_generate(codes[i], shown[i]);
	if (recovery_save(dir, user, codes, RECOVERY_COUNT) != 0) {
		explicit_bzero(codes, sizeof(codes));
		explicit_bzero(shown, sizeof(shown));
		errx(1, "enregistrement des codes de secours");
	}
	explicit_bzero(codes, sizeof(codes));
	printf("Codes de secours de %s, à usage unique, affichés une seule fois.\n"
	    "À conserver hors ligne (coffre, gestionnaire de mots de passe) ;\n"
	    "chacun remplace le code TOTP, jamais le mot de passe :\n\n", user);
	for (i = 0; i < RECOVERY_COUNT; i++)
		printf("  %2zu.  %s\n", i + 1, shown[i]);
	printf("\nTout jeu précédent est invalidé.\n");
	explicit_bzero(shown, sizeof(shown));
	syslog(LOG_NOTICE, "event=totp.recovery.renewed user=%s count=%d", user,
	    RECOVERY_COUNT);
}

/*
 * QR code de l'URI otpauth:// : libellé et secret comme l'URI affichée, sans les
 * paramètres par défaut (6 chiffres, 30 s) pour tenir en version 6, soit 23 lignes
 * avec la marge : le code reste entier sur une console 80 × 24. Le secret base32
 * (majuscules et chiffres) passe en segment alphanumérique, plus compact. Si le
 * nom d'hôte est long, le paramètre issuer est retiré (le libellé « CloisonOS: »
 * porte déjà l'émetteur). Tampons effacés après l'affichage.
 */
static void
show_qr(const char *user, const char *host, const char *b32,
    const struct totp_seed *seed)
{
	char prefix[600], suffix[128], line[16];
	struct qr_segment seg[3];
	struct qr q;
	int n, issuer;

	n = snprintf(prefix, sizeof(prefix), "otpauth://totp/CloisonOS:%s@%s?secret=",
	    user, host);
	if (n < 0 || n >= (int)sizeof(prefix))
		goto unavailable;
	seg[0] = (struct qr_segment){ QR_MODE_BYTE, prefix, (size_t)n };
	seg[1] = (struct qr_segment){ QR_MODE_ALNUM, b32, strlen(b32) };
	if (!qr_alnum_ok(b32, strlen(b32)))
		seg[1].mode = QR_MODE_BYTE;
	for (issuer = 1; issuer >= 0; issuer--) {
		if (seed->digits != 6 || seed->period != 30)
			n = snprintf(suffix, sizeof(suffix),
			    "%s&algorithm=%s&digits=%u&period=%u",
			    issuer ? "&issuer=CloisonOS" : "", totp_alg_name(seed->alg),
			    seed->digits, seed->period);
		else
			n = snprintf(suffix, sizeof(suffix), "%s&algorithm=%s",
			    issuer ? "&issuer=CloisonOS" : "", totp_alg_name(seed->alg));
		seg[2] = (struct qr_segment){ QR_MODE_BYTE, suffix, (size_t)n };
		if (qr_encode(seg, 3, QR_ECC_L, &q) == 0 && q.version <= 6)
			break;
		explicit_bzero(&q, sizeof(q));
		q.version = 0;
	}
	if (q.version == 0 && qr_encode(seg, 3, QR_ECC_L, &q) != 0)
		goto unavailable;
	qr_print(stdout, &q, 2);
	explicit_bzero(&q, sizeof(q));
	explicit_bzero(prefix, sizeof(prefix));
	printf("Graine TOTP de %s : scanner, puis Entrée (base32 ensuite) ", user);
	fflush(stdout);
	if (fgets(line, sizeof(line), stdin) == NULL)
		printf("\n");
	explicit_bzero(line, sizeof(line));
	return;
unavailable:
	printf("QR code indisponible (URI trop longue) : graine en base32 ci-dessous.\n\n");
}

static int
cmd_enroll(int argc, char *argv[])
{
	struct totp_seed seed;
	struct totp_state st;
	char b32[TOTP_B32_MAX], host[256], code[32], pend[PATH_MAX], act[PATH_MAX];
	const char *user;
	uint64_t matched;
	int ch, tries, qr = 0;

	memset(&seed, 0, sizeof(seed));
	seed.alg = TOTP_SHA256;
	seed.digits = 6;
	seed.period = 30;
	optind = 2;
	while ((ch = getopt(argc, argv, "a:d:q")) != -1) {
		switch (ch) {
		case 'q':
			qr = 1;
			break;
		case 'a':
			if (totp_alg_parse(optarg, &seed.alg) != 0)
				errx(1, "algorithme refusé : %s (sha256, sha512)", optarg);
			break;
		case 'd':
			seed.digits = (unsigned)strtoul(optarg, NULL, 10);
			if (seed.digits != 6 && seed.digits != 8)
				errx(1, "chiffres : 6 ou 8");
			break;
		default:
			usage();
		}
	}
	if (optind != argc - 1)
		usage();
	user = argv[optind];
	check_user(user);

	seed.keylen = totp_alg_keylen(seed.alg);
	arc4random_buf(seed.key, seed.keylen);
	if (totp_seed_save(dir, user, ".pending", &seed) != 0)
		err(1, "écriture de la graine");
	if (b32_encode(seed.key, seed.keylen, b32, sizeof(b32)) != 0)
		errx(1, "encodage");
	if (gethostname(host, sizeof(host)) != 0)
		strlcpy(host, "cloisonos", sizeof(host));

	if (qr)
		show_qr(user, host, b32, &seed);
	printf("Graine TOTP de %s, affichée une seule fois :\n\n", user);
	printf("  Secret      : %s\n", b32);
	printf("  Algorithme  : %s, %u chiffres, %u s\n\n", totp_alg_name(seed.alg),
	    seed.digits, seed.period);
	printf("  otpauth://totp/CloisonOS:%s@%s?secret=%s&issuer=CloisonOS"
	    "&algorithm=%s&digits=%u&period=%u\n\n", user, host, b32,
	    totp_alg_name(seed.alg), seed.digits, seed.period);
	printf("Applications compatibles SHA-256/512 : Aegis, FreeOTP, 2FAS,\n"
	    "Bitwarden, 1Password, KeePassXC (pas Google ni Microsoft Authenticator).\n\n");
	explicit_bzero(b32, sizeof(b32));

	memset(&st, 0, sizeof(st));
	path_of(pend, sizeof(pend), user, ".pending");
	path_of(act, sizeof(act), user, "");
	for (tries = 0; tries < 3; tries++) {
		printf("Premier code pour activer : ");
		fflush(stdout);
		if (fgets(code, sizeof(code), stdin) == NULL)
			break;
		code[strcspn(code, "\r\n")] = '\0';
		if (totp_verify(&seed, &st, code, time(NULL), 1, &matched)) {
			st.last = matched;
			if (rename(pend, act) != 0 ||
			    totp_state_save(dir, user, &st) != 0)
				err(1, "activation");
			syslog(LOG_NOTICE, "event=totp.enrolled user=%s alg=%s",
			    user, totp_alg_name(seed.alg));
			explicit_bzero(&seed, sizeof(seed));
			explicit_bzero(code, sizeof(code));
			printf("TOTP activé pour %s.\n\n", user);
			new_recovery_codes(user);
			return (0);
		}
		syslog(LOG_WARNING, "event=totp.enroll.code_rejected user=%s attempt=%d",
		    user, tries + 1);
		printf("Code invalide.\n");
	}
	explicit_bzero(code, sizeof(code));
	unlink(pend);
	explicit_bzero(&seed, sizeof(seed));
	syslog(LOG_WARNING, "event=totp.enroll.abandoned user=%s", user);
	errx(1, "enrôlement abandonné, graine détruite");
}

static int
cmd_recovery(const char *user)
{
	struct totp_seed seed;

	check_user(user);
	if (totp_seed_load(dir, user, &seed) != 0)
		errx(1, "%s : aucun TOTP actif, enrôler d'abord", user);
	explicit_bzero(&seed, sizeof(seed));
	new_recovery_codes(user);
	return (0);
}

static int
cmd_status(const char *user)
{
	struct totp_seed seed;
	struct totp_state st;
	int n;

	check_user(user);
	n = recovery_count(dir, user);
	if (totp_seed_load(dir, user, &seed) != 0) {
		printf("%s : aucun TOTP actif", user);
		if (n >= 0)
			printf(" ; %d code(s) de secours", n);
		printf("\n");
		return (1);
	}
	totp_state_load(dir, user, &st);
	printf("%s : TOTP actif, %s, %u chiffres, %u s ; échecs consécutifs %u ; "
	    "codes de secours restants %d\n", user, totp_alg_name(seed.alg),
	    seed.digits, seed.period, st.fails, n < 0 ? 0 : n);
	explicit_bzero(&seed, sizeof(seed));
	return (0);
}

static int
cmd_unlock(const char *user)
{
	struct totp_state st;

	check_user(user);
	if (totp_state_load(dir, user, &st) != 0)
		err(1, "état");
	st.fails = 0;
	st.since = 0;
	if (totp_state_save(dir, user, &st) != 0)
		err(1, "état");
	syslog(LOG_NOTICE, "event=totp.unlocked user=%s", user);
	printf("%s : compteur d'échecs remis à zéro\n", user);
	return (0);
}

static int
cmd_remove(const char *user)
{
	char p[PATH_MAX];
	const char *suffix[] = { "", ".state", ".pending", ".recovery" };
	size_t i;

	check_user(user);
	for (i = 0; i < sizeof(suffix) / sizeof(suffix[0]); i++) {
		path_of(p, sizeof(p), user, suffix[i]);
		if (unlink(p) != 0 && errno != ENOENT)
			err(1, "%s", p);
	}
	syslog(LOG_NOTICE, "event=totp.removed user=%s", user);
	printf("%s : TOTP retiré\n", user);
	return (0);
}

int
main(int argc, char *argv[])
{
	struct stat sb;

	if (argc < 3)
		usage();
	if (geteuid() != 0)
		errx(1, "réservé à root");
	umask(077);
	openlog("cloison-totp", LOG_PID, LOG_AUTH);
	if (stat(dir, &sb) != 0 || !S_ISDIR(sb.st_mode) || sb.st_uid != 0 ||
	    (sb.st_mode & 077) != 0)
		errx(1, "%s doit exister, appartenir à root, mode 0700", dir);
	if (strcmp(argv[1], "enroll") == 0)
		return (cmd_enroll(argc, argv));
	if (argc != 3)
		usage();
	if (strcmp(argv[1], "recovery") == 0)
		return (cmd_recovery(argv[2]));
	if (strcmp(argv[1], "status") == 0)
		return (cmd_status(argv[2]));
	if (strcmp(argv[1], "unlock") == 0)
		return (cmd_unlock(argv[2]));
	if (strcmp(argv[1], "remove") == 0)
		return (cmd_remove(argv[2]));
	usage();
}
