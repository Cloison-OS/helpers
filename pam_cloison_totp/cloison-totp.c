/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * cloison-totp : enrôlement TOTP d'un compte local (ADR-0018, ADR-0026, ADR-0027).
 *
 *   cloison-totp enroll [-a sha256|sha512] [-d 6|8] <utilisateur>
 *   cloison-totp status <utilisateur>
 *   cloison-totp unlock <utilisateur>
 *   cloison-totp remove <utilisateur>
 *
 * La graine est générée ici (arc4random), affichée une seule fois, puis
 * activée seulement après saisie d'un premier code valide.
 */
#include <sys/stat.h>

#include <err.h>
#include <errno.h>
#include <limits.h>
#include <pwd.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "totp.h"

static const char *dir = TOTP_DIR_DEFAULT;

static void
usage(void)
{
	fprintf(stderr,
	    "usage: cloison-totp enroll [-a sha256|sha512] [-d 6|8] utilisateur\n"
	    "       cloison-totp status|unlock|remove utilisateur\n");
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

static int
cmd_enroll(int argc, char *argv[])
{
	struct totp_seed seed;
	struct totp_state st;
	char b32[TOTP_B32_MAX], host[256], code[32], pend[PATH_MAX], act[PATH_MAX];
	const char *user;
	uint64_t matched;
	int ch, tries;

	memset(&seed, 0, sizeof(seed));
	seed.alg = TOTP_SHA256;
	seed.digits = 6;
	seed.period = 30;
	optind = 2;
	while ((ch = getopt(argc, argv, "a:d:")) != -1) {
		switch (ch) {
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
			explicit_bzero(&seed, sizeof(seed));
			printf("TOTP activé pour %s.\n", user);
			return (0);
		}
		printf("Code invalide.\n");
	}
	unlink(pend);
	explicit_bzero(&seed, sizeof(seed));
	errx(1, "enrôlement abandonné, graine détruite");
}

static int
cmd_status(const char *user)
{
	struct totp_seed seed;
	struct totp_state st;

	check_user(user);
	if (totp_seed_load(dir, user, &seed) != 0) {
		printf("%s : aucun TOTP actif\n", user);
		return (1);
	}
	totp_state_load(dir, user, &st);
	printf("%s : TOTP actif, %s, %u chiffres, %u s ; échecs consécutifs %u\n",
	    user, totp_alg_name(seed.alg), seed.digits, seed.period, st.fails);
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
	printf("%s : compteur d'échecs remis à zéro\n", user);
	return (0);
}

static int
cmd_remove(const char *user)
{
	char p[PATH_MAX];
	const char *suffix[] = { "", ".state", ".pending" };
	size_t i;

	check_user(user);
	for (i = 0; i < sizeof(suffix) / sizeof(suffix[0]); i++) {
		path_of(p, sizeof(p), user, suffix[i]);
		if (unlink(p) != 0 && errno != ENOENT)
			err(1, "%s", p);
	}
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
	if (stat(dir, &sb) != 0 || !S_ISDIR(sb.st_mode) || sb.st_uid != 0 ||
	    (sb.st_mode & 077) != 0)
		errx(1, "%s doit exister, appartenir à root, mode 0700", dir);
	if (strcmp(argv[1], "enroll") == 0)
		return (cmd_enroll(argc, argv));
	if (argc != 3)
		usage();
	if (strcmp(argv[1], "status") == 0)
		return (cmd_status(argv[2]));
	if (strcmp(argv[1], "unlock") == 0)
		return (cmd_unlock(argv[2]));
	if (strcmp(argv[1], "remove") == 0)
		return (cmd_remove(argv[2]));
	usage();
}
