/*-
 * SPDX-License-Identifier: BSD-2-Clause
 */
#include <sys/file.h>
#include <sys/stat.h>

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <unistd.h>

#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/params.h>

#include "totp.h"

static const char b32_alphabet[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

const char *
totp_alg_name(enum totp_alg alg)
{
	return (alg == TOTP_SHA512 ? "SHA512" : "SHA256");
}

int
totp_alg_parse(const char *s, enum totp_alg *alg)
{
	if (strcasecmp(s, "sha256") == 0)
		*alg = TOTP_SHA256;
	else if (strcasecmp(s, "sha512") == 0)
		*alg = TOTP_SHA512;
	else
		return (-1);	/* sha1 et le reste : refusés */
	return (0);
}

int
totp_enroll_alg_ok(enum totp_alg alg)
{
	/* Enrôlement : HMAC-SHA-256 seul ; les graines SHA-512 déjà enrôlées restent vérifiées. */
	return (alg == TOTP_SHA256);
}

void
totp_host_label(char *host)
{
	/* Nom court : le domaine est géré à part et allongerait l'URI du QR code. */
	host[strcspn(host, ".")] = '\0';
}

size_t
totp_alg_keylen(enum totp_alg alg)
{
	/* Taille de clé égale à la taille de sortie du hachage (RFC 4226 § 4). */
	return (alg == TOTP_SHA512 ? 64 : 32);
}

int
b32_decode(const char *in, uint8_t *out, size_t outsz, size_t *outlen)
{
	uint32_t buf = 0;
	int bits = 0;
	size_t n = 0;
	const char *p;

	for (p = in; *p != '\0'; p++) {
		const char *q;
		int c = toupper((unsigned char)*p);

		if (c == '=' || c == ' ' || c == '-')
			continue;
		if ((q = strchr(b32_alphabet, c)) == NULL || c == '\0')
			return (-1);
		buf = (buf << 5) | (uint32_t)(q - b32_alphabet);
		bits += 5;
		if (bits >= 8) {
			if (n >= outsz)
				return (-1);
			out[n++] = (uint8_t)(buf >> (bits - 8));
			bits -= 8;
		}
	}
	*outlen = n;
	return (0);
}

int
b32_encode(const uint8_t *in, size_t inlen, char *out, size_t outsz)
{
	uint32_t buf = 0;
	int bits = 0;
	size_t i, n = 0;

	for (i = 0; i < inlen; i++) {
		buf = (buf << 8) | in[i];
		bits += 8;
		while (bits >= 5) {
			if (n + 1 >= outsz)
				return (-1);
			out[n++] = b32_alphabet[(buf >> (bits - 5)) & 0x1f];
			bits -= 5;
		}
	}
	if (bits > 0) {
		if (n + 1 >= outsz)
			return (-1);
		out[n++] = b32_alphabet[(buf << (5 - bits)) & 0x1f];
	}
	out[n] = '\0';
	return (0);
}

int
hotp(enum totp_alg alg, const uint8_t *key, size_t keylen, uint64_t counter,
    unsigned digits, uint32_t *code)
{
	uint8_t msg[8], mac[EVP_MAX_MD_SIZE];
	size_t maclen = 0;
	uint32_t bin, mod = 1;
	unsigned off;
	int i;

	if (digits < 6 || digits > 8)
		return (-1);
	for (i = 7; i >= 0; i--) {
		msg[i] = (uint8_t)(counter & 0xff);
		counter >>= 8;
	}
	if (EVP_Q_mac(NULL, "HMAC", NULL,
	    alg == TOTP_SHA512 ? "SHA512" : "SHA256", NULL,
	    key, keylen, msg, sizeof(msg), mac, sizeof(mac), &maclen) == NULL)
		return (-1);
	off = mac[maclen - 1] & 0x0f;
	bin = ((uint32_t)(mac[off] & 0x7f) << 24) |
	    ((uint32_t)mac[off + 1] << 16) |
	    ((uint32_t)mac[off + 2] << 8) | (uint32_t)mac[off + 3];
	explicit_bzero(mac, sizeof(mac));
	for (i = 0; i < (int)digits; i++)
		mod *= 10;
	*code = bin % mod;
	return (0);
}

int
totp_verify(const struct totp_seed *seed, const struct totp_state *st,
    const char *input, time_t now, unsigned window, uint64_t *matched)
{
	char want[16];
	uint64_t t, c, lo, hi;
	uint32_t code;
	int ok = 0;
	size_t i;

	if (strlen(input) != seed->digits)
		return (0);
	for (i = 0; i < seed->digits; i++)
		if (!isdigit((unsigned char)input[i]))
			return (0);
	if (now < 0 || seed->period == 0)
		return (0);
	t = (uint64_t)now / seed->period;
	lo = t >= window ? t - window : 0;
	hi = t + window;
	/* Parcours complet de la fenêtre : durée indépendante du résultat. */
	for (c = lo; c <= hi; c++) {
		if (hotp(seed->alg, seed->key, seed->keylen, c, seed->digits,
		    &code) != 0)
			return (0);
		snprintf(want, sizeof(want), "%0*" PRIu32, (int)seed->digits,
		    code);
		if (timingsafe_bcmp(want, input, seed->digits) == 0 &&
		    c > st->last && !ok) {
			ok = 1;
			*matched = c;
		}
	}
	explicit_bzero(want, sizeof(want));
	return (ok);
}

int
totp_valid_user(const char *user)
{
	const char *p;

	if (user == NULL || *user == '\0' || *user == '.' || *user == '-' ||
	    strlen(user) > 32)
		return (0);
	for (p = user; *p != '\0'; p++)
		if (!isalnum((unsigned char)*p) && *p != '_' && *p != '-' &&
		    *p != '.')
			return (0);
	return (1);
}

static int
path_of(char *buf, size_t sz, const char *dir, const char *user,
    const char *suffix)
{
	int n;

	if (!totp_valid_user(user))
		return (-1);
	n = snprintf(buf, sz, "%s/%s%s", dir, user, suffix);
	return (n < 0 || (size_t)n >= sz ? -1 : 0);
}

/* Ouvre un fichier appartenant à root, sans accès pour le groupe ni les autres. */
static FILE *
open_private(const char *path)
{
	struct stat sb;
	FILE *fp;
	int fd;

	if ((fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC)) < 0)
		return (NULL);
	if (fstat(fd, &sb) != 0 || !S_ISREG(sb.st_mode) || sb.st_uid != 0 ||
	    (sb.st_mode & (S_IRWXG | S_IRWXO)) != 0) {
		close(fd);
		errno = EPERM;
		return (NULL);
	}
	if ((fp = fdopen(fd, "r")) == NULL) {
		int e = errno;	/* close() ne doit pas masquer la cause */

		close(fd);
		errno = e;
	}
	return (fp);
}

static int
write_private(const char *dir, const char *path, const char *data)
{
	char tmp[PATH_MAX];
	size_t len = strlen(data);
	int fd;

	if (snprintf(tmp, sizeof(tmp), "%s/.tmp.XXXXXX", dir) >= (int)sizeof(tmp))
		return (-1);
	if ((fd = mkstemp(tmp)) < 0)
		return (-1);
	if (fchmod(fd, 0600) != 0 || write(fd, data, len) != (ssize_t)len ||
	    fsync(fd) != 0) {
		close(fd);
		unlink(tmp);
		return (-1);
	}
	close(fd);
	if (rename(tmp, path) != 0) {
		unlink(tmp);
		return (-1);
	}
	return (0);
}

int
totp_seed_load(const char *dir, const char *user, struct totp_seed *seed)
{
	char path[PATH_MAX], line[256], *v;
	int have_secret = 0, rc = -1;
	FILE *fp;

	memset(seed, 0, sizeof(*seed));
	seed->alg = TOTP_SHA256;
	seed->digits = 6;
	seed->period = 30;
	if (path_of(path, sizeof(path), dir, user, "") != 0 ||
	    (fp = open_private(path)) == NULL)
		return (-1);
	while (fgets(line, sizeof(line), fp) != NULL) {
		line[strcspn(line, "\r\n")] = '\0';
		if (line[0] == '#' || line[0] == '\0')
			continue;
		if ((v = strchr(line, '=')) == NULL)
			goto out;
		*v++ = '\0';
		if (strcmp(line, "algorithm") == 0) {
			if (totp_alg_parse(v, &seed->alg) != 0)
				goto out;
		} else if (strcmp(line, "digits") == 0) {
			seed->digits = (unsigned)strtoul(v, NULL, 10);
			if (seed->digits != 6 && seed->digits != 8)
				goto out;
		} else if (strcmp(line, "period") == 0) {
			seed->period = (unsigned)strtoul(v, NULL, 10);
			if (seed->period != 30 && seed->period != 60)
				goto out;
		} else if (strcmp(line, "secret") == 0) {
			if (b32_decode(v, seed->key, sizeof(seed->key),
			    &seed->keylen) != 0 || seed->keylen < 20)
				goto out;
			have_secret = 1;
		} else
			goto out;
	}
	rc = have_secret ? 0 : -1;
out:
	explicit_bzero(line, sizeof(line));
	fclose(fp);
	if (rc != 0)
		explicit_bzero(seed, sizeof(*seed));
	return (rc);
}

int
totp_seed_save(const char *dir, const char *user, const char *suffix,
    const struct totp_seed *seed)
{
	char path[PATH_MAX], b32[TOTP_B32_MAX], data[512];
	int rc;

	if (path_of(path, sizeof(path), dir, user, suffix) != 0 ||
	    b32_encode(seed->key, seed->keylen, b32, sizeof(b32)) != 0)
		return (-1);
	snprintf(data, sizeof(data),
	    "# Graine TOTP CloisonOS (root, 0600). Ne pas copier.\n"
	    "algorithm=%s\ndigits=%u\nperiod=%u\nsecret=%s\n",
	    totp_alg_name(seed->alg), seed->digits, seed->period, b32);
	rc = write_private(dir, path, data);
	explicit_bzero(b32, sizeof(b32));
	explicit_bzero(data, sizeof(data));
	return (rc);
}

int
totp_state_load(const char *dir, const char *user, struct totp_state *st)
{
	char path[PATH_MAX], line[128];
	FILE *fp;

	memset(st, 0, sizeof(*st));
	if (path_of(path, sizeof(path), dir, user, ".state") != 0)
		return (-1);
	if ((fp = open_private(path)) == NULL)
		return (errno == ENOENT ? 0 : -1);
	while (fgets(line, sizeof(line), fp) != NULL) {
		if (strncmp(line, "last=", 5) == 0)
			st->last = strtoull(line + 5, NULL, 10);
		else if (strncmp(line, "fails=", 6) == 0)
			st->fails = (unsigned)strtoul(line + 6, NULL, 10);
		else if (strncmp(line, "since=", 6) == 0)
			st->since = (time_t)strtoll(line + 6, NULL, 10);
	}
	fclose(fp);
	return (0);
}

int
totp_state_save(const char *dir, const char *user, const struct totp_state *st)
{
	char path[PATH_MAX], data[128];

	if (path_of(path, sizeof(path), dir, user, ".state") != 0)
		return (-1);
	snprintf(data, sizeof(data), "last=%" PRIu64 "\nfails=%u\nsince=%jd\n",
	    st->last, st->fails, (intmax_t)st->since);
	return (write_private(dir, path, data));
}

/*
 * Codes de secours.
 *
 * Paramètres Argon2id : 19 Mio, 2 passes, 1 voie (minimum recommandé par l'OWASP) ;
 * dix vérifications par tentative restent sous la seconde. Les codes ont environ
 * 65 bits d'entropie : la lenteur d'Argon2id n'est qu'une marge supplémentaire.
 * Format d'une ligne : argon2id:<mémoire Kio>:<passes>:<voies>:<sel hex>:<empreinte hex>
 */
#define RC_MEM		19456
#define RC_ITER		2
#define RC_LANES	1
#define RC_SALT		16
#define RC_HASH		32
#define RC_LINE		(9 + 3 * 11 + 2 * RC_SALT + 2 * RC_HASH + 8)

int
recovery_normalize(const char *in, char out[RECOVERY_LEN + 1])
{
	size_t n = 0;
	const char *p;

	for (p = in; *p != '\0'; p++) {
		int c = tolower((unsigned char)*p);

		if (c == ' ' || c == '\t')
			continue;
		if (n == RECOVERY_LEN || strchr(RECOVERY_ALPHABET, c) == NULL ||
		    c == '\0')
			return (-1);
		out[n++] = (char)c;
	}
	out[n] = '\0';
	return (n == RECOVERY_LEN ? 0 : -1);
}

void
recovery_generate(char code[RECOVERY_LEN + 1], char shown[RECOVERY_SHOWN])
{
	static const char a[] = RECOVERY_ALPHABET;
	size_t i, j = 0;

	for (i = 0; i < RECOVERY_LEN; i++) {
		code[i] = a[arc4random_uniform(sizeof(a) - 1)];
		if (i > 0 && i % 4 == 0)
			shown[j++] = ' ';
		shown[j++] = code[i];
	}
	code[RECOVERY_LEN] = '\0';
	shown[j] = '\0';
}

int
recovery_argon2id(const void *pw, size_t pwlen, const uint8_t *salt,
    size_t saltlen, uint32_t mem, uint32_t iter, uint32_t lanes,
    uint8_t *out, size_t outlen)
{
	OSSL_PARAM params[6], *p = params;
	EVP_KDF *kdf;
	EVP_KDF_CTX *ctx = NULL;
	int rc = -1;

	if ((kdf = EVP_KDF_fetch(NULL, "ARGON2ID", NULL)) == NULL ||
	    (ctx = EVP_KDF_CTX_new(kdf)) == NULL)
		goto out;
	*p++ = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_PASSWORD,
	    (void *)(uintptr_t)pw, pwlen);
	*p++ = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_SALT,
	    (void *)(uintptr_t)salt, saltlen);
	*p++ = OSSL_PARAM_construct_uint32(OSSL_KDF_PARAM_ITER, &iter);
	*p++ = OSSL_PARAM_construct_uint32(OSSL_KDF_PARAM_ARGON2_MEMCOST, &mem);
	*p++ = OSSL_PARAM_construct_uint32(OSSL_KDF_PARAM_ARGON2_LANES, &lanes);
	*p = OSSL_PARAM_construct_end();
	if (EVP_KDF_derive(ctx, out, outlen, params) == 1)
		rc = 0;
out:
	EVP_KDF_CTX_free(ctx);
	EVP_KDF_free(kdf);
	return (rc);
}

static void
hex_encode(const uint8_t *in, size_t len, char *out)
{
	static const char h[] = "0123456789abcdef";
	size_t i;

	for (i = 0; i < len; i++) {
		out[2 * i] = h[in[i] >> 4];
		out[2 * i + 1] = h[in[i] & 0xf];
	}
	out[2 * len] = '\0';
}

static int
hex_decode(const char *in, uint8_t *out, size_t len)
{
	size_t i;
	unsigned v;

	if (strlen(in) != 2 * len)
		return (-1);
	for (i = 0; i < len; i++) {
		if (!isxdigit((unsigned char)in[2 * i]) ||
		    !isxdigit((unsigned char)in[2 * i + 1]) ||
		    sscanf(in + 2 * i, "%2x", &v) != 1)
			return (-1);
		out[i] = (uint8_t)v;
	}
	return (0);
}

struct rc_entry {
	uint32_t	mem, iter, lanes;
	uint8_t		salt[RC_SALT];
	uint8_t		hash[RC_HASH];
};

static int
rc_parse(char *line, struct rc_entry *e)
{
	char *f[6], *s = line;
	int i;

	for (i = 0; i < 6; i++)
		if ((f[i] = strsep(&s, ":")) == NULL)
			return (-1);
	if (s != NULL || strcmp(f[0], "argon2id") != 0)
		return (-1);
	e->mem = (uint32_t)strtoul(f[1], NULL, 10);
	e->iter = (uint32_t)strtoul(f[2], NULL, 10);
	e->lanes = (uint32_t)strtoul(f[3], NULL, 10);
	if (e->mem < 8192 || e->mem > 1048576 || e->iter < 1 || e->iter > 10 ||
	    e->lanes < 1 || e->lanes > 8)
		return (-1);
	return (hex_decode(f[4], e->salt, RC_SALT) != 0 ||
	    hex_decode(f[5], e->hash, RC_HASH) != 0 ? -1 : 0);
}

static int
rc_format(const struct rc_entry *e, char *buf, size_t sz)
{
	char salt[2 * RC_SALT + 1], hash[2 * RC_HASH + 1];

	hex_encode(e->salt, RC_SALT, salt);
	hex_encode(e->hash, RC_HASH, hash);
	return (snprintf(buf, sz, "argon2id:%u:%u:%u:%s:%s\n", e->mem, e->iter,
	    e->lanes, salt, hash) >= (int)sz ? -1 : 0);
}

/* Lit toutes les entrées ; -1 si fichier absent ou invalide. */
static int
rc_load(const char *dir, const char *user, struct rc_entry *e, size_t max)
{
	char path[PATH_MAX], line[RC_LINE + 64];
	size_t n = 0;
	FILE *fp;

	if (path_of(path, sizeof(path), dir, user, ".recovery") != 0 ||
	    (fp = open_private(path)) == NULL)
		return (-1);
	while (fgets(line, sizeof(line), fp) != NULL) {
		line[strcspn(line, "\r\n")] = '\0';
		if (line[0] == '#' || line[0] == '\0')
			continue;
		if (n == max || rc_parse(line, &e[n]) != 0) {
			fclose(fp);
			return (-1);
		}
		n++;
	}
	fclose(fp);
	return ((int)n);
}

static int
rc_store(const char *dir, const char *user, const struct rc_entry *e, size_t n)
{
	char path[PATH_MAX], data[64 + RECOVERY_COUNT * (RC_LINE + 8)];
	size_t i, off;

	if (path_of(path, sizeof(path), dir, user, ".recovery") != 0)
		return (-1);
	off = (size_t)snprintf(data, sizeof(data),
	    "# Codes de secours CloisonOS : empreintes Argon2id, usage unique.\n");
	for (i = 0; i < n; i++) {
		if (rc_format(&e[i], data + off, sizeof(data) - off) != 0)
			return (-1);
		off += strlen(data + off);
	}
	return (write_private(dir, path, data));
}

int
recovery_save(const char *dir, const char *user,
    char codes[][RECOVERY_LEN + 1], size_t n)
{
	struct rc_entry e[RECOVERY_COUNT];
	size_t i;
	int rc = -1;

	if (n > RECOVERY_COUNT)
		return (-1);
	for (i = 0; i < n; i++) {
		e[i].mem = RC_MEM;
		e[i].iter = RC_ITER;
		e[i].lanes = RC_LANES;
		arc4random_buf(e[i].salt, RC_SALT);
		if (recovery_argon2id(codes[i], RECOVERY_LEN, e[i].salt, RC_SALT,
		    RC_MEM, RC_ITER, RC_LANES, e[i].hash, RC_HASH) != 0)
			goto out;
	}
	rc = rc_store(dir, user, e, n);
out:
	explicit_bzero(e, sizeof(e));
	return (rc);
}

int
recovery_count(const char *dir, const char *user)
{
	struct rc_entry e[RECOVERY_COUNT];
	int n;

	n = rc_load(dir, user, e, RECOVERY_COUNT);
	explicit_bzero(e, sizeof(e));
	return (n);
}

int
recovery_consume(const char *dir, const char *user, const char *code,
    int *remaining)
{
	struct rc_entry e[RECOVERY_COUNT];
	uint8_t h[RC_HASH];
	int n, i, found = -1, rc = -1, dfd;

	*remaining = -1;
	/* Verrou sur le répertoire : deux connexions ne consomment pas le même code. */
	if ((dfd = open(dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC)) < 0)
		return (-1);
	if (flock(dfd, LOCK_EX) != 0)
		goto out;
	if ((n = rc_load(dir, user, e, RECOVERY_COUNT)) < 0)
		goto out;
	/* Toutes les entrées sont calculées : la durée ne dépend pas de la position. */
	for (i = 0; i < n; i++) {
		if (recovery_argon2id(code, strlen(code), e[i].salt, RC_SALT,
		    e[i].mem, e[i].iter, e[i].lanes, h, RC_HASH) != 0)
			goto out;
		if (timingsafe_bcmp(h, e[i].hash, RC_HASH) == 0 && found < 0)
			found = i;
	}
	if (found < 0) {
		*remaining = n;
		rc = 0;
		goto out;
	}
	for (i = found; i < n - 1; i++)
		e[i] = e[i + 1];
	if (rc_store(dir, user, e, (size_t)(n - 1)) != 0)
		goto out;		/* sans retrait, le code resterait rejouable */
	*remaining = n - 1;
	rc = 1;
out:
	explicit_bzero(e, sizeof(e));
	explicit_bzero(h, sizeof(h));
	close(dfd);			/* libère le verrou */
	return (rc);
}
