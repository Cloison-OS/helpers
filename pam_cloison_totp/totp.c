/*-
 * SPDX-License-Identifier: BSD-2-Clause
 */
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

#include <openssl/evp.h>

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
	if ((fp = fdopen(fd, "r")) == NULL)
		close(fd);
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
