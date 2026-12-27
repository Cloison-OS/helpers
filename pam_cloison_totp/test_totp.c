/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Vecteurs de la RFC 6238 (annexe B) pour SHA-256 et SHA-512, base32,
 * fenêtre et anti-rejeu ; Argon2id et codes de secours.
 */
#include <inttypes.h>
#include <stdio.h>
#include <string.h>

#include "totp.h"

static int failures;

#define CHECK(cond, ...) do {						\
	if (!(cond)) { failures++; printf("ÉCHEC : " __VA_ARGS__); printf("\n"); } \
} while (0)

int
main(void)
{
	static const struct { time_t t; uint32_t sha256, sha512; } v[] = {
		{ 59,          46119246, 90693936 },
		{ 1111111109,  68084774, 25091201 },
		{ 1111111111,  67062674, 99943326 },
		{ 1234567890,  91819424, 93441116 },
		{ 2000000000,  90698825, 38618901 },
		{ 20000000000, 77737706, 47863826 },
	};
	const char *k256 = "12345678901234567890123456789012";
	const char *k512 = "1234567890123456789012345678901234567890"
	    "123456789012345678901234";
	struct totp_seed s;
	struct totp_state st;
	uint8_t buf[64];
	char b32[TOTP_B32_MAX], in[16];
	size_t i, n;
	uint32_t code;
	uint64_t m;

	for (i = 0; i < sizeof(v) / sizeof(v[0]); i++) {
		hotp(TOTP_SHA256, (const uint8_t *)k256, 32, (uint64_t)v[i].t / 30,
		    8, &code);
		CHECK(code == v[i].sha256, "SHA256 T=%jd : %08" PRIu32,
		    (intmax_t)v[i].t, code);
		hotp(TOTP_SHA512, (const uint8_t *)k512, 64, (uint64_t)v[i].t / 30,
		    8, &code);
		CHECK(code == v[i].sha512, "SHA512 T=%jd : %08" PRIu32,
		    (intmax_t)v[i].t, code);
	}

	/* Base32 : vecteurs RFC 4648 et aller-retour. */
	b32_encode((const uint8_t *)"foobar", 6, b32, sizeof(b32));
	CHECK(strcmp(b32, "MZXW6YTBOI") == 0, "base32 foobar : %s", b32);
	CHECK(b32_decode("mzxw 6ytb oi======", buf, sizeof(buf), &n) == 0 &&
	    n == 6 && memcmp(buf, "foobar", 6) == 0, "base32 décodage");
	CHECK(b32_decode("MZXW1", buf, sizeof(buf), &n) != 0, "base32 invalide accepté");

	/* Fenêtre, anti-rejeu, format. */
	memset(&s, 0, sizeof(s));
	memset(&st, 0, sizeof(st));
	s.alg = TOTP_SHA256; s.digits = 8; s.period = 30; s.keylen = 32;
	memcpy(s.key, k256, 32);
	CHECK(totp_verify(&s, &st, "46119246", 59, 1, &m) && m == 1, "fenêtre courante");
	CHECK(totp_verify(&s, &st, "46119246", 89, 1, &m), "fenêtre -1");
	CHECK(!totp_verify(&s, &st, "46119246", 119, 1, &m), "hors fenêtre accepté");
	st.last = 1;
	CHECK(!totp_verify(&s, &st, "46119246", 59, 1, &m), "rejeu accepté");
	st.last = 0;
	CHECK(!totp_verify(&s, &st, "4611924", 59, 1, &m), "longueur courte acceptée");
	CHECK(!totp_verify(&s, &st, "4611924a", 59, 1, &m), "caractère non numérique accepté");
	snprintf(in, sizeof(in), "%08u", 46119247u);
	CHECK(!totp_verify(&s, &st, in, 59, 1, &m), "mauvais code accepté");

	/* Argon2id (OpenSSL) : disponibilité, déterminisme, influence du sel. */
	{
		static const uint8_t s1[16] = { 1 }, s2[16] = { 2 };
		uint8_t h1[32], h2[32], h3[32];

		CHECK(recovery_argon2id("bcdefghjknprstuv", 16, s1, 16, 19456, 2, 1,
		    h1, 32) == 0, "argon2id indisponible");
		CHECK(recovery_argon2id("bcdefghjknprstuv", 16, s1, 16, 19456, 2, 1,
		    h2, 32) == 0 && memcmp(h1, h2, 32) == 0, "argon2id non déterministe");
		CHECK(recovery_argon2id("bcdefghjknprstuv", 16, s2, 16, 19456, 2, 1,
		    h3, 32) == 0 && memcmp(h1, h3, 32) != 0, "argon2id ignore le sel");
	}

	/* Codes de secours : alphabet, groupes, normalisation. */
	{
		char code[RECOVERY_LEN + 1], shown[RECOVERY_SHOWN], nc[RECOVERY_LEN + 1];
		int k, bad = 0;

		for (k = 0; k < 200; k++) {
			recovery_generate(code, shown);
			if (strlen(code) != RECOVERY_LEN ||
			    strspn(code, RECOVERY_ALPHABET) != RECOVERY_LEN ||
			    strlen(shown) != RECOVERY_LEN + 3 || shown[4] != ' ' ||
			    recovery_normalize(shown, nc) != 0 || strcmp(nc, code) != 0)
				bad++;
		}
		CHECK(bad == 0, "génération des codes de secours (%d)", bad);
		CHECK(recovery_normalize("KDRT bpvn SEFH cxju", nc) == 0 &&
		    strcmp(nc, "kdrtbpvnsefhcxju") == 0, "casse ou espaces non ignorés");
		CHECK(recovery_normalize("kdrtbpvnsefhcxj", nc) != 0, "code court accepté");
		CHECK(recovery_normalize("kdrtbpvnsefhcxjuu", nc) != 0, "code long accepté");
		CHECK(recovery_normalize("adrtbpvnsefhcxju", nc) != 0, "lettre exclue acceptée");
		CHECK(recovery_normalize("kdrt-bpvn-sefh-cxju", nc) != 0, "tiret accepté");
		CHECK(recovery_normalize("123456", nc) != 0, "code TOTP pris pour un code de secours");
	}

	/* Enrôlement : SHA-256 seul ; SHA-512 reste reconnu (graines déjà enrôlées). */
	{
		enum totp_alg a;
		char h[64];

		CHECK(totp_alg_parse("sha512", &a) == 0 && !totp_enroll_alg_ok(a),
		    "SHA-512 proposé à l'enrôlement");
		CHECK(totp_alg_parse("SHA256", &a) == 0 && totp_enroll_alg_ok(a),
		    "SHA-256 refusé à l'enrôlement");
		strlcpy(h, "pare-feu-siege.example.org", sizeof(h));
		totp_host_label(h);
		CHECK(strcmp(h, "pare-feu-siege") == 0, "nom court : %s", h);
		strlcpy(h, "cloisonos", sizeof(h));
		totp_host_label(h);
		CHECK(strcmp(h, "cloisonos") == 0, "nom court sans domaine : %s", h);
	}

	printf("%s (%d échec(s))\n", failures ? "ÉCHEC" : "OK", failures);
	return (failures != 0);
}
