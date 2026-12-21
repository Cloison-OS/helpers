/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Tests du découpage des requêtes de cloison-authd.
 */
#include <stdio.h>
#include <string.h>

#include "authd_proto.h"

static int failures;

#define REQ(s)	(s), sizeof(s) - 1	/* sizeof compte le NUL final du littéral */

static void
expect(const char *name, int got, int want)
{
	if (got != want) {
		printf("ÉCHEC %s : %d au lieu de %d\n", name, got, want);
		failures++;
	}
}

int
main(void)
{
	struct authd_req r;
	char big[AUTHD_REQ_MAX + 8];

	expect("requête complète", authd_parse(REQ("alice\0phrase\0" "123456\0" "192.0.2.1\0"), &r), 0);
	expect("compte", strcmp(r.user, "alice"), 0);
	expect("phrase", strcmp(r.pass, "phrase"), 0);
	expect("code", strcmp(r.code, "123456"), 0);
	expect("origine", strcmp(r.origin, "192.0.2.1"), 0);
	expect("origine vide admise", authd_parse(REQ("alice\0phrase\0" "123456\0\0"), &r), 0);
	expect("phrase UTF-8 admise", authd_parse(REQ("alice\0\xc3\xa9t\xc3\xa9\0" "123456\0\0"), &r), 0);

	expect("vide", authd_parse("", 0, &r), -1);
	expect("trois champs", authd_parse(REQ("alice\0phrase\0" "123456\0"), &r), -1);
	expect("cinq champs", authd_parse(REQ("alice\0phrase\0" "123456\0o\0x\0"), &r), -1);
	expect("sans NUL final", authd_parse(REQ("alice\0phrase\0" "123456\0o\0x"), &r), -1);
	expect("compte vide", authd_parse(REQ("\0phrase\0" "123456\0\0"), &r), -1);
	expect("phrase vide", authd_parse(REQ("alice\0\0" "123456\0\0"), &r), -1);
	expect("code vide", authd_parse(REQ("alice\0phrase\0\0\0"), &r), -1);
	expect("caractère de contrôle", authd_parse(REQ("ali\nce\0phrase\0" "123456\0\0"), &r), -1);
	expect("DEL", authd_parse(REQ("alice\0phr\x7f" "ase\0" "123456\0\0"), &r), -1);

	memset(big, 'a', sizeof(big));
	big[AUTHD_USER_MAX + 1] = '\0';		/* compte de 33 octets */
	memcpy(big + AUTHD_USER_MAX + 2, "p\0" "1\0" "\0", 5);
	expect("compte trop long", authd_parse(big, AUTHD_USER_MAX + 7, &r), -1);
	expect("requête trop longue", authd_parse(big, sizeof(big), &r), -1);

	expect("NUL comptés", (int)authd_nul_count(REQ("a\0b\0c\0d\0")), 4);

	if (failures == 0)
		printf("test_authd : tous les tests passent\n");
	return (failures != 0);
}
