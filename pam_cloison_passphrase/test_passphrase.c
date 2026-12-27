/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Forme groupée B29 : formes acceptées (espaces retirés), refusées et laissées
 * inchangées. Phrases tirées au hasard à chaque exécution (arc4random), jamais
 * affichées.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "passphrase.h"

static int failures, checks;

#define CHECK(cond, ...) do {						\
	checks++;							\
	if (!(cond)) { failures++; printf("ÉCHEC : " __VA_ARGS__); printf("\n"); } \
} while (0)

/* Phrase B29 aléatoire : les 30 lettres (flat) et la forme affichée (grouped). */
static void
draw(char flat[B29_LEN + 1], char grouped[B29_GROUPED_LEN + 1])
{
	static const char a[] = B29_ALPHABET;
	size_t i, j = 0;

	for (i = 0; i < B29_LEN; i++) {
		flat[i] = a[arc4random_uniform(sizeof(a) - 1)];
		if (i > 0 && i % B29_GROUP_LEN == 0)
			grouped[j++] = ' ';
		grouped[j++] = flat[i];
	}
	flat[B29_LEN] = '\0';
	grouped[j] = '\0';
}

/* La saisie doit être refusée et out effacé. */
static void
refused(const char *in, const char *what)
{
	char out[B29_LEN + 1];
	size_t i;
	int zero = 1;

	memset(out, 'x', sizeof(out));
	CHECK(b29_ungroup(in, out) == -1, "%s : acceptée", what);
	for (i = 0; i < sizeof(out); i++)
		zero &= out[i] == '\0';
	CHECK(zero, "%s : sortie non effacée", what);
}

int
main(void)
{
	char flat[B29_LEN + 1], grouped[B29_GROUPED_LEN + 1], out[B29_LEN + 1];
	char buf[128], copy[sizeof(buf)];
	size_t i;
	int round;

	CHECK(strlen(B29_ALPHABET) == 17, "alphabet de 17 lettres");
	CHECK(B29_GROUPED_LEN == 35, "forme groupée de 35 caractères");

	for (round = 0; round < 1000; round++) {
		draw(flat, grouped);

		/* Acceptée : forme exacte, espaces retirés, saisie intacte. */
		memcpy(copy, grouped, sizeof(grouped));
		CHECK(b29_ungroup(grouped, out) == 0, "forme groupée refusée");
		CHECK(strcmp(out, flat) == 0, "espaces mal retirés");
		CHECK(strcmp(copy, grouped) == 0, "saisie modifiée");

		/* Inchangées : sans espaces (déjà la phrase du compte), autres formes. */
		refused(flat, "30 lettres sans espaces");
		snprintf(buf, sizeof(buf), " %s", grouped);
		refused(buf, "espace avant");
		snprintf(buf, sizeof(buf), "%s ", grouped);
		refused(buf, "espace après");
		snprintf(buf, sizeof(buf), "%s\n", grouped);
		refused(buf, "fin de ligne");
		for (i = B29_GROUP_LEN; i < B29_GROUPED_LEN; i += B29_GROUP_LEN + 1) {
			memcpy(buf, grouped, sizeof(grouped));
			buf[i] = '\t';
			refused(buf, "tabulation entre deux groupes");
			/* Double espace : groupe décalé d'une lettre. */
			snprintf(buf, sizeof(buf), "%.*s%s", (int)i + 1, grouped,
			    grouped + i);
			refused(buf, "double espace");
			/* Espace retiré entre deux groupes seulement. */
			snprintf(buf, sizeof(buf), "%.*s%s", (int)i, grouped,
			    grouped + i + 1);
			refused(buf, "espace manquant");
		}
		for (i = 0; i < B29_GROUPED_LEN; i++) {
			if (grouped[i] == ' ')
				continue;
			memcpy(buf, grouped, sizeof(grouped));
			buf[i] = (char)(buf[i] - 'a' + 'A');
			refused(buf, "majuscule");
			memcpy(buf, grouped, sizeof(grouped));
			buf[i] = "ailmoqwyz0"[arc4random_uniform(10)];
			refused(buf, "lettre hors alphabet");
			memcpy(buf, grouped, sizeof(grouped));
			buf[i] = ' ';
			refused(buf, "lettre remplacée par un espace");
		}
		/* 29 lettres (dernier groupe de 4), 31 lettres (dernier groupe de 6). */
		memcpy(buf, grouped, sizeof(grouped));
		buf[B29_GROUPED_LEN - 1] = '\0';
		refused(buf, "29 lettres");
		snprintf(buf, sizeof(buf), "%sb", grouped);
		refused(buf, "31 lettres");
		/* 7 groupes, 5 groupes. */
		snprintf(buf, sizeof(buf), "%s %.5s", grouped, grouped);
		refused(buf, "7 groupes");
		snprintf(buf, sizeof(buf), "%.29s", grouped);
		refused(buf, "5 groupes");
		/* Groupes de 6 et de 4 (même longueur totale). */
		memcpy(buf, grouped, sizeof(grouped));
		buf[5] = buf[6];
		buf[6] = ' ';
		refused(buf, "groupes de 6 puis 4");
	}

	refused("", "chaîne vide");
	refused(" ", "espace seul");
	refused(NULL, "saisie absente");
	/* Espace insécable UTF-8 (C2 A0), longueur en octets voisine. */
	refused("bcdef\xc2\xa0ghjkn prstu vxbcd efghj knprs", "espace insécable");
	/* Mot de passe d'une autre forme, de 35 caractères : laissé tel quel. */
	refused("Correct-Horse-Battery-Staple-2026!!", "autre forme, 35 caractères");
	explicit_bzero(flat, sizeof(flat));
	explicit_bzero(grouped, sizeof(grouped));
	explicit_bzero(out, sizeof(out));
	explicit_bzero(buf, sizeof(buf));
	explicit_bzero(copy, sizeof(copy));

	if (failures == 0)
		printf("test_passphrase : %d contrôles réussis\n", checks);
	return (failures != 0);
}
