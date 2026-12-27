/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Reconnaissance de la forme groupée B29, sans allocation. Le parcours ne dépend
 * que de la saisie (jamais de la phrase enregistrée) : il ne s'arrête pas au
 * premier écart, pour ne pas laisser voir par le temps où la saisie diverge.
 */
#include <string.h>

#include "passphrase.h"

/* 1 si c est une lettre de l'alphabet B29 (minuscule), 0 sinon ; sans branche. */
static int
b29_letter(unsigned char c)
{
	static const char a[] = B29_ALPHABET;
	size_t i;
	int hit = 0;

	for (i = 0; i < sizeof(a) - 1; i++)
		hit |= (unsigned char)a[i] == c;
	return (hit);
}

int
b29_ungroup(const char *in, char out[B29_LEN + 1])
{
	size_t i, n = 0;
	int ok;

	/* Longueur bornée : une saisie plus longue n'est pas lue au-delà. */
	if (in == NULL || strnlen(in, B29_GROUPED_LEN + 1) != B29_GROUPED_LEN) {
		explicit_bzero(out, B29_LEN + 1);
		return (-1);
	}
	ok = 1;
	for (i = 0; i < B29_GROUPED_LEN; i++) {
		unsigned char c = (unsigned char)in[i];

		if (i % (B29_GROUP_LEN + 1) == B29_GROUP_LEN)
			ok &= c == ' ';
		else {
			ok &= b29_letter(c);
			out[n++] = (char)c;
		}
	}
	out[n] = '\0';
	if (!ok) {
		explicit_bzero(out, B29_LEN + 1);
		return (-1);
	}
	return (0);
}
