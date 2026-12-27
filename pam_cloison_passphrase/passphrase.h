/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Forme groupée des phrases de passe B29 (ADR-0018) : 6 groupes de 5 lettres de
 * l'alphabet des codes de secours, séparés par un espace simple.
 */
#ifndef PASSPHRASE_H
#define PASSPHRASE_H

#define B29_ALPHABET	"bcdefghjknprstuvx"
#define B29_GROUPS	6
#define B29_GROUP_LEN	5
#define B29_LEN		(B29_GROUPS * B29_GROUP_LEN)		/* 30 lettres */
#define B29_GROUPED_LEN	(B29_LEN + B29_GROUPS - 1)		/* 35 caractères */

/*
 * Si in a exactement la forme groupée (rien avant ni après, aucune autre
 * variante), écrit les 30 lettres dans out et rend 0. Sinon rend -1 et out est
 * effacé. in n'est jamais modifié.
 */
int	b29_ungroup(const char *in, char out[B29_LEN + 1]);

#endif
