/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * QR code minimal (ISO/IEC 18004) pour afficher l'URI otpauth:// de la graine TOTP
 * sur une console texte (cloison-totp enroll -q). Versions 1 à 10, segments octets
 * et alphanumériques, sans bibliothèque externe. Le niveau de correction est relevé
 * tant que la version choisie le permet.
 */
#ifndef CLOISON_QR_H
#define CLOISON_QR_H

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

#define QR_VERSION_MAX		10
#define QR_SIZE_MAX		(QR_VERSION_MAX * 4 + 17)	/* 57 modules */
#define QR_CODEWORDS_MAX	346	/* mots de code bruts de la version 10 */
#define QR_ECC_MAX		30	/* mots de correction par bloc, au plus */

enum qr_ecc { QR_ECC_L, QR_ECC_M, QR_ECC_Q, QR_ECC_H };
enum qr_mode { QR_MODE_BYTE, QR_MODE_ALNUM };

struct qr_segment {
	enum qr_mode	 mode;
	const char	*data;
	size_t		 len;
};

struct qr {
	int		version;
	int		size;
	enum qr_ecc	ecc;
	int		mask;
	uint8_t		mod[QR_SIZE_MAX][QR_SIZE_MAX];	/* [y][x], 1 = module sombre */
	uint8_t		func[QR_SIZE_MAX][QR_SIZE_MAX];	/* 1 = motif fonctionnel */
};

/* 1 si la chaîne tient dans l'alphabet du mode alphanumérique. */
int	qr_alnum_ok(const char *, size_t);
/* Code les segments dans la plus petite version possible ; 0 si succès. */
int	qr_encode(const struct qr_segment *, size_t, enum qr_ecc, struct qr *);
/*
 * Affiche le code en demi-blocs Unicode (deux modules par caractère, en hauteur),
 * les modules clairs au premier plan : lisible sur un terminal à fond sombre.
 * quiet : marge claire autour du code, en modules.
 */
void	qr_print(FILE *, const struct qr *, int);

/* Exposés pour les tests. */
int	qr_data_codewords(int, enum qr_ecc);
int	qr_raw_codewords(int);
void	qr_rs_remainder(const uint8_t *, int, int, uint8_t *);
int	qr_format_bits(enum qr_ecc, int);
long	qr_version_bits(int);

#endif
