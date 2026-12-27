/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * QR code minimal (ISO/IEC 18004) pour afficher l'URI otpauth:// de la graine TOTP
 * sur une console texte (cloison-totp enroll -q). Versions 1 à 10, segments octets
 * et alphanumériques, sans bibliothèque externe. Le niveau de correction est relevé
 * tant que la version choisie le permet.
 *
 * Trois rendus texte, comme les modes ANSIUTF8, ANSI et UTF8 de qrencode(1) :
 *
 *   ansiutf8  demi-blocs Unicode (deux modules par caractère, en hauteur), couleurs
 *             imposées par SGR de base (blanc sur noir) : lisible quel que soit le
 *             thème du terminal ; défaut ;
 *   ansi      deux espaces sur fond coloré par module, une ligne par module : aucun
 *             caractère hors ASCII, mais deux fois plus large et haut ;
 *   utf8      demi-blocs Unicode sans couleur, modules clairs au premier plan :
 *             terminal à fond sombre.
 *
 * Les dimensions d'un rendu se calculent avant le codage (qr_render_size), pour
 * choisir la version, la marge et les rendus que le terminal peut montrer entiers.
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

enum qr_render { QR_RENDER_ANSIUTF8, QR_RENDER_ANSI, QR_RENDER_UTF8 };
#define QR_RENDER_COUNT	3

#define QR_QUIET_STD	4	/* marge claire de la norme, en modules */
#define QR_QUIET_MIN	2	/* repli, si la marge de la norme ne tient pas */

/* Nom du rendu (ansiutf8, ansi, utf8) ; analyse inverse, 0 si reconnu. */
const char	*qr_render_name(enum qr_render);
int		 qr_render_parse(const char *, enum qr_render *);
/* Côté du code d'une version, en modules. */
int	qr_version_size(int);
/* Colonnes et lignes du rendu d'un code de côté size, marge quiet comprise. */
void	qr_render_size(int, enum qr_render, int, int *, int *);
/*
 * Plus grande marge, de QR_QUIET_STD à QR_QUIET_MIN, avec laquelle le rendu d'un code
 * de côté size tient dans cols × rows ; -1 si aucune.
 */
int	qr_render_fit(int, enum qr_render, int, int);
/*
 * Plus grande version dont le rendu tient dans cols × rows avec la marge quiet ;
 * 0 si aucune.
 */
int	qr_render_maxversion(enum qr_render, int, int, int);
/*
 * Affiche le code, marge claire de quiet modules comprise. Rendus en couleur : chaque
 * ligne finit par ESC[0m, le terminal retrouve ses attributs avant le saut de ligne.
 */
void	qr_render(FILE *, const struct qr *, enum qr_render, int);

/*
 * URI otpauth:// d'une graine TOTP (Key URI Format), codée pour tenir en version
 * maxver si possible :
 *
 *   otpauth://totp/CloisonOS:<compte>@<hôte>?issuer=CloisonOS&algorithm=<alg>
 *       [&digits=<n>&period=<s>]&secret=<base32>
 *
 * digits et period sont omis s'ils valent les défauts (6, 30). Le secret, en dernier,
 * forme un segment alphanumérique (base32 sans remplissage : majuscules et chiffres),
 * et tout ce qui précède un seul segment octets : un seul en-tête de segment. Si le
 * code dépasse maxver, issuer est retiré, sans perte : le libellé « CloisonOS: »
 * porte l'émetteur, que les applications en tirent. Au-delà, la plus petite version
 * possible est retenue. Renvoie 0 si codé ; *issuer dit si le paramètre figure.
 */
struct qr_otpauth {
	const char	*account;
	const char	*host;
	const char	*alg;		/* SHA256, SHA512 */
	unsigned	 digits;
	unsigned	 period;
	const char	*secret;	/* base32 */
};
int	qr_otpauth(const struct qr_otpauth *, int, struct qr *, int *);

/* Exposés pour les tests. */
int	qr_data_codewords(int, enum qr_ecc);
int	qr_raw_codewords(int);
void	qr_rs_remainder(const uint8_t *, int, int, uint8_t *);
int	qr_format_bits(enum qr_ecc, int);
long	qr_version_bits(int);

#endif
