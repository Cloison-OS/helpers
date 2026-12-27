/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Tests du QR code minimal : vecteur Reed-Solomon de référence, informations de
 * format et de version, capacités, puis relecture complète des codes produits par
 * un décodeur écrit à part (carte des motifs fonctionnels tirée des tableaux de la
 * norme, démasquage, lecture en zigzag, syndromes Reed-Solomon, segments). Les rendus
 * texte (ansiutf8, ansi, utf8) sont relus comme par un terminal, puis décodés de même.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "qr.h"

static int failures;

#define CHECK(cond, ...) do {						\
	if (!(cond)) { failures++; printf("ÉCHEC : " __VA_ARGS__); printf("\n"); } \
} while (0)

/* Centres des motifs d'alignement (ISO/IEC 18004, annexe E). */
static const int align[QR_VERSION_MAX + 1][4] = {
	{ 0 }, { 0 }, { 6, 18 }, { 6, 22 }, { 6, 26 }, { 6, 30 }, { 6, 34 },
	{ 6, 22, 38 }, { 6, 24, 42 }, { 6, 26, 46 }, { 6, 28, 50 },
};
/* Blocs : nombre et mots de correction par bloc, pour L, M, Q, H (tableau 9). */
static const int blocks[QR_VERSION_MAX + 1][4][2] = {
	{ { 0 } },
	{ { 1, 7 }, { 1, 10 }, { 1, 13 }, { 1, 17 } },
	{ { 1, 10 }, { 1, 16 }, { 1, 22 }, { 1, 28 } },
	{ { 1, 15 }, { 1, 26 }, { 2, 18 }, { 2, 22 } },
	{ { 1, 20 }, { 2, 18 }, { 2, 26 }, { 4, 16 } },
	{ { 1, 26 }, { 2, 24 }, { 4, 18 }, { 4, 22 } },
	{ { 2, 18 }, { 4, 16 }, { 4, 24 }, { 4, 28 } },
	{ { 2, 20 }, { 4, 18 }, { 6, 18 }, { 5, 26 } },
	{ { 2, 24 }, { 4, 22 }, { 6, 22 }, { 6, 26 } },
	{ { 2, 30 }, { 5, 22 }, { 8, 20 }, { 8, 24 } },
	{ { 4, 18 }, { 5, 26 }, { 8, 24 }, { 8, 28 } },
};

static uint8_t gexp[512], glog[256];

static void
gf_init(void)
{
	int i, x = 1;

	for (i = 0; i < 255; i++) {
		gexp[i] = gexp[i + 255] = (uint8_t)x;
		glog[x] = (uint8_t)i;
		x <<= 1;
		if (x & 0x100)
			x ^= 0x11d;
	}
}

static uint8_t
gmul(uint8_t a, uint8_t b)
{
	return (a == 0 || b == 0 ? 0 : gexp[glog[a] + glog[b]]);
}

/* Le mot de code évalué en α^0..α^(d-1) doit s'annuler. */
static int
syndromes_zero(const uint8_t *cw, int len, int d)
{
	int i, k;

	for (i = 0; i < d; i++) {
		uint8_t s = 0;

		for (k = 0; k < len; k++)
			s = gmul(s, gexp[i]) ^ cw[k];
		if (s != 0)
			return (0);
	}
	return (1);
}

/* Carte des modules fonctionnels, construite depuis les tableaux de la norme. */
static void
function_map(int ver, uint8_t fm[QR_SIZE_MAX][QR_SIZE_MAX])
{
	int n = ver * 4 + 17, x, y, i, j, na;

	memset(fm, 0, QR_SIZE_MAX * QR_SIZE_MAX);
	for (y = 0; y < n; y++)
		for (x = 0; x < n; x++) {
			/* Repères et séparateurs, avec les zones de format adjacentes. */
			if ((x <= 8 && y <= 8) || (x >= n - 8 && y <= 8) ||
			    (x <= 8 && y >= n - 8))
				fm[y][x] = 1;
			if (x == 6 || y == 6)
				fm[y][x] = 1;
			/* Version (v7+) : deux blocs de 6 × 3. */
			if (ver >= 7 && ((x >= n - 11 && x < n - 8 && y < 6) ||
			    (y >= n - 11 && y < n - 8 && x < 6)))
				fm[y][x] = 1;
		}
	for (na = 0; na < 4 && align[ver][na] != 0; na++)
		;
	for (i = 0; i < na; i++)
		for (j = 0; j < na; j++) {
			int cx = align[ver][i], cy = align[ver][j];

			/* Pas d'alignement sur les trois repères. */
			if ((cx <= 8 && cy <= 8) || (cx >= n - 9 && cy <= 8) ||
			    (cx <= 8 && cy >= n - 9))
				continue;
			for (y = cy - 2; y <= cy + 2; y++)
				for (x = cx - 2; x <= cx + 2; x++)
					fm[y][x] = 1;
		}
}

/* Masques, notation de la norme : i ligne, j colonne. */
static int
masked(int m, int i, int j)
{
	switch (m) {
	case 0: return ((i + j) % 2 == 0);
	case 1: return (i % 2 == 0);
	case 2: return (j % 3 == 0);
	case 3: return ((i + j) % 3 == 0);
	case 4: return ((i / 2 + j / 3) % 2 == 0);
	case 5: return ((i * j) % 2 + (i * j) % 3 == 0);
	case 6: return (((i * j) % 2 + (i * j) % 3) % 2 == 0);
	default: return (((i * j) % 3 + (i + j) % 2) % 2 == 0);
	}
}

static unsigned long
get_bits(const uint8_t *b, int *pos, int len)
{
	unsigned long v = 0;

	while (len-- > 0) {
		v = v << 1 | ((b[*pos >> 3] >> (7 - (*pos & 7))) & 1);
		(*pos)++;
	}
	return (v);
}

/*
 * Relit q et compare aux segments : 0 si tout concorde. Le flux est reconstitué
 * dans out (octets, puis caractères alphanumériques), pour comparaison.
 */
static int
decode_check(const struct qr *q, const struct qr_segment *seg, size_t nseg)
{
	static const char an[] = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:";
	uint8_t fm[QR_SIZE_MAX][QR_SIZE_MAX], cw[QR_CODEWORDS_MAX];
	uint8_t data[QR_CODEWORDS_MAX], blk[QR_CODEWORDS_MAX];
	int n = q->size, ver = q->version, x, y, i, j, k, f1 = 0, f2 = 0;
	int ecc = -1, mask = -1, col, up, nb, d, raw, nshort, shortlen, nd, pos;
	size_t s, c;

	if (n != ver * 4 + 17)
		return (1);
	/* Repères : anneaux sombre, clair, sombre, centre 3 × 3. */
	for (k = 0; k < 3; k++) {
		int ox = k == 1 ? n - 7 : 0, oy = k == 2 ? n - 7 : 0;

		for (y = 0; y < 7; y++)
			for (x = 0; x < 7; x++) {
				int ring = (x == 0 || x == 6 || y == 0 || y == 6);
				int core = (x >= 2 && x <= 4 && y >= 2 && y <= 4);

				if (q->mod[oy + y][ox + x] != (ring || core))
					return (2);
			}
	}
	for (i = 8; i < n - 8; i++)
		if (q->mod[6][i] != (i % 2 == 0) || q->mod[i][6] != (i % 2 == 0))
			return (3);
	if (!q->mod[n - 8][8])
		return (4);
	/* Carte fonctionnelle indépendante = celle de l'encodeur. */
	function_map(ver, fm);
	for (y = 0; y < n; y++)
		for (x = 0; x < n; x++)
			if (fm[y][x] != q->func[y][x])
				return (5);
	/* Format : deux copies, bit 14 en tête de lecture. */
	for (i = 0; i < 6; i++)
		f1 |= q->mod[i][8] << i;
	f1 |= q->mod[7][8] << 6 | q->mod[8][8] << 7 | q->mod[8][7] << 8;
	for (i = 9; i < 15; i++)
		f1 |= q->mod[8][14 - i] << i;
	for (i = 0; i < 8; i++)
		f2 |= q->mod[8][n - 1 - i] << i;
	for (i = 8; i < 15; i++)
		f2 |= q->mod[n - 15 + i][8] << i;
	if (f1 != f2)
		return (6);
	for (i = 0; i < 4; i++)
		for (j = 0; j < 8; j++)
			if (qr_format_bits((enum qr_ecc)i, j) == f1) {
				ecc = i;
				mask = j;
			}
	if (ecc != (int)q->ecc || mask != q->mask)
		return (7);
	if (ver >= 7) {
		long v1 = 0, v2 = 0;

		for (i = 0; i < 18; i++) {
			v1 |= (long)q->mod[i / 3][n - 11 + i % 3] << i;
			v2 |= (long)q->mod[n - 11 + i % 3][i / 3] << i;
		}
		if (v1 != qr_version_bits(ver) || v2 != v1)
			return (8);
	}
	/* Lecture en zigzag, colonnes par paires depuis la droite, démasquée. */
	raw = qr_raw_codewords(ver);
	memset(cw, 0, sizeof(cw));
	k = 0;
	up = 1;
	for (col = n - 1; col > 0; col -= 2) {
		if (col == 6)
			col--;
		for (i = 0; i < n; i++) {
			y = up ? n - 1 - i : i;
			for (j = 0; j < 2; j++) {
				x = col - j;
				if (fm[y][x])
					continue;
				if (k < raw * 8 &&
				    (q->mod[y][x] ^ masked(mask, y, x)))
					cw[k >> 3] |= 0x80 >> (k & 7);
				k++;
			}
		}
		up = !up;
	}
	if (k < raw * 8)
		return (9);
	/* Désentrelacement et syndromes de chaque bloc. */
	nb = blocks[ver][ecc][0];
	d = blocks[ver][ecc][1];
	nshort = nb - raw % nb;
	shortlen = raw / nb;
	nd = 0;
	for (i = 0; i < nb; i++) {
		int dl = shortlen - d + (i < nshort ? 0 : 1), m = 0;

		for (j = 0; j < dl; j++) {
			/* Les colonnes de données : bloc court absent de la dernière. */
			int idx = j < shortlen - d ? j * nb + i :
			    (shortlen - d) * nb + (i - nshort);

			blk[m++] = cw[idx];
		}
		for (j = 0; j < d; j++)
			blk[m++] = cw[(shortlen - d) * nb + (nb - nshort) + j * nb + i];
		if (!syndromes_zero(blk, m, d))
			return (10);
		memcpy(data + nd, blk, dl);
		nd += dl;
	}
	if (nd != qr_data_codewords(ver, (enum qr_ecc)ecc))
		return (11);
	/* Segments. */
	pos = 0;
	for (s = 0; s < nseg; s++) {
		unsigned long mode = get_bits(data, &pos, 4), len;
		int cb;

		if (mode != (seg[s].mode == QR_MODE_BYTE ? 4UL : 2UL))
			return (12);
		cb = seg[s].mode == QR_MODE_BYTE ? (ver <= 9 ? 8 : 16) :
		    (ver <= 9 ? 9 : 11);
		len = get_bits(data, &pos, cb);
		if (len != seg[s].len)
			return (13);
		for (c = 0; c < len; c++) {
			if (seg[s].mode == QR_MODE_BYTE) {
				if (get_bits(data, &pos, 8) != (uint8_t)seg[s].data[c])
					return (14);
				continue;
			}
			if (c + 1 < len) {
				unsigned long v = get_bits(data, &pos, 11);

				if (an[v / 45] != seg[s].data[c] ||
				    an[v % 45] != seg[s].data[c + 1])
					return (15);
				c++;
			} else if (an[get_bits(data, &pos, 6)] != seg[s].data[c])
				return (15);
		}
	}
	/* Terminateur et bits d'alignement à zéro, puis octets de remplissage. */
	k = nd * 8 - pos < 4 ? nd * 8 - pos : 4;
	if (get_bits(data, &pos, k) != 0)
		return (16);
	while (pos % 8 != 0)
		if (get_bits(data, &pos, 1) != 0)
			return (16);
	for (i = pos / 8, j = 0; i < nd; i++, j++)
		if (data[i] != (j % 2 ? 0x11 : 0xec))
			return (17);
	return (0);
}


/*
 * Relecture d'un rendu texte, comme le ferait un terminal : séquences SGR (ESC [ … m)
 * et caractères vers une grille de cellules (couleur de la moitié haute, de la moitié
 * basse), puis vers la matrice des modules. Couleurs 0 (noir) à 7 (blanc), 8 à 15 les
 * mêmes en vif (90 à 97, 100 à 107) ; FG_TERM et
 * BG_TERM : premier plan et fond laissés au terminal. Rendus en couleur : une couleur
 * laissée au terminal est une erreur, et chaque ligne finit sans attribut (ESC[0m).
 * Rendu utf8 : terminal à fond sombre, premier plan clair.
 */
#define GRID_MAX	(2 * (QR_SIZE_MAX + 2 * QR_QUIET_STD) + 2)
#define FG_TERM		(-1)
#define BG_TERM		(-2)

struct grid {
	int	lines;			/* lignes de texte */
	int	cols[GRID_MAX];		/* colonnes visibles de chaque ligne */
	int8_t	top[GRID_MAX][GRID_MAX], bot[GRID_MAX][GRID_MAX];
};

/* Applique les paramètres d'une séquence SGR ; 0 si tous sont connus. */
static int
sgr(const char *buf, size_t blen, size_t *i, int *fg, int *bg)
{
	char *end;
	long v;

	for (;;) {
		v = 0;
		if (*i < blen && buf[*i] >= '0' && buf[*i] <= '9') {
			v = strtol(buf + *i, &end, 10);
			*i = (size_t)(end - buf);
		}
		if (v == 0) {
			*fg = FG_TERM;
			*bg = BG_TERM;
		} else if (v >= 30 && v <= 37)
			*fg = (int)v - 30;
		else if (v == 39)
			*fg = FG_TERM;
		else if (v >= 40 && v <= 47)
			*bg = (int)v - 40;
		else if (v >= 90 && v <= 97)
			*fg = (int)v - 90 + 8;	/* couleurs vives : 8 à 15 */
		else if (v >= 100 && v <= 107)
			*bg = (int)v - 100 + 8;
		else if (v == 49)
			*bg = BG_TERM;
		else if (v != 1)	/* gras : blanc vif, même couleur */
			return (-1);
		if (*i < blen && buf[*i] == ';') {
			(*i)++;
			continue;
		}
		break;
	}
	if (*i >= blen || buf[*i] != 'm')
		return (-1);
	(*i)++;
	return (0);
}

/* 0 si le texte s'analyse ; sinon un numéro d'étape. */
static int
parse_text(const char *buf, size_t blen, enum qr_render r, struct grid *g)
{
	size_t i = 0;
	int fg = FG_TERM, bg = BG_TERM, c = 0, l;
	unsigned char ch;

	memset(g, 0, sizeof(*g));
	while (i < blen) {
		ch = (unsigned char)buf[i];
		l = g->lines;
		if (r == QR_RENDER_ANSI && ch >= 0x80)
			return (20);	/* ansi : ASCII seulement */
		if (ch == '\n') {
			if (fg != FG_TERM || bg != BG_TERM)
				return (21);	/* ligne sans remise à zéro */
			if (l >= GRID_MAX)
				return (22);
			g->cols[g->lines++] = c;
			c = 0;
			i++;
			continue;
		}
		if (ch == 0x1b) {
			if (r == QR_RENDER_UTF8 || i + 1 >= blen || buf[i + 1] != '[')
				return (23);
			i += 2;
			if (sgr(buf, blen, &i, &fg, &bg) != 0)
				return (24);
			continue;
		}
		if (c >= GRID_MAX || l >= GRID_MAX)
			return (25);
		if (ch == ' ') {
			g->top[l][c] = g->bot[l][c] = (int8_t)bg;
			i++;
		} else if (r != QR_RENDER_ANSI && i + 2 < blen &&
		    (unsigned char)buf[i + 1] == 0x96 && ch == 0xe2 &&
		    ((unsigned char)buf[i + 2] == 0x80 || (unsigned char)buf[i + 2] == 0x84 ||
		    (unsigned char)buf[i + 2] == 0x88)) {
			ch = (unsigned char)buf[i + 2];
			g->top[l][c] = (int8_t)(ch == 0x84 ? bg : fg);	/* ▄ */
			g->bot[l][c] = (int8_t)(ch == 0x80 ? bg : fg);	/* ▀ */
			i += 3;
		} else
			return (26);
		c++;
	}
	if (c != 0)
		return (27);	/* dernière ligne sans saut */
	return (0);
}

/* Couleur d'une demi-cellule vers clair (1) ou sombre (0) ; -1 si non imposée. */
static int
shade(int color, enum qr_render r)
{
	if (r == QR_RENDER_UTF8 && color < 0)
		return (color == FG_TERM);
	if (color == 7 || color == 15)	/* blanc, blanc vif */
		return (1);
	if (color == 0)
		return (0);
	return (-1);
}

/*
 * Relit le rendu buf d'un code de côté size : dimensions (celles annoncées par
 * qr_render_size, *maxcols la ligne la plus large), marge claire, puis modules
 * dans out->mod (1 = sombre). 0 si le texte est un rendu bien formé.
 */
static int
read_render(const char *buf, size_t blen, enum qr_render r, int quiet, int size,
    struct qr *out, int *maxcols)
{
	static struct grid g;
	int n = size + 2 * quiet, h, cols, rows, x, y, rc, t;

	if ((rc = parse_text(buf, blen, r, &g)) != 0)
		return (rc);
	qr_render_size(size, r, quiet, &cols, &rows);
	if (g.lines != rows)
		return (30);
	*maxcols = 0;
	for (y = 0; y < g.lines; y++) {
		if (g.cols[y] != cols)
			return (31);
		if (g.cols[y] > *maxcols)
			*maxcols = g.cols[y];
	}
	memset(out->mod, 0, sizeof(out->mod));
	/* Demi-blocs, côté impair : la moitié basse de la dernière ligne, claire. */
	h = r == QR_RENDER_ANSI ? n : 2 * rows;
	for (y = 0; y < h; y++)
		for (x = 0; x < n; x++) {
			if (r == QR_RENDER_ANSI) {
				/* Deux cellules par module, de même fond. */
				t = shade(g.top[y][2 * x], r);
				if (t != shade(g.top[y][2 * x + 1], r))
					return (32);
			} else
				t = shade(y % 2 ? g.bot[y / 2][x] : g.top[y / 2][x], r);
			if (t < 0)
				return (33);	/* couleur non imposée */
			if (x < quiet || y < quiet || x >= n - quiet || y >= n - quiet) {
				if (!t)
					return (34);	/* marge sombre */
				continue;
			}
			out->mod[y - quiet][x - quiet] = (uint8_t)!t;
		}
	return (0);
}

static void
roundtrip(const char *name, const struct qr_segment *seg, size_t nseg,
    enum qr_ecc ecc, int expect_ver)
{
	struct qr q;
	int rc;

	rc = qr_encode(seg, nseg, ecc, &q);
	CHECK(rc == 0, "%s : codage refusé", name);
	if (rc != 0)
		return;
	CHECK(expect_ver == 0 || q.version == expect_ver, "%s : version %d, attendue %d",
	    name, q.version, expect_ver);
	CHECK(q.ecc >= ecc, "%s : correction abaissée", name);
	rc = decode_check(&q, seg, nseg);
	CHECK(rc == 0, "%s : relecture (étape %d), version %d, masque %d", name, rc,
	    q.version, q.mask);
}


/* Rendu de q dans un tampon alloué (*blen octets) ; NULL si échec. */
static char *
render_buf(const struct qr *q, enum qr_render r, int quiet, size_t *blen)
{
	char *buf = NULL;
	FILE *f;

	f = open_memstream(&buf, blen);
	if (f == NULL)
		return (NULL);
	qr_render(f, q, r, quiet);
	fclose(f);
	return (buf);
}

/*
 * Rendu r de q relu (read_render) puis décodé (decode_check) : 0 si le texte redonne
 * la matrice de q et les segments ; *cols et *rows : dimensions produites.
 */
static int
reread(const char *buf, size_t blen, const struct qr *q, enum qr_render r, int quiet,
    const struct qr_segment *seg, size_t nseg, int *maxcols)
{
	static struct qr back;
	int rc;

	back = *q;
	if ((rc = read_render(buf, blen, r, quiet, q->size, &back, maxcols)) != 0)
		return (rc);
	return (decode_check(&back, seg, nseg) != 0 ? 40 : 0);
}

static void
render_check(const char *name, const struct qr_segment *seg, size_t nseg)
{
	static struct qr q, back;
	enum qr_render r;
	int quiet, cols, rows, maxcols, rc;
	size_t blen;
	char *buf;

	if (qr_encode(seg, nseg, QR_ECC_L, &q) != 0) {
		CHECK(0, "%s : codage refusé", name);
		return;
	}
	for (r = 0; r < QR_RENDER_COUNT; r++)
		for (quiet = QR_QUIET_MIN; quiet <= QR_QUIET_STD; quiet++) {
			buf = render_buf(&q, r, quiet, &blen);
			if (buf == NULL) {
				CHECK(0, "open_memstream");
				return;
			}
			back = q;
			rc = read_render(buf, blen, r, quiet, q.size, &back, &maxcols);
			CHECK(rc == 0, "%s, v%d, %s, marge %d : relecture du texte (étape %d)",
			    name, q.version, qr_render_name(r), quiet, rc);
			CHECK(rc != 0 || memcmp(back.mod, q.mod, sizeof(q.mod)) == 0,
			    "%s, v%d, %s : modules relus différents", name, q.version,
			    qr_render_name(r));
			rc = reread(buf, blen, &q, r, quiet, seg, nseg, &maxcols);
			CHECK(rc == 0, "%s, v%d, %s, marge %d : décodage du texte (étape %d)",
			    name, q.version, qr_render_name(r), quiet, rc);
			qr_render_size(q.size, r, quiet, &cols, &rows);
			CHECK(rc != 0 || maxcols == cols, "%s, %s : largeur %d, annoncée %d",
			    name, qr_render_name(r), maxcols, cols);
			free(buf);
		}
}

/* Remplace la première occurrence de from, à partir de la ligne line, par to (même longueur). */
static int
alter(char *buf, size_t blen, int line, const char *from, const char *to)
{
	size_t i = 0, k = strlen(from);

	for (; i < blen && line > 0; i++)
		if (buf[i] == '\n')
			line--;
	for (; i + k <= blen; i++)
		if (memcmp(buf + i, from, k) == 0) {
			memcpy(buf + i, to, k);
			return (0);
		}
	return (-1);
}

/* Le texte altéré doit être refusé, à la relecture ou au décodage. */
static void
alter_check(const char *name, const struct qr *q, enum qr_render r, int line,
    const char *from, const char *to, const struct qr_segment *seg, size_t nseg)
{
	int maxcols;
	size_t blen;
	char *buf;

	buf = render_buf(q, r, QR_QUIET_STD, &blen);
	if (buf == NULL || alter(buf, blen, line, from, to) != 0) {
		CHECK(0, "%s : altération impossible", name);
		free(buf);
		return;
	}
	CHECK(reread(buf, blen, q, r, QR_QUIET_STD, seg, nseg, &maxcols) != 0,
	    "%s : altération non détectée", name);
	free(buf);
}

int
main(void)
{
	/* « HELLO WORLD » en 1-M : données et correction de référence. */
	static const uint8_t hw[16] = { 32, 91, 11, 120, 209, 114, 220, 77, 67, 64,
	    236, 17, 236, 17, 236, 17 };
	static const uint8_t hwecc[10] = { 196, 35, 39, 119, 235, 215, 231, 226, 93, 23 };
	static const char b32[] = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZA";
	char big[400], *buf;
	uint8_t rem[QR_ECC_MAX];
	struct qr_segment seg[3];
	struct qr_otpauth o;
	struct qr q;
	enum qr_render r, r2;
	size_t i, blen = 0;
	int ver, rc, cols, rows, maxcols, issuer, quiet;

	gf_init();
	qr_rs_remainder(hw, 16, 10, rem);
	CHECK(memcmp(rem, hwecc, 10) == 0, "Reed-Solomon HELLO WORLD 1-M");

	CHECK(qr_format_bits(QR_ECC_M, 0) == 0x5412, "format M/0 : %04x",
	    qr_format_bits(QR_ECC_M, 0));
	CHECK(qr_format_bits(QR_ECC_L, 0) == 0x77c4, "format L/0 : %04x",
	    qr_format_bits(QR_ECC_L, 0));
	CHECK(qr_format_bits(QR_ECC_H, 7) == 0x083b, "format H/7 : %04x",
	    qr_format_bits(QR_ECC_H, 7));
	CHECK(qr_version_bits(7) == 0x07c94, "version 7 : %05lx", qr_version_bits(7));
	CHECK(qr_version_bits(8) == 0x085bc, "version 8 : %05lx", qr_version_bits(8));
	CHECK(qr_version_bits(10) == 0x0a4d3, "version 10 : %05lx", qr_version_bits(10));

	/* Capacités (mots de données) du tableau 7. */
	CHECK(qr_data_codewords(1, QR_ECC_L) == 19, "capacité 1-L");
	CHECK(qr_data_codewords(1, QR_ECC_H) == 9, "capacité 1-H");
	CHECK(qr_data_codewords(5, QR_ECC_L) == 108, "capacité 5-L");
	CHECK(qr_data_codewords(6, QR_ECC_L) == 136, "capacité 6-L");
	CHECK(qr_data_codewords(7, QR_ECC_M) == 124, "capacité 7-M");
	CHECK(qr_data_codewords(9, QR_ECC_Q) == 132, "capacité 9-Q");
	CHECK(qr_data_codewords(10, QR_ECC_L) == 274, "capacité 10-L");
	for (ver = 1; ver <= QR_VERSION_MAX; ver++) {
		for (i = 0; i < 4; i++) {
			int tot = blocks[ver][i][0] * blocks[ver][i][1] +
			    qr_data_codewords(ver, (enum qr_ecc)i);

			CHECK(tot == qr_raw_codewords(ver), "mots bruts v%d", ver);
		}
	}

	CHECK(qr_alnum_ok("ABC123 $%*+-./:", 15), "alphanumérique valide refusé");
	CHECK(!qr_alnum_ok("abc", 3), "minuscules prises pour de l'alphanumérique");

	seg[0] = (struct qr_segment){ QR_MODE_ALNUM, "HELLO WORLD", 11 };
	roundtrip("HELLO WORLD", seg, 1, QR_ECC_L, 1);
	qr_encode(seg, 1, QR_ECC_L, &q);
	CHECK(q.ecc == QR_ECC_Q, "HELLO WORLD : correction relevée à Q (%d)", q.ecc);

	/* URI otpauth:// typique, en trois segments : tient en version 6 (80 × 24). */
	seg[0] = (struct qr_segment){ QR_MODE_BYTE,
	    "otpauth://totp/CloisonOS:cloisonos@cloisonos?secret=", 52 };
	seg[1] = (struct qr_segment){ QR_MODE_ALNUM,
	    "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZA", 52 };
	seg[2] = (struct qr_segment){ QR_MODE_BYTE,
	    "&issuer=CloisonOS&algorithm=SHA256", 34 };
	roundtrip("otpauth", seg, 3, QR_ECC_L, 6);

	/* Versions à information de version, blocs multiples, blocs courts et longs. */
	for (i = 0; i < sizeof(big); i++)
		big[i] = (char)(' ' + (i * 7) % 95);
	seg[0] = (struct qr_segment){ QR_MODE_BYTE, big, 150 };
	roundtrip("150 octets", seg, 1, QR_ECC_L, 0);
	seg[0] = (struct qr_segment){ QR_MODE_BYTE, big, 200 };
	roundtrip("200 octets", seg, 1, QR_ECC_L, 9);
	seg[0] = (struct qr_segment){ QR_MODE_BYTE, big, 250 };
	roundtrip("250 octets", seg, 1, QR_ECC_L, 10);
	seg[0] = (struct qr_segment){ QR_MODE_BYTE, big, 60 };
	roundtrip("60 octets en H", seg, 1, QR_ECC_H, 0);
	seg[0] = (struct qr_segment){ QR_MODE_BYTE, big, 30 };
	roundtrip("30 octets en Q", seg, 1, QR_ECC_Q, 0);
	for (i = 1; i <= 270; i += 13) {
		seg[0] = (struct qr_segment){ QR_MODE_BYTE, big, i };
		roundtrip("taille variable", seg, 1, QR_ECC_L, 0);
	}

	seg[0] = (struct qr_segment){ QR_MODE_BYTE, big, sizeof(big) };
	CHECK(qr_encode(seg, 1, QR_ECC_L, &q) != 0, "400 octets acceptés");
	seg[0] = (struct qr_segment){ QR_MODE_ALNUM, "abc", 3 };
	CHECK(qr_encode(seg, 1, QR_ECC_L, &q) != 0, "alphanumérique invalide codé");

	/* Rendus : relus comme par un terminal, puis décodés, sur plusieurs versions. */
	render_check("HELLO WORLD", &(struct qr_segment){ QR_MODE_ALNUM, "HELLO WORLD", 11 }, 1);
	for (i = 10; i <= 270; i += 52) {
		seg[0] = (struct qr_segment){ QR_MODE_BYTE, big, i };
		render_check("rendu, taille variable", seg, 1);
	}
	CHECK(qr_render_parse("ansiutf8", &r) == 0 && r == QR_RENDER_ANSIUTF8 &&
	    qr_render_parse("ansi", &r) == 0 && r == QR_RENDER_ANSI &&
	    qr_render_parse("utf8", &r) == 0 && r == QR_RENDER_UTF8 &&
	    qr_render_parse("ANSI", &r) != 0 && qr_render_parse("", &r) != 0,
	    "noms des rendus");
	for (r = 0; r < QR_RENDER_COUNT; r++)
		CHECK(qr_render_parse(qr_render_name(r), &r2) == 0 && r2 == r,
		    "nom du rendu %d", r);
	qr_render_size(37, QR_RENDER_ANSIUTF8, 4, &cols, &rows);
	CHECK(cols == 45 && rows == 23, "dimensions ansiutf8 v5 : %d × %d", cols, rows);
	qr_render_size(37, QR_RENDER_ANSI, 4, &cols, &rows);
	CHECK(cols == 90 && rows == 45, "dimensions ansi v5 : %d × %d", cols, rows);
	qr_render_size(41, QR_RENDER_UTF8, 2, &cols, &rows);
	CHECK(cols == 45 && rows == 23, "dimensions utf8 v6 : %d × %d", cols, rows);

	/*
	 * URI du parcours de la console : compte et nom d'hôte par défaut (cloisonos),
	 * HMAC-SHA-256, 6 chiffres, 30 s. Sur 80 × 24, l'invite gardant la dernière
	 * ligne : version 5 sans issuer, rendu ansiutf8 de 45 × 23, marge de 4.
	 */
	o = (struct qr_otpauth){ "cloisonos", "cloisonos", "SHA256", 6, 30, b32 };
	ver = qr_render_maxversion(QR_RENDER_ANSIUTF8, QR_QUIET_STD, 80, 23);
	CHECK(ver == 5, "version maximale sur 80 × 23 : %d", ver);
	CHECK(qr_otpauth(&o, ver, &q, &issuer) == 0, "URI du parcours refusée");
	CHECK(q.version == 5 && issuer == 0, "URI du parcours : version %d, issuer %d",
	    q.version, issuer);
	seg[0] = (struct qr_segment){ QR_MODE_BYTE, "otpauth://totp/CloisonOS:"
	    "cloisonos@cloisonos?algorithm=SHA256&secret=", 69 };
	seg[1] = (struct qr_segment){ QR_MODE_ALNUM, b32, 52 };
	rc = decode_check(&q, seg, 2);
	CHECK(rc == 0, "URI du parcours : relecture (étape %d)", rc);
	CHECK(qr_render_fit(q.size, QR_RENDER_ANSIUTF8, 80, 23) == QR_QUIET_STD,
	    "URI du parcours : marge de 4 sur 80 × 23");
	CHECK(qr_render_fit(q.size, QR_RENDER_ANSI, 80, 23) < 0,
	    "URI du parcours : ansi annoncé sur 80 × 23");
	CHECK(qr_render_fit(q.size, QR_RENDER_ANSI, 128, 47) == QR_QUIET_STD,
	    "URI du parcours : ansi sur 128 × 47");
	for (r = 0; r < QR_RENDER_COUNT; r++) {
		buf = render_buf(&q, r, QR_QUIET_STD, &blen);
		CHECK(buf != NULL, "open_memstream");
		if (buf == NULL)
			return (1);
		rc = reread(buf, blen, &q, r, QR_QUIET_STD, seg, 2, &maxcols);
		CHECK(rc == 0, "URI du parcours, %s : décodage du texte (étape %d)",
		    qr_render_name(r), rc);
		qr_render_size(q.size, r, QR_QUIET_STD, &cols, &rows);
		CHECK(r == QR_RENDER_ANSI || (maxcols <= 80 && rows <= 23),
		    "URI du parcours, %s : %d × %d, plus que 80 × 23", qr_render_name(r),
		    maxcols, rows);
		free(buf);
	}

	/* Altérations : un module, une couleur, une remise à zéro, une couleur laissée au terminal. */
	alter_check("ansiutf8, glyphe", &q, QR_RENDER_ANSIUTF8, 11, "\xe2\x96\x80",
	    "\xe2\x96\x88", seg, 2);
	alter_check("ansiutf8, glyphe bas", &q, QR_RENDER_ANSIUTF8, 12, "\xe2\x96\x84",
	    "\xe2\x96\x80", seg, 2);
	alter_check("ansiutf8, remise à zéro", &q, QR_RENDER_ANSIUTF8, 3, "\033[0m\n",
	    "\033[1m\n", seg, 2);
	alter_check("ansiutf8, premier plan du terminal", &q, QR_RENDER_ANSIUTF8, 7,
	    ";37;", ";39;", seg, 2);
	alter_check("ansiutf8, fond bleu", &q, QR_RENDER_ANSIUTF8, 7, ";40m", ";44m",
	    seg, 2);
	alter_check("ansi, fond d'un module", &q, QR_RENDER_ANSI, 20, "\033[40m",
	    "\033[47m", seg, 2);
	alter_check("ansi, module clair", &q, QR_RENDER_ANSI, 25,
	    "  \033[47;107m  \033[40m", "  \033[107;40m  \033[40m", seg, 2);
	alter_check("ansi, fond jaune vif", &q, QR_RENDER_ANSI, 12, "\033[47;107m",
	    "\033[47;103m", seg, 2);
	alter_check("ansi, caractère", &q, QR_RENDER_ANSI, 30, "  ", " .", seg, 2);
	alter_check("utf8, glyphe", &q, QR_RENDER_UTF8, 10, " \xe2\x96\x88",
	    " \xe2\x96\x84", seg, 2);

	/* Terminal plus grand (vt(4) en 1280 × 800 : 160 × 50) : issuer gardé, version 6. */
	ver = qr_render_maxversion(QR_RENDER_ANSIUTF8, QR_QUIET_STD, 160, 49);
	CHECK(qr_otpauth(&o, ver, &q, &issuer) == 0 && q.version == 6 && issuer == 1,
	    "URI complète sur 160 × 49 : version %d, issuer %d", q.version, issuer);
	seg[0] = (struct qr_segment){ QR_MODE_BYTE, "otpauth://totp/CloisonOS:"
	    "cloisonos@cloisonos?issuer=CloisonOS&algorithm=SHA256&secret=", 86 };
	rc = decode_check(&q, seg, 2);
	CHECK(rc == 0, "URI complète : relecture (étape %d)", rc);

	/*
	 * Pire cas du parcours : compte cloisonos, nom d'hôte de 31 caractères (la limite,
	 * nom court sans domaine). Version 6 sans issuer : sur 80 × 23, marge réduite à 2,
	 * 45 × 23, aucune ligne de plus de 80 colonnes, relu puis décodé.
	 */
	o = (struct qr_otpauth){ "cloisonos", "pare-feu-siege-region-nord-0001", "SHA256",
	    6, 30, b32 };
	CHECK(strlen(o.host) == 31, "nom d'hôte du pire cas : %zu", strlen(o.host));
	ver = qr_render_maxversion(QR_RENDER_ANSIUTF8, QR_QUIET_STD, 80, 23);
	CHECK(qr_otpauth(&o, ver, &q, &issuer) == 0 && q.version == 6 && issuer == 0,
	    "pire cas : version %d, issuer %d", q.version, issuer);
	seg[0] = (struct qr_segment){ QR_MODE_BYTE, "otpauth://totp/CloisonOS:"
	    "cloisonos@pare-feu-siege-region-nord-0001?algorithm=SHA256&secret=", 91 };
	seg[1] = (struct qr_segment){ QR_MODE_ALNUM, b32, 52 };
	rc = decode_check(&q, seg, 2);
	CHECK(rc == 0, "pire cas : relecture (étape %d)", rc);
	quiet = qr_render_fit(q.size, QR_RENDER_ANSIUTF8, 80, 23);
	CHECK(quiet == QR_QUIET_MIN, "pire cas : marge %d sur 80 × 23", quiet);
	qr_render_size(q.size, QR_RENDER_ANSIUTF8, QR_QUIET_MIN, &cols, &rows);
	CHECK(cols == 45 && rows == 23, "pire cas : %d × %d", cols, rows);
	for (r = 0; r < QR_RENDER_COUNT; r++) {
		if (r == QR_RENDER_ANSI)
			continue;	/* non proposé sur 80 × 24 */
		buf = render_buf(&q, r, QR_QUIET_MIN, &blen);
		CHECK(buf != NULL, "open_memstream");
		if (buf == NULL)
			return (1);
		rc = reread(buf, blen, &q, r, QR_QUIET_MIN, seg, 2, &maxcols);
		CHECK(rc == 0 && maxcols <= 80, "pire cas, %s : étape %d, %d colonnes",
		    qr_render_name(r), rc, maxcols);
		free(buf);
	}
	/* Nom d'hôte de 9 caractères au plus avec cloisonos : version 5, marge 4. */
	o = (struct qr_otpauth){ "cloisonos", "fw-paris1", "SHA256", 6, 30, b32 };
	CHECK(qr_otpauth(&o, 5, &q, &issuer) == 0 && q.version == 5 &&
	    qr_render_fit(q.size, QR_RENDER_ANSIUTF8, 80, 23) == QR_QUIET_STD,
	    "nom de 9 caractères : version %d", q.version);

	/* Paramètres non par défaut (8 chiffres, 60 s) : version 6, marge 2 sur 80 × 23. */
	o = (struct qr_otpauth){ "cloisonos", "cloisonos", "SHA256", 8, 60, b32 };
	CHECK(qr_otpauth(&o, 5, &q, &issuer) == 0 && issuer == 0 && q.version == 6,
	    "paramètres non par défaut : version %d, issuer %d", q.version, issuer);
	seg[0] = (struct qr_segment){ QR_MODE_BYTE, "otpauth://totp/CloisonOS:"
	    "cloisonos@cloisonos?algorithm=SHA256&digits=8&period=60&secret=", 88 };
	rc = decode_check(&q, seg, 2);
	CHECK(rc == 0, "paramètres non par défaut : relecture (étape %d)", rc);
	CHECK(qr_render_fit(q.size, QR_RENDER_ANSIUTF8, 80, 23) == QR_QUIET_MIN,
	    "paramètres non par défaut : marge sur 80 × 23");

	/* Secret hors de l'alphabet alphanumérique : segment octets. */
	o = (struct qr_otpauth){ "a", "b", "SHA256", 6, 30, "abc" };
	CHECK(qr_otpauth(&o, 10, &q, &issuer) == 0 && issuer == 1, "secret en octets");
	seg[0] = (struct qr_segment){ QR_MODE_BYTE, "otpauth://totp/CloisonOS:"
	    "a@b?issuer=CloisonOS&algorithm=SHA256&secret=", 70 };
	seg[1] = (struct qr_segment){ QR_MODE_BYTE, "abc", 3 };
	CHECK(decode_check(&q, seg, 2) == 0, "secret en octets : relecture");

	if (failures == 0)
		printf("test_qr : tous les tests passent\n");
	return (failures != 0);
}
