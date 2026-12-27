/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * QR code minimal (ISO/IEC 18004), versions 1 à 10. Suit la construction de
 * référence : flux de bits des segments, blocs Reed-Solomon sur GF(256)
 * (polynôme 0x11d) entrelacés, motifs fonctionnels, placement en zigzag, choix du
 * masque de plus faible pénalité, informations de format et de version.
 *
 * Les tampons de travail contiennent la donnée codée (la graine TOTP, pour
 * cloison-totp) : ils sont effacés avant de rendre la main.
 */
#include <stdlib.h>
#include <string.h>

#include "qr.h"

/* Mots de correction par bloc et nombre de blocs (ISO/IEC 18004, tableau 9). */
static const int8_t ecc_per_block[4][QR_VERSION_MAX + 1] = {
	{ -1,  7, 10, 15, 20, 26, 18, 20, 24, 30, 18 },	/* L */
	{ -1, 10, 16, 26, 18, 24, 16, 18, 22, 22, 26 },	/* M */
	{ -1, 13, 22, 18, 26, 18, 24, 18, 22, 20, 24 },	/* Q */
	{ -1, 17, 28, 22, 16, 22, 28, 26, 26, 24, 28 },	/* H */
};
static const int8_t num_blocks[4][QR_VERSION_MAX + 1] = {
	{ -1, 1, 1, 1, 1, 1, 2, 2, 2, 2, 4 },
	{ -1, 1, 1, 1, 2, 2, 4, 4, 4, 5, 5 },
	{ -1, 1, 1, 2, 2, 4, 4, 6, 6, 8, 8 },
	{ -1, 1, 1, 2, 4, 4, 4, 5, 6, 8, 8 },
};

static const char alnum[] = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:";

/* Modules disponibles pour les données et la correction (hors motifs fonctionnels). */
static int
raw_modules(int ver)
{
	int r = (16 * ver + 128) * ver + 64;

	if (ver >= 2) {
		int na = ver / 7 + 2;

		r -= (25 * na - 10) * na - 55;
		if (ver >= 7)
			r -= 36;
	}
	return (r);
}

int
qr_raw_codewords(int ver)
{
	return (raw_modules(ver) / 8);
}

int
qr_data_codewords(int ver, enum qr_ecc ecc)
{
	return (raw_modules(ver) / 8 - ecc_per_block[ecc][ver] * num_blocks[ecc][ver]);
}

static uint8_t
gf_mul(uint8_t x, uint8_t y)
{
	int i, z = 0;

	for (i = 7; i >= 0; i--) {
		z = (z << 1) ^ ((z >> 7) * 0x11d);
		z ^= ((y >> i) & 1) * x;
	}
	return ((uint8_t)z);
}

/* Reste de la division de data par le générateur de degré degree (racines α^0..α^(d-1)). */
void
qr_rs_remainder(const uint8_t *data, int len, int degree, uint8_t *out)
{
	uint8_t div[QR_ECC_MAX], root = 1, f;
	int i, j;

	memset(div, 0, sizeof(div));
	div[degree - 1] = 1;
	for (i = 0; i < degree; i++) {
		for (j = 0; j < degree; j++) {
			div[j] = gf_mul(div[j], root);
			if (j + 1 < degree)
				div[j] ^= div[j + 1];
		}
		root = gf_mul(root, 0x02);
	}
	memset(out, 0, degree);
	for (i = 0; i < len; i++) {
		f = data[i] ^ out[0];
		memmove(out, out + 1, degree - 1);
		out[degree - 1] = 0;
		for (j = 0; j < degree; j++)
			out[j] ^= gf_mul(div[j], f);
	}
}

int
qr_format_bits(enum qr_ecc ecc, int mask)
{
	static const int eb[4] = { 1, 0, 3, 2 };	/* L, M, Q, H */
	int data = eb[ecc] << 3 | mask, rem = data, i;

	for (i = 0; i < 10; i++)
		rem = (rem << 1) ^ ((rem >> 9) * 0x537);
	return ((data << 10 | rem) ^ 0x5412);
}

long
qr_version_bits(int ver)
{
	long rem = ver;
	int i;

	for (i = 0; i < 12; i++)
		rem = (rem << 1) ^ ((rem >> 11) * 0x1f25);
	return ((long)ver << 12 | rem);
}

int
qr_alnum_ok(const char *s, size_t len)
{
	size_t i;

	for (i = 0; i < len; i++)
		if (s[i] == '\0' || strchr(alnum, s[i]) == NULL)
			return (0);
	return (1);
}

static int
count_bits(enum qr_mode mode, int ver)
{
	if (mode == QR_MODE_BYTE)
		return (ver <= 9 ? 8 : 16);
	return (ver <= 9 ? 9 : 11);
}

/* Longueur du flux en bits pour une version, ou -1 si un segment est trop long. */
static int
stream_bits(const struct qr_segment *seg, size_t nseg, int ver)
{
	size_t i;
	long n = 0;

	for (i = 0; i < nseg; i++) {
		int cb = count_bits(seg[i].mode, ver);

		if (seg[i].len >= (size_t)1 << cb)
			return (-1);
		n += 4 + cb;
		if (seg[i].mode == QR_MODE_BYTE)
			n += 8 * (long)seg[i].len;
		else
			n += 11 * (long)(seg[i].len / 2) + 6 * (long)(seg[i].len % 2);
		if (n > QR_CODEWORDS_MAX * 8)
			return (-1);
	}
	return ((int)n);
}

struct bitbuf {
	uint8_t	*buf;
	int	 n;	/* bits écrits */
};

static void
put_bits(struct bitbuf *b, unsigned long v, int len)
{
	int i;

	for (i = len - 1; i >= 0; i--, b->n++)
		if ((v >> i) & 1)
			b->buf[b->n >> 3] |= 0x80 >> (b->n & 7);
}

static void
setf(struct qr *q, int x, int y, int dark)
{
	q->mod[y][x] = dark ? 1 : 0;
	q->func[y][x] = 1;
}

static void
draw_finder(struct qr *q, int cx, int cy)
{
	int dx, dy, d, x, y;

	for (dy = -4; dy <= 4; dy++)
		for (dx = -4; dx <= 4; dx++) {
			d = abs(dx) > abs(dy) ? abs(dx) : abs(dy);
			x = cx + dx;
			y = cy + dy;
			if (x >= 0 && x < q->size && y >= 0 && y < q->size)
				setf(q, x, y, d != 2 && d != 4);
		}
}

static void
draw_alignment(struct qr *q, int cx, int cy)
{
	int dx, dy, d;

	for (dy = -2; dy <= 2; dy++)
		for (dx = -2; dx <= 2; dx++) {
			d = abs(dx) > abs(dy) ? abs(dx) : abs(dy);
			setf(q, cx + dx, cy + dy, d != 1);
		}
}

static void
draw_format(struct qr *q, int mask)
{
	int bits = qr_format_bits(q->ecc, mask), n = q->size, i;

	for (i = 0; i <= 5; i++)
		setf(q, 8, i, (bits >> i) & 1);
	setf(q, 8, 7, (bits >> 6) & 1);
	setf(q, 8, 8, (bits >> 7) & 1);
	setf(q, 7, 8, (bits >> 8) & 1);
	for (i = 9; i < 15; i++)
		setf(q, 14 - i, 8, (bits >> i) & 1);
	for (i = 0; i < 8; i++)
		setf(q, n - 1 - i, 8, (bits >> i) & 1);
	for (i = 8; i < 15; i++)
		setf(q, 8, n - 15 + i, (bits >> i) & 1);
	setf(q, 8, n - 8, 1);	/* module toujours sombre */
}

static void
draw_function_patterns(struct qr *q)
{
	int pos[7], na = 0, i, j, n = q->size;
	long vb;

	for (i = 0; i < n; i++) {
		setf(q, 6, i, i % 2 == 0);
		setf(q, i, 6, i % 2 == 0);
	}
	draw_finder(q, 3, 3);
	draw_finder(q, n - 4, 3);
	draw_finder(q, 3, n - 4);
	if (q->version >= 2) {
		int step;

		na = q->version / 7 + 2;
		step = (q->version * 4 + na * 2 + 1) / (na * 2 - 2) * 2;
		pos[0] = 6;
		for (i = na - 1, j = n - 7; i >= 1; i--, j -= step)
			pos[i] = j;
	}
	for (i = 0; i < na; i++)
		for (j = 0; j < na; j++) {
			if ((i == 0 && j == 0) || (i == 0 && j == na - 1) ||
			    (i == na - 1 && j == 0))
				continue;
			draw_alignment(q, pos[i], pos[j]);
		}
	draw_format(q, 0);	/* réserve les emplacements ; récrit après le masque */
	if (q->version >= 7) {
		vb = qr_version_bits(q->version);
		for (i = 0; i < 18; i++) {
			int bit = (vb >> i) & 1, a = n - 11 + i % 3, b = i / 3;

			setf(q, a, b, bit);
			setf(q, b, a, bit);
		}
	}
}

static void
draw_codewords(struct qr *q, const uint8_t *data, int len)
{
	int i = 0, right, vert, j, x, y, n = q->size;

	for (right = n - 1; right >= 1; right -= 2) {
		if (right == 6)
			right = 5;
		for (vert = 0; vert < n; vert++)
			for (j = 0; j < 2; j++) {
				x = right - j;
				y = ((right + 1) & 2) == 0 ? n - 1 - vert : vert;
				if (!q->func[y][x] && i < len * 8) {
					q->mod[y][x] = (data[i >> 3] >> (7 - (i & 7))) & 1;
					i++;
				}
			}
	}
}

static int
mask_bit(int m, int x, int y)
{
	switch (m) {
	case 0: return ((x + y) % 2 == 0);
	case 1: return (y % 2 == 0);
	case 2: return (x % 3 == 0);
	case 3: return ((x + y) % 3 == 0);
	case 4: return ((x / 3 + y / 2) % 2 == 0);
	case 5: return (x * y % 2 + x * y % 3 == 0);
	case 6: return ((x * y % 2 + x * y % 3) % 2 == 0);
	default: return (((x + y) % 2 + x * y % 3) % 2 == 0);
	}
}

static void
apply_mask(struct qr *q, int m)
{
	int x, y;

	for (y = 0; y < q->size; y++)
		for (x = 0; x < q->size; x++)
			if (!q->func[y][x] && mask_bit(m, x, y))
				q->mod[y][x] ^= 1;
}

/* Module en (x, y) d'une ligne (horiz) ou d'une colonne ; clair hors du code. */
static int
at(const struct qr *q, int horiz, int line, int i)
{
	if (i < 0 || i >= q->size)
		return (0);
	return (horiz ? q->mod[line][i] : q->mod[i][line]);
}

/* Pénalité du masque (règles N1 à N4 de la norme). */
static long
penalty(const struct qr *q)
{
	static const uint8_t f1[11] = { 1, 0, 1, 1, 1, 0, 1, 0, 0, 0, 0 };
	static const uint8_t f2[11] = { 0, 0, 0, 0, 1, 0, 1, 1, 1, 0, 1 };
	int n = q->size, h, l, i, k, run, dark = 0, m1, m2;
	long p = 0, total = (long)n * n;

	for (h = 0; h < 2; h++)
		for (l = 0; l < n; l++) {
			run = 1;
			for (i = 1; i <= n; i++) {
				if (i < n && at(q, h, l, i) == at(q, h, l, i - 1)) {
					run++;
					continue;
				}
				if (run >= 5)
					p += 3 + run - 5;
				run = 1;
			}
			for (i = -10; i < n; i++) {
				m1 = m2 = 1;
				for (k = 0; k < 11; k++) {
					int v = at(q, h, l, i + k);

					m1 &= v == f1[k];
					m2 &= v == f2[k];
				}
				p += 40 * (m1 + m2);
			}
		}
	for (l = 0; l < n - 1; l++)
		for (i = 0; i < n - 1; i++) {
			int c = q->mod[l][i];

			if (c == q->mod[l][i + 1] && c == q->mod[l + 1][i] &&
			    c == q->mod[l + 1][i + 1])
				p += 3;
		}
	for (l = 0; l < n; l++)
		for (i = 0; i < n; i++)
			dark += q->mod[l][i];
	k = (int)((labs(dark * 20L - total * 10) + total - 1) / total - 1);
	p += k * 10L;
	return (p);
}

int
qr_encode(const struct qr_segment *seg, size_t nseg, enum qr_ecc ecc, struct qr *q)
{
	uint8_t data[QR_CODEWORDS_MAX], all[QR_CODEWORDS_MAX];
	uint8_t blk[8][QR_CODEWORDS_MAX / 2 + 2], rem[QR_ECC_MAX];
	struct bitbuf b;
	int ver, used = -1, cap, e, nb, bel, raw, nshort, shortlen, k, i, j, n;
	int best = 0, m;
	long bestp = -1, p;
	size_t s, c;

	for (ver = 1; ver <= QR_VERSION_MAX; ver++) {
		used = stream_bits(seg, nseg, ver);
		if (used >= 0 && used <= qr_data_codewords(ver, ecc) * 8)
			break;
	}
	if (ver > QR_VERSION_MAX)
		return (-1);
	for (e = (int)ecc + 1; e <= QR_ECC_H; e++)
		if (used <= qr_data_codewords(ver, (enum qr_ecc)e) * 8)
			ecc = (enum qr_ecc)e;

	memset(q, 0, sizeof(*q));
	q->version = ver;
	q->size = ver * 4 + 17;
	q->ecc = ecc;

	/* Flux de bits : segments, terminateur, alignement sur l'octet, remplissage. */
	cap = qr_data_codewords(ver, ecc);
	memset(data, 0, sizeof(data));
	b.buf = data;
	b.n = 0;
	for (s = 0; s < nseg; s++) {
		put_bits(&b, seg[s].mode == QR_MODE_BYTE ? 4 : 2, 4);
		put_bits(&b, seg[s].len, count_bits(seg[s].mode, ver));
		if (seg[s].mode == QR_MODE_BYTE) {
			for (c = 0; c < seg[s].len; c++)
				put_bits(&b, (uint8_t)seg[s].data[c], 8);
			continue;
		}
		for (c = 0; c < seg[s].len; c++) {
			const char *pc = strchr(alnum, seg[s].data[c]);
			unsigned long v;

			if (seg[s].data[c] == '\0' || pc == NULL) {
				explicit_bzero(data, sizeof(data));
				return (-1);
			}
			v = (unsigned long)(pc - alnum);
			if (c + 1 < seg[s].len) {
				const char *pd = strchr(alnum, seg[s].data[c + 1]);

				if (seg[s].data[c + 1] == '\0' || pd == NULL) {
					explicit_bzero(data, sizeof(data));
					return (-1);
				}
				put_bits(&b, v * 45 + (unsigned long)(pd - alnum), 11);
				c++;
			} else
				put_bits(&b, v, 6);
		}
	}
	put_bits(&b, 0, cap * 8 - b.n < 4 ? cap * 8 - b.n : 4);
	if (b.n % 8)
		put_bits(&b, 0, 8 - b.n % 8);
	for (i = b.n / 8; i < cap; i++)
		data[i] = (i - b.n / 8) % 2 ? 0x11 : 0xec;

	/* Blocs, correction, entrelacement. */
	nb = num_blocks[ecc][ver];
	bel = ecc_per_block[ecc][ver];
	raw = qr_raw_codewords(ver);
	nshort = nb - raw % nb;
	shortlen = raw / nb;
	memset(blk, 0, sizeof(blk));
	for (i = 0, k = 0; i < nb; i++) {
		int dl = shortlen - bel + (i < nshort ? 0 : 1);

		memcpy(blk[i], data + k, dl);
		k += dl;
		qr_rs_remainder(blk[i], dl, bel, rem);
		/* Bloc court : un emplacement vide pour aligner les colonnes. */
		memcpy(blk[i] + dl + (i < nshort ? 1 : 0), rem, bel);
	}
	for (i = 0, n = 0; i <= shortlen; i++)
		for (j = 0; j < nb; j++)
			if (i != shortlen - bel || j >= nshort)
				all[n++] = blk[j][i];

	draw_function_patterns(q);
	draw_codewords(q, all, n);
	for (m = 0; m < 8; m++) {
		apply_mask(q, m);
		draw_format(q, m);
		p = penalty(q);
		if (bestp < 0 || p < bestp) {
			bestp = p;
			best = m;
		}
		apply_mask(q, m);
	}
	q->mask = best;
	apply_mask(q, best);
	draw_format(q, best);

	explicit_bzero(data, sizeof(data));
	explicit_bzero(all, sizeof(all));
	explicit_bzero(blk, sizeof(blk));
	explicit_bzero(rem, sizeof(rem));
	return (0);
}

static int
light(const struct qr *q, int x, int y)
{
	if (x < 0 || y < 0 || x >= q->size || y >= q->size)
		return (1);	/* marge */
	return (!q->mod[y][x]);
}

static const char *const render_names[QR_RENDER_COUNT] = { "ansiutf8", "ansi", "utf8" };

const char *
qr_render_name(enum qr_render r)
{
	return ((unsigned)r < QR_RENDER_COUNT ? render_names[r] : "?");
}

int
qr_render_parse(const char *s, enum qr_render *r)
{
	int i;

	for (i = 0; i < QR_RENDER_COUNT; i++)
		if (strcmp(s, render_names[i]) == 0) {
			*r = (enum qr_render)i;
			return (0);
		}
	return (-1);
}

int
qr_version_size(int ver)
{
	return (ver * 4 + 17);
}

void
qr_render_size(int size, enum qr_render r, int quiet, int *cols, int *rows)
{
	int n = size + 2 * quiet;

	if (r == QR_RENDER_ANSI) {
		*cols = 2 * n;
		*rows = n;
	} else {
		*cols = n;
		*rows = (n + 1) / 2;
	}
}

int
qr_render_fit(int size, enum qr_render r, int cols, int rows)
{
	int quiet, c, l;

	for (quiet = QR_QUIET_STD; quiet >= QR_QUIET_MIN; quiet--) {
		qr_render_size(size, r, quiet, &c, &l);
		if (c <= cols && l <= rows)
			return (quiet);
	}
	return (-1);
}

int
qr_render_maxversion(enum qr_render r, int quiet, int cols, int rows)
{
	int ver, c, l;

	for (ver = QR_VERSION_MAX; ver >= 1; ver--) {
		qr_render_size(qr_version_size(ver), r, quiet, &c, &l);
		if (c <= cols && l <= rows)
			return (ver);
	}
	return (0);
}

/*
 * SGR de base (8 couleurs : vt(4), xterm, consoles série) : blanc gras (blanc vif sur
 * vt et xterm) sur noir pour les demi-blocs. Rendu ansi : fond noir 40, fond clair
 * 47 puis 107 (blanc vif, aixterm) : vt(4) et xterm rendent 107 en blanc vif (essai sur
 * la console vidéo de flex0), un terminal qui l'ignore garde 47, gris clair. Chaque
 * ligne repart d'un état connu et finit par ESC[0m.
 */
#define SGR_HALF	"\033[0;1;37;40m"
#define SGR_LIGHT	"\033[47;107m"
#define SGR_DARK	"\033[40m"
#define SGR_RESET	"\033[0m"

void
qr_render(FILE *f, const struct qr *q, enum qr_render r, int quiet)
{
	/* Demi-blocs, indice top << 1 | bot, 1 = clair : clair au premier plan. */
	static const char *const half[4] = { " ", "\xe2\x96\x84", "\xe2\x96\x80",
	    "\xe2\x96\x88" };
	int n = q->size + 2 * quiet, x, y, top, bot, cur;

	if (r == QR_RENDER_ANSI) {
		for (y = 0; y < n; y++) {
			cur = -1;
			for (x = 0; x < n; x++) {
				top = light(q, x - quiet, y - quiet);
				if (top != cur)
					fputs(top ? SGR_LIGHT : SGR_DARK, f);
				cur = top;
				fputs("  ", f);
			}
			fputs(SGR_RESET "\n", f);
		}
		return;
	}
	for (y = 0; y < n; y += 2) {
		if (r == QR_RENDER_ANSIUTF8)
			fputs(SGR_HALF, f);
		for (x = 0; x < n; x++) {
			top = light(q, x - quiet, y - quiet);
			/* Rangée impaire : la dernière moitié est de la marge, claire. */
			bot = y + 1 >= n || light(q, x - quiet, y + 1 - quiet);
			fputs(half[top << 1 | bot], f);
		}
		if (r == QR_RENDER_ANSIUTF8)
			fputs(SGR_RESET, f);
		fputc('\n', f);
	}
}

int
qr_otpauth(const struct qr_otpauth *o, int maxver, struct qr *q, int *issuer)
{
	char head[640], extra[48];
	struct qr_segment seg[2];
	int iss, n, rc = -1;

	extra[0] = '\0';
	if (o->digits != 6 || o->period != 30)
		snprintf(extra, sizeof(extra), "&digits=%u&period=%u", o->digits,
		    o->period);
	for (iss = 1; iss >= 0; iss--) {
		n = snprintf(head, sizeof(head),
		    "otpauth://totp/CloisonOS:%s@%s?%salgorithm=%s%s&secret=", o->account,
		    o->host, iss ? "issuer=CloisonOS&" : "", o->alg, extra);
		if (n < 0 || n >= (int)sizeof(head))
			break;
		seg[0] = (struct qr_segment){ QR_MODE_BYTE, head, (size_t)n };
		seg[1] = (struct qr_segment){ QR_MODE_ALNUM, o->secret, strlen(o->secret) };
		if (!qr_alnum_ok(seg[1].data, seg[1].len))
			seg[1].mode = QR_MODE_BYTE;
		rc = qr_encode(seg, 2, QR_ECC_L, q);
		/* Sans issuer : la plus petite version possible, quelle qu'elle soit. */
		if (rc == 0 && (q->version <= maxver || iss == 0))
			break;
		explicit_bzero(q, sizeof(*q));
		rc = -1;
	}
	if (rc == 0 && issuer != NULL)
		*issuer = iss;
	explicit_bzero(head, sizeof(head));
	return (rc);
}
