/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Tests du QR code minimal : vecteur Reed-Solomon de référence, informations de
 * format et de version, capacités, puis relecture complète des codes produits par
 * un décodeur écrit à part (carte des motifs fonctionnels tirée des tableaux de la
 * norme, démasquage, lecture en zigzag, syndromes Reed-Solomon, segments).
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

int
main(void)
{
	/* « HELLO WORLD » en 1-M : données et correction de référence. */
	static const uint8_t hw[16] = { 32, 91, 11, 120, 209, 114, 220, 77, 67, 64,
	    236, 17, 236, 17, 236, 17 };
	static const uint8_t hwecc[10] = { 196, 35, 39, 119, 235, 215, 231, 226, 93, 23 };
	char big[400], line[512], *buf = NULL;
	uint8_t rem[QR_ECC_MAX];
	struct qr_segment seg[3];
	struct qr q;
	size_t i, blen = 0;
	int ver, lines, ok;
	FILE *f;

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

	/* Affichage : demi-blocs, (taille + 2 marges) colonnes, deux modules par ligne. */
	seg[0] = (struct qr_segment){ QR_MODE_ALNUM, "HELLO WORLD", 11 };
	qr_encode(seg, 1, QR_ECC_L, &q);
	f = open_memstream(&buf, &blen);
	if (f == NULL) {
		printf("ÉCHEC : open_memstream\n");
		return (1);
	}
	qr_print(f, &q, 2);
	fclose(f);
	lines = 0;
	ok = 1;
	f = fmemopen(buf, blen, "r");
	while (f != NULL && fgets(line, sizeof(line), f) != NULL) {
		size_t glyphs = 0;
		char *p;

		lines++;
		for (p = line; *p != '\0' && *p != '\n'; p++)
			if ((*p & 0xc0) != 0x80)
				glyphs++;
		if (glyphs != (size_t)(q.size + 4))
			ok = 0;
	}
	if (f != NULL)
		fclose(f);
	free(buf);
	CHECK(ok, "largeur de l'affichage");
	CHECK(lines == (q.size + 4 + 1) / 2, "hauteur de l'affichage : %d", lines);

	if (failures == 0)
		printf("test_qr : tous les tests passent\n");
	return (failures != 0);
}
