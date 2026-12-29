/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Analyse des requêtes de cloison-pfd (voir pfd_proto.h). Aucune allocation,
 * aucun appel système : tout se joue sur le tampon de la requête.
 *
 * Les règles sont reconnues mot à mot contre les modèles ci-dessous, qui sont
 * exactement les formes écrites par le générateur (internal/tunnelrules). Une
 * règle que le générateur n'écrit pas n'entre pas dans pf par ce helper.
 */
#include <sys/types.h>
#include <sys/socket.h>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "pfd_proto.h"

/* Ce que l'ancre a déclaré jusqu'ici : les règles doivent s'y tenir. */
struct ctx {
	int	af;				/* 0, AF_INET ou AF_INET6 */
	char	tun[PFD_TABLE_MAX + 1];		/* alias des sources */
	char	ovl[PFD_TABLE_MAX + 1];		/* sources abusives */
	char	local[INET6_ADDRSTRLEN];	/* adresse de terminaison */
	int	rules;
};

/*
 * Modèles. Un mot commençant par % est un champ typé, suivi d'un suffixe
 * littéral éventuel :
 *   %f  famille (inet, inet6)             %a  adresse de terminaison
 *   %T  <alias> déclaré dans l'ancre      %O  <overload> déclaré dans l'ancre
 *   %A  any, sans alias déclaré           %s  %T si un alias est déclaré, sinon %A
 *   %p  port du Port Forward              %n  nombre, 1 à PFD_NUMBER_MAX
 *   %r  débit nombre/secondes             %4  adresse IPv4 (sonde)
 * Une source « any » porte toujours ses limites (mode ANY) ; le sortant ne va
 * que vers l'alias.
 *
 * Chaque règle pass finit par la marque ENCLAVE : le filtrage Ethernet de
 * l'Enclave ne laisse sortir que les paquets marqués par une règle pass. Une règle
 * pass sans marque est refusée. La redirection n'est jamais un « rdr pass », qui
 * ouvrirait sans passer par le filtrage, donc sans les classes d'adresses.
 */
#define IF_BOUND "set state-policy if-bound"
#define TAG	" tag ENCLAVE"
#define ANY_UDP	" keep state (source-track rule, max-src-states %n) max-pkt-rate %r" TAG
#define ANY_TCP	" keep state (source-track rule, max-src-states %n, " \
		"max-src-conn %n, max-src-conn-rate %r, overload %O flush global) " \
		"max-pkt-rate %r" TAG

static const char *const tunnel_models[] = {
	"rdr %f proto tcp from %s to %a port %p -> %a port 4500",
	"block in log quick from %O",
	"pass in quick %f proto esp from %T to %a keep state" TAG,
	"pass in quick %f proto udp from %T to %a port { 500 4500 } keep state" TAG,
	"pass in quick %f proto tcp from %T to %a port 4500 flags S/SA keep state" TAG,
	"pass in quick %f proto esp from %A to %a" ANY_UDP,
	"pass in quick %f proto udp from %A to %a port { 500 4500 }" ANY_UDP,
	"pass in quick %f proto tcp from %A to %a port 4500 flags S/SA" ANY_TCP,
	"pass out quick %f proto esp from %a to %T keep state" TAG,
	"pass out quick %f proto udp from %a to %T port { 500 4500 } keep state" TAG,
	"pass out quick %f proto tcp from %a to %T port 4500 flags S/SA keep state" TAG,
	NULL
};

static const char *const probe_models[] = {
	"pass in quick inet proto icmp from %A to %4 icmp-type echoreq keep state "
	    "max-pkt-rate %r" TAG,
	NULL
};

/*
 * Mot suivant de [*p, end), séparé par une seule espace. Retourne 1 et le mot,
 * 0 à la fin, -1 si la forme est irrégulière (mot vide, espace finale).
 */
static int
next_word(const char **p, const char *end, const char **w, size_t *wl)
{
	const char *s = *p;

	if (s == end)
		return (0);
	*w = s;
	while (s < end && *s != ' ')
		s++;
	*wl = (size_t)(s - *w);
	if (*wl == 0)
		return (-1);
	if (s < end) {
		s++;			/* l'espace */
		if (s == end)
			return (-1);
	}
	*p = s;
	return (1);
}

static int
word_is(const char *w, size_t wl, const char *lit)
{
	return (strlen(lit) == wl && memcmp(w, lit, wl) == 0);
}

/* Nombre décimal sans zéro de tête, de 1 à max ; -1 sinon. */
static long
number(const char *s, size_t len, long max)
{
	long v = 0;
	size_t i;

	if (len == 0 || len > 7 || s[0] == '0')
		return (-1);
	for (i = 0; i < len; i++) {
		if (s[i] < '0' || s[i] > '9')
			return (-1);
		v = v * 10 + (s[i] - '0');
	}
	return (v >= 1 && v <= max ? v : -1);
}

static int
rate(const char *s, size_t len)
{
	const char *slash = memchr(s, '/', len);

	if (slash == NULL)
		return (0);
	return (number(s, (size_t)(slash - s), PFD_NUMBER_MAX) > 0 &&
	    number(slash + 1, len - (size_t)(slash - s) - 1, PFD_SECONDS_MAX) > 0);
}

/*
 * Adresse sous sa forme canonique seulement : ce que inet_ntop réécrirait à
 * l'identique. Écarte les zones, les formes abrégées d'IPv4, les majuscules et
 * les adresses IPv4 logées dans IPv6. out reçoit l'adresse.
 */
static int
address(const char *s, size_t len, int af, char out[INET6_ADDRSTRLEN])
{
	unsigned char bin[sizeof(struct in6_addr)];
	char back[INET6_ADDRSTRLEN];

	if (len == 0 || len >= INET6_ADDRSTRLEN ||
	    (af != AF_INET && af != AF_INET6))
		return (0);
	memcpy(out, s, len);
	out[len] = '\0';
	if (strlen(out) != len || inet_pton(af, out, bin) != 1 ||
	    inet_ntop(af, bin, back, sizeof(back)) == NULL ||
	    strcmp(out, back) != 0)
		return (0);
	if (af == AF_INET6 && strchr(out, '.') != NULL)
		return (0);
	return (1);
}

static int
set_af(struct ctx *c, int af)
{
	if (c->af == 0)
		c->af = af;
	return (c->af == af);
}

/* Préfixe adresse/longueur, longueur de 1 au maximum de la famille. */
static int
prefix(const char *s, size_t len, struct ctx *c)
{
	char addr[INET6_ADDRSTRLEN];
	const char *slash = memchr(s, '/', len);
	int af;

	if (slash == NULL)
		return (0);
	af = memchr(s, ':', len) != NULL ? AF_INET6 : AF_INET;
	if (!set_af(c, af) || !address(s, (size_t)(slash - s), af, addr))
		return (0);
	return (number(slash + 1, len - (size_t)(slash - s) - 1,
	    af == AF_INET ? 32 : 128) > 0);
}

/* <nom> : la table déclarée dans l'ancre, et elle seule. */
static int
table_ref(const char *w, size_t wl, const char *declared)
{
	size_t dl = strlen(declared);

	return (dl != 0 && wl == dl + 2 && w[0] == '<' && w[wl - 1] == '>' &&
	    memcmp(w + 1, declared, dl) == 0);
}

static int
field(char code, const char *w, size_t wl, struct ctx *c)
{
	char addr[INET6_ADDRSTRLEN];
	long v;

	switch (code) {
	case 'f':
		if (word_is(w, wl, "inet"))
			return (set_af(c, AF_INET));
		if (word_is(w, wl, "inet6"))
			return (set_af(c, AF_INET6));
		return (0);
	case 'a':
		if (!address(w, wl, c->af, addr))
			return (0);
		if (c->local[0] == '\0')
			strlcpy(c->local, addr, sizeof(c->local));
		return (strcmp(c->local, addr) == 0);
	case '4':
		return (address(w, wl, AF_INET, addr));
	case 'T':
		return (table_ref(w, wl, c->tun));
	case 'O':
		return (table_ref(w, wl, c->ovl));
	case 'A':
		return (c->tun[0] == '\0' && word_is(w, wl, "any"));
	case 's':
		return (c->tun[0] != '\0' ? table_ref(w, wl, c->tun) :
		    word_is(w, wl, "any"));
	case 'p':
		v = number(w, wl, 65535);
		return (v > 0 && v != 4500);
	case 'n':
		return (number(w, wl, PFD_NUMBER_MAX) > 0);
	case 'r':
		return (rate(w, wl));
	default:
		return (0);
	}
}

/* La ligne suit-elle le modèle ? Le contexte n'est mis à jour qu'en cas de succès. */
static int
match(const char *model, const char *line, size_t len, struct ctx *c)
{
	struct ctx tmp = *c;
	const char *mp = model, *mend = model + strlen(model);
	const char *lp = line, *lend = line + len;
	const char *mw, *lw;
	size_t ml, ll, suffix;
	int mr, lr;

	for (;;) {
		mr = next_word(&mp, mend, &mw, &ml);
		lr = next_word(&lp, lend, &lw, &ll);
		if (mr < 0 || lr < 0 || mr != lr)
			return (0);
		if (mr == 0)
			break;
		if (mw[0] == '%' && ml >= 2) {
			suffix = ml - 2;
			if (ll <= suffix ||
			    memcmp(lw + ll - suffix, mw + 2, suffix) != 0 ||
			    !field(mw[1], lw, ll - suffix, &tmp))
				return (0);
		} else if (ml != ll || memcmp(mw, lw, ml) != 0)
			return (0);
	}
	*c = tmp;
	return (1);
}

int
pfd_table_ok(const char *s, size_t len, const char *pfx)
{
	size_t i, pl = strlen(pfx);

	if (len <= pl || len > PFD_TABLE_MAX || memcmp(s, pfx, pl) != 0)
		return (0);
	for (i = pl; i < len; i++)
		if (!((s[i] >= 'a' && s[i] <= 'z') ||
		    (s[i] >= '0' && s[i] <= '9') || s[i] == '_'))
			return (0);
	return (1);
}

/*
 * table <tun_x> persist { préfixe … }   alias des sources, une fois
 * table <ovl_x> persist                 sources abusives, une fois
 * Retourne 1 si la ligne est une déclaration admise, 0 sinon.
 */
static int
table_decl(const char *line, size_t len, struct ctx *c)
{
	struct ctx tmp = *c;
	const char *p = line, *end = line + len, *w;
	size_t wl;
	int n = 0, closed = 0;

	if (next_word(&p, end, &w, &wl) != 1 || !word_is(w, wl, "table"))
		return (0);
	if (next_word(&p, end, &w, &wl) != 1 || wl < 3 || w[0] != '<' ||
	    w[wl - 1] != '>')
		return (0);
	if (pfd_table_ok(w + 1, wl - 2, "ovl_")) {
		if (tmp.ovl[0] != '\0')
			return (0);
		memcpy(tmp.ovl, w + 1, wl - 2);
		tmp.ovl[wl - 2] = '\0';
		if (next_word(&p, end, &w, &wl) != 1 ||
		    !word_is(w, wl, "persist") || p != end)
			return (0);
		*c = tmp;
		return (1);
	}
	if (!pfd_table_ok(w + 1, wl - 2, "tun_") || tmp.tun[0] != '\0')
		return (0);
	memcpy(tmp.tun, w + 1, wl - 2);
	tmp.tun[wl - 2] = '\0';
	if (next_word(&p, end, &w, &wl) != 1 || !word_is(w, wl, "persist") ||
	    next_word(&p, end, &w, &wl) != 1 || !word_is(w, wl, "{"))
		return (0);
	while (next_word(&p, end, &w, &wl) == 1) {
		if (word_is(w, wl, "}")) {
			closed = 1;
			break;
		}
		if (!prefix(w, wl, &tmp))
			return (0);
		n++;
	}
	if (!closed || n == 0 || p != end)
		return (0);
	*c = tmp;
	return (1);
}

/*
 * Identifiant numérique en tête de [*p, end) : décimal, sans zéro de tête, de 0 à
 * 4294967295 (dix chiffres au plus). Avance *p ; retourne 0 s'il n'y en a pas.
 */
static int
anchor_id(const char **p, const char *end)
{
	const char *s = *p;
	unsigned long long v = 0;
	size_t n = 0;

	while (s + n < end && s[n] >= '0' && s[n] <= '9' && n < 11) {
		v = v * 10 + (unsigned long long)(s[n] - '0');
		n++;
	}
	if (n == 0 || n > 10 || (n > 1 && s[0] == '0') || v > 4294967295ULL)
		return (0);
	*p = s + n;
	return (1);
}

/* Mot littéral en tête de [*p, end) ; avance *p. */
static int
anchor_lit(const char **p, const char *end, const char *lit)
{
	size_t n = strlen(lit);

	if ((size_t)(end - *p) < n || memcmp(*p, lit, n) != 0)
		return (0);
	*p += n;
	return (1);
}

/*
 * Chemins admis, en identifiants numériques seulement (ADR-0034, révision du
 * 2026-12-24) :
 *   cloison/enclaves/<id>/tunnels/<id>                       tunnel
 *   cloison/enclaves/<id>/perimeters/<id>/probes/<id>        sonde du tunnel
 */
int
pfd_anchor_ok(const char *s, size_t len, enum pfd_kind *kind)
{
	const char *p = s, *end = s + len;

	if (len > PFD_ANCHOR_MAX || !anchor_lit(&p, end, "cloison/enclaves/") ||
	    !anchor_id(&p, end))
		return (0);
	if (anchor_lit(&p, end, "/tunnels/")) {
		*kind = PFD_TUNNEL;
	} else if (anchor_lit(&p, end, "/perimeters/") && anchor_id(&p, end) &&
	    anchor_lit(&p, end, "/probes/")) {
		*kind = PFD_PROBE;
	} else
		return (0);
	return (anchor_id(&p, end) && p == end);
}

/* Note l'Enclave visée ; retourne 0 si elle n'est pas servie. */
static int
enclave_ok(struct pfd_req *r, unsigned int id, const char **why)
{
	r->enclave = id;
	if (id == PFD_ENCLAVE_EDGE)
		return (1);
	*why = "enclave-not-served";
	return (0);
}

/* Ligne de commentaire : ignorée, jamais transmise à pfctl. */
static int
comment_ok(const char *line, size_t len)
{
	size_t i;

	for (i = 0; i < len; i++)
		if ((unsigned char)line[i] < 0x20 || line[i] == 0x7f)
			return (0);
	return (1);
}

static int
emit(struct pfd_req *r, const char *line, size_t len)
{
	if (r->input_len + len + 1 > PFD_BODY_MAX)
		return (0);
	memcpy(r->input + r->input_len, line, len);
	r->input_len += len;
	r->input[r->input_len++] = '\n';
	r->input[r->input_len] = '\0';
	return (1);
}

/* Corps de CHECK et de LOAD : tables puis règles, lignes terminées par \n. */
static int
rules(const char *body, size_t len, struct pfd_req *r, const char **why)
{
	const char *const *models =
	    r->kind == PFD_TUNNEL ? tunnel_models : probe_models;
	struct ctx c;
	const char *p = body, *end = body + len, *nl;
	size_t ll;
	int i;

	memset(&c, 0, sizeof(c));
	/*
	 * États liés à leur interface, comme ceux du jeu principal : son option ne
	 * vaut pas pour une ancre chargée à part (relevé sur FreeBSD 15.2).
	 */
	(void)emit(r, IF_BOUND, strlen(IF_BOUND));
	while (p < end) {
		nl = memchr(p, '\n', (size_t)(end - p));
		if (nl == NULL) {
			*why = "line-unterminated";
			return (-1);
		}
		ll = (size_t)(nl - p);
		if (ll > 0 && p[0] == '#') {
			if (!comment_ok(p, ll)) {
				*why = "bad-comment";
				return (-1);
			}
		} else if (r->kind == PFD_TUNNEL && c.rules == 0 &&
		    table_decl(p, ll, &c)) {
			if (!emit(r, p, ll))
				goto toolong;
		} else {
			for (i = 0; models[i] != NULL; i++)
				if (match(models[i], p, ll, &c))
					break;
			if (models[i] == NULL) {
				*why = "rule-not-generated";
				return (-1);
			}
			if (++c.rules > PFD_RULES_MAX) {
				*why = "too-many-rules";
				return (-1);
			}
			if (!emit(r, p, ll))
				goto toolong;
		}
		p = nl + 1;
	}
	if (c.rules == 0) {
		*why = "no-rule";
		return (-1);
	}
	strlcpy(r->tun, c.tun, sizeof(r->tun));
	strlcpy(r->ovl, c.ovl, sizeof(r->ovl));
	return (0);
toolong:
	*why = "body-too-long";
	return (-1);
}

/* Corps de REPLACE : un préfixe par ligne, tous de la même famille, un au moins. */
static int
prefixes(const char *body, size_t len, struct pfd_req *r, const char **why)
{
	struct ctx c;
	const char *p = body, *end = body + len, *nl;
	int n = 0;

	memset(&c, 0, sizeof(c));
	while (p < end) {
		nl = memchr(p, '\n', (size_t)(end - p));
		if (nl == NULL || !prefix(p, (size_t)(nl - p), &c)) {
			*why = "bad-prefix";
			return (-1);
		}
		if (!emit(r, p, (size_t)(nl - p))) {
			*why = "body-too-long";
			return (-1);
		}
		n++;
		p = nl + 1;
	}
	if (n == 0) {
		*why = "no-prefix";
		return (-1);
	}
	return (0);
}

static int
copy_number(struct pfd_req *r, const char *w, size_t wl, long min, long max)
{
	long v = number(w, wl, max);

	if (v < min || wl >= sizeof(r->number))
		return (0);
	memcpy(r->number, w, wl);
	r->number[wl] = '\0';
	return (1);
}

int
pfd_parse(const char *buf, size_t len, struct pfd_req *r, const char **why)
{
	static const struct {
		const char	*name;
		enum pfd_verb	 verb;
		int		 args;	/* mots après le verbe */
	} verbs[] = {
		{ "CHECK", PFD_CHECK, 1 }, { "LOAD", PFD_LOAD, 1 },
		{ "FLUSH", PFD_FLUSH, 1 }, { "REPLACE", PFD_REPLACE, 2 },
		{ "EXPIRE", PFD_EXPIRE, 3 }, { "LIMIT", PFD_LIMIT, 2 },
	};
	const char *nl, *p, *hend, *w[4], *body;
	size_t wl[4], blen, i;
	int n = 0, rc = 0;

	memset(r, 0, sizeof(*r));
	*why = "bad-request";
	if (len == 0 || len > PFD_REQ_MAX)
		return (-1);
	nl = memchr(buf, '\n', len < PFD_HEADER_MAX ? len : PFD_HEADER_MAX);
	if (nl == NULL)
		return (-1);
	p = buf;
	hend = nl;
	while (n < 4 && (rc = next_word(&p, hend, &w[n], &wl[n])) == 1)
		n++;
	if (n == 0 || p != hend || (n < 4 && rc != 0))
		return (-1);
	for (i = 0; i < sizeof(verbs) / sizeof(verbs[0]); i++)
		if (word_is(w[0], wl[0], verbs[i].name))
			break;
	if (i == sizeof(verbs) / sizeof(verbs[0]) || n != verbs[i].args + 1)
		return (-1);
	r->verb = verbs[i].verb;
	body = nl + 1;
	blen = len - (size_t)(body - buf);
	if (blen > PFD_BODY_MAX) {
		*why = "body-too-long";
		return (-1);
	}

	if (r->verb == PFD_LIMIT) {
		*why = "bad-limit";
		if (!word_is(w[1], wl[1], "anchors") || blen != 0 ||
		    !copy_number(r, w[2], wl[2], PFD_ANCHORS_MIN, PFD_ANCHORS_MAX))
			return (-1);
		r->input_len = (size_t)snprintf(r->input, sizeof(r->input),
		    "set limit anchors %s\n", r->number);
		r->enclave = PFD_ENCLAVE_EDGE;
		return (0);
	}

	if (!pfd_anchor_ok(w[1], wl[1], &r->kind)) {
		*why = "bad-anchor";
		return (-1);
	}
	memcpy(r->anchor, w[1], wl[1]);
	if (!enclave_ok(r, (unsigned int)strtoul(r->anchor +
	    strlen("cloison/enclaves/"), NULL, 10), why))
		return (-1);

	switch (r->verb) {
	case PFD_CHECK:
	case PFD_LOAD:
		return (rules(body, blen, r, why));
	case PFD_FLUSH:
		if (blen != 0) {
			*why = "unexpected-body";
			return (-1);
		}
		return (0);
	case PFD_REPLACE:
		if (r->kind != PFD_TUNNEL || !pfd_table_ok(w[2], wl[2], "tun_")) {
			*why = "bad-table";
			return (-1);
		}
		memcpy(r->table, w[2], wl[2]);
		return (prefixes(body, blen, r, why));
	case PFD_EXPIRE:
		if (r->kind != PFD_TUNNEL || !pfd_table_ok(w[2], wl[2], "ovl_")) {
			*why = "bad-table";
			return (-1);
		}
		memcpy(r->table, w[2], wl[2]);
		if (blen != 0 || !copy_number(r, w[3], wl[3], 1, PFD_EXPIRE_MAX)) {
			*why = "bad-seconds";
			return (-1);
		}
		return (0);
	default:
		return (-1);
	}
}
