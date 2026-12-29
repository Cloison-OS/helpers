/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Tests de l'analyse des requêtes de cloison-pfd. Les fichiers de testdata/ sont
 * les sorties de référence du générateur (dépôt cloisonos,
 * internal/tunnelrules/testdata) : le helper doit les admettre telles quelles.
 *
 *   ./test_pfd <répertoire testdata>
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "pfd_proto.h"

#define U	"0b6f2c1e-4d3a-4f5b-9c2d-1e0f3a4b5c6d"
#define TUN	"cloison/enclaves/2/tunnels/41"
#define PROBE	"cloison/enclaves/2/perimeters/1/probes/41"
#define L	"198.51.100.1"

static int failures;
static struct pfd_req rq;
static const char *why;

static void
expect(const char *name, int got, int want)
{
	if (got != want) {
		printf("ÉCHEC %s : %d au lieu de %d (%s)\n", name, got, want,
		    why != NULL ? why : "-");
		failures++;
	}
}

static int
parse(const char *s)
{
	why = NULL;
	return (pfd_parse(s, strlen(s), &rq, &why));
}

/* Requête « verbe ancre » suivie du contenu d'un fichier de référence. */
static int
parse_file(const char *header, const char *dir, const char *file)
{
	static char buf[PFD_REQ_MAX + 1];
	char path[512];
	size_t len, n;
	FILE *f;

	snprintf(path, sizeof(path), "%s/%s", dir, file);
	if ((f = fopen(path, "r")) == NULL) {
		printf("ÉCHEC : %s illisible\n", path);
		failures++;
		return (-2);
	}
	len = strlcpy(buf, header, sizeof(buf));
	n = fread(buf + len, 1, sizeof(buf) - len - 1, f);
	fclose(f);
	buf[len + n] = '\0';
	return (parse(buf));
}

/* Une règle seule, précédée de ses déclarations, dans une ancre de tunnel. */
static int
rule(const char *decl, const char *text)
{
	char buf[2048];

	snprintf(buf, sizeof(buf), "LOAD " TUN "\n%s%s\n", decl, text);
	return (parse(buf));
}

#define ALIAS	"table <tun_a> persist { 192.0.2.0/28 }\n"
#define OVL	"table <ovl_a> persist\n"
#define TAG	" tag ENCLAVE"
#define BOUND	"set state-policy if-bound\n"
#define ST1	" (source-track rule, max-src-states 32) max-pkt-rate 1000/1" TAG

static void
test_reference(const char *dir)
{
	enum pfd_kind k;

	expect("udp-site", parse_file("LOAD " TUN "\n", dir, "udp-site.pf"), 0);
	expect("udp-site : verbe", rq.verb, PFD_LOAD);
	expect("udp-site : commentaires retirés", strchr(rq.input, '#') == NULL, 1);
	expect("udp-site : alias transmis",
	    strncmp(rq.input, BOUND "table <tun_paris_lyon> persist { ",
	    strlen(BOUND) + 33), 0);
	expect("udp-nomade-any", parse_file("CHECK " TUN "\n", dir, "udp-nomade-any.pf"), 0);
	expect("tcp-nomade-any-443", parse_file("LOAD " TUN "\n", dir, "tcp-nomade-any-443.pf"), 0);
	expect("tcp-site-v6", parse_file("LOAD " TUN "\n", dir, "tcp-site-v6.pf"), 0);
	expect("sonde", parse_file("LOAD " PROBE "\n", dir, "sonde.pf"), 0);
	expect("sonde : type", rq.kind, PFD_PROBE);
	expect("règles de tunnel dans l'ancre de la sonde",
	    parse_file("LOAD " PROBE "\n", dir, "udp-site.pf"), -1);
	expect("règle de sonde dans l'ancre du tunnel",
	    parse_file("LOAD " TUN "\n", dir, "sonde.pf"), -1);

	expect("ancre de tunnel", pfd_anchor_ok(TUN, strlen(TUN), &k), 1);
	expect("type tunnel", k, PFD_TUNNEL);
}

static void
test_anchor(void)
{
	static const char *const good[] = {
		"cloison/enclaves/0/tunnels/1",		/* Enclave system */
		"cloison/enclaves/2/tunnels/41",
		"cloison/enclaves/99999/tunnels/99999",
		"cloison/enclaves/0/perimeters/0/probes/0",
		"cloison/enclaves/99999/perimeters/99999/probes/99999",
		"cloison/enclaves/4294967295/tunnels/4294967295",
		NULL
	};
	static const char *const bad[] = {
		"", "cloison", "cloison/enclaves", "cloison/enclaves/2",
		"cloison/enclaves/2/tunnels", "cloison/enclaves/2/tunnels/",
		"cloison/enclaves/2/tunnels/41/x", "cloison/enclaves/2/tunnels/*",
		"cloison/enclaves/*/tunnels/41", "cloison/enclaves//tunnels/41",
		"cloison/enclaves/02/tunnels/41", "cloison/enclaves/2/tunnels/041",
		"cloison/enclaves/2/tunnels/00", "cloison/enclaves/-2/tunnels/41",
		"cloison/enclaves/2/tunnels/+41", "cloison/enclaves/2/tunnels/4 1",
		"cloison/enclaves/2/tunnels/0x29", "cloison/enclaves/2/tunnels/41 ",
		"cloison/enclaves/4294967296/tunnels/41",
		"cloison/enclaves/2/tunnels/12345678901",
		"cloison/enclaves/edge/tunnels/41",
		"cloison/enclaves/2/tunnels/" U,	/* UUID : jamais dans un chemin */
		"cloison/edge/tunnel/" U, "cloison/edge/sonde/" U,
		"cloison/enclaves/2/tunnel/41", "cloison/enclaves/2/probes/41",
		"cloison/enclaves/2/perimeters/1", "cloison/enclaves/2/perimeters/1/probes",
		"cloison/enclaves/2/perimeters/1/probes/",
		"cloison/enclaves/2/perimeters/1/tunnels/41",
		"cloison/enclaves/2/perimeters//probes/41",
		"cloison/enclaves/2/perimeters/1/probes/41/x",
		"cloison/enclaves/2/tunnels/../tunnels/41",
		"autre/enclaves/2/tunnels/41", "Cloison/enclaves/2/tunnels/41",
		/* 67 octets : au-delà de ce que pfctl -a admet */
		"cloison/enclaves/4294967295/perimeters/4294967295/probes/4294967295",
		NULL
	};
	enum pfd_kind k;
	int i;

	for (i = 0; good[i] != NULL; i++)
		expect(good[i], pfd_anchor_ok(good[i], strlen(good[i]), &k), 1);
	for (i = 0; bad[i] != NULL; i++)
		expect(bad[i], pfd_anchor_ok(bad[i], strlen(bad[i]), &k), 0);
	expect("sonde : type", pfd_anchor_ok(PROBE, strlen(PROBE), &k) && k == PFD_PROBE, 1);
	expect("NUL dans le chemin", pfd_anchor_ok("cloison/enclaves/2\0/tunnels/41", 30, &k), 0);
	expect("table", pfd_table_ok("tun_a_9", 7, "tun_"), 1);
	expect("table sans nom", pfd_table_ok("tun_", 4, "tun_"), 0);
	expect("table d'un autre préfixe", pfd_table_ok("ovl_a", 5, "tun_"), 0);
	expect("table en majuscules", pfd_table_ok("tun_A", 5, "tun_"), 0);
	expect("table de 32 octets",
	    pfd_table_ok("tun_abcdefghijklmnopqrstuvwxyz01", 32, "tun_"), 0);
}

static void
test_rules(void)
{
	expect("entrant depuis l'alias", rule(ALIAS,
	    "pass in quick inet proto esp from <tun_a> to " L " keep state" TAG), 0);
	expect("sortant vers l'alias", rule(ALIAS,
	    "pass out quick inet proto udp from " L " to <tun_a> port { 500 4500 } keep state" TAG), 0);
	expect("ANY avec ses limites", rule("",
	    "pass in quick inet proto esp from any to " L " keep state" ST1), 0);
	expect("Port Forward", rule(ALIAS,
	    "rdr inet proto tcp from <tun_a> to " L " port 443 -> " L " port 4500\n"
	    "pass in quick inet proto tcp from <tun_a> to " L " port 4500 flags S/SA keep state" TAG), 0);

	/* Ce que le générateur n'écrit jamais. */
	expect("pass all", rule("", "pass all"), -1);
	expect("pass in quick", rule("", "pass in quick"), -1);
	expect("ANY sans limites", rule("",
	    "pass in quick inet proto esp from any to " L " keep state" TAG), -1);
	expect("any alors qu'un alias est déclaré", rule(ALIAS,
	    "pass in quick inet proto esp from any to " L " keep state" ST1), -1);
	expect("règle pass sans marque", rule(ALIAS,
	    "pass in quick inet proto esp from <tun_a> to " L " keep state"), -1);
	expect("règle sortante sans marque", rule(ALIAS,
	    "pass out quick inet proto esp from " L " to <tun_a> keep state"), -1);
	expect("ANY sans marque", rule("",
	    "pass in quick inet proto esp from any to " L " keep state"
	    " (source-track rule, max-src-states 32) max-pkt-rate 1000/1"), -1);
	expect("autre marque", rule(ALIAS,
	    "pass in quick inet proto esp from <tun_a> to " L " keep state tag AUTRE"), -1);
	expect("marque ailleurs qu'à la fin", rule(ALIAS,
	    "pass in quick inet proto esp from <tun_a> to " L " tag ENCLAVE keep state"), -1);
	expect("rdr pass", rule(ALIAS,
	    "rdr pass inet proto tcp from <tun_a> to " L " port 443 -> " L " port 4500"), -1);
	expect("rdr pass avec marque", rule(ALIAS,
	    "rdr pass inet proto tcp from <tun_a> to " L " port 443 tag ENCLAVE -> " L " port 4500"), -1);
	expect("rdr avec marque", rule(ALIAS,
	    "rdr inet proto tcp from <tun_a> to " L " port 443 tag ENCLAVE -> " L " port 4500"), -1);
	expect("sortant vers any", rule("",
	    "pass out quick inet proto esp from " L " to any keep state" TAG), -1);
	expect("alias non déclaré", rule("",
	    "pass in quick inet proto esp from <tun_a> to " L " keep state" TAG), -1);
	expect("alias d'un autre tunnel", rule(ALIAS,
	    "pass in quick inet proto esp from <tun_b> to " L " keep state" TAG), -1);
	expect("autre protocole", rule(ALIAS,
	    "pass in quick inet proto tcp from <tun_a> to " L " port 22 flags S/SA keep state" TAG), -1);
	expect("autre port", rule(ALIAS,
	    "pass in quick inet proto udp from <tun_a> to " L " port { 500 53 } keep state" TAG), -1);
	expect("famille et adresse discordantes", rule(ALIAS,
	    "pass in quick inet6 proto esp from <tun_a> to " L " keep state" TAG), -1);
	expect("alias IPv4 et terminaison IPv6", rule(ALIAS,
	    "pass in quick inet6 proto esp from <tun_a> to 2001:db8::1 keep state" TAG), -1);
	expect("deux adresses de terminaison", rule(ALIAS,
	    "pass in quick inet proto esp from <tun_a> to " L " keep state" TAG "\n"
	    "pass in quick inet proto udp from <tun_a> to 198.51.100.2 port { 500 4500 } keep state" TAG), -1);
	expect("adresse non canonique", rule(ALIAS,
	    "pass in quick inet proto esp from <tun_a> to 198.51.100.01 keep state" TAG), -1);
	expect("nom d'hôte", rule(ALIAS,
	    "pass in quick inet proto esp from <tun_a> to exemple.test keep state" TAG), -1);
	expect("interface", rule(ALIAS,
	    "pass in quick inet proto esp from <tun_a> to (em0) keep state" TAG), -1);
	expect("macro", rule(ALIAS,
	    "pass in quick inet proto esp from <tun_a> to $x keep state" TAG), -1);
	expect("suite de ligne", rule(ALIAS,
	    "pass in quick inet proto esp from <tun_a> to " L " keep state tag ENCLAVE \\"), -1);
	expect("deux espaces", rule(ALIAS,
	    "pass in quick inet proto esp from <tun_a> to " L "  keep state" TAG), -1);
	expect("espace finale", rule(ALIAS,
	    "pass in quick inet proto esp from <tun_a> to " L " keep state tag ENCLAVE "), -1);
	expect("tabulation", rule(ALIAS,
	    "pass in quick inet proto esp from <tun_a> to " L "\tkeep state" TAG), -1);
	expect("mot de plus", rule(ALIAS,
	    "pass in quick inet proto esp from <tun_a> to " L " keep state tag ENCLAVE no-sync"), -1);
	expect("Port Forward vers un autre port", rule(ALIAS,
	    "rdr inet proto tcp from <tun_a> to " L " port 443 -> " L " port 22"), -1);
	expect("Port Forward vers une autre adresse", rule(ALIAS,
	    "rdr inet proto tcp from <tun_a> to " L " port 443 -> 192.0.2.99 port 4500"), -1);
	expect("Port Forward du port 4500", rule(ALIAS,
	    "rdr inet proto tcp from <tun_a> to " L " port 4500 -> " L " port 4500"), -1);
	expect("limite nulle", rule("",
	    "pass in quick inet proto esp from any to " L " keep state"
	    " (source-track rule, max-src-states 0) max-pkt-rate 1000/1" TAG), -1);
	expect("limite démesurée", rule("",
	    "pass in quick inet proto esp from any to " L " keep state"
	    " (source-track rule, max-src-states 32) max-pkt-rate 10000000/1" TAG), -1);
	expect("overload non déclarée", rule("", "block in log quick from <ovl_a>"), -1);
	expect("overload déclarée", rule(OVL, "block in log quick from <ovl_a>\n"
	    "pass in quick inet proto tcp from any to " L " port 4500 flags S/SA keep state"
	    " (source-track rule, max-src-states 32, max-src-conn 8, max-src-conn-rate 20/60,"
	    " overload <ovl_a> flush global) max-pkt-rate 1000/1" TAG), 0);
	expect("overload vers une autre table", rule(OVL,
	    "pass in quick inet proto tcp from any to " L " port 4500 flags S/SA keep state"
	    " (source-track rule, max-src-states 32, max-src-conn 8, max-src-conn-rate 20/60,"
	    " overload <ovl_b> flush global) max-pkt-rate 1000/1" TAG), -1);
	expect("ancre imbriquée", rule("", "anchor \"x\""), -1);
	expect("option", rule("", "set skip on lo0"), -1);
	expect("option écrite par le démon seul",
	    rule("set state-policy if-bound\n" ALIAS,
	    "pass in quick inet proto esp from <tun_a> to " L " keep state" TAG), -1);
	expect("inclusion", rule("", "include \"/etc/pf.conf\""), -1);
	expect("chargement d'ancre", rule("", "load anchor x from \"/etc/pf.conf\""), -1);

	/* Tables. */
	expect("table sans règle", parse("LOAD " TUN "\n" ALIAS), -1);
	expect("table depuis un fichier", rule("table <tun_a> persist file \"/etc/passwd\"\n",
	    "pass in quick inet proto esp from <tun_a> to " L " keep state" TAG), -1);
	expect("table vide", rule("table <tun_a> persist { }\n",
	    "pass in quick inet proto esp from <tun_a> to " L " keep state" TAG), -1);
	expect("table sans préfixe /n", rule("table <tun_a> persist { 192.0.2.1 }\n",
	    "pass in quick inet proto esp from <tun_a> to " L " keep state" TAG), -1);
	expect("route par défaut dans la table", rule("table <tun_a> persist { 0.0.0.0/0 }\n",
	    "pass in quick inet proto esp from <tun_a> to " L " keep state" TAG), -1);
	expect("table négative", rule("table <tun_a> persist { !192.0.2.0/28 }\n",
	    "pass in quick inet proto esp from <tun_a> to " L " keep state" TAG), -1);
	expect("table de familles mêlées", rule("table <tun_a> persist { 192.0.2.0/28 2001:db8::/32 }\n",
	    "pass in quick inet proto esp from <tun_a> to " L " keep state" TAG), -1);
	expect("deux alias", rule(ALIAS "table <tun_b> persist { 192.0.2.0/28 }\n",
	    "pass in quick inet proto esp from <tun_a> to " L " keep state" TAG), -1);
	expect("table après une règle", rule(ALIAS,
	    "pass in quick inet proto esp from <tun_a> to " L " keep state" TAG "\n" OVL), -1);
	expect("table d'un autre nom", rule("table <bruteforce> persist\n",
	    "pass in quick inet proto esp from any to " L " keep state" ST1), -1);
	expect("IPv6 en majuscules", rule("table <tun_a> persist { 2001:DB8::/32 }\n",
	    "pass in quick inet6 proto esp from <tun_a> to 2001:db8::1 keep state" TAG), -1);
	expect("IPv4 logée dans IPv6", rule("table <tun_a> persist { ::ffff:192.0.2.1/128 }\n",
	    "pass in quick inet6 proto esp from <tun_a> to 2001:db8::1 keep state" TAG), -1);

	/* Lignes. */
	expect("dernière ligne sans fin de ligne", parse("LOAD " TUN "\n" ALIAS
	    "pass in quick inet proto esp from <tun_a> to " L " keep state" TAG), -1);
	expect("ligne vide", rule(ALIAS, ""), -1);
	expect("commentaire avec octet de contrôle", rule("# a\x01" "b\n" ALIAS,
	    "pass in quick inet proto esp from <tun_a> to " L " keep state" TAG), -1);
	expect("commentaire UTF-8", rule("# r\xc3\xa8gles\n" ALIAS,
	    "pass in quick inet proto esp from <tun_a> to " L " keep state" TAG), 0);
	expect("commentaire à suite de ligne : non transmis",
	    rule("# x \\\n" ALIAS,
	    "pass in quick inet proto esp from <tun_a> to " L " keep state" TAG), 0);
	expect("aucun commentaire transmis", strchr(rq.input, '#') == NULL, 1);
}

static void
test_too_many(void)
{
	static char buf[8192];
	int i;

	strlcpy(buf, "LOAD " TUN "\n" ALIAS, sizeof(buf));
	for (i = 0; i < PFD_RULES_MAX; i++)
		strlcat(buf, "pass in quick inet proto esp from <tun_a> to " L
		    " keep state" TAG "\n", sizeof(buf));
	expect("16 règles", parse(buf), 0);
	strlcat(buf, "pass in quick inet proto esp from <tun_a> to " L " keep state" TAG "\n",
	    sizeof(buf));
	expect("17 règles", parse(buf), -1);
}

static int	refused_for(const char *);

static void
test_verbs(void)
{
	static char big[PFD_REQ_MAX + 64];

	expect("FLUSH", parse("FLUSH " TUN "\n"), 0);
	expect("FLUSH de la sonde", parse("FLUSH " PROBE "\n"), 0);
	expect("FLUSH avec corps", parse("FLUSH " TUN "\nx\n"), -1);
	expect("FLUSH sans ancre", parse("FLUSH\n"), -1);
	expect("FLUSH de tout", parse("FLUSH cloison\n"), -1);
	expect("FLUSH par motif", parse("FLUSH cloison/enclaves/2/tunnels/*\n"), -1);
	expect("FLUSH de l'Enclave", parse("FLUSH cloison/enclaves/2\n"), -1);
	expect("ancre de mgmt", parse("FLUSH cloison/enclaves/1/tunnels/41\n") == -1 &&
	    refused_for("enclave-not-served"), 1);
	expect("ancre d'une Enclave inconnue",
	    parse("LOAD cloison/enclaves/4294967295/tunnels/41\n" ALIAS
	    "pass in quick inet proto esp from <tun_a> to " L " keep state" TAG "\n") == -1 &&
	    refused_for("enclave-not-served"), 1);
	expect("deux ancres", parse("FLUSH " TUN " " TUN "\n"), -1);

	expect("REPLACE", parse("REPLACE " TUN " tun_a\n192.0.2.0/28\n203.0.113.10/32\n"), 0);
	expect("REPLACE : entrée de pfctl",
	    strcmp(rq.input, "192.0.2.0/28\n203.0.113.10/32\n"), 0);
	expect("REPLACE : table", strcmp(rq.table, "tun_a"), 0);
	expect("REPLACE IPv6", parse("REPLACE " TUN " tun_a\n2001:db8:ffff::/48\n"), 0);
	expect("REPLACE vide", parse("REPLACE " TUN " tun_a\n"), -1);
	expect("REPLACE de familles mêlées",
	    parse("REPLACE " TUN " tun_a\n192.0.2.0/28\n2001:db8::/32\n"), -1);
	expect("REPLACE de l'overload", parse("REPLACE " TUN " ovl_a\n192.0.2.0/28\n"), -1);
	expect("REPLACE dans la sonde", parse("REPLACE " PROBE " tun_a\n192.0.2.0/28\n"), -1);
	expect("REPLACE par défaut", parse("REPLACE " TUN " tun_a\n0.0.0.0/0\n"), -1);
	expect("REPLACE d'un nom", parse("REPLACE " TUN " tun_a\nexemple.test\n"), -1);
	expect("REPLACE négatif", parse("REPLACE " TUN " tun_a\n!192.0.2.0/28\n"), -1);
	expect("REPLACE sans table", parse("REPLACE " TUN "\n192.0.2.0/28\n"), -1);

	expect("EXPIRE", parse("EXPIRE " TUN " ovl_a 3600\n"), 0);
	expect("EXPIRE : secondes", strcmp(rq.number, "3600"), 0);
	expect("EXPIRE de l'alias", parse("EXPIRE " TUN " tun_a 3600\n"), -1);
	expect("EXPIRE à zéro", parse("EXPIRE " TUN " ovl_a 0\n"), -1);
	expect("EXPIRE au-delà de 7 jours", parse("EXPIRE " TUN " ovl_a 604801\n"), -1);
	expect("EXPIRE non décimal", parse("EXPIRE " TUN " ovl_a 0x10\n"), -1);
	expect("EXPIRE signé", parse("EXPIRE " TUN " ovl_a -1\n"), -1);

	expect("LIMIT", parse("LIMIT anchors 1024\n"), 0);
	expect("LIMIT : entrée de pfctl", strcmp(rq.input, "set limit anchors 1024\n"), 0);
	expect("LIMIT sous le défaut", parse("LIMIT anchors 511\n"), -1);
	expect("LIMIT au-delà du plafond", parse("LIMIT anchors 16385\n"), -1);
	expect("LIMIT d'une autre ressource", parse("LIMIT states 1000\n"), -1);
	expect("LIMIT avec corps", parse("LIMIT anchors 1024\nset skip on lo0\n"), -1);

	expect("vide", pfd_parse("", 0, &rq, &why), -1);
	expect("verbe inconnu", parse("RELOAD " TUN "\n"), -1);
	expect("verbe en minuscules", parse("load " TUN "\n"), -1);
	expect("en-tête sans fin de ligne", parse("FLUSH " TUN), -1);
	expect("espace de tête", parse(" FLUSH " TUN "\n"), -1);
	expect("NUL dans l'en-tête", pfd_parse("FLUSH\0" TUN "\n", 6 + strlen(TUN) + 1, &rq, &why), -1);
	memset(big, 'a', sizeof(big) - 1);
	expect("en-tête trop long", parse(big), -1);
	memcpy(big, "LOAD " TUN "\n", strlen("LOAD " TUN "\n"));
	expect("requête trop longue", parse(big), -1);
}

/* CLASS dans l'Enclave edge, corps donné. */
static int
class(const char *args, const char *body)
{
	char buf[1024];

	snprintf(buf, sizeof(buf), "CLASS %s\n%s", args, body);
	return (parse(buf));
}

static int
refused_for(const char *reason)
{
	return (why != NULL && strcmp(why, reason) == 0);
}

static void
test_class(void)
{
	static const char *const names[] = {
		"PUBLIC", "PUBLIC_EXT", "PRIVATE", "PRIVATE_EXT", "BOGON"
	};
	static char big[PFD_REQ_MAX + 1];
	char args[64], want[64];
	size_t i, len;

	for (i = 0; i < 5; i++) {
		snprintf(args, sizeof(args), "2 vtnet0 %s", names[i]);
		expect(args, class(args, "10.0.0.0/8\nfc00::/7\n"), 0);
		snprintf(want, sizeof(want), "IF_%s_vtnet0", names[i]);
		expect("table", strcmp(rq.table, want), 0);
		snprintf(want, sizeof(want), "class:vtnet0:%s", names[i]);
		expect("étiquette", strcmp(rq.label, want), 0);
		expect("deux préfixes", rq.nprefix, 2);
		expect("Enclave", (int)rq.enclave, 2);
		expect("corps vide : case décochée", class(args, ""), 0);
		expect("corps vide : rien à transmettre", (int)rq.input_len, 0);
		expect("route par défaut", class(args, "0.0.0.0/0\n"), i == 0 ? 0 : -1);
		expect("route par défaut IPv6", class(args, "::/0\n"), i == 0 ? 0 : -1);
		expect("entrée niée", class(args, "!10.0.0.0/8\n"), i == 0 ? 0 : -1);
	}
	expect("PUBLIC", class("2 wan0 PUBLIC",
	    "0.0.0.0/0\n::/0\n!10.0.0.0/8\n!2001:db8::/32\n"), 0);
	expect("PUBLIC : entrée de pfctl", strcmp(rq.input,
	    "0.0.0.0/0\n::/0\n!10.0.0.0/8\n!2001:db8::/32\n"), 0);

	/* En-tête. */
	expect("mgmt", class("1 vtnet1 PRIVATE", "") == -1 &&
	    refused_for("enclave-not-served"), 1);
	expect("system", class("0 vtnet1 PRIVATE", "") == -1 &&
	    refused_for("enclave-not-served"), 1);
	expect("Enclave par son nom", class("edge vtnet0 PRIVATE", ""), -1);
	expect("Enclave avec zéro de tête", class("02 vtnet0 PRIVATE", ""), -1);
	expect("Enclave suivie d'autre chose", class("2x vtnet0 PRIVATE", ""), -1);
	expect("Enclave démesurée", class("4294967298 vtnet0 PRIVATE", ""), -1);
	expect("classe inconnue", class("2 vtnet0 PRIVE", ""), -1);
	expect("classe en minuscules", class("2 vtnet0 private", ""), -1);
	expect("sans classe", class("2 vtnet0", ""), -1);
	expect("mot de plus", class("2 vtnet0 PRIVATE x", ""), -1);
	expect("VLAN", class("2 vtnet0.100 PRIVATE_EXT", ""), 0);
	expect("interface de 15 caractères", class("2 abcdefghijklm99 PRIVATE_EXT", ""), 0);
	expect("table de 30 caractères", (int)strlen(rq.table), 30);
	expect("interface de 16 caractères", class("2 abcdefghijklmn99 PRIVATE", ""), -1);
	expect("interface confondue avec une classe", class("2 EXT_wan0 PUBLIC", ""), -1);
	expect("interface avec guillemet", class("2 wan0\" PRIVATE", ""), -1);
	expect("interface avec barre", class("2 wan/0 PRIVATE", ""), -1);

	/* Corps. */
#define P(b)	class("2 wan0 PRIVATE", b)
	expect("bits d'hôte", P("10.0.0.1/8\n"), -1);
	expect("bits d'hôte IPv6", P("fc00::1/7\n"), -1);
	expect("dernier bit d'hôte", P("192.0.2.1/31\n"), -1);
	expect("adresse seule", P("192.0.2.1/32\n2001:db8::1/128\n"), 0);
	expect("sans longueur", P("192.0.2.1\n"), -1);
	expect("longueur excessive", P("192.0.2.0/33\n"), -1);
	expect("longueur avec zéro de tête", P("10.0.0.0/08\n"), -1);
	expect("longueur vide", P("10.0.0.0/\n"), -1);
	expect("forme non canonique", P("10.0.0/8\n"), -1);
	expect("IPv6 développée", P("fc00:0::/7\n"), -1);
	expect("IPv6 en majuscules", P("FC00::/7\n"), -1);
	expect("IPv4 logée dans IPv6", P("::ffff:0.0.0.0/96\n"), 0);
	expect("la même, en hexadécimal", P("::ffff:0:0/96\n"), -1);
	expect("adresse IPv6 nulle et bouclage", P("::/128\n::1/128\n::2/128\n"), 0);
	expect("fin en IPv4 pointé", P("::0.0.0.2/128\n"), -1);
	expect("bas de ::/96", P("::102:304/128\n"), 0);
	expect("bas de ::/96, en IPv4 pointé", P("::1.2.3.4/128\n"), -1);
	expect("nom", P("exemple.test\n"), -1);
	expect("zone", P("fe80::%wan0/10\n"), -1);
	expect("ligne vide", P("\n"), -1);
	expect("ligne vide au milieu", P("10.0.0.0/8\n\nfc00::/7\n"), -1);
	expect("commentaire", P("# x\n10.0.0.0/8\n"), -1);
	expect("espace finale", P("10.0.0.0/8 \n"), -1);
	expect("deux préfixes par ligne", P("10.0.0.0/8 172.16.0.0/12\n"), -1);
	expect("retour chariot", P("10.0.0.0/8\r\n"), -1);
	expect("sans fin de ligne", P("10.0.0.0/8"), -1);
	expect("doublon", P("10.0.0.0/8\nfc00::/7\n10.0.0.0/8\n") == -1 &&
	    refused_for("duplicate-prefix"), 1);
	expect("même adresse, autre longueur", P("10.0.0.0/8\n10.0.0.0/16\n"), 0);
#undef P
#define P(b)	class("2 wan0 PUBLIC", b)
	expect("même préfixe des deux signes",
	    P("0.0.0.0/0\n10.0.0.0/8\n!10.0.0.0/8\n") == -1 &&
	    refused_for("duplicate-prefix"), 1);
	expect("route par défaut niée", P("!0.0.0.0/0\n"), -1);
	expect("signe seul", P("!\n"), -1);
	expect("deux signes", P("!!10.0.0.0/8\n"), -1);
	expect("signe détaché", P("! 10.0.0.0/8\n"), -1);
#undef P
	/* Bornes : nombre de préfixes, taille du corps. */
	len = strlcpy(big, "CLASS 2 wan0 PRIVATE\n", sizeof(big));
	for (i = 0; i < 6000; i++) {
		snprintf(args, sizeof(args), "%zx::/16\n", i + 1);
		len += strlcpy(big + len, args, sizeof(big) - len);
	}
	expect("6000 préfixes", parse(big), 0);
	len = strlcpy(big, "CLASS 2 wan0 PRIVATE\n", sizeof(big));
	for (i = 0; i <= PFD_CLASS_MAX; i++)
		len += strlcpy(big + len, "::/1\n", sizeof(big) - len);
	expect("8193 préfixes", parse(big) == -1 && refused_for("too-many-prefixes"), 1);
}

static void
test_placed(void)
{
#define ON(c)	"block drop in log quick on wan0 from <IF_" c "_wan0> to any label \"class:wan0:" c "\"\n"
#define SKEL	"block drop all\npass in quick on wan0 inet proto udp from any port = bootps to any\n"
#define CALL	"anchor \"cloison/enclaves/2/tunnels/*\" all\n"
#define PLACED(r)	pfd_class_placed(r, "wan0", "class:wan0:PRIVATE")
	expect("classe à sa place", PLACED(SKEL ON("PUBLIC") ON("PRIVATE") CALL), 1);
	expect("sans ancre", PLACED(SKEL ON("PRIVATE")), 1);
	expect("jeu vide", PLACED(""), 0);
	expect("sans la classe", PLACED(SKEL ON("PUBLIC") CALL), 0);
	expect("classe voisine", PLACED(SKEL ON("PRIVATE_EXT") CALL), 0);
	expect("autre interface", pfd_class_placed(SKEL ON("PRIVATE") CALL, "wan",
	    "class:wan:PRIVATE"), 0);
	expect("ancre avant la classe", PLACED(SKEL CALL ON("PRIVATE")), 0);
	expect("règle pass entrante après la classe",
	    PLACED(SKEL ON("PRIVATE") "pass in quick on wan0 all flags S/SA\n" CALL), 0);
	expect("règle pass sans interface après la classe",
	    PLACED(SKEL ON("PRIVATE") "pass quick all flags S/SA\n" CALL), 0);
	expect("règle pass d'une autre interface",
	    PLACED(SKEL ON("PRIVATE") "pass in quick on epair0b all flags S/SA\n" CALL), 1);
	expect("règle pass sortante",
	    PLACED(SKEL ON("PRIVATE") "pass out quick on wan0 all flags S/SA\n" CALL), 1);
	expect("étiquette sur une règle pass",
	    PLACED(SKEL "pass in on wan0 all label \"class:wan0:PRIVATE\"\n" CALL), 0);

	expect("une rdr-anchor", pfd_single_rdr_anchor(
	    "nat on wan0 inet from 192.0.0.2 to any -> (wan0) round-robin\n"
	    "rdr-anchor \"cloison/enclaves/2/tunnels/*\" all\n"), 1);
	expect("aucune traduction", pfd_single_rdr_anchor(""), 1);
	expect("deux rdr-anchor", pfd_single_rdr_anchor(
	    "rdr-anchor \"a/*\" all\nrdr-anchor \"b/*\" all\n"), 0);
	expect("rdr dans le jeu principal", pfd_single_rdr_anchor(
	    "rdr on wan0 inet proto tcp from any to any port = https -> 192.0.2.1\n"), 0);
	expect("binat-anchor", pfd_single_rdr_anchor("binat-anchor \"a\" all\n"), 0);
}

/* Octets quelconques : l'analyse ne doit ni déborder ni admettre du bruit. */
static void
test_noise(const char *dir)
{
	static char buf[4096], ref[4096];
	unsigned int seed = 20261224;
	size_t len, i, pos;
	int round, ok = 0;

	(void)parse_file("LOAD " TUN "\n", dir, "tcp-nomade-any-443.pf");
	len = strlcpy(ref, "LOAD " TUN "\n", sizeof(ref));
	len += strlcpy(ref + len, rq.input + strlen(BOUND), sizeof(ref) - len);
	for (round = 0; round < 200000; round++) {
		memcpy(buf, ref, len);
		for (i = 0; i < 1 + (size_t)(rand_r(&seed) % 3); i++) {
			pos = (size_t)rand_r(&seed) % len;
			buf[pos] = (char)(rand_r(&seed) % 256);
		}
		if (pfd_parse(buf, len, &rq, &why) == 0)
			ok++;
	}
	/* Seules des variations de chiffres, de noms et d'adresses passent. */
	printf("test_pfd : %d requêtes altérées sur 200000 restent admises\n", ok);
	expect("la plupart des altérations sont refusées", ok < 20000, 1);
}

/*
 * CLASS altérée au hasard : ce qui reste admis respecte encore la grammaire, et ce
 * qui est transmis à pfctl est admis de nouveau, à l'identique.
 */
static void
test_class_noise(void)
{
	static const char charset[] = "0123456789abcdef:./!\n EPUBLICRVATXGON_";
	static const char *const refs[] = {
		"CLASS 2 wan0 PUBLIC\n0.0.0.0/0\n::/0\n!10.0.0.0/8\n!fc00::/7\n",
		"CLASS 2 vtnet0.100 PRIVATE\n10.0.0.0/8\n172.16.0.0/12\nfe80::/10\n",
	};
	static struct pfd_req again;
	char buf[256], back[sizeof(buf) + 64];
	unsigned int seed = 20261229;
	size_t len, i;
	int round, public, ok = 0;

	for (round = 0; round < 400000; round++) {
		len = strlcpy(buf, refs[round % 2], sizeof(buf));
		for (i = 0; i < 1 + (size_t)(rand_r(&seed) % 4); i++)
			buf[(size_t)rand_r(&seed) % len] = rand_r(&seed) % 8 == 0 ?
			    (char)(rand_r(&seed) % 256) :
			    charset[(size_t)rand_r(&seed) % (sizeof(charset) - 1)];
		if (pfd_parse(buf, len, &rq, &why) != 0)
			continue;
		ok++;
		public = strncmp(rq.table, "IF_PUBLIC_", 10) == 0 &&
		    strncmp(rq.table, "IF_PUBLIC_EXT_", 14) != 0;
		snprintf(back, sizeof(back), "CLASS %u %s %s\n%s", rq.enclave,
		    rq.iface, strrchr(rq.label, ':') + 1, rq.input);
		if (rq.verb != PFD_CLASS || rq.enclave != 2 ||
		    strncmp(rq.table, "IF_", 3) != 0 ||
		    strlen(rq.table) > PFD_TABLE_MAX ||
		    (!public && (strchr(rq.input, '!') != NULL ||
		    strstr(rq.input, "/0\n") != NULL)) ||
		    pfd_parse(back, strlen(back), &again, &why) != 0 ||
		    strcmp(again.input, rq.input) != 0 ||
		    strcmp(again.table, rq.table) != 0) {
			expect("CLASS altérée hors grammaire", 1, 0);
			break;
		}
	}
	printf("test_pfd : %d requêtes CLASS altérées sur 400000 restent admises\n", ok);
	expect("la plupart des CLASS altérées sont refusées", ok > 0 && ok < 100000, 1);
}

int
main(int argc, char *argv[])
{
	const char *dir = argc > 1 ? argv[1] : "testdata";

	test_reference(dir);
	test_anchor();
	test_rules();
	test_too_many();
	test_verbs();
	test_class();
	test_placed();
	test_noise(dir);
	test_class_noise();
	if (failures == 0)
		printf("test_pfd : tous les tests passent\n");
	return (failures != 0);
}
