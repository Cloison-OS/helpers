/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Coupure sélective des états de pf (voir pfd_states.h). « pfctl -k » ne sait pas
 * combiner le sens, la source et la règle d'origine, et un appel par identifiant
 * coûte plusieurs millisecondes. Les états sont donc lus et coupés un à un par
 * netlink, comme le fait pfctl ; c'est le noyau qui dit si une source est dans la
 * table (DIOCRTSTADDRS), avec sa propre règle du préfixe le plus précis.
 *
 * Un état est retenu si :
 * - il est entrant, sur l'interface visée : jamais un flux sortant ;
 * - il est né dans une ancre de filtrage : jamais une règle indispensable. Dans le
 *   jeu principal, ces ancres suivent toutes les classes (l'appelant l'a vérifié).
 *   Comparer le numéro de la règle à celui des classes ne conviendrait pas : un
 *   état garde celui du jeu qui l'a créé, périmé dès que le jeu principal change ;
 * - la table refuse sa source, telle qu'elle est sur le fil.
 */
#include <sys/param.h>
#include <sys/capsicum.h>
#include <sys/ioctl.h>
#include <sys/socket.h>

#include <net/if.h>
#include <netinet/in.h>
#include <net/pfvar.h>
#include <netlink/netlink_snl.h>
#include <netlink/netlink_snl_generic.h>
#include <netpfil/pf/pf_nl.h>

#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "pfd_states.h"

/*
 * Numéro d'ancre d'un état né d'une règle du jeu principal : aucun, ou 0. pf laisse
 * en effet dans l'état entrant l'ancre de redirection qu'il a traversée, même sans
 * y trouver de règle. Le jeu n'en a qu'une, numéro 0 de la traduction (l'appelant
 * l'a vérifié) ; une ancre de filtrage, précédée d'une classe, n'est jamais 0.
 */
#define MAIN_RULE(a)	((a) == UINT32_MAX || (a) == 0)

#define PASSES	3	/* lectures, la dernière sans rien trouver */
#define BATCH	4096	/* sources par appel, sous net.pf.request_maxcount */

/* Adresse d'une clé d'état : len 4 ou 16, 0 si absente. */
struct st_addr {
	uint8_t	len;
	uint8_t	b[16];
};

struct st_key {
	struct st_addr	src;
};

struct st {
	uint64_t	id;
	uint32_t	creatorid;	/* octets inversés par la lecture */
	uint32_t	anchor;		/* voir MAIN_RULE */
	uint8_t		dir;
	char		*iface;
	struct st_key	wire;
};

struct id {
	uint64_t	id;
	uint32_t	creatorid;
};

static bool
get_addr(struct snl_state *ss __unused, struct nlattr *nla,
    const void *arg __unused, void *target)
{
	struct st_addr *a = target;
	size_t len = NLA_DATA_LEN(nla);

	if (len != sizeof(struct in_addr) && len != sizeof(struct in6_addr))
		return (false);
	a->len = (uint8_t)len;
	memcpy(a->b, NLA_DATA_CONST(nla), len);
	return (true);
}

/* Pour un état entrant, la première adresse de la clé côté fil est la source. */
static const struct snl_attr_parser ap_key[] = {
	{ .type = PF_STK_ADDR0, .off = offsetof(struct st_key, src), .cb = get_addr },
};
SNL_DECLARE_ATTR_PARSER(key_parser, ap_key);

static const struct snl_attr_parser ap_state[] = {
	{ .type = PF_ST_ID, .off = offsetof(struct st, id), .cb = snl_attr_get_uint64 },
	{ .type = PF_ST_CREATORID, .off = offsetof(struct st, creatorid),
	    .cb = snl_attr_get_uint32 },
	{ .type = PF_ST_ORIG_IFNAME, .off = offsetof(struct st, iface),
	    .cb = snl_attr_get_string },
	{ .type = PF_ST_KEY_WIRE, .off = offsetof(struct st, wire),
	    .arg = &key_parser, .cb = snl_attr_get_nested },
	{ .type = PF_ST_ANCHOR, .off = offsetof(struct st, anchor),
	    .cb = snl_attr_get_uint32 },
	{ .type = PF_ST_DIRECTION, .off = offsetof(struct st, dir),
	    .cb = snl_attr_get_uint8 },
};
SNL_DECLARE_GENL_PARSER(state_parser, ap_state);

static int
fail(const char *what)
{
	dprintf(STDERR_FILENO, "%s : %s\n", what, strerror(errno));
	return (1);
}

/* Envoie la requête en cours d'écriture ; numéro de séquence, ou 0. */
static uint32_t
send_msg(struct snl_state *ss, struct snl_writer *nw)
{
	struct nlmsghdr *h = snl_finalize_msg(nw);

	if (h == NULL || !snl_send_message(ss, h))
		return (0);
	return (h->nlmsg_seq);
}

/*
 * États entrants de l'interface nés dans une ancre de filtrage : sources dans *addrs,
 * identifiants dans *ids. Retourne leur nombre, ou -1.
 */
static ssize_t
list_states(struct snl_state *ss, uint16_t family, const char *iface,
    struct pfr_addr **addrs, struct id **ids)
{
	struct snl_errmsg_data e = {};
	struct snl_writer nw;
	struct nlmsghdr *h;
	size_t n = 0, max = 0;
	uint32_t seq;
	void *p;

	free(*addrs);
	free(*ids);
	*addrs = NULL;
	*ids = NULL;

	snl_init_writer(ss, &nw);
	h = snl_create_genl_msg_request(&nw, family, PFNL_CMD_GETSTATES);
	if (h == NULL)
		return (-1);
	h->nlmsg_flags |= NLM_F_DUMP;
	if ((seq = send_msg(ss, &nw)) == 0)
		return (-1);
	while ((h = snl_read_reply_multi(ss, seq, &e)) != NULL) {
		struct st st = { .anchor = UINT32_MAX };
		struct pfr_addr *a;

		snl_clear_lb(ss);
		/* Un état illisible échapperait à la coupure : on s'arrête. */
		if (!snl_parse_nlmsg(ss, h, &state_parser, &st) || st.id == 0 ||
		    st.iface == NULL || st.wire.src.len == 0) {
			errno = EBADMSG;
			return (-1);
		}
		if (st.dir != PF_IN || MAIN_RULE(st.anchor) ||
		    strcmp(st.iface, iface) != 0)
			continue;
		if (n == max) {
			max = max == 0 ? BATCH : 2 * max;
			if ((p = reallocarray(*addrs, max, sizeof(**addrs))) == NULL)
				return (-1);
			*addrs = p;
			if ((p = reallocarray(*ids, max, sizeof(**ids))) == NULL)
				return (-1);
			*ids = p;
		}
		a = &(*addrs)[n];
		memset(a, 0, sizeof(*a));
		a->pfra_af = st.wire.src.len == 4 ? AF_INET : AF_INET6;
		a->pfra_net = (uint8_t)(st.wire.src.len * 8);
		memcpy(&a->pfra_u, st.wire.src.b, st.wire.src.len);
		(*ids)[n].id = st.id;
		/* Le noyau l'écrit en ordre réseau, mais le relit tel quel. */
		(*ids)[n].creatorid = ntohl(st.creatorid);
		n++;
	}
	if (e.error != 0) {
		errno = e.error;
		return (-1);
	}
	return ((ssize_t)n);
}

/* Coupe un état ; retourne -1 en cas d'erreur. Il peut avoir déjà fini. */
static int
kill_state(struct snl_state *ss, uint16_t family, const struct id *id)
{
	struct snl_errmsg_data e = {};
	struct snl_writer nw;
	struct nlmsghdr *h;
	uint32_t seq;

	snl_clear_lb(ss);
	snl_init_writer(ss, &nw);
	h = snl_create_genl_msg_request(&nw, family, PFNL_CMD_KILLSTATES);
	if (h == NULL)
		return (-1);
	h->nlmsg_flags |= NLM_F_DUMP;
	/* Avec un identifiant nul, la requête viserait tous les états. */
	if (id->id == 0 || !snl_add_msg_attr_u64(&nw, PF_CS_CMP_ID, id->id) ||
	    !snl_add_msg_attr_u32(&nw, PF_CS_CMP_CREATORID, id->creatorid) ||
	    (seq = send_msg(ss, &nw)) == 0)
		return (-1);
	while (snl_read_reply_multi(ss, seq, &e) != NULL)
		;
	if (e.error != 0) {
		errno = e.error;
		return (-1);
	}
	return (0);
}

/*
 * Coupe, parmi les n états relevés, ceux dont la table refuse la source. Retourne
 * leur nombre, ou -1.
 */
static ssize_t
kill_refused(int pf, struct snl_state *ss, uint16_t family, const char *table,
    struct pfr_addr *addrs, const struct id *ids, ssize_t n)
{
	struct pfioc_table io = {};
	ssize_t i, k, m, killed = 0;

	strlcpy(io.pfrio_table.pfrt_name, table, sizeof(io.pfrio_table.pfrt_name));
	io.pfrio_esize = sizeof(*addrs);
	for (i = 0; i < n; i += m) {
		m = MIN(n - i, BATCH);
		io.pfrio_buffer = addrs + i;
		io.pfrio_size = (int)m;
		if (ioctl(pf, DIOCRTSTADDRS, &io) != 0)
			return (-1);
		for (k = i; k < i + m; k++) {
			if (addrs[k].pfra_fback != PFR_FB_MATCH)
				continue;
			if (kill_state(ss, family, &ids[k]) != 0)
				return (-1);
			killed++;
		}
	}
	return (killed);
}

/*
 * Coupe, puis relit : le succès n'est annoncé que si une lecture entière ne trouve
 * plus d'état à couper.
 */
static int
cut_states(int pf, struct snl_state *ss, const struct pfd_cut *cut,
    struct pfr_addr **addrs, struct id **ids)
{
	const unsigned long cmds[] = { DIOCRTSTADDRS };
	cap_rights_t rights;
	uint16_t family;
	ssize_t n, killed, total = 0;
	int pass;

	cap_rights_init(&rights, CAP_IOCTL);
	if (cap_rights_limit(pf, &rights) != 0 ||
	    cap_ioctls_limit(pf, cmds, nitems(cmds)) != 0 || cap_enter() != 0)
		return (fail("capsicum"));
	if ((family = snl_get_genl_family(ss, PFNL_FAMILY_NAME)) == 0)
		return (fail("netlink pf"));
	for (pass = 0; pass < PASSES; pass++) {
		if ((n = list_states(ss, family, cut->iface, addrs, ids)) < 0)
			return (fail("lecture des etats"));
		if ((killed = kill_refused(pf, ss, family, cut->table, *addrs, *ids,
		    n)) < 0)
			return (fail("coupure des etats"));
		if (killed == 0) {
			dprintf(STDOUT_FILENO, "%zd\n", total);
			return (0);
		}
		total += killed;
	}
	errno = EBUSY;
	return (fail("etats restants"));
}

int
pfd_states_cut(int pf, const void *arg)
{
	struct pfr_addr *addrs = NULL;
	struct id *ids = NULL;
	struct snl_state ss;
	int rc;

	/* Seul descripteur à ouvrir : la suite se fait en mode capacité. */
	if (!snl_init(&ss, NETLINK_GENERIC))
		return (fail("netlink"));
	rc = cut_states(pf, &ss, arg, &addrs, &ids);
	free(addrs);
	free(ids);
	snl_free(&ss);
	return (rc);
}
