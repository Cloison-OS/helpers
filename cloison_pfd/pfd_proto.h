/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Protocole de cloison-pfd : une requête par connexion sur un socket Unix.
 *
 *   requête : une ligne d'en-tête, puis un corps éventuel ; l'appelant ferme son
 *             sens d'écriture pour marquer la fin.
 *
 *             CHECK <ancre>\n<règles>           analyse seule (pfctl -n)
 *             LOAD <ancre>\n<règles>            chargement atomique de l'ancre
 *             FLUSH <ancre>\n                   vidage de l'ancre (tunnel supprimé)
 *             REPLACE <ancre> <table>\n<préfixes, un par ligne>
 *             EXPIRE <ancre> <table> <secondes>\n
 *             LIMIT anchors <nombre>\n          set limit anchors
 *             CLASS <id d'Enclave> <interface> <CLASSE>\n<préfixes, un par ligne>
 *                                               contenu d'une classe d'adresses
 *
 *   réponse : une ligne, puis fermeture
 *             "OK\n" | "REFUSE <motif>\n" | "ERROR <motif>\n"
 *
 * REFUSE : la requête sort de ce que produit le générateur (internal/tunnelrules
 * du dépôt cloisonos, ADR-0034) ; rien n'a été exécuté. ERROR : pfctl a échoué.
 *
 * L'identifiant d'Enclave, dans l'ancre ou dans CLASS, désigne la jail où la requête
 * agit ; seule edge est servie. LIMIT n'en porte pas et vise edge.
 *
 * Le helper ne fait pas confiance à l'API : il n'admet que les ancres, les tables
 * et les règles du générateur, reconnues mot à mot. Tout le reste est refusé.
 */
#ifndef CLOISON_PFD_PROTO_H
#define CLOISON_PFD_PROTO_H

#include <stddef.h>

/* pfctl -a copie le chemin complet dans un nom de 64 octets (relevé sur 15.2). */
#define PFD_ANCHOR_MAX		63
#define PFD_TABLE_MAX		31	/* PF_TABLE_NAME_SIZE - 1 */
#define PFD_HEADER_MAX		160
#define PFD_BODY_MAX		65536
#define PFD_REQ_MAX		(PFD_HEADER_MAX + PFD_BODY_MAX)
#define PFD_RULES_MAX		16	/* règles par ancre, tables non comptées */
#define PFD_NUMBER_MAX		1000000
#define PFD_SECONDS_MAX		3600	/* fenêtre d'un débit */
#define PFD_EXPIRE_MAX		604800	/* 7 jours */
#define PFD_ANCHORS_MIN		512	/* défaut de pf */
#define PFD_ANCHORS_MAX		16384
#define PFD_ENCLAVE_EDGE	2	/* seule Enclave servie (ADR-0025, ADR-0034) */
#define PFD_IFACE_MAX		15	/* IFNAMSIZ - 1 */
#define PFD_CLASS_MAX		8192	/* préfixes par classe */

enum pfd_verb {
	PFD_CHECK, PFD_LOAD, PFD_FLUSH, PFD_REPLACE, PFD_EXPIRE, PFD_LIMIT,
	PFD_CLASS
};

enum pfd_kind {
	PFD_TUNNEL,	/* cloison/enclaves/<id>/tunnels/<id> : couche chiffrée */
	/* cloison/enclaves/<id>/perimeters/<id>/probes/<id> : Perimeter default */
	PFD_PROBE
};

struct pfd_req {
	enum pfd_verb	 verb;
	enum pfd_kind	 kind;
	char		 anchor[PFD_ANCHOR_MAX + 1];
	unsigned int	 enclave;	/* identifiant numérique */
	char		 table[PFD_TABLE_MAX + 1];
	/* CLASS : interface, étiquette de la règle, nombre de préfixes. */
	char		 iface[PFD_IFACE_MAX + 1];
	char		 label[32];
	int		 nprefix;
	char		 number[8];	/* secondes ou limite, forme décimale */
	/* CHECK, LOAD : tables déclarées par les règles (vides si absentes). */
	char		 tun[PFD_TABLE_MAX + 1];
	char		 ovl[PFD_TABLE_MAX + 1];
	/* Entrée de pfctl, réécrite à partir des seules lignes reconnues. */
	char		 input[PFD_BODY_MAX + 1];
	size_t		 input_len;
};

/*
 * Analyse une requête complète. Retourne 0 si elle est admise ; sinon -1, et
 * *why désigne un motif court (ASCII, sans espace).
 */
int	pfd_parse(const char *buf, size_t len, struct pfd_req *, const char **why);

/*
 * rules : jeu principal, tel que « pfctl -s rules » l'écrit. Retourne 1 si la
 * règle de classe portant cette étiquette y figure et si tout ce qui ouvre un flux
 * entrant sur iface sans être indispensable vient après elle, par une ancre : aucune
 * ancre avant, aucune règle pass directe après.
 */
int	pfd_class_placed(const char *rules, const char *iface, const char *label);

/*
 * nat : traductions du jeu principal, telles que « pfctl -s nat » les écrit.
 * Retourne 1 si une rdr-anchor au plus s'applique en entrée, et aucune autre
 * redirection : c'est ce qui permet de reconnaître un état né dans une ancre (voir
 * pfd_states.c).
 */
int	pfd_single_rdr_anchor(const char *nat);

/* Contrôles unitaires, exposés pour les tests. */
int	pfd_anchor_ok(const char *, size_t, enum pfd_kind *);
int	pfd_table_ok(const char *, size_t, const char *prefix);

#endif
