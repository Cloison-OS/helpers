/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Coupure des états qu'une classe d'adresses refuse désormais (ADR-0037).
 */
#ifndef CLOISON_PFD_STATES_H
#define CLOISON_PFD_STATES_H

struct pfd_cut {
	const char	*iface;		/* interface d'entrée */
	const char	*table;		/* table de la classe, dans le jeu principal */
};

/*
 * À exécuter dans la jail (pfd_jail_fn, arg : struct pfd_cut). Coupe les états
 * entrants sur iface, nés dans une ancre de filtrage, dont la source est dans la table. Écrit
 * leur nombre sur la sortie standard. Retourne 0, ou 1 et un message sur la sortie
 * d'erreur.
 */
int	pfd_states_cut(int pf, const void *arg);

#endif
