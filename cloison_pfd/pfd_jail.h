/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Travail dans le pf d'une Enclave : un enfant s'attache à la jail, puis exécute
 * le pfctl de sa racine ou une fonction du démon. Le parent reste dans l'hôte ; il
 * tient le délai et tue l'enfant qui le dépasse.
 */
#ifndef CLOISON_PFD_JAIL_H
#define CLOISON_PFD_JAIL_H

#include <stddef.h>
#include <time.h>

/* Codes de retour négatifs ; un code positif ou nul est celui de l'enfant. */
#define PFD_ESYS	(-1)	/* appel système de l'hôte, ou enfant interrompu */
#define PFD_ETIME	(-2)	/* délai dépassé, enfant tué */
#define PFD_EJAIL	(-3)	/* jail quittée entre-temps, ou sans pf à elle */

/* Fonction exécutée dans la jail : pf est un descripteur de /dev/pf, ce qu'elle
 * écrit sur la sortie standard est rendu à l'appelant. Elle retourne le code de
 * sortie de l'enfant. */
typedef int	pfd_jail_fn(int pf, const void *arg);

struct pfd_job {
	int			 jid;
	struct timespec		 deadline;	/* CLOCK_MONOTONIC */
	/* pfctl : arguments après « -q -p <descripteur> », NULL pour finir… */
	const char *const	*args;
	/* … et son entrée (« -f - ») ; NULL : aucune, la réponse est lue. */
	const char		*in;
	size_t			 inlen;
	/* Ou bien une fonction, si args est NULL. */
	pfd_jail_fn		*fn;
	const void		*arg;
	/* Réponse, facultative ; tronquée si *outlen atteint outsz - 1. */
	char			*out;
	size_t			 outsz;
	size_t			 outlen;
	/* Première ligne de la sortie d'erreur, en ASCII imprimable. */
	char			 msg[160];
};

/* JID de la jail de ce nom, ou -1. */
int	pfd_jail_id(const char *name);

int	pfd_jail_run(struct pfd_job *);

#endif
