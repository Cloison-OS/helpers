/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * pam_cloison_passphrase : phrase de passe B29 acceptée avec ou sans ses espaces
 * (ADR-0018, mise en œuvre du 2026-12-27, point 2 ; helpers#16).
 *
 * Placé en tête de la pile auth, avant pam_unix (use_first_pass) : lit la saisie
 * (pam_get_authtok, invite habituelle) ; si, et seulement si, elle a exactement la
 * forme groupée affichée par l'appliance (6 groupes de 5 lettres de
 * bcdefghjknprstuvx, un espace simple entre les groupes, rien avant ni après), il
 * remplace PAM_AUTHTOK par les 30 lettres, dont pam_unix vérifie le hachage.
 * Toute autre saisie est laissée telle quelle.
 *
 * Ne décide jamais : rend toujours PAM_IGNORE (pam_unix et pam_cloison_totp
 * décident). Aucune option, ne journalise jamais la saisie, efface sa copie.
 */
#include <string.h>
#include <syslog.h>

#define PAM_SM_AUTH
#include <security/pam_appl.h>
#include <security/pam_modules.h>
#include <security/openpam.h>

#include "passphrase.h"

PAM_EXTERN int
pam_sm_authenticate(pam_handle_t *pamh, int flags __unused, int argc,
    const char *argv[] __unused)
{
	const char *tok = NULL;
	char flat[B29_LEN + 1];

	if (argc > 0)
		syslog(LOG_AUTH | LOG_WARNING,
		    "pam_cloison_passphrase: options ignorées (%d)", argc);
	/*
	 * Invite par défaut de PAM, celle que pam_unix montrerait : l'opérateur ne voit
	 * aucune différence. Saisie absente (conversation impossible) : rien à faire,
	 * pam_unix (use_first_pass) refusera faute de saisie.
	 */
	if (pam_get_authtok(pamh, PAM_AUTHTOK, &tok, NULL) != PAM_SUCCESS ||
	    tok == NULL)
		return (PAM_IGNORE);
	if (b29_ungroup(tok, flat) == 0) {
		/* pam_set_item copie la valeur et écrase l'ancienne (OpenPAM). */
		if (pam_set_item(pamh, PAM_AUTHTOK, flat) != PAM_SUCCESS)
			syslog(LOG_AUTH | LOG_ERR, "pam_cloison_passphrase: "
			    "saisie non normalisée (pam_set_item)");
	}
	explicit_bzero(flat, sizeof(flat));
	return (PAM_IGNORE);
}

PAM_EXTERN int
pam_sm_setcred(pam_handle_t *pamh __unused, int flags __unused,
    int argc __unused, const char *argv[] __unused)
{
	return (PAM_IGNORE);
}

PAM_MODULE_ENTRY("pam_cloison_passphrase");
