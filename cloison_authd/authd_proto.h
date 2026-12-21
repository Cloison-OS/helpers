/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Protocole de cloison-authd : une requête par connexion sur un socket Unix.
 *
 *   requête : quatre chaînes terminées par NUL, dans l'ordre
 *             compte, phrase de passe, code (TOTP ou code de secours), origine
 *   réponse : une ligne, puis fermeture
 *             "ACCEPT totp\n" | "ACCEPT recovery <restants>\n"
 *             "REFUSE\n" | "LOCKED\n" | "ERROR\n"
 *
 * L'origine (adresse du client, transmise par l'API) ne sert qu'aux journaux.
 */
#ifndef CLOISON_AUTHD_PROTO_H
#define CLOISON_AUTHD_PROTO_H

#include <stddef.h>

#define AUTHD_USER_MAX		32
#define AUTHD_PASS_MAX		256
#define AUTHD_CODE_MAX		64
#define AUTHD_ORIGIN_MAX	64
#define AUTHD_REQ_MAX		(AUTHD_USER_MAX + AUTHD_PASS_MAX + \
				    AUTHD_CODE_MAX + AUTHD_ORIGIN_MAX + 4)

struct authd_req {
	const char	*user;
	const char	*pass;
	const char	*code;
	const char	*origin;
};

/*
 * Découpe une requête complète (buf, len). Retourne 0 si elle compte exactement
 * quatre champs, chacun dans sa limite, sans octet de contrôle, et si compte,
 * phrase de passe et code sont non vides. Les pointeurs désignent buf.
 */
int	authd_parse(const char *, size_t, struct authd_req *);

/* Nombre de NUL dans buf : la lecture s'arrête au quatrième. */
size_t	authd_nul_count(const char *, size_t);

#endif
