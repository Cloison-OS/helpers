/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * TOTP (RFC 6238) / HOTP (RFC 4226) en HMAC-SHA-256 et HMAC-SHA-512.
 * HMAC-SHA-1 n'est pas compilé (politique cryptographique CloisonOS, ADR-0009).
 */
#ifndef CLOISON_TOTP_H
#define CLOISON_TOTP_H

#include <stddef.h>
#include <stdint.h>
#include <time.h>

#define TOTP_DIR_DEFAULT	"/var/db/cloison/totp"
#define TOTP_SECRET_MAX		64	/* octets */
#define TOTP_B32_MAX		128	/* caractères */

enum totp_alg { TOTP_SHA256, TOTP_SHA512 };

struct totp_seed {
	enum totp_alg	alg;
	unsigned	digits;		/* 6 ou 8 */
	unsigned	period;		/* secondes, 30 ou 60 */
	uint8_t		key[TOTP_SECRET_MAX];
	size_t		keylen;
};

struct totp_state {
	uint64_t	last;		/* dernier compteur accepté (anti-rejeu) */
	unsigned	fails;		/* échecs consécutifs */
	time_t		since;		/* début de la série d'échecs */
};

const char	*totp_alg_name(enum totp_alg);
int		 totp_alg_parse(const char *, enum totp_alg *);
size_t		 totp_alg_keylen(enum totp_alg);
/* 1 si l'algorithme est proposé à l'enrôlement (SHA-256 seul). */
int		 totp_enroll_alg_ok(enum totp_alg);
/* Réduit un nom d'hôte à son nom court (avant le premier point), en place. */
void		 totp_host_label(char *);

/* Base32 (RFC 4648) ; décodage insensible à la casse, espaces et '=' ignorés. */
int	 b32_decode(const char *, uint8_t *, size_t, size_t *);
int	 b32_encode(const uint8_t *, size_t, char *, size_t);

/* Code HOTP pour un compteur ; 0 si succès. */
int	 hotp(enum totp_alg, const uint8_t *, size_t, uint64_t, unsigned, uint32_t *);

/*
 * Vérifie un code saisi dans la fenêtre [T - window, T + window], en refusant
 * tout compteur <= state->last. Retourne 1 si accepté (compteur dans *matched).
 * Comparaison en temps constant.
 */
int	 totp_verify(const struct totp_seed *, const struct totp_state *,
	    const char *, time_t, unsigned, uint64_t *);

/* Fichiers : <dir>/<utilisateur> (graine) et <dir>/<utilisateur>.state. */
int	 totp_valid_user(const char *);
int	 totp_seed_load(const char *, const char *, struct totp_seed *);
int	 totp_seed_save(const char *, const char *, const char *, const struct totp_seed *);
int	 totp_state_load(const char *, const char *, struct totp_state *);
int	 totp_state_save(const char *, const char *, const struct totp_state *);

/*
 * Codes de secours (ADR-0029 § 4) : usage unique, indépendants de l'heure.
 * 16 lettres minuscules d'un alphabet de 17 lettres placées au même endroit en
 * AZERTY, QWERTY et QWERTZ (environ 65 bits) ; affichés par groupes de 4.
 * Stockés en empreinte Argon2id salée dans <dir>/<utilisateur>.recovery.
 */
#define RECOVERY_ALPHABET	"bcdefghjknprstuvx"
#define RECOVERY_LEN		16
#define RECOVERY_COUNT		10
#define RECOVERY_SHOWN		(RECOVERY_LEN + RECOVERY_LEN / 4)	/* espaces + NUL */

/* Normalise une saisie (espaces et casse ignorés) ; 0 si c'est un code bien formé. */
int	 recovery_normalize(const char *, char [RECOVERY_LEN + 1]);
/* Tire un code ; forme affichée « xxxx xxxx xxxx xxxx » dans le second tampon. */
void	 recovery_generate(char [RECOVERY_LEN + 1], char [RECOVERY_SHOWN]);
/* Argon2id (RFC 9106) ; 0 si succès. */
int	 recovery_argon2id(const void *, size_t, const uint8_t *, size_t,
	    uint32_t, uint32_t, uint32_t, uint8_t *, size_t);
/* Remplace le jeu de codes (empreintes seulement). */
int	 recovery_save(const char *, const char *, char [][RECOVERY_LEN + 1], size_t);
/* Codes restants, ou -1 si aucun fichier valide. */
int	 recovery_count(const char *, const char *);
/* Consomme un code : 1 si accepté et retiré, 0 si inconnu, -1 en cas d'erreur. */
int	 recovery_consume(const char *, const char *, const char *, int *);

#endif
