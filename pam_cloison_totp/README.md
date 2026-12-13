# pam_cloison_totp

Second facteur TOTP pour sshd (ADR-0027), écrit pour respecter la politique
cryptographique CloisonOS (ADR-0009) : les modules existants (`pam_oath`,
`pam_google_authenticator`) ne gèrent que HMAC-SHA-1.

- TOTP RFC 6238, **HMAC-SHA-256** (défaut) ou **HMAC-SHA-512** ; SHA-1 non compilé.
- Graine générée par l'appliance (`arc4random`), 32 ou 64 octets, affichée une seule fois,
  activée après un premier code valide.
- Anti-rejeu (dernier compteur accepté), fenêtre de ±1 période, verrouillage après
  5 échecs pendant 300 s, comparaison en temps constant, échec fermé sans graine.
- Fichiers : `/var/db/cloison/totp/<utilisateur>` et `.state`, root, 0600, répertoire 0700.

| Fichier | Rôle |
|---|---|
| `totp.c`, `totp.h` | HOTP/TOTP, base32, fichiers de graine et d'état |
| `pam_cloison_totp.c` | module PAM (`auth`) |
| `cloison-totp.c` | `enroll`, `status`, `unlock`, `remove` |
| `test_totp.c` | vecteurs RFC 6238 (annexe B), base32 RFC 4648, fenêtre, rejeu |

## Compilation

Sur un builder FreeBSD de même version (l'appliance n'a pas de compilateur) :
`make && make test`. Le dépôt `build` l'automatise : `ansible-playbook playbooks/helpers.yml`
(VM `build0` du banc), puis le rôle `ssh_totp` installe les binaires.

## Options PAM

`dir=`, `window=` (0 à 2), `max_failures=`, `lockout=` (secondes).

## Limites connues

- Graines **en clair** sur disque (root, 0600) : écart à « aucun secret au repos en clair »
  (security-model). Cible : vérification déléguée à `cloison-secretd`, la graine ne quitte
  jamais le coffre.
- Applications : Google et Microsoft Authenticator ignorent SHA-256 ; utiliser Aegis,
  FreeOTP, 2FAS, Bitwarden, 1Password ou KeePassXC.
- Dépend de l'heure système : NTP requis (module NTP, B6).
- Pas encore de QR code à l'écran (URI `otpauth://` affichée).
