# pam_cloison_totp

Second facteur TOTP et codes de secours pour la connexion console (ADR-0029), et pour
sshd sur le banc (ADR-0027). Écrit pour respecter la politique
cryptographique CloisonOS (ADR-0009) : les modules existants (`pam_oath`,
`pam_google_authenticator`) ne gèrent que HMAC-SHA-1.

- TOTP RFC 6238, **HMAC-SHA-256** (défaut) ou **HMAC-SHA-512** ; SHA-1 non compilé.
- Graine générée par l'appliance (`arc4random`), 32 ou 64 octets, affichée une seule fois,
  activée après un premier code valide.
- Anti-rejeu (dernier compteur accepté), fenêtre de ±1 période, verrouillage après
  5 échecs pendant 300 s, comparaison en temps constant, échec fermé sans graine.
- **Codes de secours** (ADR-0029 § 4) : 10 codes à usage unique générés à l'activation,
  affichés une seule fois ; 16 lettres de l'alphabet `bcdefghjknprstuvx` (mêmes touches en
  AZERTY, QWERTY et QWERTZ, environ 65 bits), affichés par groupes de 4, saisie insensible
  aux espaces et à la casse. Seule une empreinte **Argon2id** (19 Mio, 2 passes, sel de
  16 octets) est conservée ; un code accepté est retiré avant l'ouverture de session.
  Un code de secours remplace le TOTP, jamais le mot de passe ; chaque usage est journalisé
  en `LOG_ALERT`.
- Option `console` : affiche l'heure UTC et l'état de synchronisation NTP du noyau, rappelle
  le pavé numérique, affiche la saisie (repérer une disposition de clavier erronée).
- Fichiers : `/var/db/cloison/totp/<utilisateur>`, `.state` et `.recovery`, root, 0600,
  répertoire 0700.
- **QR code texte** (`cloison-totp enroll -q`, premier démarrage de la console, cloisonos#17) :
  l'URI `otpauth://` est d'abord affichée en QR code, en demi-blocs Unicode (deux modules par
  caractère), seule à l'écran : 23 lignes pour un nom d'hôte courant, une console 80 × 24 le
  montre entier ; Entrée affiche ensuite la graine en base32 et demande le premier code. Les
  paramètres par défaut (6 chiffres, 30 s) sont omis, le secret passe en segment
  alphanumérique, et `issuer` est retiré si le nom d'hôte est long (le libellé `CloisonOS:`
  porte l'émetteur). Modules clairs au premier plan : lisible sur un terminal à fond sombre.
  Générateur propre (`qr.c`, versions 1 à 10), sans bibliothèque ; ses tampons sont effacés.
- **Journal** (`LOG_AUTH`, `event=… clé=valeur`) : `totp.enrolled`, `totp.enroll.code_rejected`
  (à chaque code refusé), `totp.enroll.abandoned`, `totp.recovery.renewed`, `totp.unlocked`,
  `totp.removed`. Jamais de graine ni de code.

| Fichier | Rôle |
|---|---|
| `totp.c`, `totp.h` | HOTP/TOTP, base32, codes de secours (Argon2id), fichiers |
| `pam_cloison_totp.c` | module PAM (`auth`) |
| `cloison-totp.c` | `enroll` (`-q` : QR code), `recovery`, `status`, `unlock`, `remove` |
| `qr.c`, `qr.h` | QR code minimal (ISO/IEC 18004) : versions 1 à 10, segments octets et alphanumériques, Reed-Solomon, masque de moindre pénalité |
| `test_totp.c` | vecteurs RFC 6238 (annexe B), base32 RFC 4648, fenêtre, rejeu, Argon2id, codes de secours |
| `test_qr.c` | vecteur Reed-Solomon de référence, format et version, capacités, puis relecture de chaque code par un décodeur indépendant (carte fonctionnelle des tableaux de la norme, démasquage, zigzag, syndromes, segments, remplissage) |

## Compilation

Sur un builder FreeBSD de même version (l'appliance n'a pas de compilateur) :
`make && make test`. Le dépôt `build` l'automatise : `ansible-playbook playbooks/helpers.yml`
(VM `build0` du banc), puis le rôle `totp` installe les binaires et branche la console.

## Options PAM

`dir=`, `window=` (0 à 2), `max_failures=`, `lockout=` (secondes), `console`.

Pile `login` posée par le rôle `totp` : `pam_unix` puis `pam_cloison_totp console`, tous
deux `required` (un refus ne dit pas lequel a échoué) ; `pam_self` retiré.

## Limites connues

- Graines **en clair** sur disque (root, 0600) : écart à « aucun secret au repos en clair »
  (security-model). Cible : vérification déléguée à `cloison-secretd`, la graine ne quitte
  jamais le coffre.
- Applications : Google et Microsoft Authenticator ignorent SHA-256 ; utiliser Aegis,
  FreeOTP, 2FAS, Bitwarden, 1Password ou KeePassXC.
- Dépend de l'heure système : NTP requis (module NTP, B6) ; les codes de secours n'en
  dépendent pas.
- Verrouillage partagé entre TOTP et codes de secours (5 échecs, 300 s).
- QR code : relu par le décodeur des tests, pas encore par une bibliothèque tierce ; la lecture
  par une application (Aegis, FreeOTP) reste à confirmer sur la console vidéo (`vt`) et
  noVNC. Il suppose un terminal UTF-8 à fond sombre ; sinon, la graine base32 suit.
