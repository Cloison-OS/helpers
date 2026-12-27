# pam_cloison_totp

Second facteur TOTP et codes de secours pour la connexion console (ADR-0029), et pour
sshd sur le banc (ADR-0027). Écrit pour respecter la politique
cryptographique CloisonOS (ADR-0009) : les modules existants (`pam_oath`,
`pam_google_authenticator`) ne gèrent que HMAC-SHA-1.

- TOTP RFC 6238, **HMAC-SHA-256** ; SHA-1 non compilé. L'enrôlement ne propose que SHA-256
  (`-a sha512` refusé, message explicite) ; les graines **HMAC-SHA-512** déjà enrôlées restent
  vérifiées par le module PAM.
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
  l'URI `otpauth://` est d'abord affichée en QR code, seule à l'écran, l'invite sur la dernière
  ligne ; Entrée efface l'écran, affiche la graine en base32 et demande le premier code.
  Trois rendus, équivalents des modes `ANSIUTF8`, `ANSI` et `UTF8` de `qrencode` (réécrits,
  sans dépendance) :

  | Rendu | Texte | URI du parcours (v5, marge 4) |
  |---|---|---|
  | `ansiutf8` (défaut) | demi-blocs Unicode `▀ ▄ █`, deux modules par caractère en hauteur, **blanc sur noir imposé** (SGR de base : `ESC[0;1;37;40m`, `ESC[0m` en fin de ligne) : lisible quel que soit le thème du terminal | 45 colonnes × 23 lignes |
  | `ansi` | deux espaces sur fond blanc ou noir (`ESC[47;107m` : 107, blanc vif, rendu tel quel par `vt` et xterm, repli sur 47, gris clair, là où 107 est ignoré ; `ESC[40m`) par module, une ligne par module : **aucun caractère hors ASCII** (consoles sans glyphes UTF-8) | 90 × 45 : proposé seulement si le terminal est assez grand |
  | `utf8` | demi-blocs sans couleur, modules clairs au premier plan : terminal à fond sombre | 45 × 23 |

  `r` puis Entrée passe au rendu suivant (écran effacé) ; `-Q ansiutf8|ansi|utf8` choisit le
  premier rendu montré. La taille du terminal est lue par `TIOCGWINSZ` ; inconnue (port série),
  elle vaut 80 × 24. Marge claire de 4 modules (la norme), réduite jusqu'à 2 si le code ne tient
  pas autrement ; `ansi` n'est proposé que s'il tient (90 × 46 au moins pour le parcours, par
  exemple `vt` en 1024 × 768). `ansiutf8` et `utf8` restent proposés s'ils dépassent ; la graine
  base32 suit toujours.

  URI : `otpauth://totp/CloisonOS:<compte>@<hôte>?issuer=CloisonOS&algorithm=SHA256&secret=…`,
  le secret **en dernier**, en segment alphanumérique, tout ce qui précède en un seul segment
  octets ; 6 chiffres et 30 s, par défaut, sont omis. La version est choisie pour que le rendu
  `ansiutf8`, marge de 4 comprise, tienne dans le terminal : sinon `issuer` est retiré, sans
  perte (le libellé `CloisonOS:` porte l'émetteur, Aegis et FreeOTP l'en tirent). Compte et nom
  d'hôte `cloisonos` : 69 octets puis 52 caractères base32, 863 bits pour 864 en version 5-L ;
  version 5 tant que compte et nom d'hôte font 18 caractères au plus ensemble ; au-delà,
  version 6, marge réduite à 2 pour tenir (45 × 23 toujours). Le libellé porte le **nom court**
  de l'hôte (avant le premier point, jamais le FQDN), de 31 caractères au plus (limite validée
  par cloison-init) : pire cas `cloisonos@` + 31 caractères, 91 octets puis le secret, version
  6-L, 45 × 23 avec la marge de 2 sur 80 × 24 (testé). Sur un terminal plus grand (`vt`
  en 1280 × 800 : 160 × 50), `issuer` est gardé (version 6, 49 × 25). Générateur propre
  (`qr.c`, versions 1 à 10), sans bibliothèque ; ses tampons sont effacés.
- **Journal** (`LOG_AUTH`, `event=… clé=valeur`) : `totp.enrolled`, `totp.enroll.code_rejected`
  (à chaque code refusé), `totp.enroll.abandoned`, `totp.recovery.renewed`, `totp.unlocked`,
  `totp.removed`. Jamais de graine ni de code.

| Fichier | Rôle |
|---|---|
| `totp.c`, `totp.h` | HOTP/TOTP, base32, codes de secours (Argon2id), fichiers |
| `pam_cloison_totp.c` | module PAM (`auth`) |
| `cloison-totp.c` | `enroll` (`-q`, `-Q rendu` : QR code), `recovery`, `status`, `unlock`, `remove` |
| `qr.c`, `qr.h` | QR code minimal (ISO/IEC 18004) : versions 1 à 10, segments octets et alphanumériques, Reed-Solomon, masque de moindre pénalité ; rendus `ansiutf8`, `ansi`, `utf8` et leurs dimensions ; URI `otpauth://` |
| `test_totp.c` | vecteurs RFC 6238 (annexe B), base32 RFC 4648, fenêtre, rejeu, Argon2id, codes de secours |
| `test_qr.c` | vecteur Reed-Solomon de référence, format et version, capacités, puis relecture de chaque code par un décodeur indépendant (carte fonctionnelle des tableaux de la norme, démasquage, zigzag, syndromes, segments, remplissage) ; chaque rendu relu comme par un terminal (séquences SGR, glyphes, couleurs imposées, remise à zéro en fin de ligne, marge claire) puis décodé, sur plusieurs versions et marges ; altérations détectées ; dimensions produites = annoncées ; URI du parcours en 45 × 23 sur 80 × 24 |

## Compilation

Sur un builder FreeBSD de même version (l'appliance n'a pas de compilateur) :
`make && make test`. Le dépôt `build` l'automatise : `ansible-playbook playbooks/helpers.yml`
(VM `build0` du banc), puis le rôle `totp` installe les binaires et branche la console.

## Options PAM

`dir=`, `window=` (0 à 2), `max_failures=`, `lockout=` (secondes), `console`.

Pile `login` posée par le rôle `totp` : `pam_unix` puis `pam_cloison_totp console`, tous
deux `required` (un refus ne dit pas lequel a échoué) ; `pam_self` retiré. En tête,
[`pam_cloison_passphrase`](../pam_cloison_passphrase/README.md) (phrase B29 avec ou sans
ses espaces, ne décide jamais) ; `pam_unix` en `use_first_pass`.

## Limites connues

- Graines **en clair** sur disque (root, 0600) : écart à « aucun secret au repos en clair »
  (security-model). Cible : vérification déléguée à `cloison-secretd`, la graine ne quitte
  jamais le coffre.
- Applications : Google et Microsoft Authenticator ignorent `algorithm=SHA256` et calculent en
  SHA-1 : leurs codes sont refusés. Compatibles (liste non exhaustive, état 01/2027) : Aegis,
  Stratum, Bitwarden, Proton, Yubico Authenticator, FreeOTP.
- Dépend de l'heure système : NTP requis (module NTP, B6) ; les codes de secours n'en
  dépendent pas.
- Verrouillage partagé entre TOTP et codes de secours (5 échecs, 300 s).
- QR code : relu par le décodeur des tests, et sur flex0 depuis des captures de la console
  vidéo (`vt`, rendus `ansiutf8`, `ansi`, `utf8`) et de la sortie série rendue par un terminal,
  par un lecteur écrit à part ; pas encore par une bibliothèque tierce. La lecture par une
  application (Aegis, FreeOTP) reste à confirmer, et noVNC à essayer. `ansiutf8` et `utf8` demandent un terminal UTF-8 ; sans glyphes, `ansi` (si le
  terminal est assez grand), sinon la graine base32. Couleurs : blanc gras (blanc vif sur `vt`
  et xterm) ; sur un terminal à 8 couleurs sans gras vif, gris clair sur noir, contraste
  suffisant pour les lecteurs usuels. Rendu `ansi` : fond 107 (blanc vif) essayé sur la console
  vidéo de flex0 (`vt`, rendu 255/255/255 contre 191/191/191 pour 47) ; 47 le précède dans la
  même séquence, repli des terminaux qui ignorent 107.
