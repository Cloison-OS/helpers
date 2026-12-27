# pam_cloison_passphrase

Phrase de passe B29 acceptée **avec ou sans ses espaces** (ADR-0018, mise en œuvre du
2026-12-27, point 2 ; helpers#16). La phrase générée par l'appliance (6 groupes de 5 lettres
de `bcdefghjknprstuvx`) s'affiche groupée ; le compte a pour phrase les 30 lettres, dont
`pam_unix` vérifie le hachage tel quel. Ce module, en tête de la pile `auth`, retire les
espaces de la forme groupée avant `pam_unix`.

## Règle

- **Forme exacte** : 35 caractères, 6 groupes de 5 lettres minuscules de l'alphabet B29, un
  espace simple (0x20) entre deux groupes, rien avant ni après
  (`^[bcdefghjknprstuvx]{5}( [bcdefghjknprstuvx]{5}){5}$`).
- Saisie de cette forme : `PAM_AUTHTOK` est remplacé par les 30 lettres
  (`pam_set_item`). **Toute autre saisie passe inchangée** : 30 lettres sans espaces (déjà
  la phrase du compte), tabulation, double espace, espace avant ou après, majuscules, lettre
  hors alphabet, 29 ou 31 lettres, groupes de 4 ou de 6, chaîne vide, mot de passe d'une
  autre forme. Pas de tolérance plus large : une phrase d'une autre forme n'est jamais
  modifiée, et seule la séparation affichée par l'appliance est retirée.
- **Hachage** : celui des 30 lettres, inchangé ; aucun compte n'est à modifier.
- **Entropie** : inchangée. La forme groupée et la forme sans espaces donnent la même
  phrase ; aucune autre saisie ne lui devient équivalente.

## Pile

```
auth		optional	pam_cloison_passphrase.so
auth		required	pam_unix.so		no_warn use_first_pass
auth		required	pam_cloison_totp.so	[console …]
```

- Le module lit la saisie par `pam_get_authtok`, avec l'invite par défaut de PAM, celle que
  `pam_unix` montrerait : invite et ordre des invites (phrase puis code) inchangés pour
  l'opérateur, à la console comme pour `cloison-authd` (première invite : phrase, seconde :
  code).
- **`optional`, `PAM_IGNORE`** : il ne décide jamais. `pam_unix` et `pam_cloison_totp`
  décident, comme avant ; un refus ne dit toujours pas lequel a échoué.
- **`use_first_pass`** plutôt que `try_first_pass` : `pam_unix` ne redemande jamais la
  phrase. Si la saisie manque (conversation impossible), il refuse au lieu de poser une
  seconde invite, que `cloison-authd` remplirait avec le code TOTP et qui changerait
  l'ordre des invites à la console.
- Sans le module (pile d'avant), une saisie groupée est refusée et la saisie sans espaces
  reste acceptée : l'ajout ne retire rien.

## Sécurité

- Aucune option, aucune journalisation de la saisie (ni de sa forme) ; seul un échec de
  `pam_set_item` est journalisé, sans contenu.
- Aucune allocation : copie de 31 octets sur la pile, effacée par `explicit_bzero` dans tous
  les cas. OpenPAM copie la nouvelle valeur et écrase l'ancienne (0xd0) avant de la libérer.
- Parcours de longueur bornée (`strnlen`, 36 octets au plus lus), sans arrêt au premier
  écart : le temps ne dépend que de la longueur de la saisie, jamais de la phrase
  enregistrée.
- Mêmes options de compilation et contrôles que `pam_cloison_totp` (`ci/check.sh`) :
  `-Werror`, `-fstack-protector-strong`, `_FORTIFY_SOURCE`, RELRO, `BIND_NOW`, strippé,
  analyse statique.
- Pas de Capsicum : un module PAM s'exécute dans le processus appelant (`login`,
  `cloison-authd`) ; entrer en mode capacité le priverait des fichiers dont `pam_unix` et
  `pam_cloison_totp` ont besoin ensuite. Le module n'ouvre aucun fichier.

| Fichier | Rôle |
|---|---|
| `passphrase.c`, `passphrase.h` | reconnaissance de la forme groupée, sans allocation |
| `pam_cloison_passphrase.c` | module PAM (`auth`) |
| `test_passphrase.c` | 1 000 phrases tirées au hasard : forme groupée acceptée (espaces retirés, saisie intacte) ; inchangées : sans espaces, espace avant, après, fin de ligne, tabulation, double espace, espace manquant, majuscule, lettre hors alphabet, 29 et 31 lettres, 5 et 7 groupes, groupes de 6 puis 4, chaîne vide, espace insécable, autre forme de 35 caractères ; sortie effacée à chaque refus |

## Compilation et essais

Sur un builder FreeBSD de même version : `make && make test` (`ci/check.sh`). Le dépôt
`build` l'automatise (`playbooks/helpers.yml`, VM `build0`) ; le rôle `totp` installe le
module et la pile `login`, le rôle `api` la pile `cloison-api`.
Le test fonctionnel de `cloison-authd` ([test_functional.py](../cloison_authd/test_functional.py))
passe par le module : phrase avec ses espaces, sans ses espaces, fausse, formes voisines
refusées, et pile sans le module.
