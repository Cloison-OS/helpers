# cloison-authd

Vérification des identifiants pour l'API (ADR-0013, ADR-0016, ADR-0018). L'API tourne
sans privilège. La phrase de passe (`master.passwd`) et le second facteur (graines TOTP,
codes de secours de `pam_cloison_totp`) exigent root : ce démon est le seul composant
privilégié de la connexion. Il répond « accepté » ou « refusé » et ne renvoie jamais de
secret.

```
cloison-authd -u utilisateur_api [-s socket] [-g groupe_socket] [-a groupe_admin] [-p service_pam]
```

| Option | Défaut | Rôle |
|---|---|---|
| `-u` | (obligatoire) | seul utilisateur servi, vérifié par `getpeereid()` |
| `-s` | `/var/run/cloison/authd.sock` | socket Unix, `0660` |
| `-g` | groupe principal de `-u` | groupe du socket |
| `-a` | `cloison-admin` | groupe des comptes admis à l'API |
| `-p` | `cloison-api` | service PAM ([cloison-api.pam](cloison-api.pam)) |

## Protocole

Une requête par connexion, traitées l'une après l'autre :
- **requête** : quatre chaînes terminées par NUL, dans l'ordre compte, phrase de passe,
  code (TOTP ou code de secours) et origine (adresse du client, pour les journaux) ;
- **réponse** : une ligne, puis fermeture de la connexion. Valeurs possibles :
  - `ACCEPT totp` ;
  - `ACCEPT recovery <restants>` ;
  - `REFUSE` ;
  - `LOCKED` ;
  - `ERROR`.

L'API ne transmet pas ce détail au client. Elle répond toujours la même chose, avec le
même délai, et garde le détail pour l'audit.

## Règles

- **Groupe** : seuls les membres de `cloison-admin` passent par PAM. Les autres comptes,
  compte initial compris (console seulement, A13, B27), sont refusés **avant** PAM. Des
  essais lancés par le réseau ne peuvent donc pas faire monter leur compteur d'échecs ni
  verrouiller leur second facteur.
- **Pile PAM** : `pam_unix` puis `pam_cloison_totp`, tous deux `required` ; un refus ne
  dit pas lequel a échoué. En tête, `pam_cloison_passphrase` (`optional`, ne décide jamais)
  lit la phrase de passe et retire les espaces d'une phrase B29 saisie sous sa forme
  groupée ; `pam_unix` la vérifie sans la redemander (`use_first_pass`). Le protocole ne
  change pas : la phrase reste la première invite, le code la seconde. Même vérification TOTP que la console : anti-rejeu, fenêtre de
  ±1 période, verrouillage après 5 échecs pendant 300 s, codes de secours à usage unique.
- **Requête** : 32 octets au plus pour le compte, 256 pour la phrase de passe, 64 pour le
  code et pour l'origine. Les caractères de contrôle sont refusés. Délai de lecture de 5 s.
- **Mémoire** : les tampons de la requête sont effacés après usage (`explicit_bzero`).
- **Journaux** : `LOG_AUTH`, sans phrase de passe ni code.
- **Supervision** : le démon reste au premier plan, sous `daemon(8)` et le script rc
  (dépôt `build`).

## Tests

- `make test` : découpage des requêtes.
- [test_functional.py](test_functional.py), en root sur un FreeBSD de test, jamais sur
  l'appliance. Il crée des comptes, enrôle le TOTP, envoie de vraies requêtes, puis
  supprime tout. Il vérifie :
  - phrase de passe et TOTP justes ;
  - phrase B29 saisie avec ses espaces, sans ses espaces, fausse, et sous une forme voisine
    (double espace, majuscules), refusée ;
  - rejeu du TOTP ;
  - phrase de passe fausse ;
  - code de secours, utilisé une fois puis réutilisé ;
  - compte hors du groupe, dont le second facteur doit rester intact ;
  - compte inconnu ;
  - requête mal formée ;
  - appelant autre que l'API ;
  - verrouillage.

  La CI le lance après `ci/check.sh`.

## Limites connues

- Les requêtes sont traitées l'une après l'autre. Le calcul Argon2id d'un code de secours
  (19 Mio) et `pam_unix` limitent le débit. L'API limite aussi les essais en amont.
- Pas de Capsicum : PAM charge ses modules et lit ses fichiers à la demande. Le démon
  reste petit et sans réseau, et seul l'utilisateur de l'API peut le joindre.
