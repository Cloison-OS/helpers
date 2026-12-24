# cloison-pfd

Application des règles de pare-feu automatiques (ADR-0034, ADR-0013, ADR-0016). L'API
tourne sans privilège et calcule les règles de chaque tunnel (`internal/tunnelrules` du
dépôt cloisonos). Les charger dans pf exige root : ce démon est le seul composant
privilégié de l'application. Il ne fait pas confiance à l'API : il n'admet que les
ancres, les tables et les règles que le générateur écrit, reconnues mot à mot.

```
cloison-pfd -u utilisateur_api [-s socket] [-g groupe_socket]
```

| Option | Défaut | Rôle |
|---|---|---|
| `-u` | (obligatoire) | seul utilisateur servi, vérifié par `getpeereid()` ; jamais root |
| `-s` | `/var/run/cloison/pfd.sock` | socket Unix, `0660` |
| `-g` | groupe principal de `-u` | groupe du socket |

## Protocole

Une requête par connexion, traitées l'une après l'autre : deux appels de `pfctl` ne se
chevauchent jamais.

- **requête** : une ligne d'en-tête, puis un corps éventuel. L'appelant ferme son sens
  d'écriture pour marquer la fin. 64 Kio au plus.
- **réponse** : une ligne, puis fermeture :
  - `OK` ;
  - `REFUSE <motif>` : la requête sort de ce que le générateur produit, rien n'a été
    exécuté ;
  - `ERROR pfctl <code> <message>` : `pfctl` a échoué.

| En-tête | Corps | Effet |
|---|---|---|
| `CHECK <ancre>` | règles | analyse seule : `pfctl -n -a <ancre> -f -` |
| `LOAD <ancre>` | règles | chargement atomique : `pfctl -a <ancre> -f -`, puis suppression des tables que les règles ne déclarent plus |
| `FLUSH <ancre>` | | vidage : `pfctl -a <ancre> -F rules`, `-F nat`, puis `-F Tables` si l'ancre existe encore |
| `REPLACE <ancre> <table>` | préfixes, un par ligne | `pfctl -a <ancre> -t <table> -T replace -f -`, si la table existe |
| `EXPIRE <ancre> <table> <secondes>` | | `pfctl -a <ancre> -t <table> -T expire <secondes>` |
| `LIMIT anchors <nombre>` | | `set limit anchors <nombre>`, par `pfctl -m -O -f -` |

## Ce qui est admis

- **Ancres**, en identifiants numériques seulement (ADR-0034, révision du 2026-12-24) :
  `cloison/enclaves/<id>/tunnels/<id>` (couche chiffrée) et
  `cloison/enclaves/<id>/perimeters/<id>/probes/<id du tunnel>` (sonde, sous le
  Perimeter `default`). Identifiants décimaux sans zéro de tête, de 0 à 4294967295 ;
  63 caractères au plus. Jamais un UUID, jamais la racine ni un nœud intermédiaire,
  jamais un motif.
- **Tables** : `tun_…` (alias des sources) et `ovl_…` (sources abusives), en
  `[a-z0-9_]`, 31 caractères au plus. `REPLACE` ne vise qu'un alias, `EXPIRE` qu'une
  table `ovl_`.
- **Règles** : les formes du générateur, et elles seules ([pfd_proto.c](pfd_proto.c),
  `tunnel_models` et `probe_models`). En particulier :
  - une source `any` porte toujours ses limites (mode ANY) ;
  - le sortant ne va que vers l'alias ;
  - une règle ne désigne que les tables déclarées dans la même ancre ;
  - une ancre n'a qu'une adresse de terminaison et qu'une famille d'adresses ;
  - le Port Forward ne redirige que vers le port 4500 de la même adresse.
- **Adresses** : forme canonique seulement, celle que `inet_ntop` réécrirait à
  l'identique. Ni nom, ni interface, ni macro, ni zone, ni entrée négative, ni route par
  défaut.
- **Nombres** : décimaux sans zéro de tête, bornés : limites jusqu'à 1 000 000, fenêtres
  jusqu'à 3 600 s, expiration jusqu'à 7 jours, limite des ancres de 512 à 16 384.
- **Lignes** : mots séparés par une seule espace. Les commentaires sont admis et ne
  sont jamais transmis à `pfctl`, qui ne reçoit que des lignes reconnues.

## Exécution de pfctl

- Aucun shell : `execve("/sbin/pfctl")`, arguments fixes, environnement vide, tous les
  descripteurs fermés sauf les trois standards.
- L'entrée de `pfctl` est un descripteur anonyme en mémoire (`SHM_ANON`) : aucun
  fichier temporaire.
- Durée bornée à 20 s (`alarm`), lecture de la requête à 10 s.
- Seul le code de sortie décide. `pfctl` écrit ses comptes rendus sur sa sortie d'erreur
  même quand il réussit ; la première ligne ne sert qu'au journal et au message d'erreur.
- **Journaux** : `LOG_SECURITY`. Un chargement, un vidage, un remplacement et un
  changement de limite laissent chacun une ligne ; un refus aussi.

## Relevés sur FreeBSD 15.2 qui fixent ces choix

- `pfctl -a` copie le chemin entier de l'ancre dans un nom de 64 octets : au-delà de
  63 caractères, « pfctl: pfctl_rules: strlcpy ». Un UUID en prend 36 : d'où les
  chemins en identifiants numériques, 52 caractères au pire avec des identifiants de
  cinq chiffres.
- `pfctl -a <ancre> -F all` échoue quand l'ancre n'a pas de table : pf supprime l'ancre
  dès qu'elle est vide, et le vidage des tables ne la trouve plus. D'où trois appels, le
  dernier seulement si `pfctl -a <ancre> -sT` trouve encore l'ancre.
- Une table `persist` survit au rechargement de son ancre, même si les nouvelles règles
  ne la déclarent plus. `LOAD` supprime donc les tables `tun_` et `ovl_` devenues
  orphelines, sans quoi un alias renommé resterait, et l'ancre avec lui.
- `pfctl -T replace` crée la table si elle manque : `REPLACE` vérifie d'abord qu'elle
  existe.
- Une ancre vidée ne disparaît qu'à la purge suivante de pf, quelques secondes plus tard.
- Limite par défaut : 512 ancres (`pfctl -sm`). Chaque tunnel en prend deux. `LIMIT`
  la relève sans toucher au reste (`-m -O`).

## Tests

- `make test` : analyse des requêtes ([test_pfd.c](test_pfd.c)). Les fichiers de
  [testdata/](testdata) sont les sorties de référence du générateur, copiées du dépôt
  cloisonos (`internal/tunnelrules/testdata`) : le helper doit les admettre telles
  quelles. Le test altère aussi 200 000 requêtes au hasard.
- [test_functional.sh](test_functional.sh), en root sur un FreeBSD de test, jamais sur
  l'appliance. Il charge le module pf sans activer le filtrage, lance le démon et
  vérifie dans pf l'effet de chaque requête : chargement, remplacement atomique, alias,
  purge, limite, vidage, refus, appelant autre que l'API. Il n'écrit que sous
  `cloison/enclaves/64998`. La CI le lance après `ci/check.sh`.
- Le dépôt cloisonos porte le test de bout en bout : générateur, résolution DNS,
  `cloison-pfd` et pf réels (`test/e2e`, `TestPfd`).

## Limites connues

- **Pas de Capsicum.** `pfctl` ouvre `/dev/pf` et charge ses bibliothèques après
  `execve` : en mode capacité, il ne le pourrait pas. La voie pour y venir est de parler
  à pf par `libpfctl`, sur un descripteur de `/dev/pf` ouvert d'avance et limité par
  `cap_ioctls_limit` ; il faudrait alors reprendre ici l'analyse des règles que fait
  `pfctl`. En attendant, le démon reste petit, sans réseau, sans allocation, et seul
  l'utilisateur de l'API peut le joindre.
- **Une instance de pf.** Le démon agit sur le pf du contexte où il tourne. Une Enclave
  est une jail VNET, avec son propre pf : il faudra une instance par Enclave, ou un
  rattachement à la jail avant `execve`.
- **Corps de 64 Kio** : assez pour l'alias d'un tunnel, pas pour les tables GéoIP de
  l'ADR-0035 (200 000 entrées), qui demanderont une lecture au fil de l'eau.
- **Points d'appel** : les `anchor` et `rdr-anchor` du jeu de règles principal ne sont
  pas posés par ce démon ; ils reviennent à la configuration de pf de l'image.
