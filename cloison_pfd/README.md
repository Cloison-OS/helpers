# cloison-pfd

Application des règles de pare-feu automatiques (ADR-0034, ADR-0013, ADR-0016). L'API
tourne sans privilège et calcule les règles de chaque tunnel (`internal/tunnelrules` du
dépôt cloisonos). Les charger dans pf exige root : ce démon est le seul composant
privilégié de l'application. Il ne fait pas confiance à l'API : il n'admet que les
ancres, les tables et les règles que le générateur écrit, reconnues mot à mot. Il tient
aussi à jour le contenu des classes d'adresses de chaque interface (ADR-0037).

Il tourne dans l'hôte (`system`) et agit dans le pf de l'Enclave visée, une jail VNET
qui a son propre pf. Le pf de l'hôte n'est jamais touché.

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
  - `ERROR <motif>` : la requête était admise, mais a échoué. `pfctl <code> <message>` :
    `pfctl` a échoué ; `timeout` : délai dépassé ; `no-jail` : la jail de l'Enclave
    n'existe pas, ou n'a pas de pf à elle. La requête peut avoir agi en partie : elle se
    rejoue telle quelle.

| En-tête | Corps | Effet |
|---|---|---|
| `CHECK <ancre>` | règles | analyse seule : `pfctl -n -a <ancre> -f -` |
| `LOAD <ancre>` | règles | chargement atomique : `pfctl -a <ancre> -f -`, puis suppression des tables que les règles ne déclarent plus |
| `FLUSH <ancre>` | | vidage : `pfctl -a <ancre> -F rules`, `-F nat`, puis `-F Tables` si l'ancre existe encore |
| `REPLACE <ancre> <table>` | préfixes, un par ligne | `pfctl -a <ancre> -t <table> -T replace -f -`, si la table existe |
| `EXPIRE <ancre> <table> <secondes>` | | `pfctl -a <ancre> -t <table> -T expire <secondes>` |
| `LIMIT anchors <nombre>` | | `set limit anchors <nombre>`, par `pfctl -m -O -f -` |
| `CLASS <id d'Enclave> <interface> <CLASSE>` | contenu complet de la classe, un préfixe par ligne ; vide : case décochée | `pfctl -t IF_<CLASSE>_<interface> -T replace -f -`, puis coupure des états entrants refusés |

L'Enclave est celle de l'ancre ou de `CLASS`. Seule `edge` (identifiant 2) est servie ;
toute autre est refusée (`enclave-not-served`). `LIMIT` ne porte pas d'identifiant et
vise `edge`.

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
  - le Port Forward ne redirige que vers le port 4500 de la même adresse, et n'est
    jamais un `rdr pass`, qui dispenserait du filtrage et donc des classes d'adresses ;
  - chaque règle `pass` finit par `tag ENCLAVE`. Le filtrage Ethernet de l'Enclave ne
    laisse sortir que les paquets marqués ainsi ; sans marque, la règle est refusée.
- **États liés à leur interface** : le démon ajoute `set state-policy if-bound` en tête
  de chaque ancre. L'option du jeu principal ne vaut pas pour une ancre chargée à part
  (relevé sur FreeBSD 15.2).
- **Adresses** : forme canonique seulement, celle que `inet_ntop` réécrirait à
  l'identique. Ni nom, ni interface, ni macro, ni zone, ni entrée négative, ni route par
  défaut.
- **Nombres** : décimaux sans zéro de tête, bornés : limites jusqu'à 1 000 000, fenêtres
  jusqu'à 3 600 s, expiration jusqu'à 7 jours, limite des ancres de 512 à 16 384.
- **Classes** : `PUBLIC`, `PUBLIC_EXT`, `PRIVATE`, `PRIVATE_EXT`, `BOGON`. Préfixes
  canoniques, bits d'hôte nuls, IPv4 et IPv6 mêlés, 8 192 au plus. `0.0.0.0/0`, `::/0`
  et les entrées niées (`!préfixe`) sont réservés à `PUBLIC` ; une route par défaut ne
  se nie pas. Un préfixe ne figure qu'une fois, quel que soit son signe : pf n'en
  garderait qu'un, sans erreur.
- **Lignes** : mots séparés par une seule espace. Les commentaires sont admis et ne
  sont jamais transmis à `pfctl`, qui ne reçoit que des lignes reconnues.

## Classes d'adresses

Une table par interface et par classe, vide quand la case est décochée ; les règles qui
s'en servent sont dans le jeu principal de l'Enclave, que ce démon n'écrit pas. `CLASS`
procède en deux temps :

1. **remplacer** le contenu de la table, en un appel, sans recharger les règles ;
2. **couper** les états entrants sur l'interface, nés dans une ancre et dont la source
   est désormais refusée. Les flux sortants et ceux des règles indispensables, qui
   passent avant les classes, sont gardés. Le démon relit ensuite les états : il ne
   répond `OK` que s'il n'en reste aucun à couper.

Avant tout changement, il vérifie dans le jeu principal chargé ce sur quoi la coupure
s'appuie ; sinon, `REFUSE class-not-in-rules`. Il lit le jeu dix fois avant de refuser,
car `pfctl` le rend tronqué, sans erreur, s'il est rechargé pendant la lecture :

- la règle de la classe y est, avec son étiquette `class:<interface>:<CLASSE>` ;
- aucune ancre ne la précède, et aucune règle `pass` directe ne la suit pour les paquets
  entrants de cette interface ;
- la traduction n'a qu'une `rdr-anchor`, et aucune autre redirection.

La coupure se fait par netlink, comme `pfctl`, mais en un seul processus, en mode
capacité (Capsicum). Relevé sur une VM à quatre cœurs, de la requête à la réponse :
57 ms pour 1 000 états coupés, 0,15 s pour 10 000, 0,5 s pour 50 000, 0,9 s pour 98 000.
Un `pfctl` par état prend 4 s pour 1 000.

## Exécution dans la jail

- Un enfant s'attache à la jail, puis exécute le `/sbin/pfctl` de sa racine (`execve`,
  sans shell, arguments fixes, environnement vide) ; pour la coupure des états, il
  exécute le code du démon, sans rien lire de la jail.
- **Trois descripteurs, pas un de plus.** `/dev/pf` est ouvert dans l'hôte et passe par
  la sortie standard quand `pfctl` lit des règles, par l'entrée standard sinon : la jail
  n'a pas besoin du nœud. Les règles arrivent par un descripteur anonyme en mémoire
  (`SHM_ANON`) : aucun fichier, aucun montage.
- **Non traçable** (`PROC_TRACE_CTL_DISABLE_EXEC`), sans vidage mémoire, dès avant son
  entrée dans la jail.
- **pf d'une jail piloté par l'hôte seul** : l'enfant porte l'identité d'audit 64001
  (`setauid`), posée avant son entrée dans la jail, qui ne peut pas la changer. Le module
  `mac_cloisonpf` l'exige ; sans lui, elle est sans effet.
- **Délai tenu par le démon**, hors de portée de la jail : 15 s pour toute la requête, au
  bout desquelles l'enfant est tué, même suspendu. Le démon ne sert la requête suivante
  qu'une fois l'enfant disparu. Lecture de la requête : 10 s.
- Une jail absente, ou qui partage la pile réseau de l'hôte, donne une erreur : rien
  n'est exécuté.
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
  la relève sans toucher aux autres limites (`-m -O`). Recharger le jeu principal la
  remet à la valeur qu'il écrit ; les ancres déjà chargées restent. L'API redemande donc
  la limite à chaque application des tunnels, avant de charger.
- Un état garde le numéro de la règle qui l'a créé, même si le jeu principal change
  ensuite. Un état entrant d'une règle du jeu principal porte aussi le numéro de la
  `rdr-anchor` traversée. La coupure ne compare donc pas de numéros de règles.
- `::/128` et `0.0.0.0/32` ne s'enregistrent pas dans une table : `pfctl` répond sans
  erreur, et l'entrée manque.

## Tests

- `make test` : analyse des requêtes ([test_pfd.c](test_pfd.c)). Les fichiers de
  [testdata/](testdata) sont les sorties de référence du générateur, copiées du dépôt
  cloisonos (`internal/tunnelrules/testdata`) : le helper doit les admettre telles
  quelles. Le test altère aussi au hasard 200 000 requêtes `LOAD` et 400 000 requêtes
  `CLASS`.
- [test_functional.sh](test_functional.sh), en root sur un FreeBSD de test, jamais sur
  l'appliance. Il crée une jail VNET `edge` avec un jeu principal réduit, lance le démon
  et vérifie dans pf l'effet de chaque requête : chargement, remplacement atomique,
  alias, purge, limite, vidage, refus, appelant autre que l'API ; classe cochée pendant
  que de vraies connexions sont ouvertes ; `pfctl` suspendu ; jail absente ; pf de l'hôte
  inchangé. La CI le lance après `ci/check.sh`.
- Le dépôt cloisonos porte le test de bout en bout : générateur, résolution DNS,
  `cloison-pfd` et pf réels (`test/e2e`, `TestPfd`).

## Limites connues

- **Pas de Capsicum pour `pfctl`.** Il ouvre `/dev/pf` et charge ses bibliothèques après
  `execve` : en mode capacité, il ne le pourrait pas. La voie pour y venir est de parler
  à pf par `libpfctl`, sur un descripteur de `/dev/pf` ouvert d'avance et limité par
  `cap_ioctls_limit` ; il faudrait alors reprendre ici l'analyse des règles que fait
  `pfctl`. En attendant, le démon reste petit, sans réseau, et seul l'utilisateur de
  l'API peut le joindre.
- **Une seule Enclave** : `edge`. Une seconde demandera un identifiant dans `LIMIT`.
- **Le résultat dépend de la jail** : `pfctl` y est exécuté. Si l'enfant n'y aboutit pas,
  le démon répond `ERROR` dans le délai, et reste disponible.
- **Un état sortant n'est jamais coupé**, même vers un pair dont la source vient d'être
  refusée : les réponses à une connexion ouverte par l'Enclave continuent de passer.
- **Corps de 64 Kio** : assez pour l'alias d'un tunnel, pas pour les tables GéoIP de
  l'ADR-0035 (200 000 entrées), qui demanderont une lecture au fil de l'eau.
- **Points d'appel** : les `anchor` et `rdr-anchor` du jeu de règles principal ne sont
  pas posés par ce démon ; ils reviennent à `cloison-enclave` (dépôt cloisonos).
