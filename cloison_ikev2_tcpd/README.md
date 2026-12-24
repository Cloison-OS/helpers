# cloison-ikev2-tcpd

Relais IKEv2 et ESP sur TCP (**RFC 9329**, qui remplace la RFC 8229) de CloisonOS, en Rust, avec la bibliothèque standard seule ([ADR-0019](https://github.com/Cloison-OS/docs/blob/main/docs/decisions/ADR-0019-remote-access-vpn.md), [ADR-0033](https://github.com/Cloison-OS/docs/blob/main/docs/decisions/ADR-0033-windows-nomad-client.md)). Le chiffrement ESP reste dans charon ou dans le noyau : le relais ne voit aucune clé.

```
cloison-ikev2-tcpd client --listen 127.0.0.1:14500 --gateway vpn.example.org [--charon 127.0.0.1:14601]
cloison-ikev2-tcpd server --listen 0.0.0.0 --charon 127.0.0.1:4500 --source 127.0.0.2 \
    [--max-conns 256] [--max-per-origin 8] [--idle 120]
```

**Ports TCP par défaut**, quand aucun port n'est donné :
- **client** (`--gateway`) : **443**, le plus utilisé pour IKEv2 sur TCP, car il traverse les réseaux qui ne laissent passer que HTTPS. La passerelle peut être désignée par un nom ;
- **serveur** (`--listen`) : **4500**. La passerelle **redirige TCP 443 vers TCP 4500** (règle `rdr` de pf), selon l'usage courant ; c'est aussi le port TCP par défaut de Libreswan. Comme 4500 n'est pas un port privilégié, le relais de la passerelle tourne **sans aucun privilège dès son démarrage**. Il n'y a pas de conflit avec charon, qui utilise UDP 4500.

## Principe
- Côté IKE, le relais parle UDP en boucle locale avec charon ; côté réseau, TCP.
- Flux TCP : préambule `IKETCP`, puis des trames faites d'une longueur sur 16 bits (longueur comprise) suivie d'un datagramme.
- **Chaque datagramme UDP correspond à une trame**, dans les deux sens : l'IKE précédé du marqueur non-ESP (4 octets nuls), l'ESP tel quel.
- Les trames vides, trop longues ou tronquées sont refusées, et le préambule est vérifié. Les keepalives NAT-T (`0xFF`) ne sont jamais relayés.
- **Regroupement sans attente.** Quand plusieurs datagrammes sont déjà arrivés, le relais les écrit dans le flux TCP en un seul appel, 64 Kio au plus par écriture. Il ne retient jamais un datagramme pour attendre le suivant : il ne prend que ce que le noyau a déjà reçu, par une lecture non bloquante, puis il envoie. Un datagramme isolé part comme avant, sans appel système de plus. Dans l'autre sens, une lecture du flux rend toutes les trames reçues, et chacune redevient un datagramme. Aucune allocation ni copie n'est faite par trame.
- **Mode non bloquant partagé.** La lecture non bloquante d'une rafale bascule la socket UDP en mode non bloquant. Ce mode appartient à la socket, et non au descripteur : il vaut aussi pour le clone par lequel l'autre fil du relais envoie vers charon. Un envoi qui trouve alors le tampon d'envoi plein rend `WouldBlock` au lieu d'attendre. Le relais le reprend, comme l'aurait fait un envoi bloquant, et n'abandonne le datagramme qu'après 100 ms. Seul le fil qui gère la rafale lit la socket.

## Mode client (client Windows, client-windows lot 3)
Le relais écoute en UDP sur la **boucle locale seulement** et refuse tout autre émetteur. Il ouvre la connexion TCP à la demande, et la rouvre après une coupure : charon retransmet.

**Configuration de charon**, vérifiée dans le code de strongSwan 6.2.0 (`sender.c`, `receiver.c`, `ike_sa.c`) :
- strongSwan ajoute le marqueur non-ESP seulement si **ni le port source ni le port destination ne vaut 500**, et ne bascule vers 4500 que si l'un des deux vaut 500 ;
- côté client, charon doit donc utiliser des ports locaux autres que 500 et 4500, et voir la passerelle à l'adresse du relais :

```
# strongswan.conf
charon { port = 14600  port_nat_t = 14601 }
# swanctl.conf, connexion en mode TCP
local_port = 14601
remote_addrs = 127.0.0.1
remote_port = 14500
encap = yes
```

En mode TCP, le client n'occupe ainsi ni UDP 500 ni UDP 4500, et n'entre pas en conflit avec le service IKE de Windows (IKEEXT).

**Option `--charon`** (facultative) : l'adresse UDP de charon, en boucle locale, soit `127.0.0.1:14601` avec la configuration ci-dessus.
- Sans elle, le relais apprend l'adresse de charon des datagrammes qu'il reçoit : le dernier émetteur local reçoit les réponses de la passerelle.
- Avec elle, la socket du relais est connectée à charon. Le noyau écarte tout datagramme d'une autre origine : un autre processus local ne peut ni émettre vers la passerelle, ni détourner les réponses. Un datagramme reçu avant la connexion de la socket reste en file sous FreeBSD : le relais l'écarte lui-même. Les envois vers charon coûtent aussi moins cher (voir les mesures).

Si charon est arrêté quand une trame arrive de la passerelle, le système signale ensuite une erreur sur la socket (ICMP « port injoignable »). Le relais l'ignore et continue : il sert charon à son retour.

## Mode serveur
Le relais de la passerelle ([helpers#5](https://github.com/Cloison-OS/helpers/issues/5)). Pour chaque connexion TCP, il ouvre une socket UDP locale vers charon, avec son propre port source : charon distingue ainsi les sessions.

### Limites
| Option | Défaut | Effet |
|---|---|---|
| `--max-conns` | 256 | sessions simultanées, toutes origines confondues (1 à 4096) |
| `--max-per-origin` | 8 | sessions simultanées d'une même origine : adresse IPv4, ou préfixe /64 pour IPv6 |
| `--idle` | 120 s | fermeture d'une session sans trame complète dans un sens ni dans l'autre, soit quatre périodes de la DPD de 30 s des profils CloisonOS |

D'autres délais fixes s'appliquent :
- 10 s pour recevoir le préambule `IKETCP` ;
- 10 s par écriture vers un client qui ne lit plus.

Une connexion au-delà d'un plafond est fermée aussitôt. Une session close rend sa place.

### Capsicum (FreeBSD)
Le relais serveur entre en **mode capacité** dès que ses sockets sont ouvertes, avant d'accepter la première connexion. Il ne peut alors plus ouvrir de fichier ni de socket, ni se lier ou se connecter à une adresse. Il n'agit que sur ses descripteurs déjà ouverts : il accepte sur l'écoute et échange sur les sockets connectées. S'il ne peut pas entrer dans ce mode, il refuse de démarrer.

Le mode capacité interdit de créer une socket par session. Le relais ouvre donc au démarrage une **réserve de 2 × `--max-conns` sockets UDP**, liées à `--source` et connectées à charon, et il les prête aux sessions :
- une socket rendue repart en fin de file : elle ne resert qu'après toutes les autres ;
- au moment du prêt, elle est vidée de tout datagramme reçu entre-temps, par exemple l'ESP d'un SA que charon n'a pas encore supprimé. Rien de la session précédente n'atteint donc le client suivant.

Le relais utilise ainsi environ 3 × `--max-conns` descripteurs : la réserve, et une connexion TCP par session.

Seul le module `sandbox` contient du code `unsafe`, pour les appels `cap_enter` et `cap_getmode`. Le reste du crate l'interdit (`deny(unsafe_code)`, et `forbid` dans `main.rs`).

### Journal
Le relais écrit sur la sortie d'erreur, que `daemon -S` envoie à syslog. Chaque session a deux lignes, à l'ouverture et à la fermeture. Ces lignes relient l'adresse réelle du client au port local vu par charon, et permettent de rattacher les lignes de charon, `127.0.0.2[port]`, à ce client :

```
session 1 ouverte : client 203.0.113.7:60036, charon vu depuis 127.0.0.2:49736
session 1 close : client 203.0.113.7:60036, charon vu depuis 127.0.0.2:49736, 4 s, 12 trames (2329 o) vers charon, 12 trames (2339 o) vers le client, fermée par le client
```

Les refus dus aux plafonds sont résumés en une ligne au plus toutes les 10 s, pour qu'une avalanche de connexions ne noie pas syslog.

### Adresse source vers charon (`--source`, obligatoire)
Le relais serveur parle à charon depuis l'adresse donnée par `--source`. Elle **doit différer de l'adresse de charon**, et le relais refuse de démarrer sinon. Si la source était `127.0.0.1` comme charon, les deux SA ESP d'un client porteraient les mêmes adresses. La SAD du noyau ne distinguerait plus le sens entrant du sens sortant. Sous FreeBSD 15, les réponses partent alors chiffrées avec le SA entrant, et le client les rejette.

### Réglages de la passerelle FreeBSD
Deux réglages de `lo0` sont nécessaires, dans `/etc/rc.conf` :

```sh
ifconfig_lo0_alias0="inet 127.0.0.2/32"    # adresse de --source
ifconfig_lo0="inet 127.0.0.1/8 -rxcsum -txcsum -rxcsum6 -txcsum6"
```

- **L'alias `127.0.0.2/32` sur `lo0`.** Sous FreeBSD, seule `127.0.0.1` est configurée sur `lo0` : l'adresse de `--source` doit y être déclarée en alias.
- **Le délestage des sommes de contrôle désactivé sur `lo0`.** L'ESP arrive alors par `lo0`. Sans ce réglage, la réponse à un paquet reçu par le tunnel, par exemple la réponse ICMP à un ping, est corrompue avant d'être chiffrée. Le client la reçoit avec le numéro de séquence ICMP remplacé par 65535 et une somme ICMP invalide, et la rejette. En cause, la demande de somme UDP différée du datagramme envoyé par le relais : avec `txcsum` sur `lo0`, elle reste sur le paquet déchiffré. La sortie IPsec calcule alors une somme UDP sur la réponse ICMP et l'écrit à l'octet 6. Seul `-txcsum` est nécessaire ; les quatre réglages sont désactivés par symétrie avec IPv6. Ce défaut du noyau a été constaté sous FreeBSD 15.2 ; analyse détaillée dans le dépôt lab, `bancs/client-windows/FREEBSD-LO0-CSUM.md`.

Ces deux constats viennent du banc client Windows (VM Hyper-V face à `ike0`).

## Mesures (banc client Windows, 2026-12-23)
- **Banc** : une VM Windows 11 sous Hyper-V (8 processeurs logiques) face à `ike0` (FreeBSD 15.2, QEMU, 2 processeurs), par le relais de port Windows et la redirection de QEMU en mode utilisateur.
- **Tunnel** : IKEv2 sur TCP, AES-GCM-256.
- **Méthode** : 64 Mo envoyés par `nc` sur `ike0`, depuis ou vers une connexion TCP de la VM dans le tunnel. La latence est relevée par `ping` vers `192.168.99.1`.

| Mesure | Résultat |
|---|---|
| chemin brut, sans tunnel (même redirection, réception) | 364 Mbit/s |
| tunnel, réception (`ike0` → VM) | 77 Mbit/s |
| tunnel, envoi (VM → `ike0`) | 114 Mbit/s |
| latence au repos | 3,2 ms en moyenne (2 à 5 ms) |
| latence pendant une réception | 4,3 ms en moyenne (au plus 16 ms) |

- **Lecture tamponnée** du flux TCP, 64 Kio, dans les deux modes. Une trame demandait auparavant deux appels système, l'en-tête puis le contenu. L'envoi passe ainsi de 90 à 114 Mbit/s, et la réception de 69 à 77 Mbit/s.
- **Goulot du sens descendant : charon côté client.**
  - Pendant une réception de 7 s, `charon-svc` consomme 8,3 s de CPU, soit plus d'un cœur : il déchiffre l'ESP en espace utilisateur (libipsec) avant de l'écrire dans Wintun.
  - Le relais client consomme 3,3 s de CPU, soit environ la moitié d'un cœur.
  - Le relais serveur consomme 4,2 s de CPU pour un aller-retour de 220 Mo. C'est surtout du temps système : un appel par datagramme et par trame.
- **Gains possibles**, hors relais : le chiffrement côté Windows (libipsec, multi-fil), puis le chemin réseau du banc lui-même.

Ces mesures datent d'avant le regroupement des datagrammes et la suppression du verrou du relais client (ci-dessous) : elles sont à refaire sur ce banc.

## Banc de mesure local
`tests/banc.rs` mesure le relais seul, sans dépendance : faux charon client, relais client, TCP, relais serveur, faux charon passerelle, avec les deux binaires réels sur la boucle locale. Le test est ignoré par défaut :

```
cargo test --release --test banc -- --ignored --nocapture
```

- **Charge** : des datagrammes de 1400 octets. L'émetteur garde au plus 64 datagrammes en vol et les envoie par rafales de 16, comme les trains de segments d'un flux TCP dans le tunnel. Le débit mesuré est donc sans perte.
- **Latence** : des sondes font l'aller-retour toutes les millisecondes, au repos, sous une charge cadencée de 10 000 paquets/s dans chaque sens, puis pendant les phases de débit.
- **CPU** (Linux) : temps utilisateur et système de chaque relais, rapportés au nombre de datagrammes relayés.
- Les réglages (durée, taille, fenêtre, rafales, adresse, autre binaire à comparer) sont décrits en tête du fichier.
- Sous WSL2 en mode réseau « miroir », `127.0.0.1` passe par l'hôte Windows et coûte environ 180 µs par datagramme : mesurer avec `CLOISON_BANC_HOST=127.0.0.3`.

**Résultats** (2026-12-23, WSL2, 16 processeurs, `CLOISON_BANC_HOST=127.0.0.3`). Chaque valeur est la médiane de 9 passes de 3 s, les binaires étant mesurés tour à tour ; l'écart d'une série à l'autre atteint 7 %.

| Mesure | Avant | Après | Après, avec `--charon` |
|---|---|---|---|
| débit montant seul (client → passerelle) | 459 Mbit/s | 1057 Mbit/s | 1068 Mbit/s |
| débit descendant seul (passerelle → client) | 524 Mbit/s | 620 Mbit/s | 740 Mbit/s |
| débit dans les deux sens à la fois | 407 + 51 Mbit/s | 539 + 413 Mbit/s | 529 + 467 Mbit/s |
| latence médiane au repos | 0,57 ms | 0,58 ms | 0,58 ms |
| latence médiane à 10 000 paquets/s dans chaque sens | 222 ms, avec des pertes | 0,79 ms, sans perte | 0,77 ms, sans perte |
| CPU du relais client, sens montant | 25 µs par paquet | 5,9 µs | 5,9 µs |
| CPU du relais serveur, sens montant | 21 µs par paquet | 10,6 µs | 10,5 µs |
| CPU du relais client, sens descendant | 21 µs par paquet | 18 µs | 15 µs |

Ce que chaque changement apporte :
- **Relais client sans verrou sur le chemin des données.** Le fil montant tenait un verrou pendant chaque écriture TCP, et le fil descendant devait le prendre à chaque trame : sous charge dans les deux sens, le sens descendant était affamé. Les deux sens ensemble passent de 407 + 51 à 423 + 321 Mbit/s, et la latence à 10 000 paquets/s de 222 ms à 0,9 ms.
- **Regroupement des datagrammes en une écriture TCP.** Le sens montant passe de 514 à 844 Mbit/s. Sur ce banc, une écriture de 1402 octets coûte 7,4 µs, contre 0,9 µs par trame dans une écriture de 46 trames.
- **Lecture des trames sans allocation ni copie.** Le sens montant passe de 844 à 988 Mbit/s.
- **Socket connectée à charon (`--charon`).** Le sens descendant passe de 620 à 740 Mbit/s.

Limites de ces chiffres :
- Ils mesurent le relais seul, sur la boucle locale d'un noyau Linux. Sur le banc réel, le débit du tunnel reste borné par charon côté Windows.
- Le sens descendant gagne peu : son coût est un envoi UDP par datagramme, que la bibliothèque standard ne permet pas de regrouper.
- Le relais n'a été mesuré ni sous FreeBSD ni sous Windows.
- **Tampon de réception UDP.** Le relais garde la taille par défaut du système, que la bibliothèque standard ne permet pas de changer : 42 080 octets sous FreeBSD (`net.inet.udp.recvspace`), soit une trentaine de datagrammes de 1400 octets. Une rafale plus longue que ce tampon est perdue en partie. Sur la passerelle, le compteur `netstat -s -p udp` (« dropped due to full socket buffers ») le montre ; le remède est d'augmenter `net.inet.udp.recvspace` avant le démarrage du relais.

## Tests
`cargo test` lance :
- les tests du cadrage : encodage, limites, trames invalides, préambule, keepalive ;
- les tests du lecteur de trames à tampon réutilisé et du lot de trames : mêmes refus que la lecture de référence, trames de taille maximale, lot plein ;
- un test de bout en bout en local : faux charon client, relais client, TCP, relais serveur, faux charon passerelle, dans les deux sens ;
- des rafales par les deux relais : chaque datagramme reste une trame et arrive intact, une seule fois, dans l'ordre ; les keepalives glissés dans une rafale ne sont pas relayés ; un datagramme isolé après une rafale n'attend pas le suivant ;
- les tests du relais client :
  - nouvelle connexion après une fermeture par la passerelle ;
  - avec `--charon` : datagrammes d'un autre émetteur local écartés, y compris reçus avant la connexion de la socket, réponses jamais détournées, adresse hors boucle locale refusée, arrêt puis retour de charon.
- les tests du relais serveur :
  - source distincte de charon ;
  - place libérée après fermeture ;
  - plafond par origine ;
  - regroupement IPv6 par /64 ;
  - fermeture après inactivité ;
  - connexion sans préambule ;
  - aucun reste d'une session précédente transmis au client suivant ;
  - une rafale de charon vers un client, de tailles très diverses : une trame par datagramme ;
  - les keepalives NAT-T de charon, isolés ou dans une rafale, jamais relayés vers le client ;
  - le binaire lui-même : démarrage, mode capacité sous FreeBSD, sessions successives sur la réserve.

- le mode non bloquant partagé (`tests/nonblocking.rs`) : une rafale rend non bloquants tous les clones de la socket ; un envoi sur un clone dont le tampon est plein n'est pas perdu (sous Linux, par une paire de sockets locales en datagrammes, la boucle locale UDP ne se saturant pas) ;
- des tests aléatoires (`tests/random.rs`), sans dépendance : un générateur xorshift64* à graine fixe, donc reproductibles à chaque CI.
  - Trames aléatoires mises bout à bout et relues par morceaux, comme des segments TCP.
  - Octets quelconques : jamais de panique, ni de trame vide ou trop longue, ni de lecture au-delà de la trame annoncée.
  - Le lecteur à tampon réutilisé, celui des relais, rend exactement ce que rend la lecture de référence : mêmes trames et même fin, sur des flux valides, tronqués ou corrompus, quel que soit leur découpage.
  - Un lot de datagrammes aléatoires est exactement la suite de leurs trames.
  - Préambules altérés.
  - Flux quelconques envoyés au relais serveur : seules les trames valides sont relayées, et le relais sert encore une session ensuite.

  Pour un essai plus long : `CLOISON_RANDOM_SEED=1234 CLOISON_RANDOM_ITERS=200000 cargo test --release --test random`.

Le relais serveur parle à charon depuis `127.0.0.2`. Sous Linux, tout `127.0.0.0/8` est local et les tests passent tels quels. Sous FreeBSD, il faut d'abord l'alias : `ifconfig lo0 alias 127.0.0.2/32`.
