#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
#
# Test fonctionnel de cloison-pfd, en root sur un FreeBSD de test (CI, builder),
# jamais sur l'appliance :
#   doas sh cloison_pfd/test_functional.sh <racine du dépôt>
# Après « make » (ci/check.sh). Le test crée une jail VNET nommée « edge », avec son
# propre pf, et la supprime à la fin ; il refuse de partir si une jail de ce nom
# existe. Le module pf est chargé s'il ne l'est pas ; le pf de l'hôte n'est ni activé
# ni modifié, ce que le test vérifie.
set -u

ROOT=${1:-$PWD}
PFD=$ROOT/cloison_pfd/cloison-pfd
DATA=$ROOT/cloison_pfd/testdata
DIR=/tmp/pfd-test
SOCK=$DIR/pfd.sock
API=nobody
E=cloison/enclaves/2
T1=$E/tunnels/41
T2=$E/tunnels/43
T3=$E/tunnels/44
P1=$E/perimeters/1/probes/41
fail=0
n=0

[ "$(id -u)" = 0 ] || { echo "à lancer en root"; exit 2; }
[ -x "$PFD" ] || { echo "$PFD absent : lancer make"; exit 2; }
jls -j edge jid >/dev/null 2>&1 && { echo "une jail edge existe déjà"; exit 2; }

check() {	# check <nom> <obtenu> <attendu>
	n=$((n + 1))
	if [ "$2" != "$3" ]; then
		echo "ÉCHEC $1 : « $2 » au lieu de « $3 »"
		fail=1
	fi
}

# ask <en-tête> [fichier du corps] : requête envoyée sous l'utilisateur de l'API.
ask() {
	{ printf '%s\n' "$1"; [ -z "${2:-}" ] || cat "$2"; } |
	    su -m "$API" -c "nc -N -U $SOCK" 2>/dev/null
}

# Identité d'audit de l'hôte : mac_cloisonpf, s'il est chargé, la demande pour changer le
# réseau d'une jail.
HOST="setaudit -U -a 64001"
pf() { $HOST jexec edge pfctl "$@" 2>/dev/null; }
rules() { pf -a "$1" -sr | wc -l | tr -d ' '; }
nat() { pf -a "$1" -sn | wc -l | tr -d ' '; }
table() { pf -a "$1" -t "$2" -T show | tr -d ' ' | tr '\n' ' '; }
class() { pf -t "IF_$1_wan0" -T show | tr -d ' ' | tr '\n' ' '; }
tables() { pf -a "$1" -sT | tr '\n' ' '; }
limits() { pf -sm | awk 'NF { printf "%s=%s ", $1, $NF }'; }
# Le pf de l'hôte : état, règles, ancres, tables, limites.
host() { { pfctl -si | awk '/^Status/ { print $2 }'; pfctl -sr; pfctl -sA; pfctl -sT; pfctl -sm; } 2>/dev/null; }

cleanup() {
	kill ${pid:-} ${bg:-} 2>/dev/null
	jail -r edge 2>/dev/null
	[ -z "${epair:-}" ] || ifconfig "$epair" destroy 2>/dev/null
	rm -rf "$DIR"
}
trap cleanup EXIT

kldload -n pf if_epair || exit 2
rm -rf "$DIR" && mkdir -m 755 "$DIR"

# La jail : une interface wan0, reliée à l'hôte, qui joue le reste du monde.
epair=$(ifconfig epair create) || exit 2
jail -c name=edge path=/ vnet persist securelevel=1 children.max=0 || exit 2
ifconfig "$epair" name "pfdt0a" >/dev/null && epair=pfdt0a
peer=$(ifconfig -l | tr ' ' '\n' | grep '^epair[0-9]*b$' | tail -1)
ifconfig "$peer" name wan0 >/dev/null && ifconfig wan0 vnet edge || exit 2
ifconfig "$epair" inet 198.51.100.2/24 up
ifconfig "$epair" inet 10.9.9.9/32 alias
$HOST ifconfig -j edge lo0 127.0.0.1/8 up
$HOST ifconfig -j edge wan0 inet 198.51.100.1/24 up
$HOST route -j edge -q add default 198.51.100.2

# Jeu principal réduit : une règle indispensable dans chaque sens, une classe
# décochée, une classe cochée, puis les tunnels.
cat > "$DIR/main.pf" <<EOF
set state-policy if-bound
set ruleset-optimization none
set limit { states 20000, src-nodes 3000, anchors 700, eth-anchors 16 }
table <IF_PRIVATE_wan0> persist { }
table <IF_BOGON_wan0> persist { 192.0.2.0/24 }
ether pass out quick proto 0x0806
ether pass out quick tagged ENCLAVE
ether block out
rdr-anchor "$E/tunnels/*"
block drop all
pass in quick on wan0 inet proto tcp from any to any port 8053 tag ENCLAVE
pass out quick on wan0 inet proto tcp from any to any port 853 tag ENCLAVE
block in log quick on wan0 from <IF_PRIVATE_wan0> to any label "class:wan0:PRIVATE"
block in log quick on wan0 from <IF_BOGON_wan0> to any label "class:wan0:BOGON"
anchor "$E/tunnels/*"
EOF
pf -f "$DIR/main.pf" || { echo "ÉCHEC : jeu principal"; exit 1; }
pf -e
main0=$(pf -sr)
host0=$(host)

"$PFD" -u "$API" -s "$SOCK" &
pid=$!
i=0
until [ -S "$SOCK" ]; do
	i=$((i + 1)); [ "$i" -lt 50 ] || { echo "ÉCHEC : socket absent"; exit 1; }
	sleep 0.1
done

# Chargement des sorties de référence du générateur.
check "LOAD udp-site" "$(ask "LOAD $T1" "$DATA/udp-site.pf")" "OK"
check "udp-site : états liés à leur interface" "$(pf -a $T1 -sr | grep -c 'keep state (if-bound)')" 6
check "udp-site : marque" "$(pf -a $T1 -sr | grep -c 'tag ENCLAVE')" 6
check "udp-site : 6 règles" "$(rules $T1)" 6
check "udp-site : alias" "$(table $T1 tun_paris_lyon)" "192.0.2.0/28 203.0.113.10 "
check "LOAD tcp-nomade-any-443" "$(ask "LOAD $T2" "$DATA/tcp-nomade-any-443.pf")" "OK"
check "tcp-nomade : 2 règles" "$(rules $T2)" 2
check "tcp-nomade : 1 redirection" "$(nat $T2)" 1
check "LOAD tcp-site-v6" "$(ask "LOAD $T3" "$DATA/tcp-site-v6.pf")" "OK"
check "LOAD sonde" "$(ask "LOAD $P1" "$DATA/sonde.pf")" "OK"
check "sonde : 1 règle" "$(rules $P1)" 1

# CHECK n'applique rien ; LOAD remplace tout le contenu de l'ancre.
check "CHECK" "$(ask "CHECK $T1" "$DATA/udp-nomade-any.pf")" "OK"
check "CHECK : ancre intacte" "$(rules $T1)" 6
check "LOAD de remplacement" "$(ask "LOAD $T1" "$DATA/udp-nomade-any.pf")" "OK"
check "remplacement : 3 règles" "$(rules $T1)" 3
check "remplacement : alias de l'ancien contenu supprimé" "$(tables $T1)" ""
check "LOAD udp-site, de nouveau" "$(ask "LOAD $T1" "$DATA/udp-site.pf")" "OK"
sed 's/tun_paris_lyon/tun_paris_lyon_0b6f2c/g' "$DATA/udp-site.pf" > "$DIR/renamed"
check "LOAD avec un alias renommé" "$(ask "LOAD $T1" "$DIR/renamed")" "OK"
check "alias renommé : l'ancien est supprimé" "$(tables $T1)" "tun_paris_lyon_0b6f2c "
check "LOAD udp-site, une troisième fois" "$(ask "LOAD $T1" "$DATA/udp-site.pf")" "OK"
check "un seul alias" "$(tables $T1)" "tun_paris_lyon "

# Alias : remplacement sans recharger les règles.
printf '198.51.100.77/32\n192.0.2.64/26\n' > "$DIR/pfx"
check "REPLACE" "$(ask "REPLACE $T1 tun_paris_lyon" "$DIR/pfx")" "OK"
check "REPLACE : contenu" "$(table $T1 tun_paris_lyon)" "192.0.2.64/26 198.51.100.77 "
check "REPLACE : règles intactes" "$(rules $T1)" 6
check "REPLACE d'une table absente" "$(ask "REPLACE $T1 tun_autre" "$DIR/pfx")" "REFUSE no-such-table"
check "table absente : non créée" "$(table $T1 tun_autre)" ""
check "REPLACE dans une ancre absente" \
    "$(ask "REPLACE $E/tunnels/42 tun_x" "$DIR/pfx")" \
    "REFUSE no-such-table"

# Overload : purge.
check "EXPIRE" "$(ask "EXPIRE $T2 ovl_nomades_tcp 3600")" "OK"
case "$(ask "EXPIRE $T1 ovl_absente 3600")" in
"ERROR pfctl "*) check "EXPIRE d'une table absente" ok ok ;;
*) check "EXPIRE d'une table absente" autre "ERROR pfctl …" ;;
esac

# Refus : rien n'atteint pfctl.
printf 'pass in quick all\n' > "$DIR/bad"
check "règle hors générateur" "$(ask "LOAD $T3" "$DIR/bad")" "REFUSE rule-not-generated"
check "ancre intacte après refus" "$(rules $T3)" 2
check "ancre hors de cloison/" "$(ask "FLUSH autre/enclaves/64998/tunnels/41")" "REFUSE bad-anchor"
check "ancre désignée par un UUID" \
    "$(ask "FLUSH $E/tunnels/0b6f2c1e-4d3a-4f5b-9c2d-1e0f3a4b5c6d")" "REFUSE bad-anchor"
check "ancre de l'Enclave entière" "$(ask "FLUSH $E")" "REFUSE bad-anchor"
check "racine" "$(ask "FLUSH cloison")" "REFUSE bad-anchor"
check "ancre d'une autre Enclave" "$(ask "FLUSH cloison/enclaves/1/tunnels/41")" \
    "REFUSE enclave-not-served"
sed 's/ tag ENCLAVE$//' "$DATA/tcp-site-v6.pf" > "$DIR/untagged"
check "règle pass sans marque" "$(ask "LOAD $T3" "$DIR/untagged")" "REFUSE rule-not-generated"
check "verbe inconnu" "$(ask "RELOAD $T1")" "REFUSE bad-request"
check "appelant autre que l'API" "$(printf 'FLUSH %s\n' "$T3" | nc -N -U $SOCK 2>/dev/null)" ""
check "ancre intacte après appelant refusé" "$(rules $T3)" 2

# Limite des ancres : elle seule change. Recharger le jeu principal la remet à sa
# valeur écrite, et les ancres restent.
check "limites du jeu principal" "$(limits)" \
    "states=20000 src-nodes=3000 frags=5000 table-entries=200000 anchors=700 eth-anchors=16 "
check "LIMIT" "$(ask "LIMIT anchors 2048")" "OK"
check "LIMIT : valeur" "$(limits)" \
    "states=20000 src-nodes=3000 frags=5000 table-entries=200000 anchors=2048 eth-anchors=16 "
check "LIMIT hors bornes" "$(ask "LIMIT anchors 100000")" "REFUSE bad-limit"
pf -f "$DIR/main.pf"
check "jeu principal rechargé : limite" "$(limits | grep -o ' anchors=[0-9]*')" " anchors=700"
check "jeu principal rechargé : ancres gardées" "$(rules $T1)" 6
check "LIMIT, de nouveau" "$(ask "LIMIT anchors 2048")" "OK"

# Classes d'adresses, avec de vraies connexions : deux entrantes par le tunnel 43,
# une entrante et une sortante par des règles indispensables.
jexec edge nc -lk 198.51.100.1 4500 >/dev/null & bg=$!
jexec edge nc -lk 198.51.100.1 8053 >/dev/null & bg="$bg $!"
nc -lk 10.9.9.9 853 >/dev/null & bg="$bg $!"
sleep 0.5
hold() { sleep 60 | "$@" >/dev/null 2>&1 & bg="$bg $!"; }
hold nc -n -s 10.9.9.9 198.51.100.1 4500
hold nc -n -s 198.51.100.2 198.51.100.1 4500
hold nc -n -s 10.9.9.9 198.51.100.1 8053
hold jexec edge nc -n 10.9.9.9 853
sleep 1
st() { pf -ss | grep -c -e "$1.*ESTABLISHED:ESTABLISHED"; }
states() { echo "$(st ':4500 <- 10.9.9.9:') $(st ':4500 <- 198.51.100.2:') $(st ':8053 <- 10.9.9.9:') $(st ' -> 10.9.9.9:853')"; }
check "connexions ouvertes" "$(states)" "1 1 1 1"
printf '10.0.0.0/8\nfc00::/7\n' > "$DIR/private"
check "CLASS" "$(ask "CLASS 2 wan0 PRIVATE" "$DIR/private")" "OK"
check "CLASS : contenu" "$(class PRIVATE)" "10.0.0.0/8 fc00::/7 "
check "CLASS : seule l'entrante du tunnel est coupée" "$(states)" "0 1 1 1"
nc -n -z -w 1 -s 10.9.9.9 198.51.100.1 4500 2>/dev/null
check "CLASS : nouvelle connexion refusée" "$?" 1
check "CLASS rejouée" "$(ask "CLASS 2 wan0 PRIVATE" "$DIR/private")" "OK"
check "CLASS vide" "$(ask "CLASS 2 wan0 PRIVATE")" "OK"
check "CLASS vide : table vide" "$(class PRIVATE)" ""
check "CLASS vide : rien de coupé" "$(states)" "0 1 1 1"
check "CLASS d'une interface inconnue" "$(ask "CLASS 2 wan1 PRIVATE" "$DIR/private")" \
    "REFUSE class-not-in-rules"
check "CLASS absente du jeu" "$(ask "CLASS 2 wan0 PUBLIC" "$DIR/private")" \
    "REFUSE class-not-in-rules"
check "CLASS : aucune table créée" "$(pf -sT | grep -v -c -e _PRIVATE_wan0 -e _BOGON_wan0)" 0
check "CLASS d'une autre Enclave" "$(ask "CLASS 1 wan0 PRIVATE" "$DIR/private")" \
    "REFUSE enclave-not-served"
printf '10.0.0.0/8\n!10.0.0.0/8\n' > "$DIR/neg"
check "CLASS : entrée niée" "$(ask "CLASS 2 wan0 PRIVATE" "$DIR/neg")" "REFUSE bad-prefix"

# Jeu principal rechargé sans arrêt : une lecture tronquée ne fait pas refuser CLASS.
( while :; do pf -f "$DIR/main.pf"; done ) & loader=$!
bg="$bg $loader"
refused=0
for i in $(jot 200); do
	[ "$(ask "CLASS 2 wan0 PRIVATE" "$DIR/private")" = OK ] || refused=$((refused + 1))
done
kill $loader; wait $loader 2>/dev/null
check "CLASS pendant des rechargements : refus" "$refused" 0
check "LIMIT, après les rechargements" "$(ask "LIMIT anchors 2048")" "OK"

# Le délai est tenu par le démon, même si root de la jail suspend pfctl.
jexec edge sh -c 'while :; do pkill -STOP -x pfctl; done' & stopper=$!
bg="$bg $stopper"
sleep 0.2
t0=$(date +%s)
check "pfctl suspendu" "$(ask "FLUSH $T3")" "ERROR timeout"
t=$(($(date +%s) - t0))
check "pfctl suspendu : délai" "$([ $t -ge 14 ] && [ $t -le 17 ] && echo tenu || echo "$t s")" tenu
kill $stopper; wait $stopper 2>/dev/null
check "pfctl suspendu : aucun reste" "$(jexec edge pgrep -x pfctl)" ""
check "démon disponible ensuite" "$(ask "CHECK $T1" "$DATA/udp-site.pf")" "OK"

# Vidage.
for a in $T1 $T2 $T3 $P1; do
	check "FLUSH $a" "$(ask "FLUSH $a")" "OK"
	check "FLUSH : plus de règle" "$(rules $a)$(nat $a)" "00"
done
check "FLUSH : alias supprimé" "$(table $T1 tun_paris_lyon)" ""
check "FLUSH d'une ancre déjà vide" "$(ask "FLUSH $T1")" "OK"
check "FLUSH d'une ancre jamais chargée" \
    "$(ask "FLUSH $E/tunnels/42")" "OK"

# Rien n'a débordé de la jail, ni touché son jeu principal.
check "jeu principal intact" "$(pf -sr)" "$main0"
check "pf de l'hôte intact" "$(host)" "$host0"

# Sans jail, ou avec une jail qui partage le pf de l'hôte : erreur nette.
kill $bg 2>/dev/null; bg=
jail -r edge
check "jail absente" "$(ask "LOAD $T1" "$DATA/udp-site.pf")" "ERROR no-jail"
jail -c name=edge path=/ persist
check "jail sans pf à elle" "$(ask "LOAD $T1" "$DATA/udp-site.pf")" "ERROR no-jail"
check "jail sans pf à elle : LIMIT" "$(ask "LIMIT anchors 1024")" "ERROR no-jail"
check "pf de l'hôte toujours intact" "$(host)" "$host0"

kill -0 "$pid" 2>/dev/null || { echo "ÉCHEC : le démon s'est arrêté"; fail=1; }
if [ "$fail" = 0 ]; then
	echo "cloison-pfd : $n contrôles fonctionnels passent"
else
	exit 1
fi
