#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
#
# Test fonctionnel de cloison-pfd, en root sur un FreeBSD de test (CI, builder),
# jamais sur l'appliance :
#   doas sh cloison_pfd/test_functional.sh <racine du dépôt>
# Après « make » (ci/check.sh). Le module pf est chargé s'il ne l'est pas, sans
# activer le filtrage ; il n'est pas déchargé. Le test n'écrit que sous l'ancre
# cloison/enclaves/64998 et la vide à la fin. La limite des ancres est remise à
# sa valeur de départ.
set -u

ROOT=${1:-$PWD}
PFD=$ROOT/cloison_pfd/cloison-pfd
DATA=$ROOT/cloison_pfd/testdata
DIR=/tmp/pfd-test
SOCK=$DIR/pfd.sock
API=nobody
# Enclave et Perimeter de test : identifiants hors de toute plage réelle.
E=cloison/enclaves/64998
T1=$E/tunnels/41
T2=$E/tunnels/43
T3=$E/tunnels/44
P1=$E/perimeters/64997/probes/41
fail=0
n=0

[ "$(id -u)" = 0 ] || { echo "à lancer en root"; exit 2; }
[ -x "$PFD" ] || { echo "$PFD absent : lancer make"; exit 2; }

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

rules() { pfctl -a "$1" -sr 2>/dev/null | wc -l | tr -d ' '; }
nat() { pfctl -a "$1" -sn 2>/dev/null | wc -l | tr -d ' '; }
table() { pfctl -a "$1" -t "$2" -T show 2>/dev/null | tr -d ' ' | tr '\n' ' '; }
tables() { pfctl -a "$1" -sT 2>/dev/null | tr '\n' ' '; }
limit() { pfctl -sm | awk '$1 == "anchors" { print $4 }'; }

cleanup() {
	[ -z "${pid:-}" ] || kill "$pid" 2>/dev/null
	for a in $T1 $T2 $T3 $P1; do
		for w in rules nat Tables; do pfctl -a "$a" -F "$w" >/dev/null 2>&1; done
	done
	[ -z "${limit0:-}" ] || printf 'set limit anchors %s\n' "$limit0" | pfctl -m -O -f - 2>/dev/null
	rm -rf "$DIR"
}
trap cleanup EXIT

kldload -n pf || exit 2
limit0=$(limit)
rm -rf "$DIR" && mkdir -m 755 "$DIR"
"$PFD" -u "$API" -s "$SOCK" &
pid=$!
i=0
until [ -S "$SOCK" ]; do
	i=$((i + 1)); [ "$i" -lt 50 ] || { echo "ÉCHEC : socket absent"; exit 1; }
	sleep 0.1
done

# Chargement des sorties de référence du générateur.
check "LOAD udp-site" "$(ask "LOAD $T1" "$DATA/udp-site.pf")" "OK"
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
check "verbe inconnu" "$(ask "RELOAD $T1")" "REFUSE bad-request"
check "appelant autre que l'API" "$(printf 'FLUSH %s\n' "$T3" | nc -N -U $SOCK 2>/dev/null)" ""
check "ancre intacte après appelant refusé" "$(rules $T3)" 2

# Limite des ancres.
check "LIMIT" "$(ask "LIMIT anchors 2048")" "OK"
check "LIMIT : valeur" "$(limit)" 2048
check "LIMIT hors bornes" "$(ask "LIMIT anchors 100000")" "REFUSE bad-limit"
check "LIMIT : valeur conservée" "$(limit)" 2048

# Vidage.
for a in $T1 $T2 $T3 $P1; do
	check "FLUSH $a" "$(ask "FLUSH $a")" "OK"
	check "FLUSH : plus de règle" "$(rules $a)$(nat $a)" "00"
done
check "FLUSH : alias supprimé" "$(table $T1 tun_paris_lyon)" ""
check "FLUSH d'une ancre déjà vide" "$(ask "FLUSH $T1")" "OK"
check "FLUSH d'une ancre jamais chargée" \
    "$(ask "FLUSH $E/tunnels/42")" "OK"

kill -0 "$pid" 2>/dev/null || { echo "ÉCHEC : le démon s'est arrêté"; fail=1; }
if [ "$fail" = 0 ]; then
	echo "cloison-pfd : $n contrôles fonctionnels passent"
else
	exit 1
fi
