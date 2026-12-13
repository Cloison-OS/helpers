#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
#
# Contrôles des helpers sur FreeBSD (CI et builder du banc) : compilation sans
# avertissement (-Werror), tests, analyse statique clang, protections des binaires,
# absence de SHA-1 (ADR-0009). Usage : sh ci/check.sh (depuis la racine du dépôt).
set -eu

fail=0
err() { echo "ÉCHEC : $*"; fail=1; bad=1; }

echo "== Système : $(freebsd-version -u), $(openssl version)"

for d in */; do
	d=${d%/}
	[ -f "$d/Makefile" ] || continue
	echo "== $d : compilation et tests"
	make -C "$d" clean all test

	echo "== $d : analyse statique (clang --analyze)"
	out=$(cd "$d" && for f in *.c; do
		cc --analyze -Xanalyzer -analyzer-output=text -Wall -o /dev/null "$f" 2>&1
	done)
	if echo "$out" | grep -q "warning:"; then
		echo "$out"
		err "$d : avertissements de l'analyse statique"
	fi

	echo "== $d : protections des binaires"
	for b in "$d"/*.so $(find "$d" -maxdepth 1 -type f -perm -u+x ! -name '*.so' ! -name 'test_*'); do
		[ -f "$b" ] || continue
		bad=0
		dyn=$(readelf -d "$b")
		echo "$dyn" | grep -q "BIND_NOW" || err "$b : pas de BIND_NOW (-z now)"
		readelf -lW "$b" | grep -q "GNU_RELRO" || err "$b : pas de RELRO"
		readelf -lW "$b" | grep "GNU_STACK" | grep -q "RWE" && err "$b : pile exécutable"
		case "$b" in
		*.so) ;;
		*) echo "$dyn" | grep -q "PIE" || err "$b : pas PIE" ;;
		esac
		readelf -SW "$b" | grep -q "\.symtab" && err "$b : non strippé"
		readelf --dyn-syms -W "$b" | grep -Eqi "sha1|md5" && err "$b : référence SHA-1 ou MD5"
		[ "$bad" = 0 ] && echo "   $b : conforme"
	done
done

[ "$fail" = 0 ] && echo "== Tous les contrôles sont passés" || exit 1
