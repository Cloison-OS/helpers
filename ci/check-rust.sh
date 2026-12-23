#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
#
# Contrôles des helpers en Rust (CI Linux et poste de développement) : format,
# clippy sans avertissement (cibles Linux et FreeBSD), tests, aucune dépendance
# externe, compilation pour Windows (client nomade, ADR-0033), protections des
# binaires ELF et PE.
# Chaîne figée par rust-toolchain.toml dans chaque crate.
# Prérequis : rustup, binutils, MinGW-w64 (gcc-mingw-w64-x86-64).
# Usage : sh ci/check-rust.sh (depuis la racine du dépôt).
set -eu

fail=0
err() { echo "ÉCHEC : $*"; fail=1; }

# DLL que le relais Windows peut importer : système uniquement, rien à livrer.
WIN_DLLS='^(KERNEL32|ntdll|msvcrt|WS2_32|api-ms-win-core-synch-l1-2-0)\.dll$'

for d in */; do
	d=${d%/}
	[ -f "$d/Cargo.toml" ] || continue
	echo "== $d : $(cd "$d" && rustc -V)"

	echo "== $d : format"
	(cd "$d" && cargo fmt --check) || err "$d : format non conforme (cargo fmt)"

	echo "== $d : clippy"
	(cd "$d" && cargo clippy --locked --all-targets -- -D warnings) ||
		err "$d : avertissements clippy"

	# Code propre à FreeBSD (Capsicum) : vérifié sans éditeur de liens FreeBSD.
	echo "== $d : clippy (cible FreeBSD)"
	(cd "$d" && cargo clippy --locked --all-targets --target x86_64-unknown-freebsd -- -D warnings) ||
		err "$d : avertissements clippy (cible FreeBSD)"

	echo "== $d : tests"
	(cd "$d" && cargo test --locked) || err "$d : tests"

	echo "== $d : dépendances"
	n=$(grep -c '^\[\[package\]\]' "$d/Cargo.lock")
	[ "$n" = 1 ] || err "$d : $((n - 1)) dépendance(s) externe(s), bibliothèque standard seule attendue"

	echo "== $d : compilation optimisée (Linux et Windows)"
	(cd "$d" && cargo build --locked --release &&
		cargo build --locked --release --target x86_64-pc-windows-gnu) ||
		{ err "$d : compilation optimisée"; continue; }

	echo "== $d : protections des binaires"
	for b in "$d"/target/release/*; do
		[ -f "$b" ] && [ -x "$b" ] || continue
		bad=0
		h=$(readelf -hW "$b" 2>/dev/null) || continue
		echo "$h" | grep -q "DYN" || { err "$b : pas PIE"; bad=1; }
		readelf -dW "$b" | grep -q "BIND_NOW\|FLAGS.*NOW" || { err "$b : pas de BIND_NOW"; bad=1; }
		readelf -lW "$b" | grep -q "GNU_RELRO" || { err "$b : pas de RELRO"; bad=1; }
		readelf -lW "$b" | grep "GNU_STACK" | grep -q "RWE" && { err "$b : pile exécutable"; bad=1; }
		readelf -SW "$b" | grep -q "\.symtab" && { err "$b : non strippé"; bad=1; }
		[ "$bad" = 0 ] && echo "   $b : conforme"
	done
	for b in "$d"/target/x86_64-pc-windows-gnu/release/*.exe; do
		[ -f "$b" ] || continue
		bad=0
		pe=$(x86_64-w64-mingw32-objdump -p "$b")
		for f in HIGH_ENTROPY_VA DYNAMIC_BASE NX_COMPAT; do
			echo "$pe" | grep -q "$f" || { err "$b : pas de $f"; bad=1; }
		done
		for dll in $(echo "$pe" | sed -n 's/^[[:space:]]*DLL Name: //p'); do
			echo "$dll" | grep -Eq "$WIN_DLLS" || { err "$b : importe $dll"; bad=1; }
		done
		[ "$bad" = 0 ] && echo "   $b : conforme"
	done
done

[ "$fail" = 0 ] && echo "== Tous les contrôles Rust sont passés" || exit 1
