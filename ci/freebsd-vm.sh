#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
#
# Lance ci/check.sh, puis les tests fonctionnels de cloison-authd et de cloison-pfd, dans une VM FreeBSD
# (image officielle BASIC-CLOUDINIT, empreinte SHA-512 vérifiée) sous QEMU/KVM, depuis
# un runner Linux. Aucune action ni image tierce.
# Usage : sh ci/freebsd-vm.sh (depuis la racine du dépôt).
set -eu

REL=15.2-RELEASE
IMG=FreeBSD-$REL-amd64-BASIC-CLOUDINIT-ufs.qcow2
# Empreinte publiée dans CHECKSUM.SHA512 de download.freebsd.org (VM-IMAGES/$REL/amd64).
SHA512=be1978007386e63b4a43f676cef8c41a59b83bfdb91fd9e69384da1a14de08c572e76c253a65f07ca25189173a5d49be52f1d4763cdc6ccf1a0c2abc2da4e65b
URL=https://download.freebsd.org/releases/VM-IMAGES/$REL/amd64/Latest/$IMG.xz
CACHE=${FREEBSD_VM_CACHE:-$HOME/.cache/freebsd-vm}
WORK=$(mktemp -d)
PORT=2222

mkdir -p "$CACHE"
if [ ! -f "$CACHE/$IMG.xz" ] ||
    ! echo "$SHA512  $CACHE/$IMG.xz" | sha512sum -c --status - >/dev/null 2>&1; then
	echo "== Téléchargement de $IMG.xz"
	curl -fsSL --proto '=https' --tlsv1.2 -o "$CACHE/$IMG.xz" "$URL"
fi
echo "$SHA512  $CACHE/$IMG.xz" | sha512sum -c -

xz -dc -T0 "$CACHE/$IMG.xz" > "$WORK/base.qcow2"
qemu-img create -q -f qcow2 -F qcow2 -b "$WORK/base.qcow2" "$WORK/disk.qcow2" 10G

# Clé jetable ECDSA P-384 (pas d'Ed25519, ADR-0027) ; utilisateur sans privilège.
ssh-keygen -q -t ecdsa -b 384 -N '' -f "$WORK/key"
mkdir "$WORK/seed"
printf 'instance-id: ci-%s\nlocal-hostname: ci\n' "$(date +%s)" > "$WORK/seed/meta-data"
cat > "$WORK/seed/user-data" <<EOT
#cloud-config
users:
  - name: ci
    shell: /bin/sh
    ssh_authorized_keys:
      - $(cat "$WORK/key.pub")
ssh_pwauth: false
# Test fonctionnel de cloison-authd (root) : doas et Python sur la VM de test
# seulement, jamais sur l'appliance (ADR-0012).
packages:
  - doas
  - python3
write_files:
  - path: /usr/local/etc/doas.conf
    content: |
      permit nopass ci as root
    permissions: '0400'
EOT
xorriso -as mkisofs -quiet -V cidata -J -R -o "$WORK/seed.iso" "$WORK/seed" 2>/dev/null

echo "== Démarrage de FreeBSD $REL"
qemu-system-x86_64 -machine q35,accel=kvm -cpu host -smp "$(nproc)" -m 4096 \
	-drive if=virtio,format=qcow2,file="$WORK/disk.qcow2" \
	-drive if=virtio,format=raw,media=cdrom,readonly=on,file="$WORK/seed.iso" \
	-netdev user,id=n0,hostfwd=tcp:127.0.0.1:$PORT-:22 -device virtio-net-pci,netdev=n0 \
	-display none -serial file:"$WORK/serial.log" \
	-pidfile "$WORK/qemu.pid" -daemonize

SSH="ssh -q -i $WORK/key -p $PORT -o BatchMode=yes -o ConnectTimeout=5 \
	-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null ci@127.0.0.1"
cleanup() {
	rc=$?
	[ "$rc" = 0 ] || { echo "== Console série (fin)"; tail -40 "$WORK/serial.log" || true; }
	kill "$(cat "$WORK/qemu.pid" 2>/dev/null)" 2>/dev/null || true
	rm -rf "$WORK"
	exit "$rc"
}
trap cleanup EXIT

i=0
until $SSH true 2>/dev/null; do
	i=$((i + 1))
	[ "$i" -lt 120 ] || { echo "ÉCHEC : SSH injoignable après 10 min"; exit 1; }
	sleep 5
done
echo "== VM prête après environ $((i * 5)) s"

# Paquets du test fonctionnel, installés par cloud-init pendant le démarrage.
i=0
until $SSH 'command -v python3 >/dev/null && doas true' 2>/dev/null; do
	i=$((i + 1))
	[ "$i" -lt 120 ] || { echo "ÉCHEC : doas ou python3 absents après 10 min"; exit 1; }
	sleep 5
done

git ls-files -z | xargs -0 tar -cf - | $SSH 'mkdir src && tar -C src -xf -'
$SSH 'cd src && sh ci/check.sh'
echo "== cloison_authd : test fonctionnel (PAM, TOTP, codes de secours, groupe)"
$SSH 'cd src && doas python3 -I cloison_authd/test_functional.py "$PWD"'
echo "== cloison_pfd : test fonctionnel (pf chargé sans filtrage, ancres de test)"
$SSH 'cd src && doas sh cloison_pfd/test_functional.sh "$PWD"'
