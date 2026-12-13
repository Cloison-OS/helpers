# helpers

Helpers privilégiés minimaux (Rust ou C audité, Capsicum) : pf, ifconfig, jails, FIB. Dépôt séparé pour un périmètre d'audit réduit.

- **Phase** : après validation de l'ADR-0013 ; premier composant : `pam_cloison_totp` (ADR-0027, 2026-12-13)
- **Visibilité recommandée** : public
- **Contenu** : un binaire par privilège, revue renforcée (CODEOWNERS).

## Contrôles

`sh ci/check.sh` sur FreeBSD 15.2, sur le builder du banc comme en CI. La CI lance l'image
officielle FreeBSD (empreinte SHA-512 vérifiée) sous QEMU/KVM avec `ci/freebsd-vm.sh`, sans
action ni image tierce. Contrôles :
compilation sans avertissement (`-Werror`), tests, analyse statique `clang --analyze`,
protections des binaires (RELRO, `BIND_NOW`, PIE, pile non exécutable, binaires strippés),
aucune référence à SHA-1 ni MD5 (ADR-0009).
