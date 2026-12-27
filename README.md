# helpers

Helpers privilégiés minimaux (Rust ou C audité, Capsicum) : pf, ifconfig, jails, FIB. Dépôt séparé pour un périmètre d'audit réduit.

- **Phase** : ADR-0013 décidé (2026-12-21) ; composants : `pam_cloison_totp` (TOTP et codes de secours, ADR-0029), `pam_cloison_passphrase` (phrase de passe B29 acceptée avec ou sans ses espaces, ADR-0018) et `cloison-authd` (vérification des identifiants pour l'API, squelette v0), `cloison-ikev2-tcpd` (relais IKEv2 et ESP sur TCP, RFC 9329, en Rust ; mode client pour le client Windows), `cloison-pfd` (application des règles de pare-feu automatiques par `pfctl`, ADR-0034)
- **Visibilité recommandée** : public
- **Contenu** : un binaire par privilège, revue renforcée (CODEOWNERS).

## Contrôles

`sh ci/check.sh` sur FreeBSD 15.2, sur le builder du banc comme en CI. La CI lance l'image
officielle FreeBSD (empreinte SHA-512 vérifiée) sous QEMU/KVM avec `ci/freebsd-vm.sh`, sans
action ni image tierce. Contrôles :
compilation sans avertissement (`-Werror`), tests, analyse statique `clang --analyze`,
protections des binaires (RELRO, `BIND_NOW`, PIE, pile non exécutable, binaires strippés),
aucune référence à SHA-1 ni MD5 (ADR-0009). La CI lance ensuite le test fonctionnel de
`cloison-authd` (PAM, phrase B29 avec ou sans espaces, TOTP, codes de secours), en root dans la VM de test.

Helpers en Rust : `sh ci/check-rust.sh` sous Linux (CI et poste de développement), avec la
chaîne figée par `rust-toolchain.toml` de chaque crate. Contrôles : format (`cargo fmt`),
`clippy` sans avertissement, tests, aucune dépendance externe (`Cargo.lock` à un seul paquet),
compilation optimisée pour Linux et Windows (`x86_64-pc-windows-gnu`), protections du binaire
ELF (PIE, RELRO, `BIND_NOW`, pile non exécutable, strippé) et du binaire PE (ASLR haute
entropie, DEP), importations Windows limitées aux DLL système.
