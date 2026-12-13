# helpers

Helpers privilégiés minimaux (Rust ou C audité, Capsicum) : pf, ifconfig, jails, FIB. Dépôt séparé pour un périmètre d'audit réduit.

- **Phase** : après validation de l'ADR-0013 ; premier composant : `pam_cloison_totp` (ADR-0027, 2026-12-13)
- **Visibilité recommandée** : public
- **Contenu** : un binaire par privilège, revue renforcée (CODEOWNERS).
