# Design Docs Index

Design decisions and the beliefs behind them.

| Title | Status | Date | File |
|---|---|---|---|
| Core Beliefs | Active | 2026-06-21 | [core-beliefs.md](core-beliefs.md) |
| Connected Vaults | Implemented | 2026-06-22 | [connected-vaults.md](connected-vaults.md) |
| Signed Members List (TOFU) | Implemented | 2026-06-23 | [signed-members-list.md](signed-members-list.md) |
| Git Integration (autocommit + passthrough) | Implemented | 2026-06-23 | [git-integration.md](git-integration.md) |
| Encrypted Secret Descriptions | Implemented | 2026-06-25 | [descriptions.md](descriptions.md) |
| Vault-Bound Ciphertext (`rekey` is not a decryption oracle) | Implemented | 2026-08-29 | [vault-bound-ciphertext.md](vault-bound-ciphertext.md) |
| Per-Secret Recipients (`add --to`, `grant`/`revoke`) | Implemented | 2026-12-03 | [per-secret-recipients.md](per-secret-recipients.md) |

## Decisions captured elsewhere (and where)

| Decision | Where | Summary |
|---|---|---|
| `age` over GPG; embedded crate | [../../PRD.md](../../PRD.md) §9, [../ARCHITECTURE.md](../ARCHITECTURE.md) | Single static binary, no external crypto install, encrypts to SSH keys. |
| Access control = recipient set, no permission code | [../SECURITY.md](../SECURITY.md) | Decryption failure is the access boundary. |
| CLI does **no** git operations | [../ARCHITECTURE.md](../ARCHITECTURE.md) | User commits/pushes manually; PRD §5 "then commits" is aspirational, not implemented. |
| This repo is its own Homebrew tap | [../RELEASING.md](../RELEASING.md) | Binary-download formula regenerated per release; `homebrew-core` deferred until notable. |
| Per-secret recipients (0.8) | [../ARCHITECTURE.md](../ARCHITECTURE.md), [per-secret-recipients.md](per-secret-recipients.md), [../../PRD.md](../../PRD.md) §7/§10 | `add --to` and `grant`/`revoke` store an explicit list inside the ciphertext; omitted → all members. Groups remain roadmap. |

## Open design questions (from PRD §10)

1. Recipient granularity: per-secret vs groups vs whole-vault (proposed: groups + overrides) — **per-secret lists resolved** in 0.8.0 (`add --to`, `grant`/`revoke`); **groups** remain open. See [per-secret-recipients.md](per-secret-recipients.md).
2. ~~Tamper-resistance of the members list~~ — **resolved** via the signed members list (TOFU); see [signed-members-list.md](signed-members-list.md).
3. Bootstrapping/admin: who may add members — **addressed** for v1: the first signer becomes the single maintainer/authority; multi-maintainer (N-of-M) is a future extension.
4. Convenience: `sshare exec -- <cmd>`, `.env` import/export, clipboard auto-clear — **still open**.
5. ~~Key types `ssh-rsa`~~ — **resolved**: both `ed25519` and `rsa` already work (verified in v0.1.1); `ecdsa`/`dsa` are not supported.
