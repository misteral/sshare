# Architecture

## Overview

`sshare` is a single-binary Rust CLI that shares team secrets by encrypting them to
members' SSH **public** keys (via the embedded [`age`](https://github.com/FiloSottile/age)
format) and storing the ciphertext in a git repo. Only a matching SSH **private** key can
decrypt — that *is* the access control. No server, no accounts, no external `age`/`gpg`.

It is a small crate (7 modules in `src/`). The whole program is a clap-driven command
dispatcher over a `Vault` abstraction backed by the filesystem, with two isolated crypto
modules (`crypto.rs` = `age`, `sign.rs` = `ssh-key`) and two config-dir stores (`registry.rs`,
`trust.rs`).

## Module map

| Module | Responsibility | Imports `age`? |
|---|---|---|
| `src/main.rs` | clap CLI, all stdin/stdout/file I/O, `~/.ssh` default-key resolution, **vault resolution** (`resolve_vault`), one thin `cmd_*` per subcommand | no |
| `src/vault.rs` | `Vault` type: on-disk layout, member files, secret blobs, name validation, recipient-policy resolution; `discover`/`find_from`/`open` | only to build recipients |
| `src/crypto.rs` | `encrypt` / `decrypt` / `parse_recipient`, the vault-binding and recipient-policy payload header, passphrase prompt — the only place `age` types live | **yes (exclusively)** |
| `src/sign.rs` | SSHSIG `sign`/`verify`/`fingerprint_of`/`pubkey_fingerprint` over the member set — the only place `ssh-key` types live | no (`ssh-key`, exclusively) |
| `src/registry.rs` | `Registry` of *connected* vaults (name → local path) in the user's config dir; `connect`/`disconnect`/`list`/`path_of` | no |
| `src/trust.rs` | `TrustStore` — TOFU pin store (vault id → authority fingerprint) in the config dir | no |
| `src/git.rs` | thin wrapper over the system `git` — autocommit-on-change + the `sshare git` passthrough; the only module that shells out to git | no |
| `src/test_keys.rs` | throwaway ed25519 keypairs, `#[cfg(test)]` only — never compiled into the binary | no |

`age` lives only in `crypto.rs` and `ssh-key` lives only in `sign.rs` — the two crypto
libraries are each isolated to one module. Mechanical check: `grep -rl 'ssh_key::' src/`
returns only `src/sign.rs`.

## Dependency rules

Strict one-directional layering — **`main.rs` → `vault.rs` → `crypto.rs`**, never the
reverse:

- `main.rs` is the only layer that talks to the user or the environment (argv, stdin,
  stdout, `$HOME`). It never touches `age` types.
- `vault.rs` owns every filesystem path under a vault. It knows nothing about encryption
  beyond calling `crypto::parse_recipient` to turn a stored pubkey into a recipient.
- `crypto.rs` is the **only** module that imports `age`. All encryption knowledge is
  contained here so the format can be swapped or audited in one place.

Mechanical check: `grep -rl '\bage::' src/` must return only `src/crypto.rs` (and
`src/vault.rs` for the `age::ssh::Recipient` type used to resolve member names — keep that
the single exception). Do not introduce a second encryption path or leak `age` types into
`main.rs`.

## On-disk layout

A vault is any directory containing a `.sshare/` folder. `Vault::discover()` walks up
parent directories looking for `.sshare/config.toml`.

```text
<root>/.sshare/config.toml             # marks the vault root (version = 1)
<root>/.sshare/members/<name>.pub      # one SSH public key per member (file stem = member name)
<root>/.sshare/descriptions/<name>.age # optional encrypted secret description (same recipients)
<root>/secrets/<name>.age              # age ciphertext; nestable, e.g. secrets/prod/api-token.age
```

There is no on-disk recipient-policy file. Each ciphertext carries its own policy inside the
encrypted payload (see below), so a repo committer cannot widen it by editing a file.

A secret's optional description is encrypted (to the same recipients as its secret) and kept
in its own `descriptions/` tree, not beside the secret — so it can't collide with a secret
name and `secret_names()` stays a plain walk of `secrets/`. `rekey` re-encrypts descriptions
too; `rm` deletes a secret's description alongside it.

The repo is the transport. **The CLI makes no network calls by default** and
**auto-commits locally** when the vault is a git repo (`git.rs`); network (push/pull/fetch)
happens only via an explicit `sshare git …`. git is shelled out to, never embedded, and
reads (`get`/`ls`/`vaults`) never commit or use the network. `connect` likewise only
*registers* an already-present local repo. See
[design-docs/git-integration.md](design-docs/git-integration.md) and
[SECURITY.md](SECURITY.md).

## Vault resolution & the connected-vault registry

A second, machine-global piece of state lives **outside** any vault: a registry of
*connected* vaults at `$SSHARE_CONFIG_HOME` / `$XDG_CONFIG_HOME/sshare` / `~/.config/sshare`
(`src/registry.rs`). It is a dependency-free `name<TAB>path` file holding **only names and
local paths — no secrets, no git**. It exists so an agent or user can target a vault by name
from anywhere instead of searching the filesystem.

`main::resolve_vault` is the single entry point every vault-using command goes through; its
order is: `--vault <name>` / `$SSHARE_VAULT` → registry lookup → `Vault::discover()` from
cwd (legacy behavior) → the only connected vault → else an error listing connected vaults.
`init` and `connect` write the registry — the **only** writes sshare makes outside a vault.
`connect` registers an existing local vault (it does not clone); `disconnect` only
unregisters and never deletes files.

## Key data flows

- **`add`**: read plaintext — a hidden single-line prompt (`rpassword`) when stdin is a
  terminal, else `--file` / `--value` / piped stdin. The recipient policy is `--to`
  (explicit names), the stored policy (on an update without `--to`, which requires
  decrypting the old blob), or **all members** (new secret). Names resolve through
  `vault.policy_for_names` / `resolve_policy` against the signed member set →
  `crypto::encrypt` writes the vault id, the slot (`secret:<name>` / `desc:<name>`) and the
  policy **inside** the payload header (`sshare/2\n<vault-id>\nsecret:<name>\nall\n…` or
  `…\nto <n>\n<name>…\n…`) → `vault.write_secret`. Every `crypto::decrypt` names the slot it
  expects and refuses a blob written for another one. Descriptions are re-encrypted to their
  own policy narrowed by the secret's (`description_policy` in `main.rs`), decrypted before
  any write, so a revoked member loses them and a replaced secret blob cannot widen them.
- **`rm`**: `vault.remove_secret` deletes the `.age` file, then autocommit. No crypto; not
  gated on trust (it removes, doesn't encrypt).
- **`get`**: `vault.read_secret` → resolve identity (`--identity` or first of
  `~/.ssh/{id_ed25519,id_rsa}`) → `crypto::decrypt` → raw bytes to stdout (header and
  policy stripped; byte-exact). A non-recipient key simply fails to decrypt — that failure
  is the access boundary. A blob bound to *another* vault is refused; a pre-0.7 unbound
  blob reads fine.
- **`grant` / `revoke`**: decrypt the secret and description with the caller's key (legacy
  unbound blobs are refused — only `rekey --migrate-legacy` may bind those), add or remove
  names from an explicit policy, re-encrypt both blobs to the result. `grant` refuses an
  `all` secret; `revoke` converts one to an explicit list of everyone else.
- **`rekey`**: two phases. First decrypt every secret and description with the caller's key
  and resolve **each secret's own policy** against the current member set (aborting on
  anything undecryptable, bound elsewhere, or left with no recipients — before writing
  anything); if any blob is unbound and `--migrate-legacy` was not given, stop and list
  them. Then re-encrypt each secret (and its description) to its resolved recipient set,
  bound to this vault. `all` follows membership; explicit names that are no longer members
  are dropped with a warning. The caller must still be a recipient of every secret. Run
  after `member add`/`member rm` to propagate membership changes. See
  [design-docs/vault-bound-ciphertext.md](design-docs/vault-bound-ciphertext.md) and
  [design-docs/per-secret-recipients.md](design-docs/per-secret-recipients.md).
- **`member add` / `member rm`**: `authorize_membership_change` (verify the signed set like
  `add`/`rekey` do, then check the caller is the pinned authority) → mutate
  `.sshare/members/` → `sign_members` (re-sign, pin on first use) → print the signed set with
  key fingerprints. **`member sign`**: the explicit path for an unsigned/legacy list — print
  the set, confirm (or `--yes`), sign.

## Tamper-evidence (signed members list)

The member set is authenticated, not just trusted-because-it's-in-the-repo. A maintainer
signs the canonical member set (`vault.canonical_members()`) with their SSH key via
`sign::sign`; the signature is stored in `.sshare/members.sig`. `add`/`rekey` call
`verify_members_trusted` *before* encrypting: it verifies the signature (`sign::verify`)
and checks the signer's fingerprint against the per-vault authority pinned in `trust.rs`
(TOFU). Membership changes (`member add`/`rm`) run that same verification **before** they
mutate anything, may only be made by the pinned maintainer, and re-sign afterwards —
re-signing an unverified on-disk set would launder an injected key. The pin lives in the
config dir, **outside the repo**, so a committer can't forge both. See
[design-docs/signed-members-list.md](design-docs/signed-members-list.md).

## Access control is the crypto

There is **no permission-check code**. Authorization is an emergent property of who holds
a recipient private key. Any feature that appears to "check access" must do so by changing
the recipient set and re-encrypting — never by gating on a flag or role. Per-secret access
follows the same rule: the policy inside the ciphertext says who the secret is *for* and
drives the next re-encryption, while decryption still succeeds only for a holder of a
matching key. (The signed members list above authenticates *which* names are legitimate; it
is not a permission gate.) See [SECURITY.md](SECURITY.md) and
[design-docs/per-secret-recipients.md](design-docs/per-secret-recipients.md).
