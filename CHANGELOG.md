# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.8.0] - 2026-12-05

### Added

- **Per-secret recipients.** `sshare add <name> --to <members>` stores a secret for a subset
  of the vault (omitting `--to` still means all members); `sshare grant <name> --to <members>`
  and `sshare revoke <name> --from <members>` change one secret's recipients without changing
  its value; `sshare ls --recipients` shows each secret's list. A secret can be shared with
  one person or several.
- The recipient policy is written **inside the ciphertext** (`sshare/2\n<vault-id>\n<slot>\nall\n…`
  or `…\nto <n>\n<name>…\n…`), next to the vault id, so a repo committer cannot widen it. Names
  resolve against the signed member set: `grant`/`revoke`/`add --to` reject unknown members,
  and `rekey` drops names that are no longer members (warning) and aborts if a list would be
  left empty.
- See [docs/design-docs/per-secret-recipients.md](docs/design-docs/per-secret-recipients.md).

### Changed

- **Upgrade all clients together.** New blobs carry the v2 header, and a pre-0.8 `sshare get`
  would print the header and policy along with the value. Reading 0.7 (`sshare/1`) and pre-0.7
  (unbound) blobs keeps working; `rekey` upgrades them to v2.
- `rekey` now re-encrypts each secret to **its own** policy: `all` follows the current member
  set, while explicit lists do not. Its output no longer claims a single member count.
- Updating an existing secret **without** `--to` preserves its recipient list, so it needs
  your SSH key (to read the policy). Pass `--to` to set recipients explicitly without reading
  the old value — this also lets a non-recipient replace a secret.
- Descriptions follow their secret's recipients on `add` / `grant` / `revoke` / `rekey`.

### Security

- **Every blob names its slot** (`secret:<name>` or `desc:<name>`) inside the ciphertext, and
  every decrypt checks it. A blob copied or moved to another name, or between a secret and a
  description, is refused — so a committer can't copy a restricted secret into an
  all-members secret's description slot and have the next `rekey` re-encrypt it to everyone.
  This covers blobs written by 0.8+; 0.7 blobs carry no slot until the next `rekey`. A side
  effect: renaming a secret by hand (`git mv secrets/a.age secrets/b.age`) now makes `get`
  refuse it — re-add it under the new name instead.
- **Descriptions never inherit a wider recipient list.** `rekey`/`grant`/`revoke` re-encrypt
  a description to its own policy (with the requested change), narrowed by its secret's.
- **Rotate restricted secrets with `--to`.** A committer can still replace or roll back a
  blob (e.g. restore the pre-`revoke` one), and an update without `--to` inherits the policy
  on disk. `add` now prints the inherited recipients *before* reading the value, and
  `revoke` prints the exact `sshare add <name> --to …` command to rotate with.
- `grant`/`revoke` (and `add` when it must re-encrypt an existing description) refuse a
  pre-0.7 unbound blob instead of binding it; `rekey --migrate-legacy` remains the only path
  after the operator reviews the names.

## [0.7.0] - 2026-09-02

### Security

Both issues below were found in the project's first security review (2026-08-28).

- **Membership changes now verify the member list *before* touching it.** `member add`/`rm`
  used to re-sign whatever `.pub` files were on disk. A committer could drop an unsigned key
  into `.sshare/members/`; `add`/`rekey` would refuse the tampered list, but the maintainer's
  next routine `member add`/`rm` silently signed it in — and the `rekey` the tool then prompts
  for encrypted every secret to the intruder. Both commands now run the same verification as
  `add`/`rekey` first, refuse to mutate a tampered or unsigned list, leave no stray file behind
  on refusal, and print the signed set (name + key fingerprint). Bootstrapping a fresh vault
  (first `member add` with no members) is unchanged.
- **Ciphertext is bound to its vault.** `rekey` decrypted every `secrets/*.age` with the
  operator's key and re-encrypted it to the members, with nothing tying a blob to the vault. A
  committer in one vault could plant ciphertext from *another* vault that shares a recipient
  and have that recipient's `rekey` hand them its plaintext. Every blob sshare writes now
  carries the vault id inside the encrypted payload (`sshare/1\n<vault-id>\n…`); `get`,
  `ls --descriptions`, and `rekey` refuse a blob bound to a different vault. See
  [docs/design-docs/vault-bound-ciphertext.md](docs/design-docs/vault-bound-ciphertext.md).
- Writes refuse to follow a symlink inside the vault, and symlinked entries under `secrets/`
  are never listed — a committed `secrets/prod -> /elsewhere` can no longer redirect where a
  secret lands or what `rekey` reads.

A follow-up code review of the fixes above closed the adjacent gaps they exposed (the
signed-members / vault-binding trust root leans on file, name, and encoding handling a git
committer controls):

- **The signed member encoding is now unambiguous.** Member `.pub` files are read only if
  they are plain files (not symlinks, not directories) with an `add`-legal name and a key
  free of embedded NUL/newline bytes — so one signature can no longer cover two different
  parsed member sets, a symlinked key can't diverge the canonical bytes per machine, and a
  directory named `*.pub` can't brick every membership command.
- **Reads are symlink-safe too** (not just writes): `get`/`rekey` refuse a secret or
  description reached through a committed symlink, so `rekey` can't abort mid-loop after
  re-encrypting only some secrets (which would leave a removed member still able to read the
  rest). `members.sig` and member `.pub` writes also go through the symlink-guarded atomic
  writer.
- **Untrusted text is escaped before it reaches the terminal** — a foreign vault id in an
  error, a committed secret/member name — so a planted name or blob can't inject ANSI escape
  sequences or forge lines in a review listing.
- **`member sign` won't hand authority to whoever runs it**: on a machine with no pin yet it
  refuses to re-sign an already-validly-signed list with an unrelated key (directing you to
  `trust accept` the real authority), and it states plainly when signing will TOFU-pin you.
- **A corrupt/missing `.sshare/id` no longer mints a fresh one on read** (which would diverge
  clones) and no longer blocks reading legacy secrets; the signing key is loaded before the
  member set is mutated, so a passphrase mistype can't strand a changed set with a stale
  signature; and `rekey --migrate-legacy` now lists every blob it binds.

### Added

- `sshare member sign [--yes] [--identity <path>]` — review and explicitly sign the member
  list as-is. It is the only path that signs an *unverified* set, so it prints every member
  with their key fingerprint and asks for confirmation (`--yes` for scripts). Use it for a
  vault that predates signing or whose `members.sig` was removed.
- `sshare rekey --migrate-legacy` — also re-encrypt blobs written before this release (which
  carry no vault binding). Without the flag `rekey` stops and lists them, so an unexpected name
  can be spotted and removed instead of re-encrypted.

### Changed

- **Upgrade all clients together.** Secrets written or re-keyed by this version carry the
  vault header, and a pre-0.7 `sshare get` would print it along with the value. Reading old
  (unbound) secrets keeps working; run `sshare rekey --migrate-legacy` once, after checking
  the names it lists, to bring a vault fully onto the bound format.
- `member add`/`member rm` print the signed member set (with key fingerprints) after
  re-signing.

## [0.6.0] - 2026-06-25

### Added

- **Optional encrypted descriptions for secrets.** A secret can now carry a human-readable
  note, stored as its own `age` blob encrypted to the same members as the value — so it never
  leaks plaintext to the git host.
  - `sshare add <name> --description <text>` sets the note; `--description ""` clears it, and
    omitting the flag leaves any existing note untouched.
  - `sshare ls --descriptions` (`-d`) decrypts and shows notes (with `--identity`/`-i`); plain
    `sshare ls` is unchanged (name-only, no key needed). A note that can't be decrypted is
    reported on stderr and skipped, so one stale note never aborts the whole listing.
  - `sshare rekey` re-encrypts descriptions alongside secrets; `sshare rm` cascades to the
    description blob. `sshare get` is untouched and remains byte-for-byte identical.

## [0.5.0] - 2026-06-23

### Changed

- `sshare add <name>` now prompts for the value with **hidden input** when run interactively
  (stdin is a terminal) — no more typing a secret in the clear. Piping
  (`… | sshare add x`), `--file`, and `--value` are unchanged, so scripts and agents behave
  exactly as before.

## [0.4.0] - 2026-06-23

### Added

- `sshare rm <name>` — remove a stored secret (auto-commits like other mutations). Previously
  you had to delete the `.age` file via `sshare git rm`.

## [0.3.0] - 2026-06-23

### Added

- **Git integration.** When the vault is a git repository, `add` / `member add` / `member rm`
  / `rekey` now **auto-commit** the change locally with a descriptive message (e.g.
  `sshare: add secret db-prod`), so you can't forget. New `sshare git <args…>` runs git
  inside the vault (`sshare git push` / `pull` / `log`, and composes with `--vault`). Network
  happens only on an explicit `sshare git push`/etc.; reads (`get`/`ls`/`vaults`) stay
  git-free. Disable autocommit for a one-shot batch with `SSHARE_NO_AUTOCOMMIT=1`.

## [0.2.0] - 2026-06-23

### Added

- **Signed members list (tamper-evidence).** A maintainer signs the member set with their
  SSH key (SSHSIG); other machines pin that authority on first use (TOFU) and verify it
  before encrypting, so a repo committer can no longer silently add a recipient key.
  - `sshare trust` shows a vault's signing authority and pin status; `sshare trust accept
    [<fingerprint>]` pins (TOFU) or re-pins (rotation).
  - `sshare member add` / `member rm` re-sign the member list and accept `--identity` (the
    signing key, default your `~/.ssh` key). Only the pinned maintainer may change membership.

### Changed

- **BREAKING:** `add` / `rekey` now refuse to encrypt unless the member list is signed by
  this machine's pinned authority. A vault from before this must be re-signed (`sshare
  member add`) and trusted (`sshare trust accept`). `init` now writes a vault id (`.sshare/id`).

### Notes

- Adds the `ssh-key` (SSHSIG) and `getrandom` crates — both pure-Rust, so the single static
  binary is preserved. `ssh-key` is isolated to `src/sign.rs` (as `age` is to `crypto.rs`).

## [0.1.3] - 2026-06-23

### Added

- Connected-vault registry so a vault can be used by name from anywhere:
  - `sshare connect [<path>] [--name <n>]` registers an existing local vault (it does **not**
    clone — sshare still runs no git and no network); `sshare init` auto-connects.
  - `sshare disconnect <name>` unregisters (never deletes files); `sshare vaults` lists them.
  - A global `--vault <name>` flag (and `SSHARE_VAULT` env) targets a connected vault;
    otherwise the vault in the current directory is used, as before.
  - Registry lives in `~/.config/sshare/vaults` (honors `$XDG_CONFIG_HOME` /
    `$SSHARE_CONFIG_HOME`) and stores only names and local paths — never secrets.

## [0.1.2] - 2026-06-22

### Fixed

- Secret writes are now atomic (temp file + rename), so an interrupted `add`/`rekey` never
  leaves a half-written secret on disk.

## [0.1.1] - 2026-06-22

### Fixed

- `get`/`rekey` now give actionable errors when an SSH key can't be read instead of a
  cryptic "cannot parse SSH key": legacy PEM keys suggest converting with `ssh-keygen -p`,
  pointing `--identity` at a `.pub` file is called out, and unsupported key types name the
  supported ones (ed25519, rsa).

## [0.1.0] - 2026-06-21

### Added

- Initial release — SSH-key-based team secret sharing built on the embedded
  [`age`](https://github.com/FiloSottile/age) format (no external `age`/`gpg` binary).
- `sshare init` — create a vault in the current directory.
- `sshare member add|ls|rm` — manage members, each identified by an SSH public key.
- `sshare add` — store/update a secret from stdin, `--file`, or `--value`, encrypted to
  every member's public key.
- `sshare get` — decrypt a secret to stdout with your SSH private key; passphrase-protected
  keys are supported (prompted on the terminal).
- `sshare ls` — list stored secrets.
- `sshare rekey` — re-encrypt every secret for the current member set.
- Path-traversal-safe, nestable secret names (e.g. `prod/api-token`).

[Unreleased]: https://github.com/misteral/sshare/compare/v0.8.0...HEAD
[0.8.0]: https://github.com/misteral/sshare/compare/v0.7.0...v0.8.0
[0.7.0]: https://github.com/misteral/sshare/compare/v0.6.0...v0.7.0
[0.6.0]: https://github.com/misteral/sshare/compare/v0.5.0...v0.6.0
[0.5.0]: https://github.com/misteral/sshare/compare/v0.4.0...v0.5.0
[0.4.0]: https://github.com/misteral/sshare/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/misteral/sshare/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/misteral/sshare/compare/v0.1.3...v0.2.0
[0.1.3]: https://github.com/misteral/sshare/compare/v0.1.2...v0.1.3
[0.1.2]: https://github.com/misteral/sshare/compare/v0.1.1...v0.1.2
[0.1.1]: https://github.com/misteral/sshare/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/misteral/sshare/releases/tag/v0.1.0
