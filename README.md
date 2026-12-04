# sshare

[![CI](https://github.com/misteral/sshare/actions/workflows/ci.yml/badge.svg)](https://github.com/misteral/sshare/actions/workflows/ci.yml)

Share team secrets — passwords, API tokens, `.env` files — using the **SSH keys your
team already has**. Secrets are encrypted to members' SSH **public** keys and stored in
a shared git repository; a secret can only be decrypted by someone holding a matching
SSH **private** key.

No server, no new accounts, no extra infrastructure — just a git repo and SSH keys.

Built on the open [`age`](https://github.com/FiloSottile/age) encryption format
([spec](https://github.com/C2SP/C2SP/blob/main/age.md)), via the Rust [`age`](https://crates.io/crates/age)
crate from [rage](https://github.com/str4d/rage) — embedded as a library, so there is
**no external `age` dependency**.

See [`PRD.md`](./PRD.md) for the full product spec.

## How it works

```
.sshare/
  config.toml          # marks the vault root
  id                   # stable vault id (used for trust pinning)
  members/alice.pub    # one SSH public key per member
  members.sig          # maintainer's signature over the member set (tamper-evidence)
secrets/
  db-prod.age          # age-encrypted secret blobs
```

- `sshare add` encrypts a secret to **every** member's SSH public key by default; `--to
  alice,bob` shares it with just those members instead.
- The recipient list travels **inside the ciphertext** (with the vault id), so it drives the
  next `rekey` and cannot be widened by editing a file in the repo.
- `sshare get` decrypts it with your SSH private key (`~/.ssh/id_ed25519` or `id_rsa`).
  If your key is not a recipient, decryption fails — that *is* the access control.
- The **member list is signed** by a maintainer and verified before encrypting, so a
  committer can't silently add themselves as a recipient (see *Tamper-evidence* below).
- **sshare auto-commits** each change when the vault is a git repo; publish with
  `sshare git push` (and `sshare git pull` to sync). It also remembers vaults you *connect*
  so you can use them by name from anywhere (see *Connected vaults* and *Git integration*).

## Install

### Homebrew

```sh
brew tap misteral/sshare https://github.com/misteral/sshare
brew trust misteral/sshare   # Homebrew 6+ requires trusting third-party taps
brew install sshare
```

### Prebuilt binary

Download a tarball for your platform from the
[latest release](https://github.com/misteral/sshare/releases/latest) and put `sshare`
on your `PATH`. Each release ships macOS (Intel + Apple Silicon) and Linux (x86_64 +
aarch64) builds plus `.sha256` checksums.

### From source

```sh
cargo install --path .
# or build a release binary:
cargo build --release   # -> target/release/sshare
```

## Quickstart

```sh
# 1. create a vault (inside a git repo)
sshare init

# 2. add yourself, then teammates (share their *.pub files)
sshare member add alice --key ~/.ssh/id_ed25519.pub
sshare member add bob   --key ./bob_ed25519.pub

# 3. store a secret — run it and type the value at a hidden prompt:
sshare add db-prod
#    …or pipe it (keeps it out of shell history), for scripts:
printf 'super-secret-password' | sshare add db-prod
#    …or share only with specific people:
printf 'stripe-live' | sshare add stripe/key --to alice,bob

# 4. read it back
sshare get db-prod

# 5. list what's there (with --recipients to see who can read each secret)
sshare ls
sshare ls --recipients
sshare member ls

# 6. after adding/removing a member, re-encrypt everything
sshare rekey
```

`get` writes the raw secret to stdout, so it pipes cleanly:

```sh
sshare get prod/.env > .env
export DB_PASSWORD="$(sshare get db-prod)"
```

## Commands

| Command | Description |
|---|---|
| `sshare init` | Create a vault in the current directory (and connect it). |
| `sshare connect [<path>] [--name <n>]` | Register an existing local vault so you can use it by name from anywhere. |
| `sshare disconnect <name>` | Unregister a connected vault (does not delete files). |
| `sshare vaults` | List connected vaults. |
| `sshare trust` | Show the vault's signing authority and pin status. |
| `sshare trust accept [<fingerprint>]` | Pin (first use) or re-pin the trusted signing authority. |
| `sshare git <args…>` | Run git inside the vault: `sshare git push`, `git pull`, `git log`, … |
| `sshare member add <name> [--key <path\|->] [--identity <path>]` | Register a member's SSH public key and re-sign the member list. |
| `sshare member ls` | List members. |
| `sshare member rm <name> [--identity <path>]` | Remove a member and re-sign (then run `rekey`). |
| `sshare member sign [--yes] [--identity <path>]` | Review and explicitly sign the member list as-is (for a vault that predates signing or lost its signature). |
| `sshare add <name> [--to <members>] [--file <path>\|--value <v>] [--description <text>]` | Store/update a secret. Prompts (hidden) when interactive; otherwise reads stdin / `--file` / `--value`. `--to` shares only with those members (default: all); on update, omitting it preserves the current recipients. `--description` stores an encrypted note (`--description ""` clears it). |
| `sshare grant <name> --to <members> [--identity <path>]` | Give members access to one secret (re-encrypts it; the value is unchanged). |
| `sshare revoke <name> --from <members> [--identity <path>]` | Remove members from one secret's recipients (re-encrypts it). An all-members secret becomes an explicit list. |
| `sshare get <name> [--identity <path>]` | Decrypt a secret to stdout. |
| `sshare ls [--descriptions] [--recipients] [--identity <path>]` | List stored secrets; with `--descriptions` also decrypt and show each note, with `--recipients` each secret's recipient list. |
| `sshare rm <name>` | Remove a stored secret (and its description). |
| `sshare rekey [--migrate-legacy] [--identity <path>]` | Re-encrypt every secret (and description) to its own recipient policy: all members, or an explicit list. `--migrate-legacy` also upgrades pre-0.7 blobs after you've checked the names it lists. |

Any command that operates on a vault also accepts a global **`--vault <name>`** (or the
`SSHARE_VAULT` env var) to target a connected vault from anywhere — otherwise sshare uses
the vault containing the current directory.

## Connected vaults

So you don't have to `cd` into a vault (or hunt for it) every time, sshare keeps a small
registry of vaults you've connected, in `~/.config/sshare/vaults` (honors
`$XDG_CONFIG_HOME` / `$SSHARE_CONFIG_HOME`). It stores **only names and local paths — never
secrets, never git remotes**. `connect` registers a vault you've **already cloned** — sshare
itself never runs git or touches the network.

```sh
git clone git@github.com:team/secrets.git   # you clone it the normal way
sshare connect ./secrets --name team        # register it (init does this automatically)
sshare vaults                               # team   ok   /abs/path/to/secrets
sshare get db-prod --vault team > .env       # use it from anywhere, no cd
```

## Tamper-evidence (signed members)

The member set *is* the recipient set, so sshare makes it tamper-evident. A maintainer signs
the member list with their SSH key; every machine pins that authority on first use (TOFU)
and verifies it **before encrypting**, so a teammate with repo write access can't silently
add their own key as a recipient.

```sh
# maintainer: member changes are signed automatically with your key
sshare member add bob --key ./bob.pub        # signs the member list
# a teammate, first time on this vault:
sshare trust                                 # shows the signing authority's fingerprint
sshare trust accept                          # pin it (verify the fingerprint out-of-band first!)
```

If the member list is changed without a valid signature by the pinned authority, `add` and
`rekey` refuse with an error — and so do `member add`/`member rm`, which verify the signed
list *before* changing it (re-signing whatever is on disk would launder an injected key).
The only way to sign an unverified list is the explicit `sshare member sign`, which shows
every member's key fingerprint and asks you to confirm. See
[docs/design-docs/signed-members-list.md](docs/design-docs/signed-members-list.md).

Secrets are also **bound to their vault**: every blob carries the vault id inside the
encrypted payload, so ciphertext copied in from another vault is refused by `get` and
`rekey` instead of being re-encrypted to this vault's members. The same header carries the
secret's **recipient policy** (`all`, or an explicit list of member names), so `rekey`
re-encrypts each secret to its own recipients and a repo committer cannot widen it. Names
resolve against the signed member set; a removed member is dropped from explicit lists on
the next `rekey`. Blobs written before 0.7 have no binding; `rekey` lists them and needs
`--migrate-legacy` to upgrade them. See
[docs/design-docs/vault-bound-ciphertext.md](docs/design-docs/vault-bound-ciphertext.md) and
[docs/design-docs/per-secret-recipients.md](docs/design-docs/per-secret-recipients.md).

## Git integration

When the vault is a git repository, sshare **auto-commits** every change (`add`, `rm`,
`member add/rm`, `rekey`) with a descriptive message — so you never forget. This is **local
only**; the network is touched solely when you ask:

```sh
sshare git push               # publish (and `sshare git pull` to fetch teammates' changes)
sshare git log --oneline      # any git command, run inside the vault
sshare --vault team git pull  # target a connected vault from anywhere
```

- Reads (`get` / `ls` / `vaults`) never commit or hit the network — safe in scripts.
- It shells out to your `git` (auth, remotes, hooks all yours); no git library is embedded.
- Disable autocommit for a one-shot batch with `SSHARE_NO_AUTOCOMMIT=1` (e.g. add many
  secrets, then commit once yourself).

See [docs/design-docs/git-integration.md](docs/design-docs/git-integration.md).

## Security notes

- **Confidentiality** comes from `age` encryption to SSH public keys. The repo host
  (GitHub, etc.) only ever sees ciphertext.
- **Private keys never leave your machine.** Passphrase-protected keys are supported
  (you'll be prompted).
- **Visible to anyone with repo access:** secret *names* and the *set of member keys* —
  but not secret *values* unless their key is a recipient. A per-secret recipient list is
  inside the ciphertext, so non-recipients cannot read it either.
- **Revocation needs rotation.** Removing a member and running `rekey` (or `revoke` on a
  single secret) stops *future* access, but they may already have copies of secrets they
  could read. Rotate those.
- Prefer piping secrets via **stdin** over `--value`, which is visible in shell history
  and the process list.
- **Security review.** sshare had its first internal, adversarial security review in 2026-08
  (fixes shipped in v0.7.0): the signed-members flow and vault-binding were hardened against a
  malicious repo committer. This is an *internal* review, **not** a third-party audit — see
  [ADR-0001](docs/adr/0001-first-security-review.md) and [docs/SECURITY.md](docs/SECURITY.md).

## Status

Current: **v0.7.0** — core flow (init / members / add / get / ls / rekey), **connected
vaults** (`connect` / `vaults` / global `--vault`), a **signed, tamper-evident member list**
(TOFU — `trust` / `trust accept`), **encrypted descriptions**, and — from the first security
review — **vault-bound ciphertext** plus verify-before-mutate membership and `member sign`
(see [ADR-0001](docs/adr/0001-first-security-review.md)).

Unreleased (next minor): **per-secret recipients** — `add --to`, `grant`/`revoke`, and
`ls --recipients`; the policy is authenticated inside the ciphertext and `rekey` follows it.
Planned next (see [`PRD.md`](./PRD.md) and
[the tech-debt tracker](docs/exec-plans/tech-debt-tracker.md)): recipient **groups**,
multi-maintainer signing, and supply-chain hardening (release provenance + signed tags).

## Development

```sh
cargo test --locked                                  # unit + integration tests
cargo clippy --all-targets --locked -- -D warnings   # pedantic lints are a CI gate
cargo fmt --all -- --check                           # formatting is a CI gate
```

Contributor and agent docs live in [`AGENTS.md`](./AGENTS.md) and [`docs/`](./docs).

## Claude Code skill

This repo ships a [Claude Code](https://claude.ai/code) skill at
[`.claude/skills/sshare/`](.claude/skills/sshare/) that teaches an agent to operate sshare —
install, connect vaults, store/fetch secrets, manage members, sign & trust, and git-sync —
mapping plain requests ("get the prod DB password into my .env") to the right commands. It's
the canonical, version-controlled copy; to use it yourself, copy it into `~/.claude/skills/`.

## License

MIT © Bobrov Aleksandr
