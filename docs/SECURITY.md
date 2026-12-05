# Security

`sshare` is a secret-sharing tool: security *is* the product. Treat every change in
`crypto.rs`, `vault.rs`, `sign.rs`, and the release pipeline as security-sensitive.

## Threat model

| Protects against | Does **not** protect against |
|---|---|
| Repo/host leaks (GitHub etc. only ever see ciphertext) | A compromised endpoint that already holds a valid private key |
| Accidental plaintext commits (secrets are always encrypted before write) | Someone who already read/cached a secret before being revoked |
| Teammates without a recipient key reading a secret | A forged authority key accepted on a *first* TOFU pin (verify fingerprints out-of-band) |
| A malicious committer silently adding their own key as a recipient (signed members list + TOFU — see below) | |
| A malicious committer widening a secret's per-secret recipient list by editing, copying, or moving a blob (the policy and the blob's slot are inside the ciphertext and names resolve against the signed member set — see below) | A committer **replacing or rolling back** a blob: an update *without* `--to` inherits the policy from whatever blob is on disk — rotate restricted secrets with an explicit `--to` (see below) |
| A committer planting ciphertext from *another* vault so `rekey` re-encrypts it to them (vault-bound payloads — see below) | A blob written before 0.7 has no binding: `rekey` lists such blobs and needs `--migrate-legacy` — the operator must check the names |
| A committed symlink redirecting where a secret is written or what `rekey` reads | |
| Accidental over-sharing when updating a secret (updates preserve the stored per-secret policy; `--to` is explicit) | A vault member can replace a secret's *value* (and thus its policy) with a value they choose — access control protects reading, not write integrity |

## Access control is the crypto

There are **no permission checks in code**. Confidentiality comes entirely from `age`
encryption to SSH public keys; decryption succeeds only for a holder of a matching private
key. Any future authorization feature MUST be expressed as "who is a recipient", enforced
by re-encryption — never as a role/flag gate that could be bypassed by editing files.

## Boundary rules (parse, don't validate)

- **Every secret name** passes `validate_name` and **every member name** passes
  `validate_component` *before* touching the filesystem. These reject empty names, `.`,
  `..`, leading/trailing `/`, and any character outside `[A-Za-z0-9._-]`. This is the
  path-traversal guard — any new code that builds a path from user input must route
  through them (`vault.rs`).
- **SSH public keys are validated at `member add` time** (`crypto::parse_recipient`), so a
  bad key fails immediately rather than silently at encrypt time.
- **Ciphertext is parsed by `age`** on `get`/`rekey`; a non-age blob produces a clear
  error, never a panic. The recipient-policy header is parsed **before** any secret bytes
  are returned and with bounded allocations; malformed counts/truncated lines are a clear
  error.
- **A per-secret policy names members, never raw keys.** `add --to`, `grant`, `revoke` and
  `rekey` resolve every name against the **verified signed member set**; an unknown name is
  an error on `add`/`grant`/`revoke` and is dropped with a warning on `rekey`. A crafted
  blob cannot introduce a recipient who is not a signed member.
- **Neither reads nor writes follow a symlink inside the vault** (`reject_symlinks_under`
  inspects every component below the root with `symlink_metadata`), and **symlinked entries
  are never listed or counted**. Lexical name validation cannot see a committed
  `secrets/prod -> /elsewhere` or a symlinked `members/x.pub`; only the filesystem can, so it
  is checked on every read and write. This keeps `rekey`'s "decrypt everything before writing
  anything" atomicity honest — a symlinked blob aborts the run before any secret is rewritten.
- **The signed member encoding is unambiguous.** A `members/<name>.pub` counts only if it is
  a plain file with an `add`-legal name and a key carrying no NUL or newline byte; otherwise
  it is skipped. Without this, `canonical_members` (`name\0pubkey\n`, no escaping) would be
  non-injective — one signature could cover two different parsed member sets — and a symlink
  or odd filename could diverge the bytes per machine or brick every membership command.
- **Untrusted text is escaped before printing** (`crypto::sanitize_for_display`): a foreign
  vault id in an error, a committed secret or member name in a listing. A planted name or
  blob therefore cannot inject terminal escape sequences or forge rows in the `member sign`
  review list.
- **`.sshare/id` must be one printable token** — it is embedded in the signed member set and
  in every encrypted payload header. It is read-only: a missing id is never silently minted
  (that would diverge clones), and a corrupt id does not block reading a legacy secret.

## Vault-bound ciphertext (`rekey` is not a decryption oracle)

`rekey` decrypts every secret with the operator's key and re-encrypts it to the members. If
blobs were bare `age` files, a committer in vault B could plant ciphertext from vault A —
any blob encrypted to a key that is a member of both — and B's next `rekey` would hand them
A's plaintext. So every payload sshare writes starts with its vault id *inside* the
ciphertext (age has no associated data; inside is the only place it cannot be rewritten
without the plaintext) — `sshare/2\n<vault-id>\n<slot>\n<policy>\n` in the current format,
`sshare/1\n<vault-id>\n` in 0.7:

- `get`, `ls --descriptions`, `ls --recipients`, and `rekey` **refuse** a blob bound to a
  different vault.
- A blob with **no header** (pre-0.7, or from another age tool) still `get`s — printing to
  the operator's own stdout leaks nothing — but `rekey` **stops and lists** every such blob,
  and only re-encrypts them with `--migrate-legacy`. Re-encrypting is the dangerous step, so
  it happens only after the operator has seen the names; an unexpected one should be removed.
- `rekey` decrypts everything *before* writing anything, so one bad blob aborts the run
  without a half-rekeyed vault.

Design and trade-offs: [design-docs/vault-bound-ciphertext.md](design-docs/vault-bound-ciphertext.md).

## Per-secret recipients (the policy is inside the ciphertext)

A secret can be shared with all members (`all`, the default) or an explicit list of member
names (`to <names>`). The policy is stored **inside the encrypted payload**, next to the
vault id, so:

- **A repo committer cannot widen an existing blob.** Editing a `.age` file breaks
  decryption, and there is no writable sidecar to change. Every blob also names its **slot**
  (`secret:<name>` / `desc:<name>`) inside the ciphertext, and every decrypt checks it — so a
  restricted secret copied into another name or into an all-members secret's description
  slot is refused instead of being re-encrypted to that slot's recipients. Slot binding covers blobs written by 0.8+; a 0.7 (`sshare/1`) blob — including one restored from git history — carries no slot and can still be relocated. Its content was written for all members of that time, so this falls under the replacement/rollback limit below;
  a `rekey` brings every blob onto the slot-bound format.
- **A description never inherits a wider list from another blob.** `rekey`/`grant`/`revoke`
  re-encrypt a description to *its own* stored policy (with the requested change applied),
  narrowed by its secret's — a replaced secret blob cannot widen who reads the note.
- **Known limit — replacement and rollback.** Anyone with repo write access can plant a
  *fresh* blob (the vault id and members' public keys are public) or restore an older one
  from git history, e.g. the pre-`revoke` version. That gains them nothing about the
  existing value, but an update **without `--to`** inherits the policy of whatever blob is on
  disk, so the *next* value could go to a revoked member. `add` prints the inherited
  recipients before reading the value, and `revoke` prints the explicit
  `sshare add <name> --to …` to rotate with. Rotate restricted secrets with `--to`; a signed
  secrets manifest (tech-debt tracker) is the planned real fix.
- **A non-member cannot inject themselves.** Even though public keys are public (so anyone
  can encrypt a crafted blob to a member), `rekey`/`grant`/`revoke` resolve policy names
  through the verified member set. A name that is not a signed member is dropped; an empty
  result aborts the run before anything is written.
- **The policy is intent, the ciphertext is enforcement.** `get` does not consult the policy;
  if your key can decrypt a blob you are a recipient, regardless of what the header says.
  Conversely, a policy naming you does not help unless the ciphertext was actually encrypted
  to your key.
- **Members are trusted to manage what they can read.** Any recipient can `grant`, `revoke`,
  or replace a secret they can decrypt — they could already copy its plaintext out of band.
  The boundary is reading, not write integrity. (A signed secrets manifest that would address
  the latter is a tracked future item.)
- **Unbound blobs are still gated.** `grant`/`revoke` (and `add` when it must re-encrypt an
  existing description) refuse a blob with no vault header rather than binding it silently;
  `rekey --migrate-legacy` remains the only sanctioned path after the operator reviews names.

Lifecycle, format, and trade-offs: [design-docs/per-secret-recipients.md](design-docs/per-secret-recipients.md).

## Secret handling

- **Plaintext leaves the process only via `get`'s raw stdout.** Never `print!`/`eprintln!`
  /`log` secret bytes, and never include them in error messages or `anyhow` context.
- **Private keys are read only inside `crypto::decrypt`.** Passphrases are read via
  `rpassword` (never echoed, never stored) through the `PassphrasePrompt` callback.
- **Prefer stdin** for input; `--value` is visible in shell history and the process list
  and is documented as discouraged.
- Secret *names* and the *set of member public keys* are visible to anyone with repo
  access — only secret *values* are protected. Do not put sensitive data in secret names.
- **Secret descriptions are encrypted** to the same **per-secret recipients** as the secret,
  stored as their own `age` blob under `.sshare/descriptions/<name>.age` — never plaintext in
  the repo. This is deliberate: a free-form note ("key for the PII export job") is exactly
  where sensitive context lands, so it gets the same confidentiality as the value (the git
  host only ever sees ciphertext). Consequences: reading a description requires a recipient
  key (`ls --descriptions` decrypts), `rekey` re-encrypts each description to its own policy
  narrowed by its secret's resolved recipients so revocation applies to them too, and only a
  description's *existence and length* leak.

## Tamper-evidence: signed members list (TOFU)

The member set is the recipient set, so "who can grant decryption" must be as protected as
"who can decrypt." It is, via signing:

- A maintainer signs the canonical member set with their SSH key (SSHSIG, `sign.rs`); the
  signature lives in `.sshare/members.sig`.
- Each machine **pins** the authority's fingerprint on first use (TOFU) in the config dir
  (`trust.rs`), **outside the repo** — so a committer can't change both the members and the
  pin. `add`/`rekey` **verify** the signature against the pin before encrypting and
  hard-fail on mismatch; only the pinned maintainer may change membership.
- **Membership changes verify first, then mutate, then re-sign.** `member add`/`rm` run the
  same verification as `add`/`rekey` *before* touching `.sshare/members/`. Signing whatever
  is on disk would launder an injected `.pub` into a legitimately signed set the next time the
  maintainer adds or removes anyone — so a tampered or unsigned list is refused, nothing is
  written on refusal, and the signed set is printed (name + key fingerprint). The one
  exception is bootstrap: an unsigned vault with **no** members (fresh `init`).
- **The only way to sign an unverified list is `member sign`**, which is explicit by design:
  it prints every member with their key fingerprint and asks for confirmation (`--yes` for
  scripts). Use it for a vault that predates signing or whose `members.sig` was removed —
  after checking the list against what teammates actually sent.
- Design + trust model: [design-docs/signed-members-list.md](design-docs/signed-members-list.md).
- Residual risk: the **first** pin is trust-on-first-use — verify the authority fingerprint
  out-of-band (it can't be enforced in code). Decryption (`get`) is intentionally not gated
  (it doesn't use the member set); the protection is at encrypt time.

## Revocation caveat (must stay surfaced to users)

Removing a member and running `rekey` stops *future* access, but the revoked member may
already hold copies of secrets they could previously read. The same applies to per-secret
`revoke`: it re-encrypts immediately, but the person may already have a copy. `member rm`
and `revoke` print this warning; keep it whenever a revocation flow changes. Truly sensitive
secrets must be **rotated** after revocation.

## Supply chain

- Releases ship a `sha256` for every artifact, and the Homebrew formula pins those
  checksums (see [RELEASING.md](RELEASING.md)).
- The dependency set is pure-Rust (no `ring`/OpenSSL), which is why cross-compilation needs
  only a linker. `age`/`ssh-key`/`getrandom`/`rpassword`/`clap`. Adding a dependency that
  pulls in C/`openssl` is a notable change — flag it in review.
- **Open hardening items** (tracked in
  [exec-plans/tech-debt-tracker.md](exec-plans/tech-debt-tracker.md)): build-provenance
  attestation + signed tags for releases; multi-maintainer (N-of-M) signing authorities.
