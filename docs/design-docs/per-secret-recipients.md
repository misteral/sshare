# Per-Secret Recipients

**Status:** Implemented — 2026-12-03, hardened 2026-12-05 after review (ships in 0.8.0) · **Date:** 2026-12-03

## Problem

Until now a secret's recipient set was the vault's whole member set: `add` encrypted every
value to **all** members, and `rekey` re-encrypted every value to all current members. That
is the right default for a team vault, but it cannot express "this token is for Alice and
Bob only" or "only I need this one". The only workaround was a separate vault per access
boundary — heavy, and easy to get wrong.

We want **per-secret recipient lists**, chosen from the vault's members, while keeping the
core rule: access control is the crypto, and anything that looks like a permission check
must be expressible as "who is a recipient", enforced by re-encryption.

## Decision: the policy lives inside the ciphertext

A blob written by this version uses a v2 payload header:

```text
sshare/2\n
<vault-id>\n
secret:<name>\n        (or desc:<name> for a description blob)
all\n
<secret bytes>
```

or, for an explicit recipient set (`names` are member names, sorted and de-duplicated):

```text
sshare/2\n
<vault-id>\n
secret:<name>\n
to <n>\n
<name 1>\n
...
<name n>\n
<secret bytes>
```

The header is part of the **encrypted plaintext**, exactly like the vault id introduced in
0.7 (see [vault-bound-ciphertext.md](vault-bound-ciphertext.md)). It is therefore
authenticated by the ciphertext and cannot be widened by editing a file in the repo.

The **slot line** (`secret:<name>` / `desc:<name>`) was added after review: without it, a
committer could copy a restricted secret's blob into an all-members secret's description
slot, and the next legitimate `rekey` would decrypt it and re-encrypt it to everyone. Every
decrypt now checks the slot it expects, so a moved or copied blob is refused. Slot binding covers blobs written by 0.8+; a 0.7 (`sshare/1`) blob — including one restored from git history — carries no slot and can still be relocated. Its content was written for all members of that time, so this falls under the replacement/rollback limit below; a `rekey` brings every blob onto the slot-bound format.
A side effect: renaming a secret by hand (`git mv secrets/a.age secrets/b.age`) now makes
`get b` refuse it with an explanatory error; re-add it under the new name instead.

The two policies mean:

| Policy | Meaning | What `rekey` does |
|---|---|---|
| `all` (default) | Everyone who is a member **now** | Re-encrypts to the current, signed member set |
| `to <names>` | Exactly these members | Resolves each name against the current, signed member set; drops names that are no longer members (warning); aborts if nobody is left |

`all` is deliberately dynamic: adding a member and running `rekey` keeps granting them the
secrets that were never restricted. An explicit list does **not** follow membership changes —
that is the point of an override. An all-members secret can be turned into an explicit list
with `revoke`; it then stops tracking the vault.

### Why inside, not a sidecar

| Option | Why not |
|---|---|
| **Plaintext sidecar** (`.sshare/recipients/<name>`) | A committer could widen it, and the next legitimate `rekey` would re-encrypt the secret to the intruder — the same oracle that vault binding closed. Signing every policy would make membership changes require the maintainer, breaking "any member can `add`" and adding a second signed artifact to keep in sync. |
| **Signed secrets manifest** (names + policies signed by the maintainer) | Stronger, but a much larger feature; it conflicts with "any member can `add`" and is tracked separately in the tech-debt tracker. |
| **Policy inside the ciphertext** (chosen) | Authenticated for free; no new files, signatures, or dependencies; `get` stays byte-exact; a non-member cannot inject themselves because names resolve against the signed member set. |

### Why member names, not raw public keys

Names keep the policy small and bind it to the **signed member list**: `rekey`/`grant`/
`revoke` resolve a name through `.sshare/members/`, which is verified before any encryption.
A name that is not a current member cannot become a recipient, so planting a blob with a
policy naming an outsider gains them nothing. Using raw keys would bypass the signed member
set and let a committer introduce a recipient without changing membership.

**Consequence:** a rename in the member list is a new name. `rekey` treats the old name as
removed (drops it) — grant the secret to the new name explicitly.

## CLI surface

```text
sshare add <name> [--to <member[,member...]>] [--identity <key>] ...
sshare grant <name> --to <member[,member...]> [--identity <key>]
sshare revoke <name> --from <member[,member...]> [--identity <key>]
sshare ls --recipients [--identity <key>]
```

- `--to` is optional on `add`: omitted on a **new** secret means `all` (the old behavior).
  Omitted on an **update** preserves the secret's current policy. Because the policy is
  inside the ciphertext, preserving it requires decrypting the existing blob — so updating
  a secret without `--to` needs the caller's key. Pass `--to` to set access explicitly
  without reading the old value (this also lets a non-recipient replace a secret).
- `grant` adds names to an explicit list; it refuses an `all` secret (everyone already has
  it — add the person at vault level and `rekey`, or `revoke` first to make the list
  explicit).
- `revoke` removes names. On an `all` secret it converts the secret to an explicit list of
  all current members minus the revoked ones, and says that the secret no longer follows
  membership changes. It refuses to leave a secret with zero recipients.
- Both `grant` and `revoke` decrypt the existing secret (so a non-recipient cannot rewrite
  it), re-encrypt it to the new set, and re-encrypt its description with the same set.
- `ls --recipients` decrypts each blob header and prints the policy (`all members` or the
  names). A secret the caller cannot decrypt still appears by name, with a warning on
  stderr and `access: (cannot decrypt)`.

## Lifecycle

| Command | Behavior |
|---|---|
| `add` (new) | No `--to` → `all`; with `--to` → explicit list, validated against current members. |
| `add` (update) | No `--to` → preserve the existing policy (intersected with current members, warning for removed ones); with `--to` → replace it. Existing description follows the new policy (decrypt + re-encrypt) unless `--description` replaces/clears it. |
| `grant` / `revoke` | Re-encrypt one secret (and its description) without changing the value. |
| `rekey` | Resolve each secret's own policy; `all` tracks current members, explicit lists drop removed names; abort before writing anything if a list would become empty. Descriptions use their secret's resolved policy. |
| `member add` / `member rm` | Unchanged; `rekey` afterwards propagates changes to `all` secrets and prunes explicit lists. |
| `rm` | Unchanged; cascades to the description. |
| `get` | Unchanged; the v2 header is stripped, output is byte-exact. |

## Security analysis

- **Policy is authenticated by encryption.** Editing `.age` files cannot widen a policy;
  changing the bytes makes decryption fail. Copying or moving a blob to another name or
  kind fails the slot check.
- **Descriptions never take a wider list from another blob.** On `rekey`/`grant`/`revoke`
  (and an inherited-policy `add`), a description is re-encrypted to its *own* stored policy
  with the requested change applied, intersected with its secret's resolved recipients.
- **Replacement and rollback are not prevented.** A committer can plant a fresh blob or
  restore an older one (e.g. from before a `revoke`). The existing value gains them nothing,
  but `add` without `--to` inherits the on-disk policy, so the *next* value could reach a
  revoked member. Mitigations: `add` prints the inherited recipients before reading the
  value; `revoke` prints the explicit `sshare add <name> --to …` to rotate with; the docs say
  to rotate restricted secrets with `--to`. A signed secrets manifest is the real fix.
- **A non-member cannot inject themselves.** Even though member public keys are public (so
  anyone can *encrypt* a crafted blob to a member), `rekey`/`grant`/`revoke` resolve policy
  names through the verified member list. A name that is not a signed member is dropped; an
  empty set aborts the run.
- **A member is already trusted with what they can read.** Any recipient can decrypt,
  `grant`, `revoke`, or replace a secret. They could already copy the plaintext out of band.
  Per-secret policies do not weaken that; they are not an integrity boundary.
- **Planting a fresh blob is still possible for anyone with repo write access** (they know
  the vault id and public keys). This already allowed replacing a secret's *value* with
  attacker-chosen plaintext; per-secret policies do not change it. The signed-secrets
  manifest in the tech-debt tracker is the planned fix for that separate problem.
- **Unbound (pre-0.7) blobs remain gated.** `rekey --migrate-legacy` is still the only path
  that re-encrypts a blob with no vault header. `grant`/`revoke` (and `add` when it must
  re-encrypt an existing description) refuse an unbound blob instead of laundering it.
- **Revocation caveat applies per secret.** Removing a name and re-encrypting stops future
  reads, but the person may already hold a copy. `revoke` prints this; rotate truly sensitive
  values.

## Compatibility

- **Reading old vaults:** an `sshare/1` header is still accepted (binding carries no policy →
  treated as `all`), and a bare pre-0.7 blob still `get`s (rekey keeps the
  `--migrate-legacy` gate).
- **Old clients reading new blobs:** the same caveat as 0.7 — a pre-0.8 `sshare get` prints
  the header and policy lines along with the value. Upgrade all clients together; this is a
  MINOR bump and is called out in the CHANGELOG.
- **No new files, dependencies, or network calls.** The policy adds a few lines inside
  existing ciphertext.

## Invariants preserved

- **`get` is byte-exact** — the header is stripped before writing stdout.
- **`age` stays confined to `crypto.rs`** — `AccessPolicy` is a plain enum; the framing is
  in `crypto.rs`, and member-name resolution returns recipients through `vault.rs`, keeping
  `age` types out of `main.rs`.
- **Access control is still the crypto** — the policy says who a secret is *for* and drives
  re-encryption; decryption fails without a recipient key regardless of what the header says.

## Out of scope

Groups (the PRD's proposed "groups + overrides"), per-secret maintainers/approval, and a
signed secrets manifest (provenance of which names/blobs belong in a vault). The explicit
list here is the smallest useful step: a secret can be shared with one person or several.
