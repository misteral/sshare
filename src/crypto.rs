//! Encryption and decryption built on the `age` format using SSH keys.
//!
//! A secret is encrypted to one or more SSH public keys (recipients). Only a holder
//! of a matching SSH private key (identity) can decrypt it.
//!
//! Every payload sshare writes is **bound to its vault and slot and carries its recipient
//! policy**: the encrypted bytes start with a small header naming the vault id, the file it
//! was written for (`secret:<name>` or `desc:<name>`), and who it is for
//! (`sshare/2\n<vault-id>\nsecret:db\nall\n` or `…\nto <n>\n<name>\n…`). `age` has no
//! associated data, so all of it lives inside the ciphertext where nobody can change it
//! without the plaintext. The vault binding refuses a blob copied in from *another* vault;
//! the slot binding refuses a blob moved to another name or between a secret and a
//! description — either would otherwise let a legitimate `rekey` re-encrypt content to a
//! wider set. The policy is what makes per-secret recipient sets survive a `rekey` without
//! trusting a writable sidecar.
//!
//! Blobs written before 0.7 have no header and decrypt as [`Binding::Legacy`]. Blobs written
//! by 0.7 have `sshare/1` and no policy; they are treated as [`AccessPolicy::AllMembers`].

use std::fmt::{self, Display};
use std::io::{BufReader, Read, Write};
use std::iter;
use std::path::Path;

use age::secrecy::SecretString;
use anyhow::{Context, Result, anyhow, bail};

/// Parses an SSH public key line (e.g. `ssh-ed25519 AAAA... comment`) into a recipient.
///
/// # Errors
///
/// Returns an error if the line is not a supported SSH public key.
pub(crate) fn parse_recipient(pubkey: &str) -> Result<age::ssh::Recipient> {
    pubkey
        .trim()
        .parse::<age::ssh::Recipient>()
        .map_err(|e| anyhow!("unsupported or invalid SSH public key ({e:?})"))
}

/// Escapes control characters (newlines, carriage returns, ESC, …) so untrusted text — a
/// foreign vault id, a committed secret or member name — cannot inject terminal escape
/// sequences or forge extra lines when printed. Printable characters pass through unchanged.
///
/// Lives here (the lowest layer) so both `vault.rs` and `main.rs` can reuse the one copy.
pub(crate) fn sanitize_for_display(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        if c.is_control() {
            out.extend(c.escape_default());
        } else {
            out.push(c);
        }
    }
    out
}

/// Start of a vault-bound payload written by 0.7 (no recipient policy).
const BOUND_MAGIC_V1: &[u8] = b"sshare/1\n";
/// Start of a payload with a slot and a recipient policy:
/// `sshare/2\n<vault-id>\n<slot>\n<policy>\n<bytes>`.
const BOUND_MAGIC_V2: &[u8] = b"sshare/2\n";

/// Which file a blob was written for: a secret or a description, and under which name.
///
/// Written into the `sshare/2` header and checked on every decrypt, so a committer cannot
/// copy or move a blob to another name or kind (e.g. a restricted secret into an all-member
/// secret's description slot) and have a legitimate `rekey` re-encrypt it to a wider set.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Slot<'a> {
    /// `secrets/<name>.age`.
    Secret(&'a str),
    /// `.sshare/descriptions/<name>.age`.
    Description(&'a str),
}

impl Slot<'_> {
    /// The header line naming this slot: `secret:<name>` or `desc:<name>`.
    fn header_line(self) -> String {
        match self {
            Slot::Secret(name) => format!("secret:{name}"),
            Slot::Description(name) => format!("desc:{name}"),
        }
    }
}

/// The recipients a secret is *for*. This is written inside the ciphertext so `rekey`
/// cannot be steered by editing a file in the repo.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum AccessPolicy {
    /// Everyone who is a member at the time of the next `rekey` (the default).
    AllMembers,
    /// Exactly these member names, resolved against the signed member set on every use.
    Members(Vec<String>),
}

/// Whether a decrypted payload named this vault.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Binding {
    /// The payload carried this vault's id — it was encrypted here (0.7+).
    Bound,
    /// No header: written before 0.7, or not by sshare at all.
    Legacy,
}

/// A decrypted payload and how it was bound. `Debug` never shows the bytes.
pub(crate) struct Plaintext {
    /// The secret bytes, header stripped.
    pub(crate) bytes: Vec<u8>,
    /// Whether the payload was bound to this vault.
    pub(crate) binding: Binding,
    /// The recipient policy (`sshare/2`), or `None` for a 0.7/legacy blob, which is
    /// treated as [`AccessPolicy::AllMembers`] by callers that re-encrypt.
    pub(crate) policy: Option<AccessPolicy>,
}

impl fmt::Debug for Plaintext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Plaintext")
            .field("len", &self.bytes.len())
            .field("binding", &self.binding)
            .field("policy", &self.policy)
            .finish_non_exhaustive()
    }
}

/// Encrypts `plaintext` for `recipients`, bound to `vault_id` and `slot`, and stamped with
/// `policy`.
///
/// Members in an explicit policy are sorted and de-duplicated so the header is canonical.
///
/// # Errors
///
/// Returns an error if `recipients` is empty, `policy` is an empty or malformed name list,
/// `vault_id` is not a single printable token, the slot name is malformed, or the age stream
/// cannot be written.
pub(crate) fn encrypt(
    plaintext: &[u8],
    vault_id: &str,
    slot: Slot<'_>,
    policy: &AccessPolicy,
    recipients: &[age::ssh::Recipient],
) -> Result<Vec<u8>> {
    if vault_id.is_empty() || !vault_id.bytes().all(|b| b.is_ascii_graphic()) {
        bail!("cannot encrypt: malformed vault id");
    }
    let mut payload = Vec::with_capacity(BOUND_MAGIC_V2.len() + vault_id.len() + plaintext.len());
    payload.extend_from_slice(BOUND_MAGIC_V2);
    payload.extend_from_slice(vault_id.as_bytes());
    payload.push(b'\n');
    let (Slot::Secret(slot_name) | Slot::Description(slot_name)) = slot;
    if slot_name.is_empty() || !slot_name.bytes().all(|b| b.is_ascii_graphic()) {
        bail!("cannot encrypt: malformed secret name");
    }
    payload.extend_from_slice(slot.header_line().as_bytes());
    payload.push(b'\n');
    match policy {
        AccessPolicy::AllMembers => payload.extend_from_slice(b"all\n"),
        AccessPolicy::Members(names) => {
            let mut names = names.clone();
            names.sort();
            names.dedup();
            if names.is_empty() {
                bail!("cannot encrypt: empty recipient policy");
            }
            payload.extend_from_slice(format!("to {}\n", names.len()).as_bytes());
            for name in &names {
                // Names are member identifiers (a file stem), never free text. Reject the
                // bytes that would break the line framing even if a caller skipped validation.
                if name.is_empty() || name.bytes().any(|b| b == 0 || b == b'\n' || b == b'\r') {
                    bail!("cannot encrypt: malformed recipient name");
                }
                payload.extend_from_slice(name.as_bytes());
                payload.push(b'\n');
            }
        }
    }
    payload.extend_from_slice(plaintext);
    encrypt_raw(&payload, recipients)
}

/// Encrypts `payload` as-is (no vault header) so that any one of `recipients` can decrypt it.
fn encrypt_raw(payload: &[u8], recipients: &[age::ssh::Recipient]) -> Result<Vec<u8>> {
    if recipients.is_empty() {
        bail!("cannot encrypt: no recipients");
    }
    let encryptor =
        age::Encryptor::with_recipients(recipients.iter().map(|r| r as &dyn age::Recipient))
            .context("failed to build encryptor")?;

    let mut encrypted = Vec::new();
    let mut writer = encryptor
        .wrap_output(&mut encrypted)
        .context("failed to start age stream")?;
    writer.write_all(payload)?;
    writer.finish().context("failed to finalize age stream")?;
    Ok(encrypted)
}

/// Decrypts an age blob with the SSH private key at `identity_path` and checks its binding.
///
/// A payload bound to a *different* vault is refused: it was not encrypted here, so
/// printing or re-encrypting it could only serve whoever planted it. A payload with no
/// header is returned as [`Binding::Legacy`] and the caller decides whether to accept it.
/// An `sshare/1` blob (0.7) is bound but carries no policy; an `sshare/2` blob carries the
/// recipient policy it was written with.
///
/// Prompts on the terminal if the key is passphrase-protected.
///
/// # Errors
///
/// Returns an error if the key cannot be read or parsed, the key type is unsupported,
/// the blob was not encrypted to this key, it is bound to another vault, it was written for a
/// different slot (another name, or a secret vs. a description), or its header is malformed.
pub(crate) fn decrypt(
    ciphertext: &[u8],
    vault_id: &str,
    slot: Slot<'_>,
    identity_path: &Path,
) -> Result<Plaintext> {
    let payload = decrypt_raw(ciphertext, identity_path)?;
    if let Some(rest) = payload.strip_prefix(BOUND_MAGIC_V1) {
        let (found_id, bytes) = split_line(rest)?;
        ensure_this_vault(found_id, vault_id)?;
        return Ok(Plaintext {
            bytes: bytes.to_vec(),
            binding: Binding::Bound,
            policy: None,
        });
    }
    if let Some(rest) = payload.strip_prefix(BOUND_MAGIC_V2) {
        let (found_id, rest) = split_line(rest)?;
        ensure_this_vault(found_id, vault_id)?;
        let (found_slot, rest) = split_line(rest)?;
        ensure_slot(found_slot, slot)?;
        let (policy, bytes) = parse_policy(rest)?;
        return Ok(Plaintext {
            bytes: bytes.to_vec(),
            binding: Binding::Bound,
            policy: Some(policy),
        });
    }
    Ok(Plaintext {
        bytes: payload,
        binding: Binding::Legacy,
        policy: None,
    })
}

/// Splits one newline-terminated header line off `bytes`.
fn split_line(bytes: &[u8]) -> Result<(&[u8], &[u8])> {
    let Some(newline) = bytes.iter().position(|&b| b == b'\n') else {
        bail!("malformed sshare payload header");
    };
    Ok((&bytes[..newline], &bytes[newline + 1..]))
}

/// Refuses a payload bound to a different vault (or one whose id line is missing).
fn ensure_this_vault(found_id: &[u8], vault_id: &str) -> Result<()> {
    if found_id == vault_id.as_bytes() {
        return Ok(());
    }
    // `found_id` is attacker-controlled decrypted plaintext, so cap it and escape control
    // bytes before it reaches the terminal (a real id is 32 hex chars).
    let head = &found_id[..found_id.len().min(64)];
    let ellipsis = if found_id.len() > head.len() {
        "…"
    } else {
        ""
    };
    bail!(
        "this blob is bound to a different vault ({}{ellipsis}) — it was not encrypted here.\n\
         If it was planted, remove it ('sshare rm <name>'); if this vault's id changed \
         legitimately, restore .sshare/id.",
        sanitize_for_display(&String::from_utf8_lossy(head))
    );
}

/// Refuses a payload written for another slot: a blob copied or moved to a different name,
/// or between a secret and a description. Re-encrypting it under its new name would apply
/// that slot's (possibly wider) recipients to content that was never meant for them.
fn ensure_slot(found: &[u8], expected: Slot<'_>) -> Result<()> {
    let expected_line = expected.header_line();
    if found == expected_line.as_bytes() {
        return Ok(());
    }
    // Attacker-controlled decrypted bytes: cap and escape before printing.
    let head = &found[..found.len().min(128)];
    bail!(
        "this blob was written for '{}', not '{}' — it was moved or copied from another \
         name.\nIf nobody renamed it on purpose, it may be planted: remove it ('sshare rm \
         <name>') or restore it from git history.",
        sanitize_for_display(&String::from_utf8_lossy(head)),
        sanitize_for_display(&expected_line)
    );
}

/// Parses the `all` / `to <n>` policy header and returns the remaining (secret) bytes.
fn parse_policy(rest: &[u8]) -> Result<(AccessPolicy, &[u8])> {
    let (line, rest) = split_line(rest)?;
    if line == b"all" {
        return Ok((AccessPolicy::AllMembers, rest));
    }
    let Some(count) = line.strip_prefix(b"to ") else {
        bail!("malformed sshare payload header");
    };
    let count = std::str::from_utf8(count)
        .ok()
        .and_then(|s| s.parse::<usize>().ok())
        .ok_or_else(|| anyhow!("malformed sshare payload header"))?;
    // Each name needs at least one byte plus its newline; this bounds the allocation before
    // a crafted header can ask for a huge Vec.
    if count == 0 || count > rest.len() {
        bail!("malformed sshare payload header");
    }
    let mut names = Vec::with_capacity(count);
    let mut rest = rest;
    for _ in 0..count {
        let (name, tail) = split_line(rest)?;
        let name =
            std::str::from_utf8(name).map_err(|_| anyhow!("malformed sshare payload header"))?;
        if name.is_empty() {
            bail!("malformed sshare payload header");
        }
        names.push(name.to_owned());
        rest = tail;
    }
    Ok((AccessPolicy::Members(names), rest))
}

/// Decrypts an age blob to its raw payload (header included, if any).
fn decrypt_raw(ciphertext: &[u8], identity_path: &Path) -> Result<Vec<u8>> {
    let key = std::fs::read(identity_path)
        .with_context(|| format!("cannot open SSH key {}", identity_path.display()))?;
    let identity = age::ssh::Identity::from_buffer(
        BufReader::new(key.as_slice()),
        Some(identity_path.display().to_string()),
    )
    .map_err(|e| unreadable_key_error(identity_path, &key, &e))?;

    if let age::ssh::Identity::Unsupported(kind) = &identity {
        bail!(
            "SSH key {} has an unsupported type ({kind:?}).\n\
             sshare supports ed25519 and rsa keys.",
            identity_path.display()
        );
    }

    let identity = identity.with_callbacks(PassphrasePrompt);

    let decryptor =
        age::Decryptor::new_buffered(ciphertext).context("not a valid age-encrypted file")?;
    let mut reader = decryptor
        .decrypt(iter::once(&identity as &dyn age::Identity))
        .map_err(|e| anyhow!("decryption failed — is your SSH key a recipient? ({e})"))?;

    let mut plaintext = Vec::new();
    reader.read_to_end(&mut plaintext)?;
    Ok(plaintext)
}

/// Turns a key-parse failure into an actionable error.
///
/// `age` reads only the modern OpenSSH private-key format
/// (`-----BEGIN OPENSSH PRIVATE KEY-----`). The two common ways to hit this are a legacy
/// PEM key (e.g. an ECDSA/DSA key, or an RSA key written with `-m PEM`) and accidentally
/// passing a `.pub` file. Detect those and say what to do instead of surfacing the opaque
/// underlying error.
fn unreadable_key_error(path: &Path, contents: &[u8], source: &impl Display) -> anyhow::Error {
    let text = String::from_utf8_lossy(contents);
    let has_pem_header = text.contains("-----BEGIN") && text.contains("PRIVATE KEY");
    let is_openssh = text.contains("OPENSSH PRIVATE KEY");

    if has_pem_header && !is_openssh {
        anyhow!(
            "SSH key {p} is in a legacy PEM format that sshare cannot read.\n\
             sshare reads ed25519 and rsa keys in the OpenSSH format; convert yours \
             (back it up first):\n    \
             ssh-keygen -p -f {p}\n\
             rsa and ed25519 keys will then work (ecdsa/dsa keys are not supported).",
            p = path.display()
        )
    } else if has_pem_header {
        // OpenSSH-format header but still unparseable: corrupt or truncated.
        anyhow!("cannot parse SSH key {} ({source})", path.display())
    } else {
        anyhow!(
            "cannot read an SSH private key from {} ({source}).\n\
             Pass --identity a private key such as ~/.ssh/id_ed25519, not a .pub file.",
            path.display()
        )
    }
}

/// Prompts on the terminal for passphrases needed to unlock encrypted SSH keys.
#[derive(Clone, Debug)]
struct PassphrasePrompt;

impl age::Callbacks for PassphrasePrompt {
    fn display_message(&self, message: &str) {
        eprintln!("{message}");
    }

    fn confirm(&self, _message: &str, _yes: &str, _no: Option<&str>) -> Option<bool> {
        None
    }

    fn request_public_string(&self, _description: &str) -> Option<String> {
        None
    }

    fn request_passphrase(&self, description: &str) -> Option<SecretString> {
        let entered = rpassword::prompt_password(format!("{description}: ")).ok()?;
        Some(SecretString::from(entered))
    }
}

#[cfg(test)]
mod tests {
    use super::{AccessPolicy, Binding, Slot, decrypt, encrypt, encrypt_raw, parse_recipient};
    use crate::test_keys;
    use std::io::Write;
    use std::path::PathBuf;

    const VAULT: &str = "vault-a";
    const SLOT: Slot<'static> = Slot::Secret("db");

    fn write_key(content: &str) -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("id");
        let mut file = std::fs::File::create(&path).unwrap();
        file.write_all(content.as_bytes()).unwrap();
        (dir, path)
    }

    #[test]
    fn round_trip_with_matching_key() {
        let recipient = parse_recipient(test_keys::ALICE_PUB).unwrap();
        let blob = encrypt(
            b"hunter2",
            VAULT,
            SLOT,
            &AccessPolicy::AllMembers,
            &[recipient],
        )
        .unwrap();
        let (_dir, key) = write_key(test_keys::ALICE_KEY);
        let out = decrypt(&blob, VAULT, SLOT, &key).unwrap();
        assert_eq!(out.bytes, b"hunter2");
        assert_eq!(out.binding, Binding::Bound);
        assert_eq!(out.policy, Some(AccessPolicy::AllMembers));
    }

    #[test]
    fn wrong_key_cannot_decrypt() {
        let recipient = parse_recipient(test_keys::ALICE_PUB).unwrap();
        let blob = encrypt(
            b"top secret",
            VAULT,
            SLOT,
            &AccessPolicy::AllMembers,
            &[recipient],
        )
        .unwrap();
        let (_dir, key) = write_key(test_keys::MALLORY_KEY);
        assert!(decrypt(&blob, VAULT, SLOT, &key).is_err());
    }

    #[test]
    fn each_recipient_can_decrypt() {
        let r1 = parse_recipient(test_keys::ALICE_PUB).unwrap();
        let r2 = parse_recipient(test_keys::MALLORY_PUB).unwrap();
        let blob = encrypt(b"shared", VAULT, SLOT, &AccessPolicy::AllMembers, &[r1, r2]).unwrap();
        let (_d1, k1) = write_key(test_keys::ALICE_KEY);
        let (_d2, k2) = write_key(test_keys::MALLORY_KEY);
        assert_eq!(decrypt(&blob, VAULT, SLOT, &k1).unwrap().bytes, b"shared");
        assert_eq!(decrypt(&blob, VAULT, SLOT, &k2).unwrap().bytes, b"shared");
    }

    #[test]
    fn encrypt_requires_recipients() {
        assert!(encrypt(b"x", VAULT, SLOT, &AccessPolicy::AllMembers, &[]).is_err());
    }

    #[test]
    fn encrypt_rejects_malformed_vault_id() {
        let recipient = parse_recipient(test_keys::ALICE_PUB).unwrap();
        for bad in ["", "a b", "a\nb", "tab\there"] {
            assert!(
                encrypt(
                    b"x",
                    bad,
                    SLOT,
                    &AccessPolicy::AllMembers,
                    std::slice::from_ref(&recipient)
                )
                .is_err(),
                "accepted {bad:?}"
            );
        }
    }

    #[test]
    fn blob_bound_to_another_vault_is_refused() {
        // The scenario `rekey` must survive: ciphertext from vault A, encrypted to a key that
        // is also a member of vault B, gets copied into B.
        let recipient = parse_recipient(test_keys::ALICE_PUB).unwrap();
        let blob = encrypt(
            b"prod password",
            "vault-a",
            SLOT,
            &AccessPolicy::AllMembers,
            &[recipient],
        )
        .unwrap();
        let (_dir, key) = write_key(test_keys::ALICE_KEY);
        let msg = decrypt(&blob, "vault-b", SLOT, &key)
            .unwrap_err()
            .to_string();
        assert!(msg.contains("different vault"), "got: {msg}");
        assert!(msg.contains("vault-a"), "got: {msg}");
        assert!(!msg.contains("prod password"), "leaked plaintext: {msg}");
    }

    #[test]
    fn unbound_blob_decrypts_as_legacy() {
        // A pre-0.7 secret: bare age output with no vault header.
        let recipient = parse_recipient(test_keys::ALICE_PUB).unwrap();
        let blob = encrypt_raw(b"old value", &[recipient]).unwrap();
        let (_dir, key) = write_key(test_keys::ALICE_KEY);
        let out = decrypt(&blob, VAULT, SLOT, &key).unwrap();
        assert_eq!(out.bytes, b"old value");
        assert_eq!(out.binding, Binding::Legacy);
        assert_eq!(out.policy, None);
    }

    #[test]
    fn v1_blob_is_bound_but_has_no_policy() {
        // A 0.7 secret: vault-bound header, no recipient policy.
        let recipient = parse_recipient(test_keys::ALICE_PUB).unwrap();
        let payload = format!("sshare/1\n{VAULT}\nold value");
        let blob = encrypt_raw(payload.as_bytes(), &[recipient]).unwrap();
        let (_dir, key) = write_key(test_keys::ALICE_KEY);
        let out = decrypt(&blob, VAULT, SLOT, &key).unwrap();
        assert_eq!(out.bytes, b"old value");
        assert_eq!(out.binding, Binding::Bound);
        assert_eq!(out.policy, None);
    }

    #[test]
    fn explicit_policy_round_trips_and_is_canonical() {
        let recipient = parse_recipient(test_keys::ALICE_PUB).unwrap();
        let policy =
            AccessPolicy::Members(vec!["bob".to_owned(), "alice".to_owned(), "bob".to_owned()]);
        let blob = encrypt(b"hunter2", VAULT, SLOT, &policy, &[recipient]).unwrap();
        let (_dir, key) = write_key(test_keys::ALICE_KEY);
        let out = decrypt(&blob, VAULT, SLOT, &key).unwrap();
        assert_eq!(out.bytes, b"hunter2");
        assert_eq!(
            out.policy,
            Some(AccessPolicy::Members(vec![
                "alice".to_owned(),
                "bob".to_owned()
            ]))
        );
    }

    #[test]
    fn encrypt_rejects_an_empty_explicit_policy() {
        let recipient = parse_recipient(test_keys::ALICE_PUB).unwrap();
        assert!(
            encrypt(
                b"x",
                VAULT,
                SLOT,
                &AccessPolicy::Members(Vec::new()),
                std::slice::from_ref(&recipient)
            )
            .is_err()
        );
    }

    #[test]
    fn malformed_v2_headers_are_rejected() {
        let recipient = parse_recipient(test_keys::ALICE_PUB).unwrap();
        let (_dir, key) = write_key(test_keys::ALICE_KEY);
        let payloads = [
            format!("sshare/2\n{VAULT}\nsecret:db\n"),
            format!("sshare/2\n{VAULT}\nsecret:db\nto\n"),
            format!("sshare/2\n{VAULT}\nsecret:db\nto 0\n"),
            format!("sshare/2\n{VAULT}\nsecret:db\nto 2\nalice\n"), // a name line is missing
            format!("sshare/2\n{VAULT}\nsecret:db\nto x\nalice\n"), // count is not a number
            format!("sshare/2\n{VAULT}\nsecret:db\nto 1\n\nalice"), // empty name
            format!("sshare/2\n{VAULT}\nsecret:db\nbogus\nalice"),
        ];
        for payload in payloads {
            let blob = encrypt_raw(payload.as_bytes(), std::slice::from_ref(&recipient)).unwrap();
            let msg = decrypt(&blob, VAULT, SLOT, &key).unwrap_err().to_string();
            assert!(msg.contains("malformed"), "payload {payload:?}: {msg}");
        }
    }

    #[test]
    fn empty_and_binary_plaintexts_round_trip_exactly() {
        let recipient = parse_recipient(test_keys::ALICE_PUB).unwrap();
        let (_dir, key) = write_key(test_keys::ALICE_KEY);
        for plaintext in [&b""[..], b"\n", b"\0\xff\n\nsshare/1\nsshare/2\n"] {
            let blob = encrypt(
                plaintext,
                VAULT,
                SLOT,
                &AccessPolicy::AllMembers,
                std::slice::from_ref(&recipient),
            )
            .unwrap();
            assert_eq!(decrypt(&blob, VAULT, SLOT, &key).unwrap().bytes, plaintext);
        }
    }

    #[test]
    fn plaintext_debug_hides_the_bytes() {
        let recipient = parse_recipient(test_keys::ALICE_PUB).unwrap();
        let policy = AccessPolicy::Members(vec!["alice".to_owned()]);
        let blob = encrypt(b"hunter2", VAULT, SLOT, &policy, &[recipient]).unwrap();
        let (_dir, key) = write_key(test_keys::ALICE_KEY);
        let shown = format!("{:?}", decrypt(&blob, VAULT, SLOT, &key).unwrap());
        assert!(
            !shown.contains("hunter2"),
            "Debug leaked the secret: {shown}"
        );
        assert!(shown.contains("Bound"), "got: {shown}");
        assert!(
            shown.contains("alice"),
            "policy missing from Debug: {shown}"
        );
    }

    #[test]
    fn rejects_invalid_public_key() {
        assert!(parse_recipient("definitely not a key").is_err());
    }

    #[test]
    fn legacy_pem_key_gives_actionable_error() {
        let recipient = parse_recipient(test_keys::ALICE_PUB).unwrap();
        let blob = encrypt(b"x", VAULT, SLOT, &AccessPolicy::AllMembers, &[recipient]).unwrap();
        let (_dir, key) = write_key(test_keys::ECDSA_PEM_KEY);
        let msg = decrypt(&blob, VAULT, SLOT, &key).unwrap_err().to_string();
        assert!(msg.contains("legacy PEM"), "got: {msg}");
        assert!(msg.contains("ssh-keygen -p"), "got: {msg}");
    }

    #[test]
    fn public_key_path_gives_actionable_error() {
        // Pointing --identity at a `.pub` file is a common mistake; the error should say so.
        let recipient = parse_recipient(test_keys::ALICE_PUB).unwrap();
        let blob = encrypt(b"x", VAULT, SLOT, &AccessPolicy::AllMembers, &[recipient]).unwrap();
        let (_dir, key) = write_key(test_keys::ALICE_PUB);
        let msg = decrypt(&blob, VAULT, SLOT, &key).unwrap_err().to_string();
        assert!(msg.contains(".pub"), "got: {msg}");
        assert!(msg.contains("private key"), "got: {msg}");
    }
    #[test]
    fn blob_moved_to_another_slot_is_refused() {
        // A committer copies a restricted secret into another name or into a description
        // slot; decrypting it there must fail so rekey never re-encrypts it to that slot's
        // (possibly wider) recipients.
        let recipient = parse_recipient(test_keys::ALICE_PUB).unwrap();
        let policy = AccessPolicy::Members(vec!["alice".to_owned()]);
        let blob = encrypt(
            b"TOPSECRET",
            VAULT,
            Slot::Secret("x"),
            &policy,
            &[recipient],
        )
        .unwrap();
        let (_dir, key) = write_key(test_keys::ALICE_KEY);
        assert!(decrypt(&blob, VAULT, Slot::Secret("x"), &key).is_ok());
        for wrong in [
            Slot::Secret("y"),
            Slot::Description("x"),
            Slot::Description("y"),
        ] {
            let msg = decrypt(&blob, VAULT, wrong, &key).unwrap_err().to_string();
            assert!(msg.contains("written for 'secret:x'"), "{wrong:?}: {msg}");
            assert!(!msg.contains("TOPSECRET"), "leaked plaintext: {msg}");
        }
    }

    #[test]
    fn encrypt_rejects_a_malformed_slot_name() {
        let recipient = parse_recipient(test_keys::ALICE_PUB).unwrap();
        for bad in ["", "a b", "a\nb"] {
            assert!(
                encrypt(
                    b"x",
                    VAULT,
                    Slot::Secret(bad),
                    &AccessPolicy::AllMembers,
                    std::slice::from_ref(&recipient)
                )
                .is_err(),
                "accepted {bad:?}"
            );
        }
    }
}
