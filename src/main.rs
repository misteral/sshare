//! `sshare` — share team secrets with SSH keys.
//!
//! Secrets are encrypted to members' SSH public keys (using the `age` format) and
//! stored in a shared git repository. Only a matching SSH private key can decrypt a
//! secret, so access control is exactly "who holds a recipient key".

mod crypto;
mod git;
mod registry;
mod sign;
#[cfg(test)]
mod test_keys;
mod trust;
mod vault;

use std::io::{IsTerminal, Read, Write};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, anyhow, bail};
use clap::{Parser, Subcommand};

use crate::crypto::{AccessPolicy, Slot};
use crate::registry::Registry;
use crate::trust::TrustStore;
use crate::vault::{Member, ResolvedPolicy, Vault};

/// Command-line interface for `sshare`.
#[derive(Debug, Parser)]
#[command(name = "sshare", version, about = "Share team secrets with SSH keys.")]
struct Cli {
    /// Use a connected vault by name (see `sshare vaults`) instead of the one in the
    /// current directory. Also read from the `SSHARE_VAULT` environment variable.
    #[arg(long, global = true, value_name = "NAME")]
    vault: Option<String>,
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Initialize a new vault in the current directory.
    Init,
    /// Connect (register) an existing local vault so you can use it by name from anywhere.
    Connect {
        /// Path to the vault, or a directory inside it (default: the current directory).
        path: Option<PathBuf>,
        /// Name to register it under (default: the vault directory's name).
        #[arg(long)]
        name: Option<String>,
    },
    /// Disconnect (unregister) a vault by name. Does not delete any files.
    Disconnect {
        /// The connected vault's name.
        name: String,
    },
    /// List connected vaults.
    Vaults,
    /// Show or set the trusted signing authority for a vault (TOFU). With no subcommand,
    /// shows the current status.
    Trust {
        #[command(subcommand)]
        action: Option<TrustCommand>,
    },
    /// Run git inside the vault (passthrough): `sshare git push`, `git pull`, `git log`, …
    Git {
        /// Arguments passed straight to `git`, run inside the vault.
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Manage members (people identified by an SSH public key).
    #[command(subcommand)]
    Member(MemberCommand),
    /// Store or update a secret, encrypted for all members (or a chosen subset with --to).
    Add {
        /// Secret name, e.g. `db-prod` or `prod/api-token`.
        name: String,
        /// Share only with these members (comma-separated or repeated). Default: all
        /// members. On update, omitting this preserves the secret's current recipient set.
        #[arg(long, value_name = "MEMBER", value_delimiter = ',', action = clap::ArgAction::Append)]
        to: Vec<String>,
        /// SSH private key used to read the existing recipient set when updating without
        /// `--to` (default: your key in ~/.ssh).
        #[arg(long, short)]
        identity: Option<PathBuf>,
        /// Read the value from this file instead of stdin.
        #[arg(long, conflicts_with = "value")]
        file: Option<PathBuf>,
        /// Provide the value inline (avoid: visible in shell history).
        #[arg(long)]
        value: Option<String>,
        /// Optional note about the secret, stored encrypted for the same recipients. Omit
        /// to keep any existing description; pass an empty string to clear it.
        #[arg(long)]
        description: Option<String>,
    },
    /// Give members access to a specific secret (re-encrypts it without changing the value).
    Grant {
        /// Secret name.
        name: String,
        /// Member(s) to add (comma-separated or repeated).
        #[arg(long, required = true, value_name = "MEMBER", value_delimiter = ',', action = clap::ArgAction::Append)]
        to: Vec<String>,
        /// SSH private key to decrypt the secret with (default: your key in ~/.ssh).
        #[arg(long, short)]
        identity: Option<PathBuf>,
    },
    /// Remove members from a specific secret's recipients (re-encrypts it).
    Revoke {
        /// Secret name.
        name: String,
        /// Member(s) to remove (comma-separated or repeated).
        #[arg(long, required = true, value_name = "MEMBER", value_delimiter = ',', action = clap::ArgAction::Append)]
        from: Vec<String>,
        /// SSH private key to decrypt the secret with (default: your key in ~/.ssh).
        #[arg(long, short)]
        identity: Option<PathBuf>,
    },
    /// Decrypt a secret and write it to stdout.
    Get {
        /// Secret name to decrypt.
        name: String,
        /// SSH private key to decrypt with (default: your key in ~/.ssh).
        #[arg(long, short)]
        identity: Option<PathBuf>,
    },
    /// List stored secrets.
    Ls {
        /// Also show each secret's description (decrypts them with your SSH key).
        #[arg(long, short)]
        descriptions: bool,
        /// Also show each secret's recipient policy (decrypts the blobs with your SSH key).
        #[arg(long, short = 'r')]
        recipients: bool,
        /// SSH private key to decrypt with (default: your key in ~/.ssh). Only used with
        /// `--descriptions` or `--recipients`.
        #[arg(long, short)]
        identity: Option<PathBuf>,
    },
    /// Remove a stored secret.
    Rm {
        /// Secret name to remove.
        name: String,
    },
    /// Re-encrypt every secret for the current member set.
    Rekey {
        /// SSH private key to decrypt existing secrets with.
        #[arg(long, short)]
        identity: Option<PathBuf>,
        /// Also re-encrypt blobs written before 0.7, which carry no vault binding. Without
        /// this flag `rekey` stops and lists them — check that every name is one you expect
        /// here, since an unexpected one may have been planted from another vault.
        #[arg(long)]
        migrate_legacy: bool,
    },
}

#[derive(Debug, Subcommand)]
enum MemberCommand {
    /// Register a member from an SSH public key.
    Add {
        /// Member name.
        name: String,
        /// Path to an SSH public key, or `-` for stdin (default: your ~/.ssh/*.pub).
        #[arg(long)]
        key: Option<PathBuf>,
        /// SSH private key to sign the updated member list with (default: your ~/.ssh key).
        #[arg(long, short)]
        identity: Option<PathBuf>,
    },
    /// List members.
    Ls,
    /// Remove a member (run `rekey` afterwards to revoke access to existing secrets).
    Rm {
        /// Member name to remove.
        name: String,
        /// SSH private key to sign the updated member list with (default: your ~/.ssh key).
        #[arg(long, short)]
        identity: Option<PathBuf>,
    },
    /// Review and sign the current member list as-is. Needed for a vault that predates
    /// signing or whose signature was removed; `member add`/`rm` sign automatically.
    Sign {
        /// SSH private key to sign with (default: your ~/.ssh key).
        #[arg(long, short)]
        identity: Option<PathBuf>,
        /// Skip the interactive confirmation (for scripts — review `member ls` first).
        #[arg(long, short)]
        yes: bool,
    },
}

#[derive(Debug, Subcommand)]
enum TrustCommand {
    /// Pin (or re-pin) this machine's trusted signing authority for the vault.
    Accept {
        /// Fingerprint to trust (default: the key that signed the current member list).
        fingerprint: Option<String>,
    },
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    let sel = cli.vault.as_deref();
    match cli.command {
        Command::Init => cmd_init(),
        Command::Connect { path, name } => cmd_connect(path.as_deref(), name),
        Command::Disconnect { name } => cmd_disconnect(&name),
        Command::Vaults => cmd_vaults(),
        Command::Trust { action } => cmd_trust(sel, action),
        Command::Git { args } => cmd_git(sel, &args),
        Command::Member(MemberCommand::Add {
            name,
            key,
            identity,
        }) => cmd_member_add(sel, &name, key.as_deref(), identity.as_deref()),
        Command::Member(MemberCommand::Ls) => cmd_member_ls(sel),
        Command::Member(MemberCommand::Rm { name, identity }) => {
            cmd_member_rm(sel, &name, identity.as_deref())
        }
        Command::Member(MemberCommand::Sign { identity, yes }) => {
            cmd_member_sign(sel, identity.as_deref(), yes)
        }
        Command::Add {
            name,
            to,
            identity,
            file,
            value,
            description,
        } => cmd_add(
            sel,
            &name,
            AddOptions {
                file: file.as_deref(),
                value,
                description: description.as_deref(),
                to: &to,
                identity,
            },
        ),
        Command::Grant { name, to, identity } => cmd_grant(sel, &name, &to, identity),
        Command::Revoke {
            name,
            from,
            identity,
        } => cmd_revoke(sel, &name, &from, identity),
        Command::Get { name, identity } => cmd_get(sel, &name, identity),
        Command::Ls {
            descriptions,
            recipients,
            identity,
        } => cmd_ls(sel, descriptions, recipients, identity.as_deref()),
        Command::Rm { name } => cmd_rm(sel, &name),
        Command::Rekey {
            identity,
            migrate_legacy,
        } => cmd_rekey(sel, identity, migrate_legacy),
    }
}

fn cmd_init() -> Result<()> {
    let vault = Vault::init(&std::env::current_dir()?)?;
    let name = default_vault_name(vault.root());
    Registry::load()?.connect(&name, vault.root())?;
    maybe_autocommit(&vault, "sshare: initialize vault");
    println!(
        "Initialized empty sshare vault in {}",
        vault.root().display()
    );
    println!("Connected as '{name}' — usable from anywhere with --vault {name}.");
    println!("Next steps:");
    println!("  sshare member add <you> --key ~/.ssh/id_ed25519.pub");
    println!("  printf 's3cret' | sshare add my-secret");
    Ok(())
}

fn cmd_connect(path: Option<&Path>, name: Option<String>) -> Result<()> {
    let vault = match path {
        Some(p) => Vault::find_from(p)
            .with_context(|| format!("no sshare vault at or above {}", p.display()))?,
        None => {
            Vault::discover().context("not inside a vault — pass a PATH, or run 'sshare init'")?
        }
    };
    let root = vault.root();
    let name = name.unwrap_or_else(|| default_vault_name(root));
    Registry::load()?.connect(&name, root)?;
    println!("Connected vault '{name}' -> {}", root.display());
    Ok(())
}

fn cmd_disconnect(name: &str) -> Result<()> {
    Registry::load()?.disconnect(name)?;
    println!("Disconnected '{name}'. No files were deleted.");
    Ok(())
}

fn cmd_vaults() -> Result<()> {
    let registry = Registry::load()?;
    let vaults = registry.list();
    if vaults.is_empty() {
        println!("(no connected vaults — run 'sshare connect' in a vault, or 'sshare init')");
        return Ok(());
    }
    let current = Vault::discover()
        .ok()
        .and_then(|v| v.root().canonicalize().ok());
    for vault in vaults {
        let status = if Vault::open(&vault.path).is_err() {
            "missing"
        } else if current.as_deref() == Some(vault.path.as_path()) {
            "current"
        } else {
            "ok"
        };
        println!("{:<20} {status:<8} {}", vault.name, vault.path.display());
    }
    Ok(())
}

fn cmd_trust(selector: Option<&str>, action: Option<TrustCommand>) -> Result<()> {
    if let Some(TrustCommand::Accept { fingerprint }) = action {
        cmd_trust_accept(selector, fingerprint)
    } else {
        cmd_trust_show(selector)
    }
}

fn cmd_trust_show(selector: Option<&str>) -> Result<()> {
    let vault = resolve_vault(selector)?;
    let vault_id = vault.vault_id()?;
    println!("vault id: {vault_id}");
    if let Some(sig) = vault.read_members_sig()? {
        let status = sign::verify(&vault.canonical_members()?, &sig).map_or_else(
            |e| format!("members signature INVALID: {e}"),
            |fp| format!("members signed by: {fp}"),
        );
        println!("{status}");
    } else {
        println!("members are not signed yet");
    }
    if let Some(fp) = TrustStore::load()?.pinned(&vault_id) {
        println!("pinned authority: {fp}");
    } else {
        println!("pinned authority: (none — run 'sshare trust accept')");
    }
    Ok(())
}

fn cmd_trust_accept(selector: Option<&str>, fingerprint: Option<String>) -> Result<()> {
    let vault = resolve_vault(selector)?;
    let vault_id = vault.vault_id()?;
    let fingerprint = if let Some(fp) = fingerprint {
        fp
    } else {
        let sig = vault
            .read_members_sig()?
            .ok_or_else(|| anyhow!("members are not signed yet — nothing to accept"))?;
        sign::verify(&vault.canonical_members()?, &sig)
            .context("the current member-list signature is invalid; refusing to pin it")?
    };
    TrustStore::load()?.pin(&vault_id, &fingerprint)?;
    println!("Pinned signing authority {fingerprint} for this vault.");
    Ok(())
}

/// Proof, obtained *before* anything is written, that a key may change this vault's
/// membership right now.
#[derive(Debug)]
struct MembershipAuthority {
    /// The maintainer's loaded (passphrase-decrypted) signing key.
    signer: sign::Signer,
    /// Its SHA-256 fingerprint — what gets pinned and printed.
    fingerprint: String,
}

/// Verifies the caller may change membership, without touching the vault.
///
/// The current member list must carry a valid signature by this machine's pinned authority,
/// and the caller's key must be that authority. Checking *before* mutating matters: a
/// committer can drop an unsigned `.pub` into `.sshare/members/`, and re-signing whatever
/// happens to be on disk would launder it into a legitimately signed set the next time the
/// maintainer adds or removes anyone. The one exception is bootstrap — an unsigned vault
/// with no members yet (fresh `init`) — where the caller becomes the authority. An unsigned
/// vault that already has members must be reviewed and signed explicitly (`member sign`).
fn authorize_membership_change(
    vault: &Vault,
    identity: Option<&Path>,
) -> Result<MembershipAuthority> {
    let identity = resolve_identity(identity.map(Path::to_path_buf))?;
    let fingerprint = sign::fingerprint_of(&identity)?;
    if vault.read_members_sig()?.is_some() {
        verify_members_trusted(vault)?;
    } else if !vault.members()?.is_empty() {
        bail!(
            "this vault's member list has members but no signature — either it predates \
             signing or members.sig was removed.\n\
             Review 'sshare member ls', then sign it explicitly with 'sshare member sign'."
        );
    }
    let vault_id = vault.vault_id()?;
    require_maintainer(TrustStore::load()?.pinned(&vault_id), &fingerprint)?;
    // Load (and decrypt) the signing key only after authorization succeeds, but before the
    // caller mutates the member set — so a passphrase mistype fails here, never after the
    // set has changed with only the re-sign left to strand a stale signature.
    let signer = sign::load_signer(&identity)?;
    Ok(MembershipAuthority {
        signer,
        fingerprint,
    })
}

/// Refuses any key other than the pinned authority (no pin yet = about to become it).
fn require_maintainer(pinned: Option<&str>, fingerprint: &str) -> Result<()> {
    match pinned {
        Some(pinned) if pinned != fingerprint => bail!(
            "only this vault's maintainer ({pinned}) can change membership; your key is {fingerprint}"
        ),
        _ => Ok(()),
    }
}

/// Signs `canonical` — the exact member bytes the caller just verified or displayed — with
/// the authority's key, and pins that key on this machine if none is pinned yet (the first
/// signer establishes the authority). Taking the bytes as an argument (rather than re-reading
/// them here) keeps signing bound to what was reviewed, closing the window between a
/// confirmation prompt and the write.
fn sign_members(vault: &Vault, auth: &MembershipAuthority, canonical: &[u8]) -> Result<()> {
    let sig = auth.signer.sign(canonical)?;
    vault.write_members_sig(&sig)?;
    let vault_id = vault.vault_id()?;
    let mut trust = TrustStore::load()?;
    if trust.pinned(&vault_id).is_none() {
        trust.pin(&vault_id, &auth.fingerprint)?;
    }
    Ok(())
}

/// Prints each member with the SHA-256 fingerprint of their key, as `ssh-keygen -l` shows
/// it — so what was signed can be checked against what teammates actually sent.
fn print_member_set(members: &[Member]) -> Result<()> {
    for member in members {
        let fp = sign::pubkey_fingerprint(&member.pubkey)
            .with_context(|| format!("member '{}' has an unreadable public key", member.name))?;
        println!("  {:<24} {fp}", member.name);
    }
    Ok(())
}

/// Asks a yes/no question on the terminal; refuses when there is no terminal to ask on.
fn confirm(question: &str) -> Result<()> {
    if !std::io::stdin().is_terminal() {
        bail!(
            "{question} — no terminal to confirm on. Review the list above and re-run with --yes."
        );
    }
    eprint!("{question} [y/N] ");
    let mut answer = String::new();
    std::io::stdin()
        .read_line(&mut answer)
        .context("failed to read confirmation")?;
    if matches!(answer.trim(), "y" | "Y" | "yes" | "YES") {
        Ok(())
    } else {
        bail!("aborted — nothing was signed")
    }
}

/// Verifies the vault's member set is signed by this machine's pinned authority. Hard-fails
/// if the list is unsigned, the signature is invalid, or the signer is not the pinned key.
fn verify_members_trusted(vault: &Vault) -> Result<()> {
    let sig = vault.read_members_sig()?.ok_or_else(|| {
        anyhow!(
            "this vault's member list is not signed — a maintainer must review and sign it ('sshare member sign')"
        )
    })?;
    let signer = sign::verify(&vault.canonical_members()?, &sig).context(
        "the member list signature is invalid — the members file may have been tampered with",
    )?;
    let vault_id = vault.vault_id()?;
    match TrustStore::load()?.pinned(&vault_id) {
        Some(pinned) if pinned == signer => Ok(()),
        Some(pinned) => bail!(
            "the member list is signed by {signer}, but this vault's pinned authority is {pinned} — possible tampering.\nIf the maintainer key legitimately changed: 'sshare trust accept {signer}'."
        ),
        None => bail!(
            "this vault's signing authority ({signer}) is not yet trusted on this machine.\nVerify it out-of-band, then run 'sshare trust accept {signer}'."
        ),
    }
}

fn cmd_git(selector: Option<&str>, args: &[String]) -> Result<()> {
    let vault = resolve_vault(selector)?;
    let code = git::passthrough(vault.root(), args)?;
    if code != 0 {
        std::process::exit(code);
    }
    Ok(())
}

/// Returns true if autocommit is disabled via `SSHARE_NO_AUTOCOMMIT`.
fn autocommit_disabled() -> bool {
    std::env::var("SSHARE_NO_AUTOCOMMIT").is_ok_and(|v| !v.is_empty() && v != "0")
}

/// Commits the vault change if it's a git repo and autocommit isn't disabled. Warns instead
/// of failing — the mutation already succeeded on disk, so a commit hiccup must not lose it.
fn maybe_autocommit(vault: &Vault, message: &str) {
    if autocommit_disabled() || !git::is_repo(vault.root()) {
        return;
    }
    if let Err(e) = git::autocommit(vault.root(), message) {
        eprintln!("warning: change saved but not committed ({e}). Commit it manually.");
    }
}

/// Resolves which vault a command should act on.
///
/// Order: `--vault`/`$SSHARE_VAULT` name → the vault in the current directory → the only
/// connected vault → otherwise an error listing the connected vaults.
fn resolve_vault(selector: Option<&str>) -> Result<Vault> {
    let name = selector
        .map(str::to_owned)
        .or_else(|| std::env::var("SSHARE_VAULT").ok())
        .filter(|s| !s.is_empty());

    if let Some(name) = name {
        let registry = Registry::load()?;
        let path = registry
            .path_of(&name)
            .ok_or_else(|| anyhow!("no connected vault named '{name}' — see 'sshare vaults'"))?
            .to_path_buf();
        return Vault::open(&path).with_context(|| {
            format!(
                "vault '{name}' is registered at {} but is missing — reconnect it",
                path.display()
            )
        });
    }

    match Vault::discover() {
        Ok(vault) => Ok(vault),
        Err(discover_err) => {
            let registry = Registry::load()?;
            match registry.list() {
                [] => Err(discover_err),
                [only] => Vault::open(&only.path).with_context(|| {
                    format!(
                        "the only connected vault '{}' is missing at {} — reconnect it",
                        only.name,
                        only.path.display()
                    )
                }),
                many => {
                    let names: Vec<&str> = many.iter().map(|v| v.name.as_str()).collect();
                    bail!(
                        "not inside a vault — pass --vault <name> (connected: {})",
                        names.join(", ")
                    )
                }
            }
        }
    }
}

/// Derives a default registry name from a vault directory, sanitized to the allowed
/// charset (letters, digits, `-`, `_`, `.`), falling back to `vault`.
fn default_vault_name(root: &Path) -> String {
    let raw = root.file_name().and_then(|s| s.to_str()).unwrap_or("vault");
    let sanitized: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') {
                c
            } else {
                '-'
            }
        })
        .collect();
    let trimmed = sanitized.trim_matches(['-', '.']);
    if trimmed.is_empty() {
        "vault".to_owned()
    } else {
        trimmed.to_owned()
    }
}

fn cmd_member_add(
    selector: Option<&str>,
    name: &str,
    key: Option<&Path>,
    identity: Option<&Path>,
) -> Result<()> {
    let vault = resolve_vault(selector)?;
    // Authorize before reading the key or touching the vault, so a refused attempt leaves
    // no stray `.pub` behind.
    let auth = authorize_membership_change(&vault, identity)?;
    let pubkey = match key {
        Some(p) if p == Path::new("-") => read_stdin_string()?,
        Some(p) => read_pubkey_file(p)?,
        None => read_pubkey_file(&default_pubkey()?)?,
    };
    vault.add_member(name, pubkey.trim())?;
    let canonical = vault.canonical_members()?;
    sign_members(&vault, &auth, &canonical)?;
    maybe_autocommit(&vault, &format!("sshare: add member {name}"));
    let members = vault.members()?;
    println!(
        "Added member '{name}' and re-signed the member list ({} member(s)):",
        members.len()
    );
    print_member_set(&members)?;
    println!(
        "Run 'sshare rekey' to grant them access to existing secrets shared with all members."
    );
    Ok(())
}

fn cmd_member_ls(selector: Option<&str>) -> Result<()> {
    let members = resolve_vault(selector)?.members()?;
    if members.is_empty() {
        println!("(no members yet — add one with 'sshare member add')");
        return Ok(());
    }
    for member in members {
        let mut fields = member.pubkey.split_whitespace();
        let kind = fields.next().unwrap_or("?");
        let comment = fields.nth(1).unwrap_or("");
        println!("{:<24} {kind} {comment}", member.name);
    }
    Ok(())
}

fn cmd_member_rm(selector: Option<&str>, name: &str, identity: Option<&Path>) -> Result<()> {
    let vault = resolve_vault(selector)?;
    let auth = authorize_membership_change(&vault, identity)?;
    vault.remove_member(name)?;
    let canonical = vault.canonical_members()?;
    sign_members(&vault, &auth, &canonical)?;
    maybe_autocommit(&vault, &format!("sshare: remove member {name}"));
    let members = vault.members()?;
    println!(
        "Removed member '{name}' and re-signed the member list ({} member(s)):",
        members.len()
    );
    print_member_set(&members)?;
    println!(
        "Run 'sshare rekey' so existing secrets are no longer encrypted to them — this also \
         prunes them from per-secret recipient lists."
    );
    println!("Then rotate any secrets they could read — they may already have copies.");
    Ok(())
}

/// Signs the member list exactly as it is on disk, after showing it. This is the only path
/// that signs an *unverified* set, so it is explicit: the maintainer sees every name and key
/// fingerprint and confirms. Use it for a vault from before signing, or to recover after a
/// tampered list has been cleaned up.
fn cmd_member_sign(selector: Option<&str>, identity: Option<&Path>, yes: bool) -> Result<()> {
    let vault = resolve_vault(selector)?;
    let identity = resolve_identity(identity.map(Path::to_path_buf))?;
    let fingerprint = sign::fingerprint_of(&identity)?;
    let vault_id = vault.vault_id()?;
    let pinned = TrustStore::load()?.pinned(&vault_id).map(str::to_owned);
    require_maintainer(pinned.as_deref(), &fingerprint)?;
    let members = vault.members()?;
    if members.is_empty() {
        bail!("no members to sign — add one with 'sshare member add'");
    }
    // Capture the exact bytes we verify, show, and sign, so a concurrent fetch during the
    // confirmation prompt cannot swap in a set the maintainer never reviewed.
    let canonical = vault.canonical_members()?;
    match vault.read_members_sig()? {
        None => println!("The member list is not signed yet."),
        Some(sig) => match sign::verify(&canonical, &sig) {
            Ok(signer) => {
                // Already validly signed. `member sign` recovers an unsigned or invalid
                // list; it must not let an unrelated key re-sign a good one and — on a
                // machine with no pin yet — hand authority to whoever runs it.
                if pinned.is_none() && signer != fingerprint {
                    bail!(
                        "this member list is already validly signed by {signer}.\n\
                         To adopt that authority on this machine, run \
                         'sshare trust accept {signer}'; to change it, sign with that key."
                    );
                }
                println!("The member list is currently signed by {signer}.");
            }
            Err(_) => println!(
                "The current signature is INVALID — the member files changed since it was made."
            ),
        },
    }
    println!(
        "About to sign this member list ({} member(s)) as {fingerprint}:",
        members.len()
    );
    print_member_set(&members)?;
    if pinned.is_none() {
        println!(
            "No authority is pinned here yet — signing pins {fingerprint} as this vault's \
             authority on this machine (TOFU); verify it out-of-band."
        );
    }
    if !yes {
        confirm("Sign this member list?")?;
    }
    let signer = sign::load_signer(&identity)?;
    let auth = MembershipAuthority {
        signer,
        fingerprint,
    };
    sign_members(&vault, &auth, &canonical)?;
    maybe_autocommit(&vault, "sshare: sign member list");
    println!("Signed the member list as {}.", auth.fingerprint);
    Ok(())
}

/// Options for `add`, bundled so the dispatcher call stays readable.
#[derive(Debug)]
struct AddOptions<'a> {
    file: Option<&'a Path>,
    value: Option<String>,
    description: Option<&'a str>,
    to: &'a [String],
    identity: Option<PathBuf>,
}

/// Joins member names for display, escaping control bytes (names can come from a decrypted
/// policy header in `ls --recipients`).
fn format_names(names: &[String]) -> String {
    names
        .iter()
        .map(|n| crypto::sanitize_for_display(n))
        .collect::<Vec<_>>()
        .join(", ")
}

/// Resolves the recipient policy for `add`: explicit `--to`, the stored policy on update,
/// or all members for a new secret. Returns the resolved set and whether it changed.
fn resolve_add_policy(
    vault: &Vault,
    name: &str,
    existed: bool,
    opts: &AddOptions<'_>,
    identity: Option<&Path>,
    vault_id: &str,
) -> Result<(ResolvedPolicy, bool)> {
    if !opts.to.is_empty() {
        return Ok((vault.policy_for_names(opts.to)?, true));
    }
    if !existed {
        return Ok((vault.all_recipients()?, false));
    }
    let identity =
        identity.context("internal error: identity required to read the access policy")?;
    let old = crypto::decrypt(
        &vault.read_secret(name)?,
        vault_id,
        Slot::Secret(name),
        identity,
    )
    .with_context(|| {
        format!(
            "cannot read the current access policy for '{name}' — if your key is not a \
             recipient, pass --to to set the recipients explicitly"
        )
    })?;
    match old.policy.unwrap_or(AccessPolicy::AllMembers) {
        AccessPolicy::AllMembers => Ok((vault.all_recipients()?, false)),
        AccessPolicy::Members(names) => {
            let resolved = vault.resolve_policy(&AccessPolicy::Members(names))?;
            if !resolved.missing.is_empty() {
                eprintln!(
                    "warning: '{name}' was shared with member(s) no longer in the vault — \
                     dropping: {}",
                    format_names(&resolved.missing)
                );
            }
            if resolved.names.is_empty() {
                bail!(
                    "'{name}' was shared only with members no longer in the vault; pass --to \
                     <members> to choose new recipients, or remove it with 'sshare rm {name}'"
                );
            }
            let changed = !resolved.missing.is_empty();
            Ok((resolved, changed))
        }
    }
}

/// Decrypts an existing description that must move to a new recipient policy, before any
/// write. Refuses a legacy (unbound) blob so `add` cannot launder it into a bound one.
fn prepare_description_reencryption(
    name: &str,
    opts: &AddOptions<'_>,
    existing_description: Option<&[u8]>,
    policy_changed: bool,
    vault_id: &str,
    identity: Option<&Path>,
) -> Result<Option<crypto::Plaintext>> {
    if opts.description.is_some() || !policy_changed {
        return Ok(None);
    }
    let Some(old_description) = existing_description else {
        return Ok(None);
    };
    let identity =
        identity.context("internal error: identity required to re-encrypt the description")?;
    let plain = crypto::decrypt(old_description, vault_id, Slot::Description(name), identity)
        .with_context(|| {
            format!(
                "cannot re-encrypt the existing description for '{name}' to the new recipients — \
             pass --description \"\" to clear it or --description <text> to replace it"
            )
        })?;
    if plain.binding == crypto::Binding::Legacy {
        bail!(
            "the description for '{name}' has no vault binding (written before 0.7, or not by \
             sshare).\nRe-encrypting it could bind planted ciphertext. Run 'sshare rekey \
             --migrate-legacy' after checking the names it lists, or replace it with \
             --description."
        );
    }
    Ok(Some(plain))
}

/// The recipients a description may be re-encrypted to: its *own* stored policy (after the
/// change the caller asked for), never wider than its secret's new recipients.
///
/// A description is a separate blob. Deriving its recipients from the secret blob alone would
/// let a committer who replaces or rolls back the *secret* widen who can read the *note* the
/// next time a legitimate recipient runs `rekey`/`grant`/`revoke`.
fn description_policy(
    vault: &Vault,
    name: &str,
    own: &AccessPolicy,
    secret: &ResolvedPolicy,
) -> Result<ResolvedPolicy> {
    let resolved = match (own, &secret.policy) {
        (AccessPolicy::AllMembers, policy) => vault.resolve_policy(policy)?,
        (AccessPolicy::Members(names), AccessPolicy::AllMembers) => {
            vault.resolve_policy(&AccessPolicy::Members(names.clone()))?
        }
        (AccessPolicy::Members(names), AccessPolicy::Members(_)) => {
            let narrowed = names
                .iter()
                .filter(|n| secret.names.contains(n))
                .cloned()
                .collect();
            vault.resolve_policy(&AccessPolicy::Members(narrowed))?
        }
    };
    if resolved.names.is_empty() {
        bail!(
            "the description for '{name}' would have no recipients — its own recipient list \
             does not overlap the secret's. Replace it ('sshare add {name} --to <members> \
             --description <text>') or clear it ('--description \"\"'), then retry."
        );
    }
    Ok(resolved)
}

/// A description's stored policy; a 0.7/legacy note (no policy) counts as all members.
fn own_policy(plain: &crypto::Plaintext) -> AccessPolicy {
    plain.policy.clone().unwrap_or(AccessPolicy::AllMembers)
}

fn cmd_add(selector: Option<&str>, name: &str, opts: AddOptions<'_>) -> Result<()> {
    let vault = resolve_vault(selector)?;
    verify_members_trusted(&vault)?;
    let existed = vault.has_secret(name);
    let vault_id = vault.vault_id()?;
    let existing_description = if existed {
        vault.read_description(name)?
    } else {
        None
    };

    // Reading an existing policy (and re-encrypting an existing description) needs the
    // caller's key. A new secret, or an explicit --to, does not.
    let needs_identity = existed
        && (opts.to.is_empty() || (opts.description.is_none() && existing_description.is_some()));
    let identity = if needs_identity {
        Some(resolve_identity(opts.identity.clone())?)
    } else {
        None
    };

    // Decide the recipient policy. With --to the caller states it explicitly; otherwise an
    // update preserves the stored policy (which requires decrypting the old blob), and a new
    // secret defaults to all members.
    let (resolved, policy_changed) =
        resolve_add_policy(&vault, name, existed, &opts, identity.as_deref(), &vault_id)?;
    if resolved.recipients().is_empty() {
        bail!("no members yet — add at least one with 'sshare member add' before storing secrets");
    }
    if existed && opts.to.is_empty() {
        // The inherited list comes from the current blob, which anyone with repo write access
        // could have replaced or rolled back. Say who will get the new value *before* it is
        // read, so a surprise can be aborted (Ctrl-C) or overridden with --to.
        eprintln!(
            "Updating '{name}', keeping its current recipients: {} (pass --to to choose \
             explicitly)",
            describe_resolved(&resolved)
        );
    }

    // If the recipient policy changes, an existing description must move with it — decrypt
    // it *before* writing anything, so a legacy/unreadable note cannot leave a half-updated
    // secret behind. `--description` replaces or clears the note instead.
    let reencrypted_description = prepare_description_reencryption(
        name,
        &opts,
        existing_description.as_deref(),
        policy_changed,
        &vault_id,
        identity.as_deref(),
    )?;
    // Where the kept description goes: an explicit --to is the caller's deliberate choice;
    // an inherited policy may only narrow the note, never widen it.
    let description_target = match &reencrypted_description {
        None => None,
        Some(_) if !opts.to.is_empty() => Some(vault.resolve_policy(&resolved.policy)?),
        Some(plain) => Some(description_policy(
            &vault,
            name,
            &own_policy(plain),
            &resolved,
        )?),
    };

    let plaintext = match (opts.file, opts.value) {
        (Some(path), None) => {
            std::fs::read(path).with_context(|| format!("cannot read {}", path.display()))?
        }
        (None, Some(inline)) => inline.into_bytes(),
        (None, None) => read_secret_value(name)?,
        (Some(_), Some(_)) => unreachable!("clap marks --file and --value as conflicting"),
    };
    let blob = crypto::encrypt(
        &plaintext,
        &vault_id,
        Slot::Secret(name),
        &resolved.policy,
        resolved.recipients(),
    )?;
    vault.write_secret(name, &blob)?;

    // --description sets/clears/leaves the note: a non-empty value (re)writes it (encrypted),
    // an empty string clears it, and omitting the flag keeps any existing one — re-encrypted
    // to the new recipients when the policy changed.
    match opts.description {
        Some("") => vault.remove_description(name)?,
        Some(text) => {
            let desc_blob = crypto::encrypt(
                text.as_bytes(),
                &vault_id,
                Slot::Description(name),
                &resolved.policy,
                resolved.recipients(),
            )?;
            vault.write_description(name, &desc_blob)?;
        }
        None => {
            if let (Some(description), Some(target)) =
                (&reencrypted_description, &description_target)
            {
                let desc_blob = crypto::encrypt(
                    &description.bytes,
                    &vault_id,
                    Slot::Description(name),
                    &target.policy,
                    target.recipients(),
                )?;
                vault.write_description(name, &desc_blob)?;
            }
        }
    }

    let verb = if existed { "update" } else { "add" };
    maybe_autocommit(&vault, &format!("sshare: {verb} secret {name}"));
    println!(
        "Stored '{name}', encrypted for {}.",
        describe_resolved(&resolved)
    );
    Ok(())
}

/// "all N member(s): a, b" or "N member(s): a, b" — always naming who can read it.
fn describe_resolved(resolved: &ResolvedPolicy) -> String {
    let all = if resolved.policy == AccessPolicy::AllMembers {
        "all "
    } else {
        ""
    };
    format!(
        "{all}{} member(s): {}",
        resolved.names.len(),
        format_names(&resolved.names)
    )
}

/// Decrypts a secret and its description for an access-management command (`grant` /
/// `revoke`). Refuses a legacy (unbound) blob: re-encrypting one is exactly what
/// `rekey --migrate-legacy` gates behind an explicit review, so these commands must not
/// launder it.
fn decrypt_for_management(
    vault: &Vault,
    name: &str,
    vault_id: &str,
    identity: &Path,
) -> Result<(crypto::Plaintext, Option<crypto::Plaintext>)> {
    let secret = crypto::decrypt(
        &vault.read_secret(name)?,
        vault_id,
        Slot::Secret(name),
        identity,
    )
    .with_context(|| format!("cannot read '{name}' — is your SSH key a recipient?"))?;
    if secret.binding == crypto::Binding::Legacy {
        bail!(
            "'{name}' has no vault binding (written before 0.7, or not by sshare).\n\
             Re-encrypting it could bind planted ciphertext. Run 'sshare rekey \
             --migrate-legacy' after checking the names it lists, then retry."
        );
    }
    let description = match vault.read_description(name)? {
        Some(blob) => {
            let plain = crypto::decrypt(&blob, vault_id, Slot::Description(name), identity)
                .with_context(|| format!("cannot read the description for '{name}'"))?;
            if plain.binding == crypto::Binding::Legacy {
                bail!(
                    "the description for '{name}' has no vault binding (written before 0.7, \
                     or not by sshare).\nRe-encrypting it could bind planted ciphertext. Run \
                     'sshare rekey --migrate-legacy' after checking the names it lists, then \
                     retry."
                );
            }
            Some(plain)
        }
        None => None,
    };
    Ok((secret, description))
}

/// Re-encrypts an existing secret to `resolved` and its description to its own target
/// policy, leaving the values unchanged.
fn write_reencrypted(
    vault: &Vault,
    name: &str,
    secret: &crypto::Plaintext,
    description: Option<(&crypto::Plaintext, &ResolvedPolicy)>,
    vault_id: &str,
    resolved: &ResolvedPolicy,
) -> Result<()> {
    // Encrypt both blobs before writing either, so a crypto error cannot leave the secret
    // updated and its description stale.
    let secret_blob = crypto::encrypt(
        &secret.bytes,
        vault_id,
        Slot::Secret(name),
        &resolved.policy,
        resolved.recipients(),
    )?;
    let description_blob = description
        .map(|(description, target)| {
            crypto::encrypt(
                &description.bytes,
                vault_id,
                Slot::Description(name),
                &target.policy,
                target.recipients(),
            )
        })
        .transpose()?;
    vault.write_secret(name, &secret_blob)?;
    if let Some(blob) = description_blob {
        vault.write_description(name, &blob)?;
    }
    Ok(())
}

fn cmd_grant(
    selector: Option<&str>,
    name: &str,
    members: &[String],
    identity: Option<PathBuf>,
) -> Result<()> {
    let vault = resolve_vault(selector)?;
    verify_members_trusted(&vault)?;
    let vault_id = vault.vault_id()?;
    let identity = resolve_identity(identity)?;
    let (secret, description) = decrypt_for_management(&vault, name, &vault_id, &identity)?;
    let current = match secret.policy.as_ref() {
        Some(AccessPolicy::Members(names)) => names.clone(),
        None | Some(AccessPolicy::AllMembers) => bail!(
            "'{name}' is shared with all members already. To give a new person access, add \
             them as a vault member ('sshare member add') and run 'sshare rekey'; to make \
             this secret explicit, use 'sshare revoke' first."
        ),
    };
    // A typo must not silently grant less (or more) than asked.
    let requested = vault.policy_for_names(members)?;
    let mut desired = current;
    desired.extend(requested.names.iter().cloned());
    desired.sort();
    desired.dedup();
    let resolved = vault.resolve_policy(&AccessPolicy::Members(desired))?;
    if !resolved.missing.is_empty() {
        eprintln!(
            "warning: dropping member(s) no longer in the vault from '{name}': {}",
            format_names(&resolved.missing)
        );
    }
    if resolved.names.is_empty() {
        bail!("'{name}' would have no recipients — nothing was changed");
    }
    // Apply the same change to the description's *own* list, so a replaced secret blob
    // cannot widen the note.
    let description_target = description
        .as_ref()
        .map(|plain| {
            let own = match own_policy(plain) {
                AccessPolicy::Members(mut names) => {
                    names.extend(requested.names.iter().cloned());
                    AccessPolicy::Members(names)
                }
                AccessPolicy::AllMembers => AccessPolicy::AllMembers,
            };
            description_policy(&vault, name, &own, &resolved)
        })
        .transpose()?;
    write_reencrypted(
        &vault,
        name,
        &secret,
        description.as_ref().zip(description_target.as_ref()),
        &vault_id,
        &resolved,
    )?;
    maybe_autocommit(
        &vault,
        &format!(
            "sshare: grant access to {name} for {}",
            requested.names.join(",")
        ),
    );
    println!(
        "Granted access to '{name}' for: {}",
        format_names(&requested.names)
    );
    println!("Recipients: {}", format_names(&resolved.names));
    Ok(())
}

fn cmd_revoke(
    selector: Option<&str>,
    name: &str,
    members: &[String],
    identity: Option<PathBuf>,
) -> Result<()> {
    let vault = resolve_vault(selector)?;
    verify_members_trusted(&vault)?;
    let vault_id = vault.vault_id()?;
    let identity = resolve_identity(identity)?;
    let (secret, description) = decrypt_for_management(&vault, name, &vault_id, &identity)?;
    let (current, was_all) = match secret.policy.as_ref() {
        Some(AccessPolicy::Members(names)) => (names.clone(), false),
        None | Some(AccessPolicy::AllMembers) => (vault.all_recipients()?.names, true),
    };
    let requested = vault.policy_for_names(members)?;
    for member in &requested.names {
        if !current.contains(member) {
            bail!("member '{member}' does not have access to '{name}'");
        }
    }
    let remaining = current
        .into_iter()
        .filter(|member| !requested.names.contains(member))
        .collect::<Vec<_>>();
    if remaining.is_empty() {
        bail!(
            "revoking would leave '{name}' with no recipients — remove it with \
             'sshare rm {name}' instead"
        );
    }
    let resolved = vault.resolve_policy(&AccessPolicy::Members(remaining))?;
    if !resolved.missing.is_empty() {
        eprintln!(
            "warning: dropping member(s) no longer in the vault from '{name}': {}",
            format_names(&resolved.missing)
        );
    }
    if resolved.names.is_empty() {
        bail!("'{name}' would have no recipients — nothing was changed");
    }
    let description_target = description
        .as_ref()
        .map(|plain| {
            let own = match own_policy(plain) {
                AccessPolicy::Members(names) => AccessPolicy::Members(
                    names
                        .into_iter()
                        .filter(|member| !requested.names.contains(member))
                        .collect(),
                ),
                AccessPolicy::AllMembers => AccessPolicy::AllMembers,
            };
            description_policy(&vault, name, &own, &resolved)
        })
        .transpose()?;
    write_reencrypted(
        &vault,
        name,
        &secret,
        description.as_ref().zip(description_target.as_ref()),
        &vault_id,
        &resolved,
    )?;
    maybe_autocommit(
        &vault,
        &format!(
            "sshare: revoke access to {name} from {}",
            requested.names.join(",")
        ),
    );
    println!(
        "Revoked access to '{name}' for: {}",
        format_names(&requested.names)
    );
    println!("Recipients: {}", format_names(&resolved.names));
    if was_all {
        println!(
            "Note: '{name}' now has an explicit recipient list and no longer follows vault \
             membership changes."
        );
    }
    // Rotate with an explicit --to: an update without it inherits the policy from whatever
    // blob is on disk then, which a committer could have rolled back to the pre-revoke one.
    println!(
        "Anyone who could read it before may already have a copy — rotate the value if it \
         was sensitive:\n  sshare add {name} --to {}",
        resolved.names.join(",")
    );
    Ok(())
}

/// The vault id for a read-only command. A missing or corrupt id must not block reading a
/// legacy (unbound) secret — those carry no id — so we warn and fall back to an id that
/// matches nothing, which still refuses any vault-bound blob. Encrypt paths keep the strict
/// `vault.vault_id()?`, since they must bind to a real id.
fn read_only_vault_id(vault: &Vault) -> String {
    match vault.vault_id() {
        Ok(id) => id,
        Err(e) => {
            eprintln!("warning: {e:#}");
            String::new()
        }
    }
}

fn cmd_get(selector: Option<&str>, name: &str, identity: Option<PathBuf>) -> Result<()> {
    let vault = resolve_vault(selector)?;
    let blob = vault.read_secret(name)?;
    let identity = resolve_identity(identity)?;
    // A legacy (unbound) blob still reads fine; only a blob bound to *another* vault is
    // refused — see `crypto::decrypt`.
    let plaintext = crypto::decrypt(
        &blob,
        &read_only_vault_id(&vault),
        Slot::Secret(name),
        &identity,
    )?;
    std::io::stdout().write_all(&plaintext.bytes)?;
    Ok(())
}

/// Renders a decrypted recipient policy. Explicit names are untrusted ciphertext content,
/// so they go through [`format_names`].
fn describe_policy(policy: Option<&AccessPolicy>) -> String {
    match policy {
        None => "all members (legacy)".to_owned(),
        Some(AccessPolicy::AllMembers) => "all members".to_owned(),
        Some(AccessPolicy::Members(names)) if names.is_empty() => "(none)".to_owned(),
        Some(AccessPolicy::Members(names)) => format_names(names),
    }
}

fn cmd_ls(
    selector: Option<&str>,
    descriptions: bool,
    recipients: bool,
    identity: Option<&Path>,
) -> Result<()> {
    let vault = resolve_vault(selector)?;
    let names = vault.secret_names()?;
    if names.is_empty() {
        println!("(no secrets yet — store one with 'sshare add <name>')");
        return Ok(());
    }
    if !descriptions && !recipients {
        for name in names {
            println!("{name}");
        }
        return Ok(());
    }
    // Resolve the identity lazily: plain `ls` needs no key, and a secret without a
    // description needs none for `--descriptions` either, so only ask once something must
    // be decrypted.
    let mut id: Option<PathBuf> = None;
    let vault_id = read_only_vault_id(&vault);
    for name in names {
        let access = if recipients {
            if id.is_none() {
                id = Some(resolve_identity(identity.map(Path::to_path_buf))?);
            }
            // Degrade per-secret, like descriptions: one blob we can't decrypt (not a
            // recipient, stale, or bound elsewhere) must not abort the whole listing.
            let identity = id.as_deref().expect("identity resolved");
            match crypto::decrypt(
                &vault.read_secret(&name)?,
                &vault_id,
                Slot::Secret(&name),
                identity,
            ) {
                Ok(plaintext) => Some(describe_policy(plaintext.policy.as_ref())),
                Err(e) => {
                    eprintln!("warning: cannot decrypt '{name}' to show its recipients: {e:#}");
                    Some("(cannot decrypt)".to_owned())
                }
            }
        } else {
            None
        };
        let note = if descriptions {
            match vault.read_description(&name)? {
                None => None,
                Some(blob) => {
                    if id.is_none() {
                        id = Some(resolve_identity(identity.map(Path::to_path_buf))?);
                    }
                    let identity = id.as_deref().expect("identity resolved");
                    match crypto::decrypt(&blob, &vault_id, Slot::Description(&name), identity) {
                        Ok(plaintext) => {
                            // Collapse newlines so one secret stays one row.
                            Some(
                                String::from_utf8_lossy(&plaintext.bytes)
                                    .replace(['\n', '\r'], " "),
                            )
                        }
                        Err(e) => {
                            eprintln!(
                                "warning: cannot decrypt the description for '{name}': {e:#}"
                            );
                            None
                        }
                    }
                }
            }
        } else {
            None
        };
        match (access, note) {
            (Some(access), Some(note)) => println!("{name:<24}  access: {access}  {note}"),
            (Some(access), None) => println!("{name:<24}  access: {access}"),
            (None, Some(note)) => println!("{name:<24}  {note}"),
            (None, None) => println!("{name}"),
        }
    }
    Ok(())
}

fn cmd_rm(selector: Option<&str>, name: &str) -> Result<()> {
    let vault = resolve_vault(selector)?;
    vault.remove_secret(name)?;
    maybe_autocommit(&vault, &format!("sshare: remove secret {name}"));
    println!("Removed secret '{name}'.");
    Ok(())
}

/// One secret's decrypted value and description, staged for re-encryption, plus the
/// recipient policy resolved against the current member set.
#[derive(Debug)]
struct RekeyItem {
    name: String,
    secret: crypto::Plaintext,
    /// The description and the recipients it re-encrypts to (its own policy, narrowed by
    /// the secret's — see [`description_policy`]).
    description: Option<(crypto::Plaintext, ResolvedPolicy)>,
    resolved: ResolvedPolicy,
}

/// Phase-1 output: everything decrypted and every policy resolved, with the conditions that
/// must be refused or reported before any write.
#[derive(Debug)]
struct RekeyPlan {
    items: Vec<RekeyItem>,
    legacy: Vec<String>,
    empty: Vec<String>,
    dropped: Vec<(String, Vec<String>)>,
}

/// Decrypts every secret (and description) and resolves its policy. Nothing is written here;
/// an undecryptable blob, a foreign vault binding, or an empty recipient list aborts the run
/// before phase 2.
fn plan_rekey(
    vault: &Vault,
    identity: &Path,
    vault_id: &str,
    names: &[String],
) -> Result<RekeyPlan> {
    let mut items = Vec::with_capacity(names.len());
    let mut legacy = Vec::new();
    let mut empty = Vec::new();
    let mut dropped = Vec::new();
    for name in names {
        // The inner error already says why (not a recipient, bound to another vault, …), so
        // the context only names the secret.
        let secret = crypto::decrypt(
            &vault.read_secret(name)?,
            vault_id,
            Slot::Secret(name),
            identity,
        )
        .with_context(|| format!("cannot re-encrypt '{name}'"))?;
        if secret.binding == crypto::Binding::Legacy {
            legacy.push(name.clone());
        }
        let policy = secret.policy.clone().unwrap_or(AccessPolicy::AllMembers);
        let resolved = vault.resolve_policy(&policy)?;
        if resolved.names.is_empty() {
            empty.push(name.clone());
        } else if !resolved.missing.is_empty() {
            dropped.push((name.clone(), resolved.missing.clone()));
        }
        // The description is re-encrypted to its own policy, never wider than its secret's,
        // so a newly added member can read it and a removed one no longer can — and a
        // replaced secret blob cannot widen the note.
        let description = match vault.read_description(name)? {
            Some(blob) => {
                let plain = crypto::decrypt(&blob, vault_id, Slot::Description(name), identity)
                    .with_context(|| format!("cannot re-encrypt the description for '{name}'"))?;
                if plain.binding == crypto::Binding::Legacy {
                    legacy.push(format!("{name} (description)"));
                }
                if resolved.names.is_empty() {
                    // The secret itself is refused below; don't mask that with a second error.
                    None
                } else {
                    let target = description_policy(vault, name, &own_policy(&plain), &resolved)?;
                    Some((plain, target))
                }
            }
            None => None,
        };
        items.push(RekeyItem {
            name: name.clone(),
            secret,
            description,
            resolved,
        });
    }
    Ok(RekeyPlan {
        items,
        legacy,
        empty,
        dropped,
    })
}

fn cmd_rekey(
    selector: Option<&str>,
    identity: Option<PathBuf>,
    migrate_legacy: bool,
) -> Result<()> {
    let vault = resolve_vault(selector)?;
    verify_members_trusted(&vault)?;
    if vault.members()?.is_empty() {
        bail!("no members — add at least one before re-keying");
    }
    let identity = resolve_identity(identity)?;
    let vault_id = vault.vault_id()?;
    let names = vault.secret_names()?;
    let plan = plan_rekey(&vault, &identity, &vault_id, &names)?;

    // Re-encrypting an unbound blob is exactly what would turn planted ciphertext into one
    // of this vault's secrets, so it only happens after the operator has seen the names.
    if !plan.legacy.is_empty() && !migrate_legacy {
        bail!(
            "{} blob(s) carry no vault binding (legacy — written before vault binding, or not \
             by sshare):\n  {}\n\
             Re-encrypting them would make them this vault's secrets. If every name above is \
             one you expect here, re-run with --migrate-legacy. An unexpected name may be \
             ciphertext planted from another vault — remove it with 'sshare rm <name>' instead.",
            plan.legacy.len(),
            plan.legacy
                .iter()
                .map(|n| crypto::sanitize_for_display(n))
                .collect::<Vec<_>>()
                .join("\n  ")
        );
    }
    // An explicit recipient list can be emptied by membership changes. Re-encrypting it to
    // nobody is data loss, so stop before phase 2 and let the operator decide.
    if !plan.empty.is_empty() {
        bail!(
            "{} secret(s) would have no recipients left after resolving their recipient \
             lists:\n  {}\n\
             Grant them to a current member ('sshare add <name> --to <member>') or remove them \
             ('sshare rm <name>'), then re-run 'sshare rekey'. Nothing was re-encrypted.",
            plan.empty.len(),
            plan.empty
                .iter()
                .map(|n| crypto::sanitize_for_display(n))
                .collect::<Vec<_>>()
                .join("\n  ")
        );
    }
    for (name, missing) in &plan.dropped {
        eprintln!(
            "warning: '{}' is no longer shared with member(s) not in the vault — dropping: {}",
            crypto::sanitize_for_display(name),
            format_names(missing)
        );
    }

    // Phase 2: re-encrypt each secret to its own resolved recipient set, binding every blob
    // to this vault.
    for item in &plan.items {
        let blob = crypto::encrypt(
            &item.secret.bytes,
            &vault_id,
            Slot::Secret(&item.name),
            &item.resolved.policy,
            item.resolved.recipients(),
        )?;
        vault.write_secret(&item.name, &blob)?;
        if let Some((description, target)) = &item.description {
            let blob = crypto::encrypt(
                &description.bytes,
                &vault_id,
                Slot::Description(&item.name),
                &target.policy,
                target.recipients(),
            )?;
            vault.write_description(&item.name, &blob)?;
        }
    }
    maybe_autocommit(&vault, &format!("sshare: rekey {} secret(s)", names.len()));
    println!(
        "Re-encrypted {} secret(s) using their recipient policies.",
        names.len()
    );
    if !plan.legacy.is_empty() {
        // Name every migrated blob: --migrate-legacy acts on whatever is unbound *now*, which
        // may differ from an earlier review run (e.g. a git pull landed a planted blob in
        // between), so the operator sees exactly what was bound in.
        println!(
            "Migrated {} legacy blob(s) to the vault-bound format:",
            plan.legacy.len()
        );
        for name in &plan.legacy {
            println!("  {}", crypto::sanitize_for_display(name));
        }
    }
    Ok(())
}

/// Resolves the SSH private key to decrypt with, falling back to a default.
fn resolve_identity(identity: Option<PathBuf>) -> Result<PathBuf> {
    match identity {
        Some(path) => Ok(path),
        None => default_identity(),
    }
}

fn read_pubkey_file(path: &Path) -> Result<String> {
    std::fs::read_to_string(path)
        .with_context(|| format!("cannot read public key {}", path.display()))
}

fn read_stdin_bytes() -> Result<Vec<u8>> {
    let mut buf = Vec::new();
    std::io::stdin()
        .read_to_end(&mut buf)
        .context("failed to read stdin")?;
    Ok(buf)
}

/// Reads a secret value to store: a hidden single-line prompt when stdin is a terminal,
/// otherwise the raw stdin stream (so pipes and scripts work unchanged).
fn read_secret_value(name: &str) -> Result<Vec<u8>> {
    if std::io::stdin().is_terminal() {
        let value = rpassword::prompt_password(format!("Value for {name}: "))
            .context("failed to read value")?;
        Ok(value.into_bytes())
    } else {
        read_stdin_bytes()
    }
}

fn read_stdin_string() -> Result<String> {
    let mut buf = String::new();
    std::io::stdin()
        .read_to_string(&mut buf)
        .context("failed to read stdin")?;
    Ok(buf)
}

fn home() -> Result<PathBuf> {
    std::env::var_os("HOME")
        .map(PathBuf::from)
        .context("HOME environment variable is not set")
}

/// Returns the first existing default SSH private key in `~/.ssh`.
fn default_identity() -> Result<PathBuf> {
    let ssh = home()?.join(".ssh");
    for name in ["id_ed25519", "id_rsa"] {
        let candidate = ssh.join(name);
        if candidate.exists() {
            return Ok(candidate);
        }
    }
    bail!("no SSH key found in ~/.ssh (tried id_ed25519, id_rsa) — pass --identity")
}

/// Returns the first existing default SSH public key in `~/.ssh`.
fn default_pubkey() -> Result<PathBuf> {
    let ssh = home()?.join(".ssh");
    for name in ["id_ed25519.pub", "id_rsa.pub"] {
        let candidate = ssh.join(name);
        if candidate.exists() {
            return Ok(candidate);
        }
    }
    bail!("no SSH public key found in ~/.ssh — pass --key")
}
