//! Protector CLI, encrypted secret vault with no quantum-vulnerable cryptography.

use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use protector_core::{
    default_vault_path, export_vault_file, generate_bip39, generate_passphrase, generate_password,
    generate_totp, inspect_vault, validate_bip39_mnemonic, Entry, EntryKind, KeyFileDigest,
    PasswordPolicy, Share, Vault, FILE_EXTENSION,
};
use uuid::Uuid;
use zeroize::Zeroizing;

#[derive(Parser, Debug)]
#[command(
    name = "protector",
    version,
    about = "Protector: local encrypted secret vault",
    long_about = "Local zero-knowledge vault. Without your master password (or Shamir shares), the .protector file is cryptographically useless: even to you."
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,

    /// Key file required to unlock, for vaults configured with a second factor
    #[arg(long, global = true)]
    keyfile: Option<PathBuf>,
}

#[derive(Subcommand, Debug)]
enum Commands {
    Create {
        #[arg(short, long)]
        path: Option<PathBuf>,
        #[arg(short, long, default_value = "My Vault")]
        name: String,
    },
    Info {
        #[arg(short, long)]
        path: PathBuf,
    },
    List {
        #[arg(short, long)]
        path: PathBuf,
    },
    Show {
        #[arg(short, long)]
        path: PathBuf,
        id: String,
    },
    AddPassword {
        #[arg(short, long)]
        path: PathBuf,
        #[arg(short, long)]
        title: String,
        #[arg(short, long)]
        username: String,
        #[arg(long)]
        url: Option<String>,
        #[arg(long)]
        notes: Option<String>,
        #[arg(long)]
        generate: bool,
    },
    AddNote {
        #[arg(short, long)]
        path: PathBuf,
        #[arg(short, long)]
        title: String,
    },
    AddApiKey {
        #[arg(short, long)]
        path: PathBuf,
        #[arg(short, long)]
        title: String,
        #[arg(short, long)]
        service: String,
    },
    AddSeed {
        #[arg(short, long)]
        path: PathBuf,
        #[arg(short, long)]
        title: String,
        #[arg(long, default_value = "")]
        network: String,
        #[arg(long)]
        generate: bool,
        #[arg(long, default_value_t = 12)]
        words: u8,
    },
    AddRecovery {
        #[arg(short, long)]
        path: PathBuf,
        #[arg(short, long)]
        title: String,
        #[arg(short, long)]
        service: String,
    },
    AddTotp {
        #[arg(short, long)]
        path: PathBuf,
        #[arg(short, long)]
        title: String,
        #[arg(long)]
        issuer: String,
        #[arg(long)]
        account: String,
    },
    /// Move an entry to the trash (recoverable with `restore`)
    Delete {
        #[arg(short, long)]
        path: PathBuf,
        id: String,
    },
    /// Change one field of an existing entry
    Set {
        #[arg(short, long)]
        path: PathBuf,
        id: String,
        /// Which field to change
        #[arg(long, value_parser = ["title", "username", "password", "url", "notes", "totp", "folder", "tags"])]
        field: String,
        /// New value. Omit to be prompted (hidden input for secret fields).
        #[arg(long)]
        value: Option<String>,
    },
    /// List entries currently in the trash
    Trash {
        #[arg(short, long)]
        path: PathBuf,
    },
    /// Restore an entry from the trash
    Restore {
        #[arg(short, long)]
        path: PathBuf,
        id: String,
    },
    /// Permanently destroy everything in the trash
    EmptyTrash {
        #[arg(short, long)]
        path: PathBuf,
    },
    /// Show the revision history of an entry
    History {
        #[arg(short, long)]
        path: PathBuf,
        id: String,
        /// Restore revision N (0 = most recent) instead of listing
        #[arg(long)]
        restore: Option<usize>,
    },
    /// Audit the vault for weak, reused, stale and unprotected credentials
    Health {
        #[arg(short, long)]
        path: PathBuf,
    },
    /// Import entries from another password manager
    Import {
        #[arg(short, long)]
        path: PathBuf,
        /// Plaintext export to read (.csv or Bitwarden .json)
        #[arg(short, long)]
        from: PathBuf,
        /// Securely overwrite and delete the source file after a successful import
        #[arg(long)]
        shred: bool,
    },
    /// Manage the key-file second factor
    Keyfile {
        #[arg(short, long)]
        path: PathBuf,
        #[command(subcommand)]
        action: KeyfileAction,
    },
    Export {
        #[arg(short, long)]
        path: PathBuf,
        #[arg(short, long)]
        dest: PathBuf,
    },
    ChangePassword {
        #[arg(short, long)]
        path: PathBuf,
    },
    ShamirSetup {
        #[arg(short, long)]
        path: PathBuf,
        #[arg(short = 'k', long, default_value_t = 3)]
        threshold: u8,
        #[arg(short = 'n', long, default_value_t = 5)]
        total: u8,
    },
    ShamirRecover {
        #[arg(short, long)]
        path: PathBuf,
        /// Read shares from a file, one per line. Omit to be prompted (hidden input).
        #[arg(long)]
        shares_file: Option<PathBuf>,
    },
    ShamirSplit {
        #[arg(short = 'k', long, default_value_t = 3)]
        threshold: u8,
        #[arg(short = 'n', long, default_value_t = 5)]
        total: u8,
    },
    ShamirCombine {
        /// Read shares from a file, one per line. Omit to be prompted (hidden input).
        #[arg(long)]
        shares_file: Option<PathBuf>,
    },
    GenPassword {
        #[arg(short, long, default_value_t = 20)]
        length: usize,
        #[arg(long)]
        no_symbols: bool,
    },
    /// Diceware passphrase from the BIP39 wordlist (11 bits per word)
    GenPassphrase {
        #[arg(short, long, default_value_t = protector_core::DEFAULT_PASSPHRASE_WORDS)]
        words: usize,
    },
    GenSeed {
        #[arg(short, long, default_value_t = 12)]
        words: u8,
    },
    Totp {
        /// Prompt for a base32 secret on stdin (hidden), instead of reading a vault entry.
        #[arg(long)]
        prompt_secret: bool,
        #[arg(short, long)]
        path: Option<PathBuf>,
        #[arg(short, long)]
        entry: Option<String>,
        #[arg(long, default_value_t = 30)]
        period: u32,
        #[arg(long, default_value_t = 6)]
        digits: u32,
        #[arg(long)]
        watch: bool,
    },
}

#[derive(Subcommand, Debug)]
enum KeyfileAction {
    /// Generate a new random key file and require it from now on
    Create {
        /// Where to write it: put this somewhere the vault file is not
        #[arg(short, long)]
        file: PathBuf,
    },
    /// Require an existing file as the second factor
    Use {
        #[arg(short, long)]
        file: PathBuf,
    },
    /// Stop requiring a key file (downgrade to password only)
    Remove,
}

fn main() -> ExitCode {
    protector_core::panic_guard::install();
    // Before any secret is loaded: deny same-user processes the right to
    // read this one's memory. Best-effort, never fatal.
    let _ = protector_core::process_hardening::harden();
    if let Err(e) = run() {
        eprintln!("error: {e}");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

/// Prompt for the master password and unlock, with the key file if configured.
fn open_vault(path: &Path, keyfile: Option<&Path>) -> Result<Vault, Box<dyn std::error::Error>> {
    let digest = match keyfile {
        Some(p) => Some(KeyFileDigest::from_path(p)?),
        None => None,
    };
    let pw = prompt_password("Master password: ")?;
    Ok(Vault::open_with_keyfile(path, &pw, digest)?)
}

/// Canonical open → mutate → save (session KEK; save needs no password).
fn with_vault_mut(
    path: &Path,
    keyfile: Option<&Path>,
    f: impl FnOnce(&mut Vault) -> Result<(), Box<dyn std::error::Error>>,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut v = open_vault(path, keyfile)?;
    f(&mut v)?;
    if v.is_dirty() {
        v.save()?;
    }
    Ok(())
}

fn run() -> Result<(), Box<dyn std::error::Error>> {
    let cli = Cli::parse();
    let keyfile = cli.keyfile.clone();
    let kf = keyfile.as_deref();
    match cli.command {
        Commands::Create { path, name } => {
            let path = ensure_ext(path.unwrap_or_else(default_vault_path));
            let pw = prompt_new_password()?;
            eprint!("Calibrating Argon2id for this machine… ");
            let kdf = protector_core::calibrate_kdf(std::time::Duration::from_secs(1));
            eprintln!(
                "{} MiB, t={}, p={}",
                kdf.m_cost / 1024,
                kdf.t_cost,
                kdf.p_cost
            );
            let v = Vault::create_with_kdf(&path, &pw, &name, kdf)?;
            println!("Created vault: {}", v.path().display());
            println!("IMPORTANT: If you lose the master password (and have no Shamir shares),");
            println!("this file is permanently unrecoverable: by design.");
            println!("Keep a backup of: {}", v.path().display());
        }
        Commands::Info { path } => {
            let info = inspect_vault(&path)?;
            println!("File:            {}", path.display());
            println!("Magic:           {}", info.magic);
            println!("Version:         {}", info.version);
            println!("Cipher:          {}", info.cipher);
            println!("Quantum profile: {}", info.quantum_profile);
            println!(
                "KDF:             {} m={} t={} p={}",
                info.kdf.algorithm, info.kdf.m_cost, info.kdf.t_cost, info.kdf.p_cost
            );
            println!("Shamir:          {}", info.shamir_configured);
            if info.shamir_configured {
                println!(
                    "Shamir k-of-n:   {:?}-of-{:?}",
                    info.shamir_threshold, info.shamir_total
                );
            }
        }
        Commands::List { path } => {
            let v = open_vault(&path, kf)?;
            println!(
                "Vault: {} ({} entries)",
                v.settings().name,
                v.entries().len()
            );
            println!("{:<38} {:<24} TITLE", "ID", "TYPE");
            println!("{}", "-".repeat(72));
            for e in v.list_sorted() {
                let fav = if e.favorite { "*" } else { " " };
                println!("{:<38} {:<16} {}{}", e.id, e.kind.type_name(), fav, e.title);
            }
        }
        Commands::Show { path, id } => {
            let v = open_vault(&path, kf)?;
            print_entry_full(resolve_entry(&v, &id)?);
        }
        Commands::AddPassword {
            path,
            title,
            username,
            url,
            notes,
            generate,
        } => {
            with_vault_mut(&path, kf, |v| {
                let password = if generate {
                    let p = generate_password(&PasswordPolicy::default());
                    println!("Generated password: {p}");
                    p
                } else {
                    prompt_password("Entry password: ")?
                };
                let id = v.add_entry(Entry::new(
                    title,
                    EntryKind::Password {
                        username,
                        password,
                        url: url.unwrap_or_default(),
                        notes: notes.unwrap_or_default(),
                        totp: String::new(),
                    },
                ));
                println!("Added password entry: {id}");
                Ok(())
            })?;
        }
        Commands::AddNote { path, title } => {
            with_vault_mut(&path, kf, |v| {
                println!("Note body (end with empty line):");
                let body = read_multiline()?;
                let id = v.add_entry(Entry::new(title, EntryKind::SecureNote { body }));
                println!("Added note: {id}");
                Ok(())
            })?;
        }
        Commands::AddApiKey {
            path,
            title,
            service,
        } => {
            with_vault_mut(&path, kf, |v| {
                let key = prompt_password("API key: ")?;
                let id = v.add_entry(Entry::new(
                    title,
                    EntryKind::ApiKey {
                        service,
                        key,
                        notes: String::new(),
                    },
                ));
                println!("Added API key: {id}");
                Ok(())
            })?;
        }
        Commands::AddSeed {
            path,
            title,
            network,
            generate,
            words,
        } => {
            with_vault_mut(&path, kf, |v| {
                let mnemonic = if generate {
                    let m = generate_bip39(words)?;
                    println!("Generated mnemonic ({words} words):\n{m}");
                    m
                } else {
                    print!("Paste mnemonic: ");
                    io::stdout().flush()?;
                    let mut line = String::new();
                    io::stdin().read_line(&mut line)?;
                    let m = line.split_whitespace().collect::<Vec<_>>().join(" ");
                    validate_bip39_mnemonic(&m)?;
                    m
                };
                let id = v.add_entry(Entry::new(
                    title,
                    EntryKind::SeedPhrase {
                        mnemonic,
                        passphrase: String::new(),
                        network,
                        notes: String::new(),
                    },
                ));
                println!("Added seed phrase entry: {id}");
                Ok(())
            })?;
        }
        Commands::AddRecovery {
            path,
            title,
            service,
        } => {
            with_vault_mut(&path, kf, |v| {
                println!("Enter recovery codes (one per line, empty line to finish):");
                let codes = read_lines_until_empty()?;
                let id = v.add_entry(Entry::new(
                    title,
                    EntryKind::RecoveryCodes {
                        service,
                        codes,
                        notes: String::new(),
                    },
                ));
                println!("Added recovery codes: {id}");
                Ok(())
            })?;
        }
        Commands::AddTotp {
            path,
            title,
            issuer,
            account,
        } => {
            with_vault_mut(&path, kf, |v| {
                let secret = prompt_password("TOTP secret (base32): ")?;
                let id = v.add_entry(Entry::new(
                    title,
                    EntryKind::Totp {
                        secret,
                        issuer,
                        account,
                        period: 30,
                        digits: 6,
                    },
                ));
                println!("Added TOTP: {id}");
                Ok(())
            })?;
        }
        Commands::Delete { path, id } => {
            with_vault_mut(&path, kf, |v| {
                let uuid = resolve_id(v, &id)?;
                let title = v.trash_entry(&uuid)?;
                println!("Moved to trash: {title} ({uuid})");
                println!("Restore with:  protector restore -p <vault> {uuid}");
                Ok(())
            })?;
        }
        Commands::Set {
            path,
            id,
            field,
            value,
        } => {
            with_vault_mut(&path, kf, |v| {
                let uuid = resolve_id(v, &id)?;
                let entry = v
                    .get_entry(&uuid)
                    .ok_or_else(|| format!("entry not found: {uuid}"))?;
                let mut draft = protector_core::EntryDraft::from_entry(entry);

                // Secret fields are prompted for, never taken from argv.
                let secret_field = matches!(field.as_str(), "password" | "totp");
                let new_value = match value {
                    Some(v) => v,
                    None if secret_field => prompt_password(&format!("New {field}: "))?,
                    None => {
                        print!("New {field}: ");
                        io::stdout().flush()?;
                        let mut line = String::new();
                        io::stdin().read_line(&mut line)?;
                        line.trim_end_matches(['\r', '\n']).to_string()
                    }
                };

                apply_field(&mut draft, &field, new_value)?;
                v.update_entry(&uuid, draft)?;
                println!("Updated {field} on {uuid}");
                println!("Previous value kept in history: see `protector history`.");
                Ok(())
            })?;
        }
        Commands::Trash { path } => {
            let v = open_vault(&path, kf)?;
            let trashed = v.trashed();
            if trashed.is_empty() {
                println!("Trash is empty.");
                return Ok(());
            }
            println!("{:<38} {:<22} TITLE", "ID", "DELETED");
            println!("{}", "-".repeat(78));
            for e in trashed {
                println!(
                    "{:<38} {:<22} {}",
                    e.id,
                    e.deleted_display().unwrap_or_default(),
                    e.title
                );
            }
            println!(
                "\nAutomatically purged after {} days.",
                v.settings().trash_retention_days
            );
        }
        Commands::Restore { path, id } => {
            with_vault_mut(&path, kf, |v| {
                let uuid = Uuid::parse_str(id.trim())
                    .map_err(|_| "restore needs the entry UUID (see `protector trash`)")?;
                let title = v.restore_entry(&uuid)?;
                println!("Restored: {title}");
                Ok(())
            })?;
        }
        Commands::EmptyTrash { path } => {
            with_vault_mut(&path, kf, |v| {
                let count = v.trashed().len();
                if count == 0 {
                    println!("Trash is already empty.");
                    return Ok(());
                }
                if !confirm(&format!(
                    "Permanently destroy {count} trashed entr{}? This cannot be undone",
                    if count == 1 { "y" } else { "ies" }
                ))? {
                    println!("Cancelled.");
                    return Ok(());
                }
                println!("Purged {} entries.", v.empty_trash());
                Ok(())
            })?;
        }
        Commands::History { path, id, restore } => {
            with_vault_mut(&path, kf, |v| {
                let uuid = resolve_id(v, &id)?;
                match restore {
                    Some(index) => {
                        let entry = v
                            .get_entry_mut(&uuid)
                            .ok_or_else(|| format!("entry not found: {uuid}"))?;
                        entry.restore_revision(index)?;
                        println!(
                            "Restored revision {index}. The state you replaced is now revision 0."
                        );
                    }
                    None => {
                        let entry = v
                            .get_entry(&uuid)
                            .ok_or_else(|| format!("entry not found: {uuid}"))?;
                        if entry.history.is_empty() {
                            println!("No previous revisions for '{}'.", entry.title);
                            return Ok(());
                        }
                        println!("Revisions of '{}' (newest first):", entry.title);
                        for (i, rev) in entry.history.iter().enumerate() {
                            println!(
                                "  [{i}] replaced {}: title '{}'",
                                rev.replaced_display(),
                                rev.title
                            );
                        }
                        println!("\nRestore with: protector history -p <vault> {uuid} --restore N");
                    }
                }
                Ok(())
            })?;
        }
        Commands::Health { path } => {
            let v = open_vault(&path, kf)?;
            let report = protector_core::health_report(&v);
            println!("Examined {} entries.", report.examined);
            if report.is_clean() {
                println!("No issues found.");
                return Ok(());
            }
            println!();
            for issue in &report.issues {
                println!(
                    "[{:?}] {}: {}: {}",
                    issue.severity(),
                    issue.title,
                    issue.kind.label(),
                    issue.detail
                );
            }
            println!(
                "\n{} high, {} medium, {} low.",
                report.count_severity(protector_core::Severity::High),
                report.count_severity(protector_core::Severity::Medium),
                report.count_severity(protector_core::Severity::Low),
            );
            println!("This check is entirely local, nothing was sent anywhere.");
        }
        Commands::Import { path, from, shred } => {
            let format = protector_core::ImportFormat::from_path(&from).ok_or_else(|| {
                format!(
                    "cannot tell the format of {}: use a .csv or Bitwarden .json export",
                    from.display()
                )
            })?;
            eprintln!(
                "WARNING: {} is an unencrypted export containing every password it holds.",
                from.display()
            );
            if !shred {
                eprintln!("         Delete it yourself after this, or re-run with --shred.");
            }

            let result = protector_core::import_file(&from, format)?;
            for skip in &result.skipped {
                eprintln!("  skipped {skip}");
            }
            if result.entries.is_empty() {
                return Err("nothing to import".into());
            }
            println!("{}", result.summary());
            if !confirm("Add these entries to the vault")? {
                println!("Cancelled.");
                return Ok(());
            }

            let mut v = open_vault(&path, kf)?;
            let mut added = 0usize;
            // ImportResult zeroizes on drop, so move the entries out rather than
            // cloning them into the vault and leaving a wiped-later duplicate.
            let mut result = result;
            for entry in std::mem::take(&mut result.entries) {
                v.add_entry(entry);
                added += 1;
            }
            v.save()?;
            println!("Imported {added} entries into {}", path.display());

            if shred {
                protector_core::shred_source(&from)?;
                println!("Overwrote and deleted {}", from.display());
                println!(
                    "NOTE: on SSDs and copy-on-write filesystems the original blocks may survive. \
                     This removes the file, not every trace of it."
                );
            }
        }
        Commands::Keyfile { path, action } => match action {
            KeyfileAction::Create { file } => {
                protector_core::write_new_keyfile(&file)?;
                println!("Wrote a new 64-byte key file: {}", file.display());
                let mut v = open_vault(&path, kf)?;
                let pw = prompt_password("Master password (to re-wrap the vault): ")?;
                v.set_keyfile(&pw, Some(KeyFileDigest::from_path(&file)?))?;
                println!("This vault now requires BOTH the master password and that file.");
                println!("Back the file up somewhere separate. Losing it is as bad as forgetting");
                println!("the password: only Shamir shares can recover from that.");
            }
            KeyfileAction::Use { file } => {
                let mut v = open_vault(&path, kf)?;
                let pw = prompt_password("Master password (to re-wrap the vault): ")?;
                v.set_keyfile(&pw, Some(KeyFileDigest::from_path(&file)?))?;
                println!("Key file required from now on: {}", file.display());
                println!("If that file ever changes by even one byte, the vault will not open.");
            }
            KeyfileAction::Remove => {
                let mut v = open_vault(&path, kf)?;
                if !v.requires_keyfile() {
                    println!("This vault does not use a key file.");
                    return Ok(());
                }
                if !confirm("Remove the key-file requirement (password alone will unlock)")? {
                    println!("Cancelled.");
                    return Ok(());
                }
                let pw = prompt_password("Master password: ")?;
                v.set_keyfile(&pw, None)?;
                println!("Key file no longer required.");
            }
        },
        Commands::Export { path, dest } => {
            // Validates the header and refuses a same-file export (which would
            // truncate the vault to zero bytes before any byte is read).
            export_vault_file(&path, &dest)?;
            println!("Exported encrypted vault to: {}", dest.display());
        }
        Commands::ChangePassword { path } => {
            // Vault::open hard-codes "no key file", so this was the one command
            // that could never succeed on a key-file vault, whatever the user
            // passed. change_password re-derives with the session's key file, so
            // opening through the same path as everything else is all it needs.
            let digest = match kf {
                Some(p) => Some(protector_core::KeyFileDigest::from_path(p)?),
                None => None,
            };
            let old = prompt_password("Current master password: ")?;
            let mut v = Vault::open_with_keyfile(&path, &old, digest)?;
            let new_pw = prompt_new_password()?;
            v.change_password(&old, &new_pw)?;
            println!("Master password changed.");
        }
        Commands::ShamirSetup {
            path,
            threshold,
            total,
        } => {
            with_vault_mut(&path, kf, |v| {
                // configure_shamir saves before returning, so these shares are
                // already committed to disk. They cannot be shown for a rotation
                // that then failed to persist.
                //
                // It re-prompts because a share opens the vault without any
                // password: minting them must cost the master password, exactly
                // as changing it does.
                let pw = prompt_password("Master password (to authorise new shares): ")?;
                let shares = v.configure_shamir(&pw, threshold, total)?;
                println!("Shamir recovery configured: {threshold}-of-{total}");
                println!("DEK was rotated: previous shares no longer open THIS file.");
                println!("(Older copies or backups of the vault still accept their own shares.)");
                println!("Store each share in a SEPARATE secure location.");
                println!("--- SHARES ---");
                for s in &shares {
                    println!("{}", s.to_portable());
                }
                println!("--- END SHARES ---");
                Ok(())
            })?;
        }
        Commands::ShamirRecover { path, shares_file } => {
            let shares = collect_shares(shares_file.as_deref())?;
            let new_pw = prompt_new_password()?;
            let v = Vault::recover_with_shares(&path, &shares, &new_pw)?;
            println!(
                "Recovered vault '{}' with {} entries. New password set. Re-run shamir-setup if needed.",
                v.settings().name,
                v.entries().len()
            );
        }
        Commands::ShamirSplit { threshold, total } => {
            let secret = prompt_password("Secret to split: ")?;
            let shares = protector_core::shamir::split(secret.as_bytes(), threshold, total)?;
            println!("--- SHARES ---");
            for s in shares {
                println!("{}", s.to_portable());
            }
        }
        Commands::ShamirCombine { shares_file } => {
            let shares = collect_shares(shares_file.as_deref())?;
            let secret = protector_core::shamir::combine(&shares)?;
            match String::from_utf8(secret.clone()) {
                Ok(s) => println!("{s}"),
                Err(_) => println!(
                    "{}",
                    secret
                        .iter()
                        .map(|b| format!("{b:02x}"))
                        .collect::<String>()
                ),
            }
        }
        Commands::GenPassword { length, no_symbols } => {
            let policy = PasswordPolicy {
                length,
                symbols: !no_symbols,
                ..PasswordPolicy::default()
            };
            println!("{}", generate_password(&policy));
        }
        Commands::GenPassphrase { words } => {
            println!("{}", generate_passphrase(words, "-"));
            eprintln!(
                "~{:.0} bits of entropy ({} words x 11 bits)",
                protector_core::passphrase_bits(words),
                words.clamp(
                    protector_core::MIN_PASSPHRASE_WORDS,
                    protector_core::MAX_PASSPHRASE_WORDS
                )
            );
        }
        Commands::GenSeed { words } => {
            println!("{}", generate_bip39(words)?);
        }
        Commands::Totp {
            prompt_secret,
            path,
            entry,
            period,
            digits,
            watch,
        } => {
            let (secret, period, digits) = if let (Some(path), Some(entry_id)) = (path, entry) {
                let v = open_vault(&path, kf)?;
                let e = resolve_entry(&v, &entry_id)?;
                match &e.kind {
                    EntryKind::Totp {
                        secret,
                        period,
                        digits,
                        ..
                    } => (secret.clone(), *period, *digits),
                    _ => return Err("entry is not a TOTP secret".into()),
                }
            } else if prompt_secret {
                (prompt_password("TOTP secret (base32): ")?, period, digits)
            } else {
                return Err("provide --prompt-secret, or --path with --entry".into());
            };

            loop {
                let code = generate_totp(&secret, period, digits)?;
                println!(
                    "{}  ({}s remaining / period {}s)",
                    code.code, code.remaining_secs, code.period
                );
                if !watch {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_secs(1));
            }
        }
    }
    Ok(())
}

fn ensure_ext(path: PathBuf) -> PathBuf {
    if path.extension().is_none() {
        path.with_extension(FILE_EXTENSION)
    } else {
        path
    }
}

fn prompt_password(prompt: &str) -> Result<String, Box<dyn std::error::Error>> {
    let pw = rpassword::prompt_password(prompt)?;
    if pw.is_empty() {
        return Err("password cannot be empty".into());
    }
    Ok(pw)
}

fn prompt_new_password() -> Result<String, Box<dyn std::error::Error>> {
    eprintln!(
        "Tip: `protector gen-passphrase` produces a ~{:.0}-bit passphrase. \
         The master password is the weakest link in this design, not the cipher.",
        protector_core::passphrase_bits(protector_core::DEFAULT_PASSPHRASE_WORDS)
    );
    loop {
        let a = rpassword::prompt_password("New master password: ")?;
        let b = rpassword::prompt_password("Confirm master password: ")?;
        if a != b {
            eprintln!("Passwords do not match. Try again.");
            continue;
        }
        match protector_core::validate_master_password(&a) {
            Ok(()) => return Ok(a),
            Err(e) => eprintln!("{e}"),
        }
    }
}

/// Read Shamir shares without ever putting them in `argv`.
///
/// A share is DEK-equivalent: `k` of them decrypt the vault with no master
/// password at all. So they get the same treatment as a password: hidden stdin,
/// or a file the user controls: never a command-line flag that lands in shell
/// history and `/proc/<pid>/cmdline`.
fn collect_shares(shares_file: Option<&Path>) -> Result<Vec<Share>, Box<dyn std::error::Error>> {
    let mut raw: Vec<Zeroizing<String>> = match shares_file {
        Some(p) => Zeroizing::new(std::fs::read_to_string(p)?)
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .map(|l| Zeroizing::new(l.to_string()))
            .collect(),
        None => {
            eprintln!("Enter shares one per line (input is hidden). Blank line to finish.");
            let mut collected = Vec::new();
            loop {
                let s = rpassword::prompt_password(format!("Share {}: ", collected.len() + 1))?;
                let s = Zeroizing::new(s.trim().to_string());
                if s.is_empty() {
                    break;
                }
                collected.push(s);
            }
            collected
        }
    };

    if raw.is_empty() {
        return Err("no shares provided".into());
    }

    let mut shares = Vec::with_capacity(raw.len());
    for s in &raw {
        shares.push(Share::from_portable(s)?);
    }
    raw.clear();
    Ok(shares)
}

/// Ask for confirmation before something irreversible. Defaults to "no".
fn confirm(question: &str) -> Result<bool, Box<dyn std::error::Error>> {
    print!("{question}? [y/N] ");
    io::stdout().flush()?;
    let mut line = String::new();
    io::stdin().read_line(&mut line)?;
    Ok(matches!(line.trim().to_lowercase().as_str(), "y" | "yes"))
}

/// Set one named field on a draft.
fn apply_field(
    draft: &mut protector_core::EntryDraft,
    field: &str,
    value: String,
) -> Result<(), Box<dyn std::error::Error>> {
    use protector_core::EntryDraft as D;

    // Fields every entry has.
    match field {
        "title" => {
            *draft.title_mut() = value;
            return Ok(());
        }
        "folder" => {
            draft.common_mut().folder = value;
            return Ok(());
        }
        "tags" => {
            draft.common_mut().tags = value;
            return Ok(());
        }
        _ => {}
    }

    // Type-specific fields.
    match (draft, field) {
        (D::Password { username, .. }, "username") => *username = value,
        (D::Password { password, .. }, "password") => *password = value,
        (D::Password { url, .. }, "url") => *url = value,
        (D::Password { notes, .. }, "notes") => *notes = value,
        (D::Password { totp, .. }, "totp") => *totp = value,
        (D::SecureNote { body, .. }, "notes") => *body = value,
        (D::ApiKey { key, .. }, "password") => *key = value,
        (D::ApiKey { notes, .. }, "notes") => *notes = value,
        (D::Totp { secret, .. }, "totp") => *secret = value,
        (D::RecoveryCodes { notes, .. }, "notes") => *notes = value,
        (D::SeedPhrase { notes, .. }, "notes") => *notes = value,
        (D::Custom { value: v, .. }, "password") => *v = value,
        (D::Custom { notes, .. }, "notes") => *notes = value,
        (d, f) => return Err(format!("'{f}' is not a field of a {} entry", d.type_name()).into()),
    }
    Ok(())
}

fn read_multiline() -> Result<String, Box<dyn std::error::Error>> {
    let mut lines = Vec::new();
    loop {
        let mut line = String::new();
        io::stdin().read_line(&mut line)?;
        if line.trim().is_empty() {
            break;
        }
        lines.push(line.trim_end_matches(['\r', '\n']).to_string());
    }
    Ok(lines.join("\n"))
}

fn read_lines_until_empty() -> Result<Vec<String>, Box<dyn std::error::Error>> {
    let mut lines = Vec::new();
    loop {
        let mut line = String::new();
        io::stdin().read_line(&mut line)?;
        let t = line.trim().to_string();
        if t.is_empty() {
            break;
        }
        lines.push(t);
    }
    Ok(lines)
}

fn resolve_entry<'a>(
    v: &'a Vault,
    id_or_title: &str,
) -> Result<&'a Entry, Box<dyn std::error::Error>> {
    if let Ok(u) = Uuid::parse_str(id_or_title) {
        return v
            .get_entry(&u)
            .ok_or_else(|| format!("entry not found: {u}").into());
    }
    let matches: Vec<_> = v
        .entries()
        .iter()
        .filter(|e| e.title == id_or_title)
        .collect();
    match matches.len() {
        0 => Err(format!("entry not found: {id_or_title}").into()),
        1 => Ok(matches[0]),
        _ => Err("multiple entries with that title; use UUID".into()),
    }
}

fn resolve_id(v: &Vault, id_or_title: &str) -> Result<Uuid, Box<dyn std::error::Error>> {
    Ok(resolve_entry(v, id_or_title)?.id)
}

fn print_entry_full(e: &Entry) {
    println!("ID:        {}", e.id);
    println!("Title:     {}", e.title);
    println!("Type:      {}", e.kind.type_name());
    println!("Favorite:  {}", e.favorite);
    println!("Created:   {}", e.created_display());
    println!("Updated:   {}", e.updated_display());
    println!("Tags:      {}", e.tags.join(", "));
    println!("---");
    match &e.kind {
        EntryKind::Password {
            username,
            password,
            url,
            notes,
            totp,
        } => {
            println!("Username:  {username}");
            println!("Password:  {password}");
            println!("URL:       {url}");
            if !totp.is_empty() {
                match generate_totp(totp, 30, 6) {
                    Ok(c) => println!("2FA code:  {}  ({}s remaining)", c.code, c.remaining_secs),
                    Err(err) => println!("2FA code:  error ({err})"),
                }
            }
            if !notes.is_empty() {
                println!("Notes:     {notes}");
            }
        }
        EntryKind::SecureNote { body } => println!("{body}"),
        EntryKind::ApiKey {
            service,
            key,
            notes,
        } => {
            println!("Service:   {service}");
            println!("Key:       {key}");
            if !notes.is_empty() {
                println!("Notes:     {notes}");
            }
        }
        EntryKind::Totp {
            secret,
            issuer,
            account,
            period,
            digits,
        } => {
            println!("Issuer:    {issuer}");
            println!("Account:   {account}");
            println!("Secret:    {secret}");
            println!("Period:    {period}");
            println!("Digits:    {digits}");
            match generate_totp(secret, *period, *digits) {
                Ok(c) => println!("Live code: {}  ({}s remaining)", c.code, c.remaining_secs),
                Err(err) => println!("Live code: error ({err})"),
            }
        }
        EntryKind::RecoveryCodes {
            service,
            codes,
            notes,
        } => {
            println!("Service:   {service}");
            for (i, c) in codes.iter().enumerate() {
                println!("  [{:02}] {c}", i + 1);
            }
            if !notes.is_empty() {
                println!("Notes:     {notes}");
            }
        }
        EntryKind::SeedPhrase {
            mnemonic,
            passphrase,
            network,
            notes,
        } => {
            println!("Network:   {network}");
            println!("Mnemonic:  {mnemonic}");
            if !passphrase.is_empty() {
                println!("Passphrase: {passphrase}");
            }
            if !notes.is_empty() {
                println!("Notes:     {notes}");
            }
        }
        EntryKind::Custom {
            label,
            value,
            notes,
        } => {
            println!("Label:     {label}");
            println!("Value:     {value}");
            if !notes.is_empty() {
                println!("Notes:     {notes}");
            }
        }
    }
}
