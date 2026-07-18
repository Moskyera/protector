//! Protector CLI — quantum-resistant secret vault.

use std::io::{self, Write};
use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use protector_core::{
    default_vault_path, generate_bip39, generate_passphrase, generate_password, generate_totp,
    inspect_vault, validate_bip39_mnemonic, Entry, EntryKind, PasswordPolicy, Share, Vault,
    FILE_EXTENSION,
};
use uuid::Uuid;

#[derive(Parser, Debug)]
#[command(
    name = "protector",
    version,
    about = "Protector — quantum-resistant encrypted secret vault",
    long_about = "Local zero-knowledge vault. Without your master password (or Shamir shares), the .protector file is cryptographically useless — even to you."
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Create a new vault
    Create {
        /// Path to vault file (default: platform data dir)
        #[arg(short, long)]
        path: Option<PathBuf>,
        /// Vault display name
        #[arg(short, long, default_value = "My Vault")]
        name: String,
    },
    /// Show vault header (no unlock)
    Info {
        #[arg(short, long)]
        path: PathBuf,
    },
    /// List entries
    List {
        #[arg(short, long)]
        path: PathBuf,
    },
    /// Show a single entry (reveals secrets)
    Show {
        #[arg(short, long)]
        path: PathBuf,
        /// Entry UUID or exact title
        id: String,
    },
    /// Add a password entry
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
        /// Generate random password instead of prompting
        #[arg(long)]
        generate: bool,
    },
    /// Add a secure note
    AddNote {
        #[arg(short, long)]
        path: PathBuf,
        #[arg(short, long)]
        title: String,
    },
    /// Add API key
    AddApiKey {
        #[arg(short, long)]
        path: PathBuf,
        #[arg(short, long)]
        title: String,
        #[arg(short, long)]
        service: String,
    },
    /// Add BIP39 seed phrase (validates English wordlist)
    AddSeed {
        #[arg(short, long)]
        path: PathBuf,
        #[arg(short, long)]
        title: String,
        #[arg(long, default_value = "")]
        network: String,
        /// Generate new mnemonic instead of pasting
        #[arg(long)]
        generate: bool,
        #[arg(long, default_value_t = 12)]
        words: u8,
    },
    /// Add recovery codes
    AddRecovery {
        #[arg(short, long)]
        path: PathBuf,
        #[arg(short, long)]
        title: String,
        #[arg(short, long)]
        service: String,
    },
    /// Add TOTP secret (base32)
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
    /// Delete an entry by UUID
    Delete {
        #[arg(short, long)]
        path: PathBuf,
        id: String,
    },
    /// Export vault file copy (still encrypted — keep your password)
    Export {
        #[arg(short, long)]
        path: PathBuf,
        #[arg(short, long)]
        dest: PathBuf,
    },
    /// Change master password
    ChangePassword {
        #[arg(short, long)]
        path: PathBuf,
    },
    /// Configure Shamir recovery for the DEK (prints shares — store offline!)
    ShamirSetup {
        #[arg(short, long)]
        path: PathBuf,
        /// Threshold (minimum shares to recover)
        #[arg(short = 'k', long, default_value_t = 3)]
        threshold: u8,
        /// Total shares to create
        #[arg(short = 'n', long, default_value_t = 5)]
        total: u8,
    },
    /// Recover vault with Shamir shares and set a new master password
    ShamirRecover {
        #[arg(short, long)]
        path: PathBuf,
        /// Share strings (id-hex). Pass multiple times.
        #[arg(short, long = "share", required = true)]
        shares: Vec<String>,
    },
    /// Split a secret string with Shamir (generic tool)
    ShamirSplit {
        #[arg(short = 'k', long, default_value_t = 3)]
        threshold: u8,
        #[arg(short = 'n', long, default_value_t = 5)]
        total: u8,
    },
    /// Combine Shamir shares (generic tool)
    ShamirCombine {
        #[arg(short, long = "share", required = true)]
        shares: Vec<String>,
    },
    /// Generate a strong password
    GenPassword {
        #[arg(short, long, default_value_t = 20)]
        length: usize,
        #[arg(long)]
        no_symbols: bool,
    },
    /// Generate a passphrase
    GenPassphrase {
        #[arg(short, long, default_value_t = 6)]
        words: usize,
    },
    /// Generate BIP39 mnemonic
    GenSeed {
        #[arg(short, long, default_value_t = 12)]
        words: u8,
    },
    /// Generate live TOTP code from a base32 secret (or vault entry)
    Totp {
        /// Base32 secret (omit if using --path + entry id)
        #[arg(short, long)]
        secret: Option<String>,
        #[arg(short, long)]
        path: Option<PathBuf>,
        /// Entry UUID or title (requires --path)
        #[arg(short, long)]
        entry: Option<String>,
        #[arg(long, default_value_t = 30)]
        period: u32,
        #[arg(long, default_value_t = 6)]
        digits: u32,
        /// Keep printing codes until Ctrl+C
        #[arg(long)]
        watch: bool,
    },
}

fn main() -> ExitCode {
    if let Err(e) = run() {
        eprintln!("error: {e}");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

fn run() -> Result<(), Box<dyn std::error::Error>> {
    let cli = Cli::parse();
    match cli.command {
        Commands::Create { path, name } => {
            let path = ensure_ext(path.unwrap_or_else(default_vault_path));
            let pw = prompt_new_password()?;
            let v = Vault::create(&path, &pw, &name)?;
            println!("Created vault: {}", v.path().display());
            println!("IMPORTANT: If you lose the master password (and have no Shamir shares),");
            println!("this file is permanently unrecoverable — by design.");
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
            let pw = prompt_password("Master password: ")?;
            let v = Vault::open(&path, &pw)?;
            println!(
                "Vault: {} ({} entries)",
                v.settings().name,
                v.entries().len()
            );
            println!("{:<38} {:<16} {}", "ID", "TYPE", "TITLE");
            println!("{}", "-".repeat(72));
            for e in v.list_sorted() {
                let fav = if e.favorite { "*" } else { " " };
                println!(
                    "{:<38} {:<16} {}{}",
                    e.id,
                    e.kind.type_name(),
                    fav,
                    e.title
                );
            }
        }
        Commands::Show { path, id } => {
            let pw = prompt_password("Master password: ")?;
            let v = Vault::open(&path, &pw)?;
            let entry = resolve_entry(&v, &id)?;
            print_entry_full(entry);
        }
        Commands::AddPassword {
            path,
            title,
            username,
            url,
            notes,
            generate,
        } => {
            let pw = prompt_password("Master password: ")?;
            let mut v = Vault::open(&path, &pw)?;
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
                },
            ));
            v.save(&pw)?;
            println!("Added password entry: {id}");
        }
        Commands::AddNote { path, title } => {
            let pw = prompt_password("Master password: ")?;
            let mut v = Vault::open(&path, &pw)?;
            print!("Note body (end with empty line):\n");
            let body = read_multiline()?;
            let id = v.add_entry(Entry::new(title, EntryKind::SecureNote { body }));
            v.save(&pw)?;
            println!("Added note: {id}");
        }
        Commands::AddApiKey {
            path,
            title,
            service,
        } => {
            let pw = prompt_password("Master password: ")?;
            let mut v = Vault::open(&path, &pw)?;
            let key = prompt_password("API key: ")?;
            let id = v.add_entry(Entry::new(
                title,
                EntryKind::ApiKey {
                    service,
                    key,
                    notes: String::new(),
                },
            ));
            v.save(&pw)?;
            println!("Added API key: {id}");
        }
        Commands::AddSeed {
            path,
            title,
            network,
            generate,
            words,
        } => {
            let pw = prompt_password("Master password: ")?;
            let mut v = Vault::open(&path, &pw)?;
            let mnemonic = if generate {
                let m = generate_bip39(words)?;
                println!("Generated mnemonic ({words} words):");
                println!("{m}");
                println!("Write this down offline if needed. It is stored encrypted in the vault.");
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
            v.save(&pw)?;
            println!("Added seed phrase entry: {id}");
        }
        Commands::AddRecovery {
            path,
            title,
            service,
        } => {
            let pw = prompt_password("Master password: ")?;
            let mut v = Vault::open(&path, &pw)?;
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
            v.save(&pw)?;
            println!("Added recovery codes: {id}");
        }
        Commands::AddTotp {
            path,
            title,
            issuer,
            account,
        } => {
            let pw = prompt_password("Master password: ")?;
            let mut v = Vault::open(&path, &pw)?;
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
            v.save(&pw)?;
            println!("Added TOTP: {id}");
        }
        Commands::Delete { path, id } => {
            let pw = prompt_password("Master password: ")?;
            let mut v = Vault::open(&path, &pw)?;
            let uuid = resolve_id(&v, &id)?;
            let removed = v.remove_entry(&uuid)?;
            v.save(&pw)?;
            println!("Deleted: {} ({})", removed.title, removed.id);
        }
        Commands::Export { path, dest } => {
            // Export does not need password — file is already encrypted.
            // But we open to ensure it's a valid vault if user wants integrity check.
            let info = inspect_vault(&path)?;
            if info.magic != "PROTECTOR" {
                return Err("not a protector vault".into());
            }
            std::fs::copy(&path, &dest)?;
            println!("Exported encrypted vault to: {}", dest.display());
            println!("Remember: you still need the master password (or Shamir shares) to open it.");
        }
        Commands::ChangePassword { path } => {
            let old = prompt_password("Current master password: ")?;
            let mut v = Vault::open(&path, &old)?;
            let new_pw = prompt_new_password()?;
            v.change_password(&old, &new_pw)?;
            println!("Master password changed.");
        }
        Commands::ShamirSetup {
            path,
            threshold,
            total,
        } => {
            let pw = prompt_password("Master password: ")?;
            let mut v = Vault::open(&path, &pw)?;
            let shares = v.configure_shamir(threshold, total)?;
            v.save(&pw)?;
            println!("Shamir recovery configured: {threshold}-of-{total}");
            println!("Store each share in a SEPARATE secure location.");
            println!("Anyone with {threshold} shares can unlock this vault WITHOUT the password.");
            println!("--- SHARES (copy now; they are NOT stored in the vault file) ---");
            for s in &shares {
                println!("{}", s.to_portable());
            }
            println!("--- END SHARES ---");
        }
        Commands::ShamirRecover { path, shares } => {
            let parsed: Result<Vec<Share>, _> =
                shares.iter().map(|s| Share::from_portable(s)).collect();
            let parsed = parsed?;
            let new_pw = prompt_new_password()?;
            let v = Vault::recover_with_shares(&path, &parsed, &new_pw)?;
            println!(
                "Recovered vault '{}' with {} entries. New password set.",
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
        Commands::ShamirCombine { shares } => {
            let parsed: Result<Vec<Share>, _> =
                shares.iter().map(|s| Share::from_portable(s)).collect();
            let secret = protector_core::shamir::combine(&parsed?)?;
            match String::from_utf8(secret.clone()) {
                Ok(s) => println!("{s}"),
                Err(_) => println!("{}", hex::encode(secret)),
            }
        }
        Commands::GenPassword { length, no_symbols } => {
            let mut policy = PasswordPolicy::default();
            policy.length = length;
            policy.symbols = !no_symbols;
            println!("{}", generate_password(&policy));
        }
        Commands::GenPassphrase { words } => {
            println!("{}", generate_passphrase(words, "-"));
        }
        Commands::GenSeed { words } => {
            println!("{}", generate_bip39(words)?);
        }
        Commands::Totp {
            secret,
            path,
            entry,
            period,
            digits,
            watch,
        } => {
            let (secret, period, digits) = if let (Some(path), Some(entry_id)) = (path, entry) {
                let pw = prompt_password("Master password: ")?;
                let v = Vault::open(&path, &pw)?;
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
            } else if let Some(s) = secret {
                (s, period, digits)
            } else {
                return Err("provide --secret or --path + --entry".into());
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
    loop {
        let a = rpassword::prompt_password("New master password (min 12 chars): ")?;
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
    let matches = v
        .entries()
        .iter()
        .filter(|e| e.title == id_or_title)
        .collect::<Vec<_>>();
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
        } => {
            println!("Username:  {username}");
            println!("Password:  {password}");
            println!("URL:       {url}");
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
                Ok(c) => println!(
                    "Live code: {}  ({}s remaining)",
                    c.code, c.remaining_secs
                ),
                Err(e) => println!("Live code: error ({e})"),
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

// hex used in shamir combine fallback
mod hex {
    pub fn encode(data: Vec<u8>) -> String {
        data.iter().map(|b| format!("{b:02x}")).collect()
    }
}
