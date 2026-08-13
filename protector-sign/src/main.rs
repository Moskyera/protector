//! Post-quantum release signing for Protector.
//!
//! # Why this is the one place PQC actually belongs
//!
//! The vault itself needs no post-quantum upgrade: it is symmetric-only, and
//! Grover buys an attacker nothing against AES-256 or Argon2id (see SECURITY.md).
//! Release *signatures* are different. A signature has to stay unforgeable for as
//! long as the signed artifact is trusted, and a forged installer is instant code
//! execution on every machine that installs it. That is a genuine
//! harvest-now-forge-later target.
//!
//! # Why SLH-DSA and not ML-DSA
//!
//! SLH-DSA (FIPS 205) is **hash-based**: its security reduces to the security of
//! the underlying hash function and nothing else. No lattice assumption, no
//! number-theoretic assumption. ML-DSA is smaller and faster, but its security
//! rests on a family of assumptions that is roughly a decade old, and a signing
//! key must outlive its assumption by design. This is exactly the reasoning
//! behind CNSA 2.0 requiring hash-based signatures (SLH-DSA, LMS or XMSS) for
//! software and firmware signing while permitting ML-DSA elsewhere.
//!
//! Parameter set: **SLH-DSA-SHA2-128s**. 32-byte public key, 7856-byte signature,
//! signing takes seconds and verification milliseconds. The right shape for
//! something signed rarely and verified often.
//!
//! # What this does and does not prove
//!
//! Verifying a download using a binary from the same download proves nothing,
//! that is circular. This tool is useful in two situations that are not:
//!
//! 1. **Updates.** Once you have one copy you trust, it verifies every later one.
//! 2. **Independent verification.** Anyone holding the public key from a channel
//!    other than the download itself can check a release.
//!
//! The public key is printed by `keygen` and belongs in the README, the repo, and
//! anywhere else a user might cross-check it. Publishing it in exactly one place
//! defeats the purpose.

use std::path::{Path, PathBuf};

use clap::{Parser, Subcommand};
use sha2::{Digest, Sha256};
use slh_dsa::signature::{Keypair, Signer, Verifier};
use slh_dsa::{Sha2_128s, Signature, SigningKey, VerifyingKey};
use zeroize::Zeroizing;

/// Public key for official Protector releases, hex-encoded.
///
/// Replace this with the output of `protector-sign keygen` and commit it. Until
/// then `verify` requires an explicit `--pubkey`.
const RELEASE_PUBLIC_KEY_HEX: &str = "";

/// The OS CSPRNG, adapted to the `rand_core` generation that `slh-dsa` expects.
///
/// Three incompatible `rand_core` versions coexist in this workspace's graph, and
/// 0.10 dropped its own `OsRng`. Rather than pick a compatibility shim, this goes
/// straight to `getrandom`. The same syscall wrapper every one of those crates
/// bottoms out in. A release signing key is generated once and must be as close
/// to the kernel entropy source as possible.
struct OsCsprng;

impl rand_core::TryRng for OsCsprng {
    type Error = core::convert::Infallible;

    fn try_next_u32(&mut self) -> std::result::Result<u32, Self::Error> {
        let mut b = [0u8; 4];
        self.try_fill_bytes(&mut b)?;
        Ok(u32::from_le_bytes(b))
    }

    fn try_next_u64(&mut self) -> std::result::Result<u64, Self::Error> {
        let mut b = [0u8; 8];
        self.try_fill_bytes(&mut b)?;
        Ok(u64::from_le_bytes(b))
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> std::result::Result<(), Self::Error> {
        // A signing key derived from a degraded entropy source is worse than no
        // key at all, so a failure here must be loud rather than silently weak.
        getrandom::fill(dst).expect("OS entropy source unavailable");
        Ok(())
    }
}

// `Rng` and `CryptoRng` both arrive via rand_core's blanket impls for an
// infallible `TryRng`; only the cryptographic-quality marker has to be asserted,
// and it is true because getrandom is the OS CSPRNG.
impl rand_core::TryCryptoRng for OsCsprng {}

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

#[derive(Parser, Debug)]
#[command(
    name = "protector-sign",
    version,
    about = "Sign and verify Protector releases with SLH-DSA (FIPS 205)"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Generate a new release signing keypair
    Keygen {
        /// Directory to write the keypair into
        #[arg(short, long, default_value = "keys")]
        out_dir: PathBuf,
    },
    /// Hash every file in a directory into a SHA256SUMS manifest
    Manifest {
        /// Directory of release artifacts
        #[arg(short, long)]
        dir: PathBuf,
        /// Where to write the manifest
        #[arg(short, long)]
        out: Option<PathBuf>,
    },
    /// Sign a manifest with the release private key
    Sign {
        /// Private key from `keygen`
        #[arg(short, long)]
        key: PathBuf,
        /// Manifest to sign
        #[arg(short, long)]
        manifest: PathBuf,
    },
    /// Emit a CycloneDX SBOM of the whole dependency graph
    Sbom {
        /// Where to write the SBOM
        #[arg(short, long, default_value = "sbom.cdx.json")]
        out: PathBuf,
    },
    /// Verify a manifest signature, then verify every file it lists
    Verify {
        /// Manifest to check
        #[arg(short, long)]
        manifest: PathBuf,
        /// Detached signature (defaults to <manifest>.sig)
        #[arg(short, long)]
        sig: Option<PathBuf>,
        /// Public key file. Defaults to the key compiled into this binary.
        #[arg(short, long)]
        pubkey: Option<PathBuf>,
        /// Only check the signature, not the hashes of the listed files
        #[arg(long)]
        signature_only: bool,
    },
}

fn main() -> std::process::ExitCode {
    protector_core::panic_guard::install();
    if let Err(e) = run() {
        eprintln!("error: {e}");
        return std::process::ExitCode::FAILURE;
    }
    std::process::ExitCode::SUCCESS
}

fn run() -> Result<()> {
    match Cli::parse().command {
        Commands::Keygen { out_dir } => keygen(&out_dir),
        Commands::Manifest { dir, out } => {
            let out = out.unwrap_or_else(|| dir.join("SHA256SUMS"));
            manifest(&dir, &out)
        }
        Commands::Sign { key, manifest } => sign(&key, &manifest),
        Commands::Sbom { out } => sbom(&out),
        Commands::Verify {
            manifest,
            sig,
            pubkey,
            signature_only,
        } => {
            let sig = sig.unwrap_or_else(|| sibling(&manifest, ".sig"));
            verify(&manifest, &sig, pubkey.as_deref(), signature_only)
        }
    }
}

// --- keygen ---

fn keygen(out_dir: &Path) -> Result<()> {
    let pub_path = out_dir.join("protector-release.pub");
    let key_path = out_dir.join("protector-release.key");

    for p in [&pub_path, &key_path] {
        if p.exists() {
            return Err(format!(
                "{} already exists, refusing to overwrite a signing key",
                p.display()
            )
            .into());
        }
    }

    let sk = SigningKey::<Sha2_128s>::new(&mut OsCsprng);
    let vk = sk.verifying_key();

    let sk_hex = Zeroizing::new(hex::encode(sk.to_vec()));
    let vk_hex = hex::encode(vk.to_vec());

    // Owner-only permissions on both platforms, and refuses to clobber.
    protector_core::atomic_fs::write_new_private(&key_path, sk_hex.as_bytes())?;
    protector_core::atomic_fs::write_new_private(&pub_path, vk_hex.as_bytes())?;

    println!("Wrote {}", key_path.display());
    println!("Wrote {}", pub_path.display());
    println!();
    println!("Public key:");
    println!("  {vk_hex}");
    println!();
    println!("Next steps:");
    println!("  1. Paste that value into RELEASE_PUBLIC_KEY_HEX in");
    println!("     protector-sign/src/main.rs, and commit it.");
    println!("  2. Publish it somewhere other than the download page too, so a");
    println!("     user can cross-check it against a channel an attacker who");
    println!("     controls the download does not also control.");
    println!(
        "  3. Keep {} offline. Anyone holding it",
        key_path.display()
    );
    println!("     can sign a release that every user will accept.");
    println!("     It is git-ignored; do not commit it.");
    Ok(())
}

// --- manifest ---

fn manifest(dir: &Path, out: &Path) -> Result<()> {
    let mut entries: Vec<PathBuf> = std::fs::read_dir(dir)?
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .filter(|p| p.is_file())
        .filter(|p| {
            // Never hash the manifest or its signature into themselves.
            !matches!(
                p.file_name().and_then(|n| n.to_str()),
                Some("SHA256SUMS") | Some("SHA256SUMS.sig")
            )
        })
        .collect();
    entries.sort();

    if entries.is_empty() {
        return Err(format!("no files to hash in {}", dir.display()).into());
    }

    let mut body = String::new();
    for path in &entries {
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or("non-UTF-8 filename")?;
        body.push_str(&format!("{}  {}\n", hash_file(path)?, name));
        println!("  {name}");
    }

    std::fs::write(out, body.as_bytes())?;
    println!("Wrote {} ({} files)", out.display(), entries.len());
    Ok(())
}

fn hash_file(path: &Path) -> Result<String> {
    use std::io::Read;
    let mut file = std::fs::File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}

// --- sbom ---

/// Emit a CycloneDX 1.5 SBOM from `cargo metadata`.
///
/// Done here rather than with `cargo-cyclonedx` so that producing a release
/// needs nothing beyond the toolchain already pinned in rust-toolchain.toml,
/// a release tool that itself needs an unpinned third-party installer is a gap
/// in exactly the chain this is supposed to document.
fn sbom(out: &Path) -> Result<()> {
    let output = std::process::Command::new(std::env::var("CARGO").unwrap_or("cargo".into()))
        .args(["metadata", "--format-version", "1", "--all-features"])
        .output()?;
    if !output.status.success() {
        return Err(format!(
            "cargo metadata failed: {}",
            String::from_utf8_lossy(&output.stderr)
        )
        .into());
    }

    let metadata: serde_json::Value = serde_json::from_slice(&output.stdout)?;
    let packages = metadata["packages"]
        .as_array()
        .ok_or("cargo metadata returned no packages")?;

    let mut components: Vec<serde_json::Value> = packages
        .iter()
        .map(|p| {
            let name = p["name"].as_str().unwrap_or_default();
            let version = p["version"].as_str().unwrap_or_default();
            let mut component = serde_json::json!({
                "type": "library",
                "name": name,
                "version": version,
                "purl": format!("pkg:cargo/{name}@{version}"),
                "scope": "required",
            });
            if let Some(license) = p["license"].as_str() {
                component["licenses"] = serde_json::json!([{ "license": { "name": license } }]);
            }
            if let Some(desc) = p["description"].as_str() {
                component["description"] = serde_json::json!(desc);
            }
            component
        })
        .collect();
    components.sort_by(|a, b| {
        (a["name"].as_str(), a["version"].as_str())
            .cmp(&(b["name"].as_str(), b["version"].as_str()))
    });

    let doc = serde_json::json!({
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "metadata": {
            "component": {
                "type": "application",
                "name": "protector",
                "version": env!("CARGO_PKG_VERSION"),
            },
            "tools": [{
                "name": "protector-sign",
                "version": env!("CARGO_PKG_VERSION"),
            }],
        },
        "components": components,
    });

    std::fs::write(out, serde_json::to_vec_pretty(&doc)?)?;
    println!(
        "Wrote {} ({} components)",
        out.display(),
        components_len(&doc)
    );
    Ok(())
}

fn components_len(doc: &serde_json::Value) -> usize {
    doc["components"].as_array().map(Vec::len).unwrap_or(0)
}

// --- sign ---

fn sign(key_path: &Path, manifest_path: &Path) -> Result<()> {
    let sk = load_signing_key(key_path)?;
    let message = std::fs::read(manifest_path)?;

    // Deterministic signing: the same manifest always yields the same signature,
    // so a reproducible build plus this tool gives a bit-identical release.
    let signature = sk.sign(&message);

    let sig_path = sibling(manifest_path, ".sig");
    std::fs::write(&sig_path, signature.to_vec())?;

    println!(
        "Signed {} ({} bytes)",
        manifest_path.display(),
        message.len()
    );
    println!("Wrote  {}", sig_path.display());
    Ok(())
}

fn load_signing_key(path: &Path) -> Result<SigningKey<Sha2_128s>> {
    let text = Zeroizing::new(std::fs::read_to_string(path)?);
    let bytes = Zeroizing::new(hex::decode(text.trim())?);
    SigningKey::<Sha2_128s>::try_from(bytes.as_slice()).map_err(|e| {
        format!(
            "{} is not a valid SLH-DSA-SHA2-128s signing key: {e}",
            path.display()
        )
        .into()
    })
}

// --- verify ---

fn verify(
    manifest_path: &Path,
    sig_path: &Path,
    pubkey_path: Option<&Path>,
    signature_only: bool,
) -> Result<()> {
    let vk = load_verifying_key(pubkey_path)?;
    let message = std::fs::read(manifest_path)?;
    let sig_bytes = std::fs::read(sig_path)?;

    let signature = Signature::<Sha2_128s>::try_from(sig_bytes.as_slice()).map_err(|e| {
        format!(
            "{} is not a valid SLH-DSA signature: {e}",
            sig_path.display()
        )
    })?;

    vk.verify(&message, &signature).map_err(|_| {
        format!(
            "SIGNATURE INVALID for {}. This manifest was not signed by the \
             expected key. Do not install these artifacts.",
            manifest_path.display()
        )
    })?;
    println!("Signature OK ({})", manifest_path.display());

    if signature_only {
        return Ok(());
    }

    // A valid signature over a manifest says nothing about the files unless the
    // files are actually checked against it.
    let dir = manifest_path.parent().unwrap_or(Path::new("."));
    let text = String::from_utf8(message)?;
    let (mut checked, mut failed, mut missing) = (0usize, 0usize, 0usize);

    for line in text.lines().filter(|l| !l.trim().is_empty()) {
        let (expected, name) = line
            .split_once("  ")
            .ok_or_else(|| format!("malformed manifest line: {line}"))?;
        let path = dir.join(name);
        if !path.exists() {
            println!("  MISSING  {name}");
            missing += 1;
            continue;
        }
        if hash_file(&path)? == expected {
            println!("  ok       {name}");
            checked += 1;
        } else {
            println!("  MISMATCH {name}");
            failed += 1;
        }
    }

    println!("{checked} verified, {failed} mismatched, {missing} missing");
    if failed > 0 {
        return Err(format!(
            "{failed} file(s) do not match the signed manifest. Do not install them"
        )
        .into());
    }
    Ok(())
}

fn load_verifying_key(path: Option<&Path>) -> Result<VerifyingKey<Sha2_128s>> {
    let hex_text = match path {
        Some(p) => std::fs::read_to_string(p)?.trim().to_string(),
        None => {
            if RELEASE_PUBLIC_KEY_HEX.is_empty() {
                return Err("this build has no release public key compiled in; \
                            pass --pubkey <file>, or run `protector-sign keygen` \
                            and paste the key into RELEASE_PUBLIC_KEY_HEX"
                    .into());
            }
            RELEASE_PUBLIC_KEY_HEX.to_string()
        }
    };
    let bytes = hex::decode(&hex_text)?;
    VerifyingKey::<Sha2_128s>::try_from(bytes.as_slice())
        .map_err(|e| format!("not a valid SLH-DSA-SHA2-128s public key: {e}").into())
}

fn sibling(path: &Path, suffix: &str) -> PathBuf {
    let mut p = path.as_os_str().to_os_string();
    p.push(suffix);
    PathBuf::from(p)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn keypair() -> (SigningKey<Sha2_128s>, VerifyingKey<Sha2_128s>) {
        let sk = SigningKey::<Sha2_128s>::new(&mut OsCsprng);
        let vk = sk.verifying_key();
        (sk, vk)
    }

    #[test]
    fn keys_and_signatures_survive_a_hex_round_trip() {
        let (sk, vk) = keypair();

        let sk2 = SigningKey::<Sha2_128s>::try_from(
            hex::decode(hex::encode(sk.to_vec())).unwrap().as_slice(),
        )
        .unwrap();
        let vk2 = VerifyingKey::<Sha2_128s>::try_from(
            hex::decode(hex::encode(vk.to_vec())).unwrap().as_slice(),
        )
        .unwrap();

        let msg = b"SHA256SUMS contents";
        let sig = sk2.sign(msg);
        assert!(vk2.verify(msg, &sig).is_ok());
        assert_eq!(vk, vk2);
    }

    #[test]
    fn a_tampered_manifest_fails_verification() {
        let (sk, vk) = keypair();
        let sig = sk.sign(b"abc123  protector.exe\n");

        // One byte of the hash changed: exactly what a supply-chain attacker
        // who swapped the binary would have to do.
        assert!(vk.verify(b"abc124  protector.exe\n", &sig).is_err());
    }

    #[test]
    fn a_signature_from_another_key_is_rejected() {
        let (sk_a, _) = keypair();
        let (_, vk_b) = keypair();
        let msg = b"SHA256SUMS";
        assert!(vk_b.verify(msg, &sk_a.sign(msg)).is_err());
    }

    #[test]
    fn signing_is_deterministic() {
        // Needed for the reproducible-build story: same inputs, same release.
        let (sk, _) = keypair();
        let msg = b"SHA256SUMS";
        assert_eq!(sk.sign(msg).to_vec(), sk.sign(msg).to_vec());
    }

    #[test]
    fn manifest_lists_files_and_excludes_itself() {
        let dir = tempdir();
        fs::write(dir.join("a.bin"), b"alpha").unwrap();
        fs::write(dir.join("b.bin"), b"beta").unwrap();
        fs::write(dir.join("SHA256SUMS"), b"stale").unwrap();

        let out = dir.join("SHA256SUMS");
        manifest(&dir, &out).unwrap();

        let text = fs::read_to_string(&out).unwrap();
        let names: Vec<&str> = text
            .lines()
            .filter_map(|l| l.split_once("  ").map(|(_, n)| n))
            .collect();
        assert_eq!(names, vec!["a.bin", "b.bin"]);
        assert!(!text.contains("SHA256SUMS"));
    }

    #[test]
    fn verify_detects_a_swapped_artifact() {
        let dir = tempdir();
        fs::write(dir.join("protector.exe"), b"the real binary").unwrap();

        let manifest_path = dir.join("SHA256SUMS");
        manifest(&dir, &manifest_path).unwrap();

        let (sk, vk) = keypair();
        let key_path = dir.join("k.key");
        let pub_path = dir.join("k.pub");
        fs::write(&key_path, hex::encode(sk.to_vec())).unwrap();
        fs::write(&pub_path, hex::encode(vk.to_vec())).unwrap();

        sign(&key_path, &manifest_path).unwrap();
        let sig_path = sibling(&manifest_path, ".sig");
        verify(&manifest_path, &sig_path, Some(&pub_path), false).unwrap();

        // Attacker replaces the binary but cannot re-sign the manifest.
        fs::write(dir.join("protector.exe"), b"the trojaned binary").unwrap();
        let err = verify(&manifest_path, &sig_path, Some(&pub_path), false).unwrap_err();
        // Match on meaning, not on exact casing: the wording is allowed to be
        // edited, the warning is not allowed to disappear.
        let message = format!("{err}").to_lowercase();
        assert!(
            message.contains("do not install"),
            "the failure must tell the user not to install; got: {err}"
        );
    }

    #[test]
    fn keygen_refuses_to_overwrite_an_existing_key() {
        let dir = tempdir();
        keygen(&dir).unwrap();
        assert!(dir.join("protector-release.key").exists());
        assert!(dir.join("protector-release.pub").exists());

        let err = keygen(&dir).unwrap_err();
        assert!(format!("{err}").contains("refusing to overwrite"));
    }

    /// Minimal temp dir; avoids a dev-dependency in a release-tooling crate.
    fn tempdir() -> PathBuf {
        let mut p = std::env::temp_dir();
        p.push(format!(
            "protector-sign-test-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).unwrap();
        p
    }
}
