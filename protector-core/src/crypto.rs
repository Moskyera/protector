//! Symmetric crypto for Protector vaults.
//!
//! # Quantum-resistance notes
//!
//! Nothing here is vulnerable to Shor's algorithm. There is no RSA, no elliptic
//! curve, no Diffie–Hellman. Grover's algorithm is the only quantum attack that
//! applies, and against AES-256 it is not a practical one: published circuit-level
//! estimates put the cost at 2^190–2^245 gates depending on the depth limit
//! assumed (Jaques–Naehrig–Roetteler–Virdia, Eurocrypt 2020), and once surface-code
//! error correction is priced in the quantum attack costs *more* than the 2^256
//! classical one (UK NCSC, 2024). "Grover halves AES" is a query count, not a cost.
//!
//! Argon2id is even more hostile to Grover: a coherent search would have to hold
//! the full `m_cost` working set in *logical qubits*, in superposition, for the
//! whole computation.
//!
//! **The binding constraint is not the cipher. It is the master password.** The
//! KEK is `Argon2id(password)`, so effective security is
//! `min(H(password) + KDF work factor, 256)`. That is why this module enforces an
//! entropy floor rather than a character-count rule.

use std::time::{Duration, Instant};

use aes_gcm::{
    aead::{Aead, KeyInit, Payload},
    Aes256Gcm, Nonce,
};
use argon2::{Algorithm, Argon2, Params, Version};
use hmac::{Hmac, Mac};
use rand::RngCore;
use sha2::Sha512;
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::error::{ProtectorError, Result};

pub const MAGIC: &[u8; 9] = b"PROTECTOR";

/// Format version 3: adds `vault_id`, `epoch` and a KEK commitment tag, and
/// covers all three plus `quantum_profile` in the AAD.
pub const VAULT_VERSION: u32 = 3;
/// Oldest format this build can still read (and migrate forward on next save).
pub const MIN_SUPPORTED_VERSION: u32 = 2;
pub const FILE_EXTENSION: &str = "protector";

/// Default Argon2id parameters.
///
/// 256 MiB is roughly 13x the OWASP minimum. Doubling `m_cost` buys one bit of
/// security and doubles unlock latency, so this is deliberately the *floor*, and
/// [`calibrate_kdf`] raises it on machines that can afford more. Password entropy
/// is a far better lever: see [`MIN_PASSWORD_BITS`].
pub const DEFAULT_M_COST_KIB: u32 = 256 * 1024; // 256 MiB
pub const DEFAULT_T_COST: u32 = 3;
pub const DEFAULT_P_COST: u32 = 4;

/// Accepted parameter range. Values outside it are **rejected**, not clamped:
/// silently deriving with different parameters than the ones authenticated in the
/// AAD produces a file that cannot be opened, with no explanation.
pub const MIN_M_COST_KIB: u32 = 8 * 1024; // 8 MiB
pub const MAX_M_COST_KIB: u32 = 1024 * 1024; // 1 GiB
pub const MIN_T_COST: u32 = 1;
pub const MAX_T_COST: u32 = 16;
pub const MIN_P_COST: u32 = 1;
pub const MAX_P_COST: u32 = 16;

pub const SALT_LEN: usize = 16;
pub const NONCE_LEN: usize = 12;
pub const KEY_LEN: usize = 32;
/// Truncated HMAC-SHA-512 tag committing a ciphertext to exactly one KEK.
pub const COMMITMENT_LEN: usize = 32;

/// Minimum *size* entropy (length x charset) for a master password.
///
/// A well-funded classical attacker holding the vault file reaches roughly 2^60
/// Argon2id guesses over a 30-year horizon; 75 bits keeps a comfortable margin.
/// This is the size half of the policy: see [`validate_master_password`].
pub const MIN_PASSWORD_BITS: f64 = 75.0;

/// Minimum guess count zxcvbn must still assign after pattern matching.
///
/// Calibrated against measurements: `letmein!2026` scores 23, `Summer2026!!` 27,
/// `Protector2026!!` 28 (all rejected) while a genuinely random 12-character
/// password scores ~40 and is accepted. Set below that gap, not at the ceiling.
pub const MIN_PASSWORD_PATTERN_BITS: f64 = 36.0;

/// zxcvbn counts guesses in a `u64`, so its estimate saturates at 2^64 and it
/// cannot distinguish anything stronger. Above this it has told us all it can.
const ZXCVBN_CEILING_BITS: f64 = 64.0;

/// What the built-in generator aims for: 30-year horizon plus hardware margin.
pub const TARGET_PASSWORD_BITS: f64 = 100.0;

const COMMITMENT_DOMAIN: &[u8] = b"protector-v3-kek-commitment";
const KEYFILE_DOMAIN: &[u8] = b"protector-v3-keyfile";

/// Largest key file accepted. A key file is a fixed secret, not a payload;
/// anything larger is a mistake (a video, a disk image) that would only slow
/// every unlock down.
pub const MAX_KEYFILE_BYTES: u64 = 16 * 1024 * 1024;

/// Smallest key file accepted. Below this the file adds too little entropy to
/// be worth the lockout risk it introduces.
pub const MIN_KEYFILE_BYTES: u64 = 32;

type HmacSha512 = Hmac<Sha512>;

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SecretKey {
    bytes: [u8; KEY_LEN],
}

impl SecretKey {
    pub fn generate() -> Self {
        let mut bytes = [0u8; KEY_LEN];
        rand::thread_rng().fill_bytes(&mut bytes);
        Self { bytes }
    }

    pub fn from_bytes(bytes: [u8; KEY_LEN]) -> Self {
        Self { bytes }
    }

    pub fn as_bytes(&self) -> &[u8; KEY_LEN] {
        &self.bytes
    }

    /// Constant-time equality.
    pub fn ct_eq(&self, other: &Self) -> bool {
        self.bytes.ct_eq(&other.bytes).into()
    }
}

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct KdfParams {
    pub algorithm: String,
    pub salt_b64: String,
    pub m_cost: u32,
    pub t_cost: u32,
    pub p_cost: u32,
}

fn fresh_salt_b64() -> String {
    let mut salt = [0u8; SALT_LEN];
    rand::thread_rng().fill_bytes(&mut salt);
    b64_encode(&salt)
}

impl KdfParams {
    pub fn new_default() -> Self {
        Self {
            algorithm: "argon2id".to_string(),
            salt_b64: fresh_salt_b64(),
            m_cost: DEFAULT_M_COST_KIB,
            t_cost: DEFAULT_T_COST,
            p_cost: DEFAULT_P_COST,
        }
    }

    /// Explicit parameters: used by calibration and by tests that cannot afford
    /// a 256 MiB derivation per vault.
    pub fn with_costs(m_cost: u32, t_cost: u32, p_cost: u32) -> Self {
        Self {
            algorithm: "argon2id".to_string(),
            salt_b64: fresh_salt_b64(),
            m_cost,
            t_cost,
            p_cost,
        }
    }

    /// Same work factors, brand-new salt.
    ///
    /// Used when changing the master password: a calibrated cost the user already
    /// paid for should survive a password change, but the salt must not.
    pub fn rotate_salt(&self) -> Self {
        Self {
            algorithm: self.algorithm.clone(),
            salt_b64: fresh_salt_b64(),
            m_cost: self.m_cost,
            t_cost: self.t_cost,
            p_cost: self.p_cost,
        }
    }

    pub fn salt_bytes(&self) -> Result<Vec<u8>> {
        b64_decode(&self.salt_b64)
    }
}

/// Reject parameters outside the accepted range or with an unknown algorithm.
///
/// This replaces silent clamping. Clamping meant `derive_kek` used one set of
/// parameters while the AAD authenticated another, so a legitimate file whose
/// costs fell outside the range became permanently unopenable with a misleading
/// "invalid master password" error.
pub fn validate_kdf_params(params: &KdfParams) -> Result<()> {
    if params.algorithm != "argon2id" {
        return Err(ProtectorError::Crypto(format!(
            "unsupported kdf: {}",
            params.algorithm
        )));
    }
    if !(MIN_M_COST_KIB..=MAX_M_COST_KIB).contains(&params.m_cost) {
        return Err(ProtectorError::InvalidVault(format!(
            "kdf m_cost {} KiB outside accepted range {}–{} KiB",
            params.m_cost, MIN_M_COST_KIB, MAX_M_COST_KIB
        )));
    }
    if !(MIN_T_COST..=MAX_T_COST).contains(&params.t_cost) {
        return Err(ProtectorError::InvalidVault(format!(
            "kdf t_cost {} outside accepted range {}–{}",
            params.t_cost, MIN_T_COST, MAX_T_COST
        )));
    }
    if !(MIN_P_COST..=MAX_P_COST).contains(&params.p_cost) {
        return Err(ProtectorError::InvalidVault(format!(
            "kdf p_cost {} outside accepted range {}–{}",
            params.p_cost, MIN_P_COST, MAX_P_COST
        )));
    }
    Ok(())
}

/// Derive a 32-byte KEK from the master password using Argon2id.
pub fn derive_kek(password: &str, params: &KdfParams) -> Result<SecretKey> {
    validate_kdf_params(params)?;

    let salt_bytes = params.salt_bytes()?;
    if salt_bytes.len() < 8 {
        return Err(ProtectorError::Crypto("salt too short".into()));
    }

    let argon_params = Params::new(params.m_cost, params.t_cost, params.p_cost, Some(KEY_LEN))
        .map_err(|e| ProtectorError::Crypto(format!("argon2 params: {e}")))?;

    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, argon_params);

    // Own the working memory instead of letting the crate allocate and free it.
    //
    // Argon2id's whole design is to fill hundreds of megabytes with material
    // derived from the password, and the KEK is recoverable from the last block.
    // Left to the crate, that region is handed back to the allocator unwiped on
    // every single unlock. Owning it means it is zeroized on drop, and the cost
    // is one Vec allocation we were paying for anyway.
    let mut blocks = vec![argon2::Block::new(); params.m_cost as usize];

    let mut key = [0u8; KEY_LEN];
    let result = argon2
        .hash_password_into_with_memory(password.as_bytes(), &salt_bytes, &mut key, &mut blocks)
        .map_err(|e| ProtectorError::Crypto(format!("argon2: {e}")));

    // Wipe before the allocation goes back to the heap, on both paths.
    blocks.zeroize();
    drop(blocks);
    result?;

    Ok(SecretKey::from_bytes(key))
}

/// A key file's contribution to the KEK: a 32-byte digest of its bytes.
///
/// Hashing rather than using the file directly means the key file may be any
/// size or format (a random blob, a photo, a certificate) and the mixing step
/// below stays fixed-width.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct KeyFileDigest {
    bytes: [u8; 32],
}

impl KeyFileDigest {
    /// Read and digest a key file.
    pub fn from_path(path: &std::path::Path) -> Result<Self> {
        let meta = std::fs::metadata(path)?;
        if meta.len() < MIN_KEYFILE_BYTES {
            return Err(ProtectorError::Crypto(format!(
                "key file is only {} bytes; use at least {MIN_KEYFILE_BYTES}",
                meta.len()
            )));
        }
        if meta.len() > MAX_KEYFILE_BYTES {
            return Err(ProtectorError::Crypto(format!(
                "key file is {} bytes; the maximum is {MAX_KEYFILE_BYTES}",
                meta.len()
            )));
        }
        let mut data = std::fs::read(path)?;
        let digest = Self::from_bytes(&data);
        data.zeroize();
        Ok(digest)
    }

    pub fn from_bytes(data: &[u8]) -> Self {
        use sha2::Digest;
        let mut hasher = sha2::Sha256::new();
        hasher.update(KEYFILE_DOMAIN);
        hasher.update(data);
        Self {
            bytes: hasher.finalize().into(),
        }
    }
}

/// Whether a key file sits in the same folder as the vault it protects.
///
/// If it does, it is not a second factor in any meaningful sense: whoever copies
/// the vault copies the key file in the same gesture, whether that is a stolen
/// laptop, a backup, or a synced folder. The whole value of the factor is that it
/// lives somewhere the vault does not.
pub fn keyfile_is_beside_vault(keyfile: &std::path::Path, vault: &std::path::Path) -> bool {
    let dir_of = |p: &std::path::Path| {
        p.parent()
            .map(|d| std::fs::canonicalize(d).unwrap_or_else(|_| d.to_path_buf()))
    };
    match (dir_of(keyfile), dir_of(vault)) {
        (Some(a), Some(b)) => a == b,
        _ => false,
    }
}

/// Generate a fresh random key file at `path`.
///
/// 64 bytes from the OS CSPRNG: far beyond what any password contributes, and
/// small enough to print as hex onto paper if the user wants a backup.
pub fn write_new_keyfile(path: &std::path::Path) -> Result<()> {
    if path.exists() {
        return Err(ProtectorError::InvalidVault(format!(
            "refusing to overwrite existing file: {}",
            path.display()
        )));
    }
    let mut bytes = [0u8; 64];
    rand::thread_rng().fill_bytes(&mut bytes);
    let result = crate::atomic_fs::write_new_private(path, &bytes);
    bytes.zeroize();
    result
}

/// Mix an optional key file into a password-derived KEK.
///
/// `KEK' = HMAC-SHA-512(key = KEK, domain || digest)[0..32]`
///
/// Keying the HMAC with the KEK (not with the key file) keeps the password
/// mandatory: someone who steals the key file alone learns nothing and still
/// faces the full Argon2id cost, because they cannot compute this without the
/// password's KEK first. Both factors are required, neither is sufficient.
///
/// Losing the key file is equivalent to losing the password. That is the point,
/// and it is why the API makes the requirement explicit in the header rather
/// than letting a vault silently become unopenable.
pub fn mix_keyfile(kek: &SecretKey, keyfile: Option<&KeyFileDigest>) -> Result<SecretKey> {
    let Some(keyfile) = keyfile else {
        return Ok(kek.clone());
    };
    let mut mac = <HmacSha512 as Mac>::new_from_slice(kek.as_bytes())
        .map_err(|e| ProtectorError::Crypto(format!("hmac key: {e}")))?;
    mac.update(KEYFILE_DOMAIN);
    mac.update(&keyfile.bytes);

    let full = mac.finalize().into_bytes();
    let mut out = [0u8; KEY_LEN];
    out.copy_from_slice(&full[..KEY_LEN]);
    Ok(SecretKey::from_bytes(out))
}

/// Derive the effective KEK from a password and an optional key file.
pub fn derive_kek_with_keyfile(
    password: &str,
    params: &KdfParams,
    keyfile: Option<&KeyFileDigest>,
) -> Result<SecretKey> {
    let base = derive_kek(password, params)?;
    mix_keyfile(&base, keyfile)
}

/// Pick an `m_cost` that costs roughly `target` on *this* machine.
///
/// Probes at a small cost and scales linearly: Argon2id runtime is close to
/// linear in `m_cost * t_cost`. Never returns less than [`DEFAULT_M_COST_KIB`]:
/// a slow machine gets a slow unlock, not a weak vault.
pub fn calibrate_kdf(target: Duration) -> KdfParams {
    const PROBE_M_KIB: u32 = 32 * 1024; // 32 MiB

    let probe = KdfParams::with_costs(PROBE_M_KIB, DEFAULT_T_COST, DEFAULT_P_COST);
    let started = Instant::now();
    let probe_result = derive_kek("protector-calibration-probe", &probe);
    let elapsed = started.elapsed().as_secs_f64();

    let mut params = KdfParams::new_default();
    if probe_result.is_ok() && elapsed > 0.0 {
        let scaled = f64::from(PROBE_M_KIB) * (target.as_secs_f64() / elapsed);
        if scaled.is_finite() {
            params.m_cost =
                scaled.clamp(f64::from(DEFAULT_M_COST_KIB), f64::from(MAX_M_COST_KIB)) as u32;
        }
    }
    params
}

/// Commit a ciphertext to exactly one KEK.
///
/// AES-256-GCM is not key-committing: an attacker can craft a ciphertext that
/// authenticates under two different keys, which turns a single decryption query
/// into a test of an entire *set* of candidate passwords and collapses the KDF
/// work factor (Len–Grubbs–Ristenpart, "Partitioning Oracle Attacks", USENIX
/// Security 2021). Swapping cipher does not fix this: AES-GCM-SIV and
/// XChaCha20-Poly1305 are also non-committing. An explicit tag does.
///
/// It also buys an honest error message: a tag mismatch means the password is
/// wrong, while an AEAD failure *after* a matching tag means the file was
/// tampered with or corrupted.
///
/// The KEK keys both this HMAC-SHA-512 and the AES-GCM wrap of the DEK. Distinct
/// primitives under a uniformly random key do not interact, so no HKDF split is
/// used; the domain string keeps this tag from colliding with any future use.
pub fn kek_commitment(kek: &SecretKey, params: &KdfParams) -> Result<[u8; COMMITMENT_LEN]> {
    let mut mac = <HmacSha512 as Mac>::new_from_slice(kek.as_bytes())
        .map_err(|e| ProtectorError::Crypto(format!("hmac key: {e}")))?;
    mac.update(COMMITMENT_DOMAIN);
    mac.update(params.algorithm.as_bytes());
    mac.update(params.salt_b64.as_bytes());
    mac.update(&params.m_cost.to_le_bytes());
    mac.update(&params.t_cost.to_le_bytes());
    mac.update(&params.p_cost.to_le_bytes());

    let full = mac.finalize().into_bytes();
    let mut tag = [0u8; COMMITMENT_LEN];
    tag.copy_from_slice(&full[..COMMITMENT_LEN]);
    Ok(tag)
}

/// Constant-time check of a stored commitment tag.
pub fn verify_commitment(kek: &SecretKey, params: &KdfParams, expected: &[u8]) -> bool {
    if expected.len() != COMMITMENT_LEN {
        return false;
    }
    match kek_commitment(kek, params) {
        Ok(actual) => actual.ct_eq(expected).into(),
        Err(_) => false,
    }
}

/// Encrypt plaintext with AES-256-GCM. Returns nonce || ciphertext+tag.
pub fn encrypt(key: &SecretKey, plaintext: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
    let cipher = Aes256Gcm::new_from_slice(key.as_bytes())
        .map_err(|e| ProtectorError::Crypto(format!("aes key: {e}")))?;

    let mut nonce_bytes = [0u8; NONCE_LEN];
    rand::thread_rng().fill_bytes(&mut nonce_bytes);
    let nonce = Nonce::from_slice(&nonce_bytes);

    let ct = cipher
        .encrypt(
            nonce,
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| ProtectorError::Crypto("encryption failed".into()))?;

    let mut out = Vec::with_capacity(NONCE_LEN + ct.len());
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ct);
    Ok(out)
}

/// Decrypt nonce || ciphertext+tag with AES-256-GCM.
///
/// Returns the neutral [`ProtectorError::DecryptFailed`]. Deciding whether a
/// failure means "wrong password" or "this file was tampered with" needs the
/// commitment tag, so that judgement belongs to the vault layer, not here.
pub fn decrypt(key: &SecretKey, blob: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
    if blob.len() < NONCE_LEN + 16 {
        return Err(ProtectorError::Crypto("ciphertext too short".into()));
    }

    let cipher = Aes256Gcm::new_from_slice(key.as_bytes())
        .map_err(|e| ProtectorError::Crypto(format!("aes key: {e}")))?;

    let (nonce_bytes, ct) = blob.split_at(NONCE_LEN);
    let nonce = Nonce::from_slice(nonce_bytes);

    cipher
        .decrypt(nonce, Payload { msg: ct, aad })
        .map_err(|_| ProtectorError::DecryptFailed)
}

pub fn b64_encode(data: &[u8]) -> String {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD.encode(data)
}

pub fn b64_decode(data: &str) -> Result<Vec<u8>> {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD
        .decode(data)
        .map_err(|e| ProtectorError::InvalidVault(format!("base64: {e}")))
}

// --- Master password strength ---
//
// Two independent measures, because neither alone is sufficient:
//
// * **zxcvbn** models how a real cracker attacks: dictionaries, dates, keyboard
//   walks, l33t substitutions. It correctly scores `P@ssw0rd!2026` at 23 bits.
//   But it counts guesses in a `u64`, so it *saturates at 2^64* and cannot rank
//   anything stronger. A 10-word passphrase and a 24-word one both read as 64.
//   It is a weakness detector, not an entropy meter, and using it as a floor
//   above 64 bits would reject every password in existence.
//
// * **Size**: `length x log2(charset)`. Is the classic formula, and on its own
//   it is famously wrong: it hands `aaaaaaaaaaaaaaaaaaaaaaaa` 188 bits. But it
//   is the only one of the two that keeps working past zxcvbn's ceiling.
//
// Each covers the other's blind spot, so a password must clear both.

/// Guessing entropy per zxcvbn, in bits. Saturates at [`ZXCVBN_CEILING_BITS`].
fn pattern_bits(password: &str) -> f64 {
    if password.is_empty() {
        return 0.0;
    }
    // log2(guesses) = log10(guesses) * log2(10)
    zxcvbn::zxcvbn(password, &[]).guesses_log10() * std::f64::consts::LOG2_10
}

/// Size entropy: `length x log2(observed charset)`, in bits.
fn size_bits(password: &str) -> f64 {
    let mut pool = 0f64;
    if password.chars().any(|c| c.is_ascii_lowercase()) {
        pool += 26.0;
    }
    if password.chars().any(|c| c.is_ascii_uppercase()) {
        pool += 26.0;
    }
    if password.chars().any(|c| c.is_ascii_digit()) {
        pool += 10.0;
    }
    if password
        .chars()
        .any(|c| c.is_ascii_punctuation() || c == ' ')
    {
        pool += 33.0;
    }
    if !password.is_ascii() {
        pool += 100.0; // conservative stand-in for "some non-ASCII"
    }
    if pool == 0.0 {
        return 0.0;
    }
    password.chars().count() as f64 * pool.log2()
}

/// Best single entropy estimate for `password`, in bits.
///
/// Below zxcvbn's ceiling its verdict wins, because a detected pattern is real
/// evidence of weakness that size cannot see. At the ceiling zxcvbn has nothing
/// left to say, so the size estimate takes over: otherwise every strong
/// password would report the same 64 bits.
pub fn password_entropy_bits(password: &str) -> f64 {
    let pattern = pattern_bits(password);
    let size = size_bits(password);
    if pattern >= ZXCVBN_CEILING_BITS - 0.5 {
        size
    } else {
        pattern.min(size)
    }
}

/// Reject a master password that fails either half of the policy.
///
/// The wording here is user-facing and load-bearing. Someone whose password is
/// rejected has to be told what to do next, not how they scored: a message like
/// "about 27 bits, need 75" is a grade, and it leaves them guessing at what
/// would pass. Every branch below names the fix and points at the generator.
pub fn validate_master_password(password: &str) -> Result<()> {
    if password.chars().count() < 12 {
        return Err(ProtectorError::WeakPassword(
            "It needs to be at least 12 characters. A few random words is the \
             easiest way to get there, or use Suggest a strong password."
                .into(),
        ));
    }

    let pattern = pattern_bits(password);
    if pattern < MIN_PASSWORD_PATTERN_BITS {
        // zxcvbn's warning names the actual pattern ("this is a top-100 common
        // password", "dates are easy to guess"), which is far more useful than
        // any number, so pass it through when there is one.
        let hint = zxcvbn::zxcvbn(password, &[])
            .feedback()
            .and_then(|f| f.warning())
            .map(|w| format!(" {w}."))
            .unwrap_or_default();
        return Err(ProtectorError::WeakPassword(format!(
            "This one is too easy to guess.{hint} Swapping letters for symbols \
             does not help much. Use Suggest a strong password."
        )));
    }

    if size_bits(password) < MIN_PASSWORD_BITS {
        return Err(ProtectorError::WeakPassword(
            "This one is too short to be safe. Make it longer: extra length is \
             worth far more than extra symbols. Or use Suggest a strong password."
                .into(),
        ));
    }
    Ok(())
}

/// Strength for a UI meter (0.0 to 1.0), scaled against [`TARGET_PASSWORD_BITS`].
///
/// Reaches 1.0 only at the generator's target, so a passing-but-minimal password
/// does not look finished.
pub fn password_strength(password: &str) -> f32 {
    (password_entropy_bits(password) / TARGET_PASSWORD_BITS).clamp(0.0, 1.0) as f32
}

/// One-word verdict for the strength meter.
pub fn password_strength_word(password: &str) -> &'static str {
    if password.is_empty() {
        return "Empty";
    }
    if validate_master_password(password).is_err() {
        return "Too weak";
    }
    match password_entropy_bits(password) {
        b if b >= TARGET_PASSWORD_BITS => "Excellent",
        b if b >= 85.0 => "Strong",
        _ => "Good",
    }
}

/// Full sentence for the strength meter: a verdict, then what it means.
///
/// Deliberately never shows a bit count. "110 bits" is meaningless without a
/// scale to compare it to; "would take centuries to guess" is the same fact in
/// a form that answers the user's actual question, which is "is this enough?".
pub fn password_strength_label(password: &str) -> String {
    if password.is_empty() {
        return "Type a password, or use Suggest a strong password.".into();
    }
    if let Err(e) = validate_master_password(password) {
        return e.to_string();
    }
    let crack = zxcvbn::zxcvbn(password, &[])
        .crack_times()
        .offline_slow_hashing_1e4_per_second()
        .to_string();
    format!(
        "{}. Someone with your vault file would need {crack} to guess it.",
        password_strength_word(password)
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cheap_params() -> KdfParams {
        KdfParams::with_costs(MIN_M_COST_KIB, 1, 1)
    }

    #[test]
    fn roundtrip_encrypt() {
        let key = SecretKey::generate();
        let pt = b"hello quantum world";
        let blob = encrypt(&key, pt, b"aad").unwrap();
        let out = decrypt(&key, &blob, b"aad").unwrap();
        assert_eq!(out, pt);
    }

    #[test]
    fn wrong_key_fails() {
        let key = SecretKey::generate();
        let blob = encrypt(&key, b"secret", b"").unwrap();
        let other = SecretKey::generate();
        assert!(matches!(
            decrypt(&other, &blob, b""),
            Err(ProtectorError::DecryptFailed)
        ));
    }

    #[test]
    fn kdf_deterministic() {
        let params = cheap_params();
        let a = derive_kek("test-password-123", &params).unwrap();
        let b = derive_kek("test-password-123", &params).unwrap();
        assert!(a.ct_eq(&b));
    }

    #[test]
    fn out_of_range_kdf_params_are_rejected_not_clamped() {
        // The whole point: a file claiming absurd costs must produce a clear
        // error, not a silent derivation with different parameters.
        let mut p = cheap_params();
        p.m_cost = 1;
        assert!(matches!(
            derive_kek("x", &p),
            Err(ProtectorError::InvalidVault(_))
        ));

        let mut p = cheap_params();
        p.m_cost = u32::MAX;
        assert!(matches!(
            derive_kek("x", &p),
            Err(ProtectorError::InvalidVault(_))
        ));

        let mut p = cheap_params();
        p.algorithm = "bcrypt".into();
        assert!(matches!(
            derive_kek("x", &p),
            Err(ProtectorError::Crypto(_))
        ));
    }

    #[test]
    fn rotate_salt_keeps_costs_changes_salt() {
        let a = KdfParams::with_costs(16 * 1024, 2, 2);
        let b = a.rotate_salt();
        assert_eq!((b.m_cost, b.t_cost, b.p_cost), (16 * 1024, 2, 2));
        assert_ne!(a.salt_b64, b.salt_b64);
    }

    #[test]
    fn commitment_matches_only_the_right_key() {
        let params = cheap_params();
        let kek = derive_kek("correct-horse-battery-staple-99", &params).unwrap();
        let tag = kek_commitment(&kek, &params).unwrap();

        assert!(verify_commitment(&kek, &params, &tag));

        let wrong = derive_kek("some-other-password-xyz", &params).unwrap();
        assert!(!verify_commitment(&wrong, &params, &tag));

        // Truncated or oversized tags must not be accepted.
        assert!(!verify_commitment(&kek, &params, &tag[..16]));
        assert!(!verify_commitment(&kek, &params, &[0u8; COMMITMENT_LEN]));
    }

    #[test]
    fn commitment_is_bound_to_the_parameters() {
        let params = cheap_params();
        let kek = derive_kek("correct-horse-battery-staple-99", &params).unwrap();
        let tag = kek_commitment(&kek, &params).unwrap();

        let mut tweaked = params.clone();
        tweaked.m_cost = MIN_M_COST_KIB * 2;
        assert!(!verify_commitment(&kek, &tweaked, &tag));
    }

    #[test]
    fn entropy_ranks_passwords_the_way_a_cracker_does() {
        // The old charset-bonus meter scored the first of these higher than the
        // second. It must not.
        let pattern = password_entropy_bits("Summer2026!!");
        let passphrase = password_entropy_bits("correct horse battery staple");
        assert!(
            passphrase > pattern,
            "passphrase {passphrase:.0} bits should beat pattern {pattern:.0} bits"
        );
    }

    #[test]
    fn size_gate_alone_would_miss_these_but_the_pattern_gate_catches_them() {
        // Each of these clears the size floor comfortably and is still terrible,
        // which is exactly why size cannot be the only test.
        for weak in [
            "Summer2026!!",
            "P@ssw0rd!2026",
            "January2026!",
            "Protector2026!!",
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        ] {
            assert!(
                size_bits(weak) >= MIN_PASSWORD_BITS,
                "{weak:?} must pass the size gate for this test to mean anything"
            );
            assert!(
                validate_master_password(weak).is_err(),
                "{weak:?} should be rejected by the pattern gate"
            );
        }
    }

    #[test]
    fn pattern_gate_alone_would_miss_these_but_the_size_gate_catches_them() {
        for weak in ["short", "Xk9#mQ2!p", "iloveyou1234", "aaaaaaaaaaaa"] {
            assert!(
                validate_master_password(weak).is_err(),
                "{weak:?} should be rejected"
            );
        }
    }

    #[test]
    fn a_genuinely_random_twelve_char_password_is_accepted() {
        // The pattern threshold must sit below what real generator output scores,
        // or we would reject perfectly good passwords from other tools.
        validate_master_password("Xk9#mQ2!pLwZ").unwrap();
    }

    #[test]
    fn generated_passphrases_are_accepted() {
        use crate::password_gen::{
            generate_passphrase, DEFAULT_PASSPHRASE_WORDS, MIN_PASSPHRASE_WORDS,
        };
        for words in [MIN_PASSPHRASE_WORDS, DEFAULT_PASSPHRASE_WORDS] {
            for _ in 0..10 {
                let pw = generate_passphrase(words, "-");
                validate_master_password(&pw)
                    .unwrap_or_else(|e| panic!("{words}-word {pw:?} rejected: {e}"));
            }
        }
    }

    #[test]
    fn generated_passwords_are_accepted() {
        use crate::password_gen::{generate_password, PasswordPolicy};
        for _ in 0..10 {
            let pw = generate_password(&PasswordPolicy::default());
            validate_master_password(&pw).unwrap_or_else(|e| panic!("{pw:?} rejected: {e}"));
        }
    }

    #[test]
    fn zxcvbn_ceiling_is_where_we_think_it_is() {
        // The whole two-gate design rests on this. If a zxcvbn upgrade lifts the
        // ceiling, this fails and the policy should be revisited.
        let very_strong = "brisk-antler-vacuum-pillar-tundra-oxide-mellow-quartz-ripple-hollow";
        assert!(
            pattern_bits(very_strong) <= ZXCVBN_CEILING_BITS + 0.5,
            "zxcvbn no longer saturates at 2^64: revisit MIN_PASSWORD_PATTERN_BITS"
        );
    }

    #[test]
    fn strength_meter_is_monotonic_and_bounded() {
        assert_eq!(password_strength(""), 0.0);
        let weak = password_strength("aaaaaaaaaaaa");
        let mid = password_strength("Xk9#mQ2!pLwZ");
        let strong = password_strength("brisk-antler-vacuum-pillar-tundra-oxide-mellow-quartz");
        assert!(weak < mid, "weak {weak} should be under mid {mid}");
        assert!(mid < strong, "mid {mid} should be under strong {strong}");
        assert!(strong <= 1.0);
    }

    #[test]
    fn calibration_never_goes_below_the_default() {
        // A very small target must not talk us down to a weak cost.
        let p = calibrate_kdf(Duration::from_millis(1));
        assert!(p.m_cost >= DEFAULT_M_COST_KIB);
        assert!(p.m_cost <= MAX_M_COST_KIB);
        validate_kdf_params(&p).unwrap();
    }
}
