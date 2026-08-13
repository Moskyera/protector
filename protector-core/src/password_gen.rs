//! Strong random password generator.

use rand::Rng;

const LOWER: &[u8] = b"abcdefghijkmnopqrstuvwxyz"; // no l
const UPPER: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ"; // no I O
const DIGITS: &[u8] = b"23456789"; // no 0 1
const SYMBOLS: &[u8] = b"!@#$%^&*()-_=+[]{}:,.?";

#[derive(Clone, Debug)]
pub struct PasswordPolicy {
    pub length: usize,
    pub lower: bool,
    pub upper: bool,
    pub digits: bool,
    pub symbols: bool,
}

impl Default for PasswordPolicy {
    fn default() -> Self {
        Self {
            length: 20,
            lower: true,
            upper: true,
            digits: true,
            symbols: true,
        }
    }
}

pub fn generate_password(policy: &PasswordPolicy) -> String {
    let mut charset = Vec::new();
    if policy.lower {
        charset.extend_from_slice(LOWER);
    }
    if policy.upper {
        charset.extend_from_slice(UPPER);
    }
    if policy.digits {
        charset.extend_from_slice(DIGITS);
    }
    if policy.symbols {
        charset.extend_from_slice(SYMBOLS);
    }
    if charset.is_empty() {
        charset.extend_from_slice(LOWER);
    }

    let len = policy.length.clamp(8, 128);
    let mut rng = rand::thread_rng();
    let mut out = String::with_capacity(len);

    // Guarantee at least one from each selected class
    let mut required = Vec::new();
    if policy.lower {
        required.push(LOWER[rng.gen_range(0..LOWER.len())] as char);
    }
    if policy.upper {
        required.push(UPPER[rng.gen_range(0..UPPER.len())] as char);
    }
    if policy.digits {
        required.push(DIGITS[rng.gen_range(0..DIGITS.len())] as char);
    }
    if policy.symbols {
        required.push(SYMBOLS[rng.gen_range(0..SYMBOLS.len())] as char);
    }

    for _ in 0..len.saturating_sub(required.len()) {
        let b = charset[rng.gen_range(0..charset.len())];
        out.push(b as char);
    }
    for c in required {
        let idx = rng.gen_range(0..=out.len());
        out.insert(idx, c);
    }
    // If out was empty and required filled everything
    if out.is_empty() {
        for _ in 0..len {
            let b = charset[rng.gen_range(0..charset.len())];
            out.push(b as char);
        }
    }
    out
}

/// Bits of entropy contributed by each passphrase word: log2(2048) = 11.
pub const BITS_PER_WORD: f64 = 11.0;
/// Fewest words accepted: 7 x 11 = 77 bits, just over the `MIN_PASSWORD_BITS` floor.
pub const MIN_PASSPHRASE_WORDS: usize = 7;
/// Default word count: 10 x 11 = 110 bits, comfortably past the 100-bit target.
pub const DEFAULT_PASSPHRASE_WORDS: usize = 10;
pub const MAX_PASSPHRASE_WORDS: usize = 24;

/// Generate a diceware-style passphrase from the BIP39 English wordlist.
///
/// The list is 2048 curated words: exactly 11 bits each, unambiguous, and unique
/// in their first four characters. It already ships in the binary for seed-phrase
/// support, so this costs no extra dependency and no extra attack surface.
///
/// Entropy is `words * 11` bits, *provided the words are chosen uniformly at
/// random*, which is why there is no "pick your own words" variant here.
///
/// Unlike the 80-word list this replaces (~6.3 bits/word, 25 bits at its old
/// default), the output is suitable as a master password.
pub fn generate_passphrase(words: usize, separator: &str) -> String {
    use bip39::Language;

    let list = Language::English.word_list();
    let n = words.clamp(MIN_PASSPHRASE_WORDS, MAX_PASSPHRASE_WORDS);
    let mut rng = rand::thread_rng();

    let mut parts = Vec::with_capacity(n);
    for _ in 0..n {
        parts.push(list[rng.gen_range(0..list.len())]);
    }
    parts.join(separator)
}

/// Entropy of a passphrase of `words` words, in bits.
pub fn passphrase_bits(words: usize) -> f64 {
    words.clamp(MIN_PASSPHRASE_WORDS, MAX_PASSPHRASE_WORDS) as f64 * BITS_PER_WORD
}
