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

    let len = policy.length.max(8).min(128);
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

/// Diceware-style passphrase from a small built-in wordlist (offline, no network).
pub fn generate_passphrase(words: usize, separator: &str) -> String {
    const WORDLIST: &[&str] = &[
        "alpha", "anchor", "arctic", "beacon", "binary", "breeze", "canyon", "cipher",
        "comet", "copper", "crystal", "delta", "ember", "falcon", "forest", "galaxy",
        "glacier", "harbor", "horizon", "indigo", "iron", "jungle", "kernel", "lagoon",
        "lunar", "marble", "meadow", "nebula", "nova", "ocean", "orbit", "phoenix",
        "plasma", "prism", "quantum", "quartz", "radar", "raven", "river", "sable",
        "shadow", "signal", "solar", "storm", "summit", "tiger", "timber", "vector",
        "velvet", "vortex", "willow", "xenon", "yellow", "zenith", "zephyr", "aurora",
        "bastion", "cobalt", "dynamo", "echo", "frost", "granite", "helix", "ion",
        "jade", "kite", "lotus", "matrix", "nickel", "onyx", "pixel", "quark",
        "ripple", "sierra", "titan", "umbra", "violet", "wave", "yarn", "zinc",
    ];

    let n = words.clamp(4, 12);
    let mut rng = rand::thread_rng();
    let mut parts = Vec::with_capacity(n);
    for _ in 0..n {
        parts.push(WORDLIST[rng.gen_range(0..WORDLIST.len())]);
    }
    parts.join(separator)
}
