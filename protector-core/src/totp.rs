//! TOTP / HOTP (RFC 4226 / RFC 6238): live 6-digit codes from base32 secrets.
//!
//! Default algorithm: HMAC-SHA1 (Google Authenticator compatible).

use hmac::{Hmac, Mac};
use sha1::Sha1;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::error::{ProtectorError, Result};

type HmacSha1 = Hmac<Sha1>;

/// Result of generating a TOTP code at a point in time.
#[derive(Clone, Debug, PartialEq)]
pub struct TotpCode {
    /// Zero-padded code string (e.g. `"042891"`).
    pub code: String,
    /// Seconds remaining in the current period.
    pub remaining_secs: u64,
    /// Period length in seconds.
    pub period: u32,
    /// Progress through the current window: 0.0 (just started) → 1.0 (about to roll).
    pub progress: f32,
}

/// Generate a TOTP code for `secret_base32` at the current system time.
pub fn generate_totp(secret_base32: &str, period: u32, digits: u32) -> Result<TotpCode> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|e| ProtectorError::Crypto(format!("system time: {e}")))?
        .as_secs();
    generate_totp_at(secret_base32, period, digits, now)
}

/// Generate a TOTP code for a specific Unix timestamp (for tests / offline).
pub fn generate_totp_at(
    secret_base32: &str,
    period: u32,
    digits: u32,
    unix_secs: u64,
) -> Result<TotpCode> {
    let period = period.max(1);
    let digits = digits.clamp(6, 8);
    let key = decode_base32(secret_base32)?;
    if key.is_empty() {
        return Err(ProtectorError::Crypto("empty TOTP secret".into()));
    }

    let counter = unix_secs / u64::from(period);
    let remaining = period as u64 - (unix_secs % u64::from(period));
    let elapsed = unix_secs % u64::from(period);
    let progress = elapsed as f32 / period as f32;

    let code_num = hotp(&key, counter, digits)?;
    let code = format!("{code_num:0digits$}", digits = digits as usize);

    Ok(TotpCode {
        code,
        remaining_secs: remaining,
        period,
        progress,
    })
}

/// HOTP (RFC 4226).
pub fn hotp(key: &[u8], counter: u64, digits: u32) -> Result<u32> {
    let digits = digits.clamp(6, 8);
    let mut mac = HmacSha1::new_from_slice(key)
        .map_err(|e| ProtectorError::Crypto(format!("hmac key: {e}")))?;
    mac.update(&counter.to_be_bytes());
    let result = mac.finalize().into_bytes();

    let offset = (result[19] & 0x0f) as usize;
    let bin_code = ((u32::from(result[offset]) & 0x7f) << 24)
        | (u32::from(result[offset + 1]) << 16)
        | (u32::from(result[offset + 2]) << 8)
        | u32::from(result[offset + 3]);

    Ok(bin_code % 10u32.pow(digits))
}

/// Check that a base32 TOTP seed is usable, before it is stored.
///
/// Catches the failure that is otherwise silent and late: a mistyped seed that
/// still decodes produces a *wrong but plausible* six-digit code, and the user
/// only finds out when the service rejects it, typically while locked out.
///
/// The floor is 80 bits, deliberately **below** RFC 4226's 128-bit requirement.
/// Google Authenticator, and therefore a large share of the services people
/// actually enrol: issues 80-bit (16-character) secrets. Enforcing the RFC
/// number here would reject the most common real secret in existence, so the
/// check targets what it can honestly catch: a paste that lost characters.
pub fn validate_totp_secret(secret_base32: &str) -> Result<()> {
    let key = decode_base32(secret_base32)?;
    if key.is_empty() {
        return Err(ProtectorError::Crypto(
            "Paste the two-factor setup code before saving.".into(),
        ));
    }
    if key.len() < MIN_TOTP_SECRET_BYTES {
        return Err(ProtectorError::Crypto(
            "That setup code is too short, so part of it is probably missing. \
             Copy the whole code and try again."
                .into(),
        ));
    }
    Ok(())
}

/// Shortest TOTP secret accepted: 80 bits, the Google Authenticator default.
pub const MIN_TOTP_SECRET_BYTES: usize = 10;

/// Decode base32 (RFC 4648), case-insensitive, ignoring spaces and padding `=`.
///
/// Rejects a trailing partial group with non-zero bits: that is not a valid
/// encoding, and accepting it would silently turn a truncated secret into a
/// working-looking one.
pub fn decode_base32(input: &str) -> Result<Vec<u8>> {
    const TABLE: [i8; 256] = {
        let mut t = [-1i8; 256];
        let mut i = 0u8;
        while i < 26 {
            t[(b'A' + i) as usize] = i as i8;
            t[(b'a' + i) as usize] = i as i8;
            i += 1;
        }
        let mut j = 0u8;
        while j < 6 {
            t[(b'2' + j) as usize] = (26 + j) as i8;
            j += 1;
        }
        t
    };

    let mut bits: u32 = 0;
    let mut bit_count: u32 = 0;
    let mut out = Vec::new();

    for b in input.bytes() {
        if b == b' ' || b == b'\t' || b == b'\n' || b == b'\r' || b == b'=' || b == b'-' {
            continue;
        }
        let v = TABLE[b as usize];
        if v < 0 {
            return Err(ProtectorError::Crypto(format!(
                "That setup code contains '{}', which cannot appear in one. \
                 These codes use only the letters A to Z and the digits 2 to 7. \
                 Check that you copied the setup code and not the 6-digit code.",
                b as char
            )));
        }
        bits = (bits << 5) | (v as u32);
        bit_count += 5;
        if bit_count >= 8 {
            bit_count -= 8;
            out.push((bits >> bit_count) as u8);
            bits &= (1 << bit_count) - 1;
        }
    }

    // Leftover bits are padding and must be zero. Non-zero leftovers mean the
    // input was truncated mid-character, decoding it anyway yields a key that
    // is wrong in a way nothing downstream can detect.
    if bits != 0 {
        return Err(ProtectorError::Crypto(
            "That setup code looks incomplete, as if the copy stopped partway. \
             Copy the whole code and try again."
                .into(),
        ));
    }

    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc4226_hotp_sha1() {
        // RFC 4226 Appendix D: secret "12345678901234567890"
        let key = b"12345678901234567890";
        assert_eq!(hotp(key, 0, 6).unwrap(), 755224);
        assert_eq!(hotp(key, 1, 6).unwrap(), 287082);
        assert_eq!(hotp(key, 2, 6).unwrap(), 359152);
    }

    #[test]
    fn rfc6238_totp_sha1() {
        // Secret is ASCII "12345678901234567890" encoded as base32 for our API
        // We call hotp path via generate with raw - use generate_totp_at with base32 of that secret.
        // Base32 of "12345678901234567890" = GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ
        let secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
        // T=59 → counter = 1 for period 30 → 287082 (6 digits from 8-digit 94287082)
        let c = generate_totp_at(secret, 30, 8, 59).unwrap();
        assert_eq!(c.code, "94287082");
        let c6 = generate_totp_at(secret, 30, 6, 59).unwrap();
        assert_eq!(c6.code, "287082");
    }

    #[test]
    fn base32_roundtrip_common_secret() {
        // "Hello!" base32
        let decoded = decode_base32("JBSWY3DPEHPK3PXP").unwrap();
        assert!(!decoded.is_empty());
    }

    #[test]
    fn base32_rejects_non_zero_trailing_bits() {
        // 17 chars: a full 16-char group plus one stray character whose bits are
        // not zero. A classic half-pasted secret.
        assert!(decode_base32("JBSWY3DPEHPK3PXPB").is_err());
        // Spaces and padding are still fine.
        assert!(decode_base32("JBSW Y3DP EHPK 3PXP").is_ok());
        assert!(decode_base32("JBSWY3DPEHPK3PXP====").is_ok());
    }

    #[test]
    fn validate_accepts_real_world_secrets_and_rejects_junk() {
        // 160-bit RFC 6238 test vector.
        validate_totp_secret("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ").unwrap();
        // 80-bit Google Authenticator default. The common case, must pass.
        validate_totp_secret("JBSWY3DPEHPK3PXP").unwrap();
        // Formatted the way setup pages print it.
        validate_totp_secret("JBSW Y3DP EHPK 3PXP").unwrap();

        assert!(validate_totp_secret("").is_err());
        assert!(validate_totp_secret("not base32!").is_err());
        assert!(
            validate_totp_secret("JBSWY3DP").is_err(),
            "40 bits is too short"
        );
    }

    #[test]
    fn remaining_and_progress() {
        let secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
        // 45s into a 30s window? 45 % 30 = 15 elapsed, 15 remaining
        let c = generate_totp_at(secret, 30, 6, 45).unwrap();
        assert_eq!(c.remaining_secs, 15);
        assert!((c.progress - 0.5).abs() < 0.01);
    }
}
