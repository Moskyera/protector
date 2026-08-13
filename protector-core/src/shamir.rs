//! Shamir Secret Sharing over GF(2^8).
//!
//! Used for vault DEK recovery and optional seed-phrase splitting.
//! Without at least `threshold` shares, the secret is computationally unrecoverable.

use rand::RngCore;

use crate::error::{ProtectorError, Result};

/// One share: (index x in 1..=255, y bytes parallel to secret length).
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Share {
    /// Share index (x-coordinate), 1–255.
    pub id: u8,
    /// Share payload (same length as secret).
    pub data: Vec<u8>,
}

impl Share {
    /// Encode as portable string: `id-hexdata`
    pub fn to_portable(&self) -> String {
        format!("{:02x}-{}", self.id, hex::encode(&self.data))
    }

    pub fn from_portable(s: &str) -> Result<Self> {
        let s = s.trim();
        let (id_part, data_part) = s
            .split_once('-')
            .ok_or_else(|| ProtectorError::Shamir("invalid share format".into()))?;
        let id = u8::from_str_radix(id_part, 16)
            .map_err(|_| ProtectorError::Shamir("invalid share id".into()))?;
        if id == 0 {
            return Err(ProtectorError::Shamir("share id must be 1..=255".into()));
        }
        let data = hex::decode(data_part)
            .map_err(|e| ProtectorError::Shamir(format!("hex decode: {e}")))?;
        if data.is_empty() {
            return Err(ProtectorError::Shamir("empty share data".into()));
        }
        Ok(Self { id, data })
    }
}

/// Split `secret` into `n` shares with reconstruction threshold `k`.
pub fn split(secret: &[u8], k: u8, n: u8) -> Result<Vec<Share>> {
    if k < 2 {
        return Err(ProtectorError::Shamir("threshold k must be >= 2".into()));
    }
    if n < k {
        return Err(ProtectorError::Shamir("n must be >= k".into()));
    }
    if secret.is_empty() {
        return Err(ProtectorError::Shamir("secret must not be empty".into()));
    }

    let mut shares: Vec<Share> = (1..=n)
        .map(|id| Share {
            id,
            data: vec![0u8; secret.len()],
        })
        .collect();

    let mut rng = rand::thread_rng();

    for (byte_idx, &secret_byte) in secret.iter().enumerate() {
        // Polynomial: coeffs[0] = secret_byte, random higher coeffs.
        // Force leading coefficient nonzero so degree is exactly k-1.
        let mut coeffs = vec![0u8; k as usize];
        coeffs[0] = secret_byte;
        for c in coeffs.iter_mut().skip(1) {
            let mut b = [0u8; 1];
            rng.fill_bytes(&mut b);
            *c = b[0];
        }
        let last = k as usize - 1;
        while coeffs[last] == 0 {
            let mut b = [0u8; 1];
            rng.fill_bytes(&mut b);
            coeffs[last] = b[0];
        }

        for share in shares.iter_mut() {
            share.data[byte_idx] = eval_poly(&coeffs, share.id);
        }
    }

    Ok(shares)
}

/// Reconstruct secret from at least `k` shares (all must share same data length).
pub fn combine(shares: &[Share]) -> Result<Vec<u8>> {
    if shares.len() < 2 {
        return Err(ProtectorError::Shamir("need at least 2 shares".into()));
    }

    let len = shares[0].data.len();
    if len == 0 {
        return Err(ProtectorError::Shamir("empty share data".into()));
    }
    for s in shares {
        if s.id == 0 {
            return Err(ProtectorError::Shamir("share id must be 1..=255".into()));
        }
        if s.data.len() != len {
            return Err(ProtectorError::Shamir("share length mismatch".into()));
        }
    }

    // Unique ids
    let mut seen = std::collections::HashSet::new();
    for s in shares {
        if !seen.insert(s.id) {
            return Err(ProtectorError::Shamir(format!(
                "duplicate share id {}",
                s.id
            )));
        }
    }

    let mut secret = vec![0u8; len];
    for (byte_idx, out) in secret.iter_mut().enumerate() {
        let points: Vec<(u8, u8)> = shares.iter().map(|s| (s.id, s.data[byte_idx])).collect();
        *out = interpolate_at_zero(&points)?;
    }
    Ok(secret)
}

fn eval_poly(coeffs: &[u8], x: u8) -> u8 {
    // Horner scheme in GF(256)
    let mut y = 0u8;
    for &c in coeffs.iter().rev() {
        y = gf_mul(y, x) ^ c;
    }
    y
}

/// Lagrange interpolation at x=0 over GF(256).
fn interpolate_at_zero(points: &[(u8, u8)]) -> Result<u8> {
    let mut secret = 0u8;
    for (i, &(xi, yi)) in points.iter().enumerate() {
        let mut num = 1u8;
        let mut den = 1u8;
        for (j, &(xj, _)) in points.iter().enumerate() {
            if i == j {
                continue;
            }
            // basis_i(0) = product (0 - xj) / (xi - xj) = product xj / (xi + xj)  (char 2)
            num = gf_mul(num, xj);
            den = gf_mul(den, xi ^ xj);
        }
        let lagrange = gf_mul(yi, gf_mul(num, gf_inv(den)?));
        secret ^= lagrange;
    }
    Ok(secret)
}

// --- GF(2^8) with AES polynomial x^8 + x^4 + x^3 + x + 1 (0x11b) ---

fn gf_mul(mut a: u8, mut b: u8) -> u8 {
    let mut p = 0u8;
    for _ in 0..8 {
        if b & 1 != 0 {
            p ^= a;
        }
        let hi = a & 0x80;
        a <<= 1;
        if hi != 0 {
            a ^= 0x1b;
        }
        b >>= 1;
    }
    p
}

fn gf_inv(a: u8) -> Result<u8> {
    if a == 0 {
        return Err(ProtectorError::Shamir("division by zero in GF(256)".into()));
    }
    // a^(254) = a^{-1} in GF(256)*
    let mut r = 1u8;
    let mut base = a;
    let mut exp = 254u16;
    while exp > 0 {
        if exp & 1 != 0 {
            r = gf_mul(r, base);
        }
        base = gf_mul(base, base);
        exp >>= 1;
    }
    Ok(r)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn split_combine_roundtrip() {
        let secret = b"quantum-resistant-dek-32-bytes!!";
        assert_eq!(secret.len(), 32);
        let shares = split(secret, 3, 5).unwrap();
        assert_eq!(shares.len(), 5);

        // any 3
        let recovered = combine(&shares[0..3]).unwrap();
        assert_eq!(recovered, secret);

        let recovered2 =
            combine(&[shares[1].clone(), shares[3].clone(), shares[4].clone()]).unwrap();
        assert_eq!(recovered2, secret);
    }

    #[test]
    fn two_shares_insufficient_for_threshold_3_still_combines_math() {
        // With only 2 points you get *some* polynomial of degree <2, not the original
        // if original used k=3. combine() doesn't know k; it interpolates with given points.
        // So we test that wrong subset of size k-1 does NOT match when we pick random degree.
        let secret = b"0123456789abcdef0123456789abcdef";
        let shares = split(secret, 3, 5).unwrap();
        let wrong = combine(&shares[0..2]).unwrap();
        assert_ne!(wrong, secret);
    }

    #[test]
    fn portable_share_roundtrip() {
        let shares = split(b"hello-secret-data!!", 2, 3).unwrap();
        let p = shares[0].to_portable();
        let back = Share::from_portable(&p).unwrap();
        assert_eq!(back, shares[0]);
    }
}
