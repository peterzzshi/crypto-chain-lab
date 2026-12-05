use num_bigint::{BigInt, BigUint};
use num_traits::{One, ToPrimitive, Zero};
use serde::{Deserialize, Serialize};

// ============================================================================
// Types
// ============================================================================

#[derive(Clone)]
pub struct RsaKeyPair {
    pub public_key: RsaPublicKey,
    pub private_key: RsaPrivateKey,
}

#[derive(Clone)]
pub struct RsaPublicKey {
    pub n: BigUint,
    pub e: BigUint,
}

#[derive(Clone)]
pub struct RsaPrivateKey {
    pub n: BigUint,
    pub d: BigUint,
}

// ============================================================================
// Demo Result Types
// ============================================================================

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct RsaKeyPairResult {
    pub n: String,
    pub e: String,
    pub d: String,
    pub p: String,
    pub q: String,
    pub phi_n: String,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct RsaStep {
    pub step_number: u32,
    pub title: String,
    pub description: String,
    pub formula: String,
    pub result: String,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct RsaDemoResult {
    pub success: bool,
    pub error: Option<String>,
    pub original_message: String,
    pub message_number: String,
    pub key_pair: Option<RsaKeyPairResult>,
    pub ciphertext: String,
    pub decrypted_number: String,
    pub decrypted_text: Option<String>,
    pub steps: Vec<RsaStep>,
}

// ============================================================================
// Constants
// ============================================================================

// Fermat primes (2^k+1); 65537 is the PKCS/OpenSSL/TLS standard. Ordered smallest-first for fastest encryption.
pub const COMMON_PUBLIC_EXPONENTS: [u64; 8] = [3, 5, 7, 11, 13, 17, 257, 65537];

// ============================================================================
// Math Utilities
// ============================================================================

pub fn mod_inverse(a: &BigUint, m: &BigUint) -> Option<BigUint> {
    if a.is_zero() || m.is_zero() {
        return None;
    }
    let mut old_r = BigInt::from(a.clone());
    let mut r = BigInt::from(m.clone());
    let mut old_s = BigInt::one();
    let mut s = BigInt::zero();

    while !r.is_zero() {
        let q = &old_r / &r;
        let (next_r, next_s) = (old_r - &q * &r, old_s - &q * &s);
        old_r = r;
        r = next_r;
        old_s = s;
        s = next_s;
    }

    if old_r != BigInt::one() {
        return None;
    }

    let m_int = BigInt::from(m.clone());
    let result = (old_s % &m_int + &m_int) % &m_int;
    result.to_biguint()
}

pub fn mod_pow(base: &BigUint, exp: &BigUint, modulus: &BigUint) -> BigUint {
    base.modpow(exp, modulus)
}

pub fn is_prime(n: &BigUint) -> bool {
    match n.to_u64() {
        Some(small) => is_prime_small(small),
        None => miller_rabin(n),
    }
}

fn is_prime_small(n: u64) -> bool {
    match n {
        0 | 1 => false,
        2 | 3 => true,
        n if n % 2 == 0 => false,
        n => {
            let limit = (n as f64).sqrt() as u64 + 1;
            (3..=limit).step_by(2).all(|d| n % d != 0)
        }
    }
}

fn miller_rabin(n: &BigUint) -> bool {
    let one = BigUint::one();
    let two = BigUint::from(2u32);

    if n < &two {
        return false;
    }
    if n == &two {
        return true;
    }
    if n % &two == BigUint::zero() {
        return false;
    }

    let n_minus_1 = n - &one;
    let mut r = 0u32;
    let mut d = n_minus_1.clone();
    while !d.bit(0) {
        r += 1;
        d >>= 1;
    }

    // Deterministic witnesses for n < 3,317,044,064,679,887,385,961,981
    let witnesses: &[u32] = &[2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37];

    'outer: for &a in witnesses {
        let a_biguint = BigUint::from(a);
        if n == &a_biguint {
            return true;
        }
        if &a_biguint >= n {
            continue;
        }
        let mut x = a_biguint.modpow(&d, n);
        if x == one || x == n_minus_1 {
            continue;
        }
        for _ in 0..r.saturating_sub(1) {
            x = x.modpow(&two, n);
            if x == n_minus_1 {
                continue 'outer;
            }
        }
        return false;
    }
    true
}

// ============================================================================
// Validation
// ============================================================================

pub(super) fn validate_primes(p: &BigUint, q: &BigUint) -> Result<(), String> {
    if !is_prime(p) || !is_prime(q) {
        return Err(format!("both p and q must be prime (got p={}, q={})", p, q));
    }
    if p == q {
        return Err(format!("p and q must be different (got p={}, q={})", p, q));
    }
    Ok(())
}

pub(super) fn is_valid_message_size(message: &BigUint, n: &BigUint) -> bool {
    message < n
}

// ============================================================================
// Text Encoding
// ============================================================================

pub fn text_to_number(text: &str) -> Option<BigUint> {
    if text.is_empty() {
        return None;
    }
    Some(BigUint::from_bytes_be(text.as_bytes()))
}

pub fn number_to_text(n: &BigUint) -> String {
    String::from_utf8_lossy(&n.to_bytes_be()).to_string()
}

// block_size = floor((n.bits() - 1) / 8) bytes per block; requires n > 255 (p, q > 16).
pub fn text_to_blocks(text: &str, n: &BigUint) -> Vec<BigUint> {
    let block_size = ((n.bits() - 1) / 8) as usize;
    if block_size == 0 {
        return vec![];
    }
    text.as_bytes()
        .chunks(block_size)
        .map(BigUint::from_bytes_be)
        .collect()
}

pub fn blocks_to_text(blocks: &[BigUint]) -> String {
    let bytes: Vec<u8> = blocks.iter().flat_map(|b| b.to_bytes_be()).collect();
    String::from_utf8_lossy(&bytes).to_string()
}

// ============================================================================
// Encryption/Decryption
// ============================================================================

pub fn encrypt(message: &BigUint, public_key: &RsaPublicKey) -> BigUint {
    message.modpow(&public_key.e, &public_key.n)
}

pub fn decrypt(ciphertext: &BigUint, private_key: &RsaPrivateKey) -> BigUint {
    ciphertext.modpow(&private_key.d, &private_key.n)
}

// ============================================================================
// Key Generation
// ============================================================================

fn find_exponent_pair(phi_n: &BigUint) -> Option<(BigUint, BigUint)> {
    COMMON_PUBLIC_EXPONENTS.iter().find_map(|&exp| {
        let e = BigUint::from(exp);
        mod_inverse(&e, phi_n).map(|d| (e, d))
    })
}

pub fn generate_keypair(p: &BigUint, q: &BigUint) -> Option<RsaKeyPair> {
    let n = p * q;
    let phi_n = (p - BigUint::one()) * (q - BigUint::one());
    let (e, d) = find_exponent_pair(&phi_n)?;
    Some(RsaKeyPair {
        public_key: RsaPublicKey { n: n.clone(), e },
        private_key: RsaPrivateKey { n, d },
    })
}
