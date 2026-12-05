use crate::common::validation::{validate_message_length, validate_non_empty_message};

use serde::{Deserialize, Serialize};

// ============================================================================
// Demo Result Types
// ============================================================================

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Sha256Step {
    pub step_number: u32,
    pub title: String,
    pub description: String,
    pub data: Vec<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Sha256DemoResult {
    pub success: bool,
    pub error: Option<String>,
    pub original_message: String,
    pub message_bytes: Vec<u8>,
    pub hash: String,
    pub hash_words: Vec<String>,
    pub steps: Vec<Sha256Step>,
}

// ============================================================================
// Types
// ============================================================================

pub type Word = u32;
pub type Block = [Word; 16];
pub type Hash = [Word; 8];

#[derive(Debug, Clone)]
pub struct Sha256State {
    pub hash: Hash,
    pub message_length: u64,
}

#[derive(Debug, Clone)]
pub struct ProcessedMessage {
    pub blocks: Vec<Block>,
    pub original_length: u64,
}

// ============================================================================
// Constants
// ============================================================================

// Initial hash values (first 32 bits of fractional parts of square roots of first 8 primes)
pub const INITIAL_HASH: Hash = [
    0x6a09e667, // √2
    0xbb67ae85, // √3
    0x3c6ef372, // √5
    0xa54ff53a, // √7
    0x510e527f, // √11
    0x9b05688c, // √13
    0x1f83d9ab, // √17
    0x5be0cd19, // √19
];

// Round constants (first 32 bits of fractional parts of cube roots of first 64 primes)
pub const ROUND_CONSTANTS: [Word; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5, 0xd807aa98,
    0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786,
    0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8,
    0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
    0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819,
    0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a,
    0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
    0xc67178f2,
];

// ============================================================================
// Math Utilities
// ============================================================================

pub fn rotr(x: Word, n: u32) -> Word {
    x.rotate_right(n)
}

pub fn ch(x: Word, y: Word, z: Word) -> Word {
    (x & y) ^ (!x & z)
}

pub fn maj(x: Word, y: Word, z: Word) -> Word {
    (x & y) ^ (x & z) ^ (y & z)
}

pub fn sigma0(x: Word) -> Word {
    rotr(x, 2) ^ rotr(x, 13) ^ rotr(x, 22)
}

pub fn sigma1(x: Word) -> Word {
    rotr(x, 6) ^ rotr(x, 11) ^ rotr(x, 25)
}

pub fn gamma0(x: Word) -> Word {
    rotr(x, 7) ^ rotr(x, 18) ^ (x >> 3)
}

pub fn gamma1(x: Word) -> Word {
    rotr(x, 17) ^ rotr(x, 19) ^ (x >> 10)
}

pub fn bytes_to_words(bytes: &[u8]) -> Vec<Word> {
    bytes
        .chunks(4)
        .map(|chunk| {
            let mut word = 0u32;
            for (i, &byte) in chunk.iter().enumerate() {
                word |= (byte as u32) << (24 - 8 * i);
            }
            word
        })
        .collect()
}

pub fn words_to_hex(words: &[Word]) -> String {
    words
        .iter()
        .map(|word| format!("{:08x}", word))
        .collect::<Vec<_>>()
        .join("")
}

// ============================================================================
// Validation
// ============================================================================

pub fn validate_message(message: &[u8]) -> Result<(), String> {
    validate_non_empty_message(message)?;
    validate_message_length(message, 1000)?;
    Ok(())
}

// ============================================================================
// Preprocessing
// ============================================================================

pub fn preprocess_message(message: &[u8]) -> ProcessedMessage {
    let original_length = message.len() as u64;
    let bit_length = original_length * 8;

    let mut padded = message.to_vec();

    // Append single '1' bit (0x80 byte)
    padded.push(0x80);

    // Pad with zeros until length ≡ 448 (mod 512) bits, or 56 (mod 64) bytes
    while (padded.len() % 64) != 56 {
        padded.push(0x00);
    }

    // Append original length as 64-bit big-endian integer
    padded.extend_from_slice(&bit_length.to_be_bytes());

    // Convert to 32-bit words and group into 512-bit blocks
    let words = bytes_to_words(&padded);
    let blocks: Vec<Block> = words
        .chunks(16)
        .map(|chunk| {
            let mut block = [0u32; 16];
            block[..chunk.len()].copy_from_slice(chunk);
            block
        })
        .collect();

    ProcessedMessage {
        blocks,
        original_length,
    }
}

pub fn print_preprocessing_steps(message: &[u8], processed: &ProcessedMessage) {
    println!("\n=== Message Preprocessing ===");
    println!("  Original message: {:?}", String::from_utf8_lossy(message));
    println!("  Original bytes: {:02x?}", message);
    println!(
        "  Original length: {} bytes ({} bits)",
        message.len(),
        message.len() * 8
    );

    // Show padding calculation
    let bit_length = message.len() * 8;
    let after_one_bit = bit_length + 8; // +8 for the '1' bit (0x80 byte)
    let target_length = (after_one_bit + 64).div_ceil(512) * 512;
    let zero_padding_bits = target_length - 64 - after_one_bit; // -64 for length field

    println!("  After adding '1' bit: {} bits", after_one_bit);
    println!(
        "  Zero padding needed: {} bits ({} bytes)",
        zero_padding_bits,
        zero_padding_bits / 8
    );
    println!("  Final length field: 64 bits (8 bytes)");
    println!(
        "  Total padded length: {} bits ({} bytes)",
        target_length,
        target_length / 8
    );
    println!("  Number of 512-bit blocks: {}", processed.blocks.len());

    // Show first block in detail
    if !processed.blocks.is_empty() {
        println!("\n  First block (16 × 32-bit words):");
        for (i, word) in processed.blocks[0].iter().enumerate() {
            println!("    W[{:2}] = 0x{:08x}", i, word);
        }
    }
}

// ============================================================================
// Compression
// ============================================================================

pub fn compress_block(hash: Hash, block: &Block, show_steps: bool) -> Hash {
    // Prepare message schedule
    let mut w = [0u32; 64];

    // Copy block into first 16 words
    w[0..16].copy_from_slice(block);

    // Extend the first 16 words into the remaining 48 words
    for t in 16..64 {
        w[t] = gamma1(w[t - 2])
            .wrapping_add(w[t - 7])
            .wrapping_add(gamma0(w[t - 15]))
            .wrapping_add(w[t - 16]);
    }

    if show_steps {
        println!("\n  Message Schedule (W[0] to W[63]):");
        for (i, word) in w.iter().enumerate() {
            if i < 16 {
                println!("    W[{:2}] = 0x{:08x} (from block)", i, word);
            } else {
                println!("    W[{:2}] = 0x{:08x} (computed)", i, word);
            }
        }
    }

    // Initialize working variables
    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = hash;

    if show_steps {
        println!("\n  Initial working variables:");
        println!("    a = 0x{:08x}, b = 0x{:08x}, c = 0x{:08x}, d = 0x{:08x}", a, b, c, d);
        println!("    e = 0x{:08x}, f = 0x{:08x}, g = 0x{:08x}, h = 0x{:08x}", e, f, g, h);
    }

    // Main loop (64 rounds)
    for t in 0..64 {
        let t1 = h
            .wrapping_add(sigma1(e))
            .wrapping_add(ch(e, f, g))
            .wrapping_add(ROUND_CONSTANTS[t])
            .wrapping_add(w[t]);

        let t2 = sigma0(a).wrapping_add(maj(a, b, c));

        h = g;
        g = f;
        f = e;
        e = d.wrapping_add(t1);
        d = c;
        c = b;
        b = a;
        a = t1.wrapping_add(t2);

        if show_steps && (!(8..56).contains(&t) || t % 8 == 7) {
            println!("\n  Round {}:", t + 1);
            println!("    T1 = h + Σ₁(e) + Ch(e,f,g) + K[{}] + W[{}]", t, t);
            println!(
                "       = 0x{:08x} + Σ₁(0x{:08x}) + Ch(0x{:08x},0x{:08x},0x{:08x}) + 0x{:08x} + 0x{:08x}",
                hash[7 - (t % 8)],
                e,
                e,
                f,
                g,
                ROUND_CONSTANTS[t],
                w[t]
            );
            println!("       = 0x{:08x}", t1);
            println!("    T2 = Σ₀(a) + Maj(a,b,c) = 0x{:08x}", t2);
            println!("    New values: a=0x{:08x}, e=0x{:08x}", a, e);
        }
    }

    // Add compressed chunk to current hash value
    let result = [
        hash[0].wrapping_add(a),
        hash[1].wrapping_add(b),
        hash[2].wrapping_add(c),
        hash[3].wrapping_add(d),
        hash[4].wrapping_add(e),
        hash[5].wrapping_add(f),
        hash[6].wrapping_add(g),
        hash[7].wrapping_add(h),
    ];

    if show_steps {
        println!("\n  Final addition:");
        for i in 0..8 {
            println!(
                "    H[{}] = 0x{:08x} + 0x{:08x} = 0x{:08x}",
                i,
                hash[i],
                [a, b, c, d, e, f, g, h][i],
                result[i]
            );
        }
    }

    result
}
