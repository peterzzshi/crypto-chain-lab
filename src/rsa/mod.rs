pub mod algorithm;
pub mod examples;

// Re-export public API
pub use algorithm::{
    COMMON_PUBLIC_EXPONENTS, RsaDemoResult, RsaKeyPair, RsaKeyPairResult, RsaPrivateKey, RsaPublicKey, RsaStep,
    blocks_to_text, decrypt, encrypt, generate_keypair, is_prime, mod_inverse, mod_pow, number_to_text, text_to_blocks,
    text_to_number,
};

pub use examples::{run_rsa_demo_struct, run_rsa_demo_text_struct};
