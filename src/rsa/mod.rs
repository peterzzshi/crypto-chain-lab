pub mod algorithm;
pub mod examples;

// Re-export public API
pub use algorithm::{
    blocks_to_text, decrypt, encrypt, generate_keypair, is_prime, mod_inverse, mod_pow,
    number_to_text, text_to_blocks, text_to_number, RsaKeyPair, RsaPrivateKey, RsaPublicKey,
    RsaDemoResult, RsaKeyPairResult, RsaStep,
    COMMON_PUBLIC_EXPONENTS,
};

pub use examples::{run_rsa_demo, run_rsa_demo_text, run_rsa_demo_struct, run_rsa_demo_text_struct, format_rsa_demo};
