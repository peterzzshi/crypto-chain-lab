pub mod algorithm;
pub mod examples;

// Re-export public API
pub use algorithm::{
    Block, Hash, INITIAL_HASH, ProcessedMessage, ROUND_CONSTANTS, Sha256DemoResult, Sha256State, Sha256Step, Word,
    bytes_to_words, ch, compress_block, gamma0, gamma1, maj, preprocess_message, rotr, sigma0, sigma1,
    validate_message, words_to_hex,
};

pub use examples::{run_sha256_demo_struct, run_sha256_demo_text_struct};
