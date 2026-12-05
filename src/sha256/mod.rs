pub mod algorithm;
pub mod examples;

// Re-export public API
pub use algorithm::{
    bytes_to_words, ch, compress_block, gamma0, gamma1, maj, preprocess_message,
    print_preprocessing_steps, rotr, sigma0, sigma1, validate_message, words_to_hex, Block, Hash,
    ProcessedMessage, Sha256State, Word, Sha256DemoResult, Sha256Step,
    INITIAL_HASH, ROUND_CONSTANTS,
};

pub use examples::{run_sha256_demo, run_sha256_demo_text, run_sha256_demo_struct, run_sha256_demo_text_struct, format_sha256_demo};
