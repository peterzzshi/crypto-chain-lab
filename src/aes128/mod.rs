pub mod algorithm;
pub mod examples;

// Re-export public API
pub use algorithm::{
    add_round_key, bytes_to_hex, bytes_to_state, decrypt_block, encrypt_block, expand_key,
    gf_mul, inv_mix_columns, inv_shift_rows, inv_sub_bytes, mix_columns, round_key, shift_rows,
    state_to_bytes, state_to_row_strings, sub_bytes, Aes128DemoResult, Aes128Step, State, Word,
    INV_SBOX, RCON, SBOX,
};

pub use examples::run_aes128_demo;
