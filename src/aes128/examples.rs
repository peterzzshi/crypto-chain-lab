use super::algorithm::{
    Aes128DemoResult, Aes128Step, add_round_key, bytes_to_hex, bytes_to_state, decrypt_block, expand_key, mix_columns,
    round_key, shift_rows, state_to_bytes, state_to_row_strings, sub_bytes,
};

pub fn run_aes128_demo(plaintext: &[u8; 16], key: &[u8; 16]) -> Aes128DemoResult {
    let mut steps: Vec<Aes128Step> = Vec::new();
    let schedule = expand_key(key);

    steps.push(Aes128Step {
        step_number: 1,
        title: "Key Schedule".to_string(),
        description:
            "Expand 128-bit key into 11 round keys (44 words). Each word W[i] = W[i-4] XOR f(W[i-1]); f applies RotWord+SubWord+Rcon every 4th word."
                .to_string(),
        state_hex: (0..11)
            .map(|r| {
                let rk = round_key(&schedule, r);
                format!("RK[{}]: {}", r, state_to_row_strings(&rk).join(" | "))
            })
            .collect(),
    });

    let mut state = bytes_to_state(plaintext);
    let rk0 = round_key(&schedule, 0);

    steps.push(Aes128Step {
        step_number: 2,
        title: "Initial AddRoundKey (Round 0)".to_string(),
        description: "XOR plaintext with round key 0 before any substitutions.".to_string(),
        state_hex: {
            let pt_rows = state_to_row_strings(&state);
            let rk_rows = state_to_row_strings(&rk0);
            state = add_round_key(&state, &rk0);
            let out_rows = state_to_row_strings(&state);
            pt_rows
                .into_iter()
                .zip(rk_rows)
                .zip(out_rows)
                .map(|((pt, rk), out)| format!("{} XOR {} = {}", pt, rk, out))
                .collect()
        },
    });

    // Steps 1 and 2 are pushed above; number the rest sequentially.
    let mut step_number = 2u32;
    let mut next = || {
        step_number += 1;
        step_number
    };

    for round in 1u32..=10 {
        let before_sub = state;
        state = sub_bytes(&state);
        let after_sub = state;

        state = shift_rows(&state);
        let after_shift = state;

        if round < 10 {
            state = mix_columns(&state);
        }
        let after_mix = state;

        let rk = round_key(&schedule, round as usize);
        state = add_round_key(&state, &rk);
        let after_ark = state;

        // Show detailed steps for rounds 1-2 and round 10
        if round <= 2 || round == 10 {
            steps.push(Aes128Step {
                step_number: next(),
                title: format!("Round {}: SubBytes", round),
                description: format!(
                    "Replace each byte with its S-box entry. Example lookups: S(0x{:02x}) = 0x{:02x}, S(0x{:02x}) = 0x{:02x}",
                    before_sub[0][0], after_sub[0][0], before_sub[1][0], after_sub[1][0]
                ),
                state_hex: state_to_row_strings(&after_sub),
            });

            steps.push(Aes128Step {
                step_number: next(),
                title: format!("Round {}: ShiftRows", round),
                description: "Row 0: no shift, Row 1: ← 1, Row 2: ← 2, Row 3: ← 3".to_string(),
                state_hex: state_to_row_strings(&after_shift),
            });

            if round < 10 {
                steps.push(Aes128Step {
                    step_number: next(),
                    title: format!("Round {}: MixColumns", round),
                    description: "Multiply each column by c(x) = 03x³+01x²+01x+02 in GF(2⁸). Each byte: s'ᵢ = (02·sᵢ)⊕(03·sᵢ₊₁)⊕(01·sᵢ₊₂)⊕(01·sᵢ₊₃)".to_string(),
                    state_hex: state_to_row_strings(&after_mix),
                });
            } else {
                steps.push(Aes128Step {
                    step_number: next(),
                    title: format!("Round {}: MixColumns Skipped", round),
                    description:
                        "The final round omits MixColumns so that decryption has the same structure as encryption."
                            .to_string(),
                    state_hex: vec!["(no operation)".to_string()],
                });
            }

            steps.push(Aes128Step {
                step_number: next(),
                title: format!("Round {}: AddRoundKey", round),
                description: format!("XOR state with round key {}", round),
                state_hex: state_to_row_strings(&after_ark),
            });
        } else {
            // Collapsed view for rounds 3-9
            steps.push(Aes128Step {
                step_number: next(),
                title: format!("Round {} (collapsed)", round),
                description: "SubBytes → ShiftRows → MixColumns → AddRoundKey".to_string(),
                state_hex: state_to_row_strings(&after_ark),
            });
        }
    }

    let ciphertext = state_to_bytes(&state);
    let decrypted = decrypt_block(&ciphertext, key);

    steps.push(Aes128Step {
        step_number: next(),
        title: "Decryption Verification".to_string(),
        description: "Apply inverse cipher to confirm decrypt(encrypt(p)) = p.".to_string(),
        state_hex: vec![
            format!("Ciphertext: {}", bytes_to_hex(&ciphertext)),
            format!("Decrypted:  {}", bytes_to_hex(&decrypted)),
            if decrypted == *plaintext {
                "\u{2713} Match \u{2014} cipher is correct".to_string()
            } else {
                "\u{2717} Mismatch".to_string()
            },
        ],
    });

    Aes128DemoResult {
        success: decrypted == *plaintext,
        error: None,
        plaintext_hex: bytes_to_hex(plaintext),
        key_hex: bytes_to_hex(key),
        ciphertext_hex: bytes_to_hex(&ciphertext),
        decrypted_hex: bytes_to_hex(&decrypted),
        steps,
    }
}
