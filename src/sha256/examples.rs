use super::algorithm::{
    compress_block, preprocess_message, validate_message, words_to_hex, Sha256DemoResult,
    Sha256Step, INITIAL_HASH,
};

fn run_sha256_demo_internal(message_text: Option<&str>, message_bytes: &[u8]) -> Sha256DemoResult {
    let mut steps = Vec::new();

    // Step 1: Message Info
    let message_hex = message_bytes
        .iter()
        .map(|b| format!("{:02x}", b))
        .collect::<Vec<_>>()
        .join("");

    steps.push(Sha256Step {
        step_number: 1,
        title: "Input Message".to_string(),
        description: format!("Message length: {} bytes", message_bytes.len()),
        data: vec![
            format!("Text: {}", message_text.unwrap_or("<binary>")),
            format!("Hex: {}", message_hex),
            format!("Bytes: {} bytes", message_bytes.len()),
        ],
    });

    // Validation
    if let Err(e) = validate_message(message_bytes) {
        return Sha256DemoResult {
            success: false,
            error: Some(e),
            original_message: message_text.unwrap_or("<binary>").to_string(),
            message_bytes: message_bytes.to_vec(),
            hash: String::new(),
            hash_words: vec![],
            steps,
        };
    }

    // Step 2: Initial Hash Values
    steps.push(Sha256Step {
        step_number: 2,
        title: "Initial Hash Values (H₀)".to_string(),
        description: "First 32 bits of fractional parts of square roots of first 8 primes".to_string(),
        data: vec![
            "H₀ = 0x6a09e667  (√2)".to_string(),
            "H₁ = 0xbb67ae85  (√3)".to_string(),
            "H₂ = 0x3c6ef372  (√5)".to_string(),
            "H₃ = 0xa54ff53a  (√7)".to_string(),
            "H₄ = 0x510e527f  (√11)".to_string(),
            "H₅ = 0x9b05688c  (√13)".to_string(),
            "H₆ = 0x1f83d9ab  (√17)".to_string(),
            "H₇ = 0x5be0cd19  (√19)".to_string(),
        ],
    });

    // Step 3: Preprocessing
    let processed = preprocess_message(message_bytes);

    // Calculate total padded length from blocks (each block is 64 bytes)
    let total_padded_len = processed.blocks.len() * 64;
    let padding_len = total_padded_len - message_bytes.len();

    steps.push(Sha256Step {
        step_number: 3,
        title: "Preprocessing".to_string(),
        description: format!(
            "Append: 1 bit (0x80), {} zero bits, 64-bit length = {} total bits in {} blocks",
            (padding_len - 9) * 8,
            total_padded_len * 8,
            processed.blocks.len()
        ),
        data: vec![
            format!("Original: {} bytes", message_bytes.len()),
            format!("Padding: {} bytes", padding_len),
            format!("Total: {} bytes = {} bits", total_padded_len, total_padded_len * 8),
            format!("Blocks: {} × 512-bit blocks", processed.blocks.len()),
        ],
    });

    // Step 4: Process each block
    let mut hash = INITIAL_HASH;

    for (i, block) in processed.blocks.iter().enumerate() {
        let prev_hash = hash;
        hash = compress_block(hash, block, false);

        let hash_strings: Vec<String> = hash.iter().map(|w| format!("0x{:08x}", w)).collect();

        steps.push(Sha256Step {
            step_number: 4 + i as u32,
            title: format!("Block {} Compression", i + 1),
            description: format!("Process 512-bit block through 64 rounds of SHA-256 compression function"),
            data: vec![
                format!("Input hash: {}", prev_hash.iter().map(|w| format!("{:08x}", w)).collect::<Vec<_>>().join("")),
                format!("Output hash: {}", hash.iter().map(|w| format!("{:08x}", w)).collect::<Vec<_>>().join("")),
                format!("Words H₀-H₇: {}", hash_strings.join(" ")),
            ],
        });
    }

    // Step 5: Final Hash
    let final_hash = words_to_hex(&hash);
    let hash_words: Vec<String> = hash.iter().map(|w| format!("0x{:08x}", w)).collect();

    steps.push(Sha256Step {
        step_number: 4 + processed.blocks.len() as u32,
        title: "Final Hash".to_string(),
        description: "Concatenate H₀ through H₇ to produce 256-bit digest".to_string(),
        data: vec![
            format!("SHA-256: {}", final_hash),
            format!("Words: {}", hash_words.join(" ")),
        ],
    });

    Sha256DemoResult {
        success: true,
        error: None,
        original_message: message_text.unwrap_or("<binary>").to_string(),
        message_bytes: message_bytes.to_vec(),
        hash: final_hash,
        hash_words,
        steps,
    }
}

// ============================================================================
// Public API - Returns structured data
// ============================================================================

pub fn run_sha256_demo_struct(message_bytes: Vec<u8>) -> Sha256DemoResult {
    run_sha256_demo_internal(None, &message_bytes)
}

pub fn run_sha256_demo_text_struct(text: &str) -> Sha256DemoResult {
    run_sha256_demo_internal(Some(text), text.as_bytes())
}

// ============================================================================
// Terminal Display Helpers - Format structured data for printing
// ============================================================================

pub fn format_sha256_demo(result: &Sha256DemoResult) -> String {
    let mut output = String::new();

    output.push_str("🔐 SHA-256 Hash Algorithm Demo\n");
    output.push_str(&format!("Message: \"{}\"\n", result.original_message));
    output.push_str(&format!("Message bytes: {:02x?}\n", result.message_bytes));
    output.push_str(&format!("Message length: {} bytes\n", result.message_bytes.len()));

    if let Some(err) = &result.error {
        output.push_str(&format!("\n❌ Error: {}\n", err));
        return output;
    }

    output.push_str("\n=== Steps ===\n");
    for step in &result.steps {
        output.push_str(&format!("\n{}. {}\n", step.step_number, step.title));
        output.push_str(&format!("   {}\n", step.description));
        for line in &step.data {
            output.push_str(&format!("   {}\n", line));
        }
    }

    output.push_str(&format!("\n=== Final Hash ===\n"));
    output.push_str(&format!("SHA-256: {}\n", result.hash));
    output.push_str("\nHash breakdown:\n");
    for (i, word) in result.hash_words.iter().enumerate() {
        output.push_str(&format!("  H[{}] = {}\n", i, word));
    }

    output.push_str("\n✅ SHA-256 hash computation completed!\n");

    output
}

// ============================================================================
// Legacy Terminal API - Kept for backward compatibility with main.rs
// ============================================================================

pub fn run_sha256_demo(message_bytes: Vec<u8>) {
    let result = run_sha256_demo_struct(message_bytes);
    print!("{}", format_sha256_demo(&result));
}

pub fn run_sha256_demo_text(text: &str) {
    let result = run_sha256_demo_text_struct(text);
    print!("{}", format_sha256_demo(&result));
}
