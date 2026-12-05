use super::algorithm::{
    decrypt, encrypt, generate_keypair, is_valid_message_size, number_to_text, text_to_number,
    validate_primes, RsaDemoResult, RsaKeyPairResult, RsaStep,
};
use num_bigint::BigUint;
use num_traits::One;

fn parse_prime_str(s: &str) -> Result<BigUint, String> {
    let s = s.trim();
    let (digits, radix) = if s.starts_with("0x") || s.starts_with("0X") {
        (&s[2..], 16u32)
    } else {
        (s, 10u32)
    };
    BigUint::parse_bytes(digits.as_bytes(), radix)
        .ok_or_else(|| format!("'{}' is not a valid integer", s))
}

fn parse_message_str(s: &str) -> BigUint {
    let s = s.trim();
    let (digits, radix) = if s.starts_with("0x") || s.starts_with("0X") {
        (&s[2..], 16u32)
    } else {
        (s, 10u32)
    };
    BigUint::parse_bytes(digits.as_bytes(), radix).unwrap_or_default()
}

fn rsa_error(msg: String, orig: String, message_number: String) -> RsaDemoResult {
    RsaDemoResult {
        success: false,
        error: Some(msg),
        original_message: orig,
        message_number,
        key_pair: None,
        ciphertext: "0".to_string(),
        decrypted_number: "0".to_string(),
        decrypted_text: None,
        steps: vec![],
    }
}

fn run_rsa_demo_internal(
    message_text: Option<&str>,
    message_number: BigUint,
    p: BigUint,
    q: BigUint,
) -> RsaDemoResult {
    let mut steps = Vec::new();
    let orig_msg = message_text
        .map(|s| s.to_string())
        .unwrap_or_else(|| message_number.to_string());

    // Step 1: Validation
    if let Err(e) = validate_primes(&p, &q) {
        return rsa_error(e, orig_msg, message_number.to_string());
    }

    steps.push(RsaStep {
        step_number: 1,
        title: "Prime Validation".to_string(),
        description: "Verify that p and q are prime numbers".to_string(),
        formula: format!("p = {}, q = {}", p, q),
        result: "✓ Both primes are valid".to_string(),
    });

    // Step 2: Generate keypair
    let key_pair = match generate_keypair(&p, &q) {
        Some(kp) => kp,
        None => {
            return rsa_error(
                "Could not find a valid public exponent. Try different primes.".to_string(),
                orig_msg,
                message_number.to_string(),
            );
        }
    };

    let phi_n = (p.clone() - BigUint::one()) * (q.clone() - BigUint::one());
    let n = &key_pair.public_key.n;
    let e = &key_pair.public_key.e;
    let d = &key_pair.private_key.d;

    steps.push(RsaStep {
        step_number: 2,
        title: "Key Generation".to_string(),
        description: "Calculate n = p × q and φ(n) = (p-1) × (q-1)".to_string(),
        formula: format!("n = {} × {}", p, q),
        result: format!("n = {}", n),
    });

    steps.push(RsaStep {
        step_number: 3,
        title: "Totient Function".to_string(),
        description: "φ(n) counts integers coprime to n".to_string(),
        formula: format!("φ(n) = ({} - 1) × ({} - 1)", p, q),
        result: format!("φ(n) = {}", phi_n),
    });

    steps.push(RsaStep {
        step_number: 4,
        title: "Public Exponent".to_string(),
        description: "Choose e coprime to φ(n), typically 65537".to_string(),
        formula: format!("gcd(e, φ(n)) = 1"),
        result: format!("e = {}", e),
    });

    steps.push(RsaStep {
        step_number: 5,
        title: "Private Exponent".to_string(),
        description: "Calculate d such that e × d ≡ 1 (mod φ(n))".to_string(),
        formula: format!("d × {} ≡ 1 (mod {})", e, phi_n),
        result: format!("d = {}", d),
    });

    // Step 3: Validate message size
    if !is_valid_message_size(&message_number, n) {
        return rsa_error(
            format!("Message must be smaller than modulus n = {}", n),
            orig_msg,
            message_number.to_string(),
        );
    }

    steps.push(RsaStep {
        step_number: 6,
        title: "Message Validation".to_string(),
        description: "Verify message < n".to_string(),
        formula: format!("{} < {}", message_number, n),
        result: "✓ Message is valid".to_string(),
    });

    // Step 4: Encryption
    let ciphertext = encrypt(&message_number, &key_pair.public_key);

    steps.push(RsaStep {
        step_number: 7,
        title: "Encryption".to_string(),
        description: "Compute ciphertext = message^e mod n".to_string(),
        formula: format!("c = {}^{} mod {}", message_number, e, n),
        result: format!("c = {}", ciphertext),
    });

    // Step 5: Decryption
    let decrypted_number = decrypt(&ciphertext, &key_pair.private_key);

    steps.push(RsaStep {
        step_number: 8,
        title: "Decryption".to_string(),
        description: "Compute plaintext = ciphertext^d mod n".to_string(),
        formula: format!("m = {}^{} mod {}", ciphertext, d, n),
        result: format!("m = {}", decrypted_number),
    });

    // Step 6: Verification
    let (success, decrypted_text) = if let Some(orig_text) = message_text {
        let dec_text = number_to_text(&decrypted_number);
        let success = orig_text == dec_text.as_str() && message_number == decrypted_number;
        (success, Some(dec_text))
    } else {
        (message_number == decrypted_number, None)
    };

    steps.push(RsaStep {
        step_number: 9,
        title: "Verification".to_string(),
        description: "Confirm decrypted message matches original".to_string(),
        formula: "decrypt(encrypt(m)) = m".to_string(),
        result: if success {
            "✓ Success: Original and decrypted match".to_string()
        } else {
            "✗ Failed: Mismatch detected".to_string()
        },
    });

    RsaDemoResult {
        success,
        error: None,
        original_message: orig_msg,
        message_number: message_number.to_string(),
        key_pair: Some(RsaKeyPairResult {
            n: n.to_string(),
            e: e.to_string(),
            d: d.to_string(),
            p: p.to_string(),
            q: q.to_string(),
            phi_n: phi_n.to_string(),
        }),
        ciphertext: ciphertext.to_string(),
        decrypted_number: decrypted_number.to_string(),
        decrypted_text,
        steps,
    }
}

// ============================================================================
// Public API - Returns structured data
// ============================================================================

pub fn run_rsa_demo_struct(message: &str, p: &str, q: &str) -> RsaDemoResult {
    let p = match parse_prime_str(p) {
        Ok(v) => v,
        Err(e) => return rsa_error(e, message.to_string(), "0".to_string()),
    };
    let q = match parse_prime_str(q) {
        Ok(v) => v,
        Err(e) => return rsa_error(e, message.to_string(), "0".to_string()),
    };
    run_rsa_demo_internal(None, parse_message_str(message), p, q)
}

pub fn run_rsa_demo_text_struct(text: &str, p: &str, q: &str) -> RsaDemoResult {
    let p = match parse_prime_str(p) {
        Ok(v) => v,
        Err(e) => return rsa_error(e, text.to_string(), "0".to_string()),
    };
    let q = match parse_prime_str(q) {
        Ok(v) => v,
        Err(e) => return rsa_error(e, text.to_string(), "0".to_string()),
    };
    match text_to_number(text) {
        Some(number) => run_rsa_demo_internal(Some(text), number, p, q),
        None => rsa_error("Empty text".to_string(), text.to_string(), "0".to_string()),
    }
}

// ============================================================================
// Terminal Display Helpers - Format structured data for printing
// ============================================================================

pub fn format_rsa_demo(result: &RsaDemoResult) -> String {
    let mut output = String::new();

    output.push_str("🔐 RSA Encryption Demo\n");
    output.push_str(&format!("Original message: {}\n", result.original_message));
    output.push_str(&format!("Message number: {}\n", result.message_number));

    if let Some(err) = &result.error {
        output.push_str(&format!("\n❌ Error: {}\n", err));
        return output;
    }

    if let Some(kp) = &result.key_pair {
        output.push_str(&format!("\nPrimes: p = {}, q = {}\n", kp.p, kp.q));
        output.push_str(&format!("n = {}, e = {}, d = {}, φ(n) = {}\n", kp.n, kp.e, kp.d, kp.phi_n));
    }

    output.push_str(&format!("\nEncrypted: {}\n", result.ciphertext));
    output.push_str(&format!("Decrypted: {}\n", result.decrypted_number));

    if let Some(dec_text) = &result.decrypted_text {
        output.push_str(&format!("Decrypted text: {}\n", dec_text));
    }

    output.push_str(&format!("\n{}\n", if result.success { "✅ Success!" } else { "❌ Failed!" }));

    output.push_str("\n=== Steps ===\n");
    for step in &result.steps {
        output.push_str(&format!("\n{}. {}\n", step.step_number, step.title));
        output.push_str(&format!("   {}\n", step.description));
        output.push_str(&format!("   Formula: {}\n", step.formula));
        output.push_str(&format!("   Result: {}\n", step.result));
    }

    output
}

// ============================================================================
// Legacy Terminal API - Kept for backward compatibility with main.rs
// ============================================================================

pub fn run_rsa_demo(message: &str, p: &str, q: &str) {
    let result = run_rsa_demo_struct(message, p, q);
    print!("{}", format_rsa_demo(&result));
}

pub fn run_rsa_demo_text(text: &str, p: &str, q: &str) {
    let result = run_rsa_demo_text_struct(text, p, q);
    print!("{}", format_rsa_demo(&result));
}
