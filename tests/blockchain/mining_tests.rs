use crypto_chain_lab::blockchain::mining::mine;

#[test]
fn mine_produces_hash_meeting_difficulty_1() {
    let result = mine(0, 1_000_000, "Genesis", &"0".repeat(64), 1, "sha256");
    assert!(result.hash.starts_with('0'), "hash must start with at least one 0");
    assert!(!result.hash.is_empty());
}

#[test]
fn mine_keccak_difficulty_1() {
    let result = mine(0, 1_000_000, "Genesis", &"0".repeat(64), 1, "keccak256");
    assert!(result.hash.starts_with('0'));
}

#[test]
fn mine_nonce_zero_or_higher() {
    let result = mine(0, 1_000_000, "test", &"0".repeat(64), 1, "sha256");
    // nonce must be a valid value (no overflow / sentinel)
    assert!(result.nonce < 2_000_000, "nonce should be within the 2M cap");
}

#[test]
fn mine_steps_structure_within_bounds() {
    let result = mine(0, 1_000_000, "data", &"0".repeat(64), 1, "sha256");
    // 1 header step + up to 5 failed attempts + 1 "continuing" step + 1 success step = max 8
    assert!(result.steps.len() >= 2, "must have at least header + success steps");
    assert!(
        result.steps.len() <= 8,
        "at most 1 header + 5 failed + 1 continuing + 1 success"
    );
    for (i, step) in result.steps.iter().enumerate() {
        assert_eq!(step.step_number, i as u32 + 1, "step numbers must be sequential");
    }
}

#[test]
fn mine_hash_matches_recomputed_header() {
    use crypto_chain_lab::blockchain::hash::hash_block_header;
    let result = mine(5, 9999, "payload", "prevhash", 1, "sha256");
    let recomputed = hash_block_header(5, 9999, "payload", "prevhash", result.nonce, "sha256");
    assert_eq!(result.hash, recomputed);
}
