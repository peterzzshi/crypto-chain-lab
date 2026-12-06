use super::hash::{hash_block_header, meets_difficulty};
use super::types::MineStep;

pub struct MineResult {
    pub hash: String,
    pub nonce: u64,
    /// True if the nonce loop was capped before finding a valid hash.
    pub capped: bool,
    pub steps: Vec<MineStep>,
}

pub fn mine(
    index: u64,
    timestamp: u64,
    data: &str,
    previous_hash: &str,
    difficulty: u32,
    hash_algo: &str,
) -> MineResult {
    let mut steps: Vec<MineStep> = Vec::new();
    let target = "0".repeat(difficulty as usize);
    let bits = difficulty * 4;

    steps.push(MineStep {
        step_number: 1,
        title: format!("Block Header & PoW Target — Difficulty {difficulty}"),
        description: format!(
            "Assemble the header fields below, then find a nonce so that Hash(header ‖ nonce) begins with {} zero hex digit(s) ({} leading zero bits). Expected average attempts: {}.",
            difficulty,
            bits,
            if bits < 64 { (1u64 << bits).to_string() } else { "very large".to_string() }
        ),
        data: vec![
            format!("Index:         {}", index),
            format!("Timestamp:     {}", timestamp),
            format!("Data:          {}", data),
            format!("Previous Hash: {}", previous_hash),
            format!("Algorithm:     {}", hash_algo),
            format!("Difficulty:    {} (target prefix: \"{}\")", difficulty, target),
            "header = index ‖ timestamp ‖ data ‖ previous_hash ‖ nonce".to_string(),
            format!("target prefix: \"{}\"", target),
        ],
    });

    let mut nonce: u64 = 0;

    loop {
        let hash = hash_block_header(index, timestamp, data, previous_hash, nonce, hash_algo);

        if meets_difficulty(&hash, difficulty) {
            let step_num = steps.len() as u32 + 1;
            steps.push(MineStep {
                step_number: step_num,
                title: format!("Block Mined — nonce = {nonce}"),
                description: format!(
                    "Valid hash found after {} attempt(s). The hash starts with {} zero(s), satisfying difficulty {}.",
                    nonce + 1,
                    difficulty,
                    difficulty
                ),
                data: vec![
                    format!("Nonce:  {}", nonce),
                    format!("Hash:   {}", hash),
                    format!("header: {}{}{}{}{}", index, timestamp, data, previous_hash, nonce),
                ],
            });
            return MineResult {
                hash,
                nonce,
                capped: false,
                steps,
            };
        }

        // Show first 5 failed attempts, then collapse until success
        if steps.len() < 6 {
            let step_num = steps.len() as u32 + 1;
            let leading_zeros = hash.chars().take_while(|&c| c == '0').count();
            steps.push(MineStep {
                step_number: step_num,
                title: format!("Attempt {} — nonce = {}", nonce + 1, nonce),
                description: format!(
                    "Hash has {} leading zero(s), need {}. Increment nonce and retry.",
                    leading_zeros, difficulty
                ),
                data: vec![
                    format!("Nonce: {}", nonce),
                    format!("Hash:  {} ✗ ({} leading zeros)", hash, leading_zeros),
                ],
            });
        } else if steps.len() == 6 {
            steps.push(MineStep {
                step_number: steps.len() as u32 + 1,
                title: "Attempts 6+ continuing...".to_string(),
                description: "Mining in progress. Trying sequential nonces until a valid hash is found.".to_string(),
                data: vec![format!("Current nonce: {}", nonce)],
            });
        }

        nonce += 1;
        // Cap at 2M to stay responsive in WASM
        if nonce > 2_000_000 {
            let step_num = steps.len() as u32 + 1;
            steps.push(MineStep {
                step_number: step_num,
                title: "Mining cap reached".to_string(),
                description: "Exceeded 2,000,000 attempts. Lower the difficulty to mine this block.".to_string(),
                data: vec![format!("Nonce reached: {}", nonce)],
            });
            // The hash at this nonce does not meet the difficulty target.
            let invalid_hash = hash_block_header(index, timestamp, data, previous_hash, nonce, hash_algo);
            return MineResult {
                hash: invalid_hash,
                nonce,
                capped: true,
                steps,
            };
        }
    }
}
