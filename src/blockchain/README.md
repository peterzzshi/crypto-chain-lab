# Proof-of-Work Blockchain

Educational blockchain demonstrating hash-based consensus. Built on the SHA-256 and Keccak-256 primitives implemented in
this project.

## Block Structure

Each block contains:

| Field           | Type   | Description                                      |
|-----------------|--------|--------------------------------------------------|
| `index`         | u64    | Block height (0 = genesis)                       |
| `timestamp`     | u64    | Unix timestamp (seconds since epoch)             |
| `data`          | String | Arbitrary payload (transactions, messages, etc.) |
| `previous_hash` | String | Hash of the previous block header                |
| `nonce`         | u64    | Proof-of-work counter                            |
| `hash`          | String | Hash of this block's header                      |

**Header serialization (string concatenation):**

```
header = index ‖ timestamp ‖ data ‖ previous_hash ‖ nonce
hash = SHA-256(header)  or  Keccak-256(header)
```

This is simpler than Bitcoin's 80-byte binary serialization but demonstrates the same principle: changing any field
invalidates the hash and breaks the chain link.

## Difficulty Encoding

**Leading hex zeros** — the hash must start with `d` zero hex digits:

```
Difficulty 1:  hash starts with "0…"      (1/16 chance per hash)
Difficulty 2:  hash starts with "00…"     (1/256 chance per hash)
Difficulty 3:  hash starts with "000…"    (1/4096 chance per hash)
Difficulty 4:  hash starts with "0000…"   (1/65536 chance per hash)
```

**Bitcoin uses compact target format:** a 256-bit integer threshold; the hash must be numerically less than the target.
The difficulty here is a simplified educational version.

## Mining (Proof of Work)

To mine a block:

1. Set `nonce = 0`
2. Compute `hash = H(index ‖ timestamp ‖ data ‖ previous_hash ‖ nonce)`
3. If `hash` has `d` leading zero hex digits, mining succeeds — return the block
4. Increment `nonce` and repeat from step 2
5. If `nonce` exceeds the cap (2,000,000 in this implementation), mining fails

**Expected iterations:** `16^d` hashes on average (geometric distribution).

This implementation **caps the nonce at 2,000,000** to stay responsive in WebAssembly. Real Bitcoin miners:

- Exhaust the 32-bit nonce field (4.3 billion iterations)
- Extend the search space via `extraNonce` in the coinbase transaction
- Use ASICs to hash at terahashes per second

## Chain Validation

A valid chain satisfies:

1. **Genesis block** at index 0 has `previous_hash = "0"`
2. **Hash linkage:** Each block's `previous_hash` equals the hash of the preceding block
3. **Proof-of-work:** Each block's hash meets the difficulty requirement (leading zeros)
4. **Ordering:** Block indices are consecutive (0, 1, 2, …)

If any block is tampered with, its hash changes → the next block's `previous_hash` link breaks → the chain is invalid.

## Merkle Root

The chain also computes a **Merkle tree** over block hashes:

```
       Root
      /    \
   H01      H23
   / \      / \
  H0 H1    H2 H3
```

Where:

- `H0, H1, H2, H3` are block hashes (leaves)
- `H01 = H(H0 ‖ H1)`, `H23 = H(H2 ‖ H3)` (internal nodes)
- `Root = H(H01 ‖ H23)` (Merkle root)

**Purpose:** Compact proof of chain membership. Given a block hash and a Merkle proof (sibling hashes along the path to
the root), anyone can verify inclusion in O(log n) space.

**This implementation hashes concatenated hex strings**, not raw bytes. Bitcoin uses double-SHA-256 over serialized data
with domain separation for internal nodes (to prevent second-preimage attacks on the tree structure).

## Hash Algorithm Choice

The demo supports both **SHA-256** and **Keccak-256** as the hash function:

| Algorithm  | Construction   | Use in production                                  |
|------------|----------------|----------------------------------------------------|
| SHA-256    | Merkle-Damgård | Bitcoin (block headers, Merkle trees, HASH160)     |
| Keccak-256 | Sponge         | Ethereum (address derivation, EVM opcode, not PoW) |

**Ethereum does not use Keccak-256 for Proof-of-Work** — it used Ethash (memory-hard, ASIC-resistant) until
transitioning to Proof-of-Stake in 2022. This demo is educational and does not reflect Ethereum's actual consensus.

## Comparison to Bitcoin

| Feature              | This Implementation                 | Bitcoin                                                                  |
|----------------------|-------------------------------------|--------------------------------------------------------------------------|
| Header serialization | String concatenation                | 80-byte binary (version, prev_hash, merkle_root, timestamp, bits, nonce) |
| Difficulty encoding  | Leading hex zeros                   | Compact target (256-bit threshold)                                       |
| Hash function        | SHA-256 or Keccak-256 (user choice) | Double-SHA-256 (`SHA256(SHA256(header))`)                                |
| Nonce space          | 0 to 2,000,000 (capped for WASM)    | 0 to 2^32−1, extended via coinbase extraNonce                            |
| Block time           | Instant (demo)                      | ~10 minutes (adjusted every 2016 blocks)                                 |
| Merkle tree          | Over block hashes (string encoding) | Over transaction IDs (binary, double-SHA-256)                            |

## Tamper Detection

The demo includes a **tamper feature** that modifies a block's data while keeping the nonce unchanged:

1. User clicks "Tamper" on block N
2. The block's `data` field is modified (e.g., appended text)
3. The block's `hash` is recomputed — it no longer starts with the required zeros (invalid PoW)
4. Block N+1's `previous_hash` link now points to the wrong hash — chain validation fails

**To repair:** The user must re-mine block N (find a new nonce) and all subsequent blocks, demonstrating the
computational cost of altering history.

## Security Properties

- **Immutability:** Changing any block requires re-mining it and all subsequent blocks
- **Consensus:** The longest valid chain is accepted (most cumulative work)
- **Sybil resistance:** Creating blocks requires computational work, not just identities
- **No trust required:** Anyone can verify the chain independently

## Implementation Notes

- **Genesis block:** Index 0, previous_hash = "0", difficulty = current setting
- **Nonce cap:** 2,000,000 iterations max (stays responsive in browser)
- **Mining runs off the main thread:** Web Worker handles PoW computation
- **Chain state is ephemeral:** Reset clears everything (no persistence)

## What This Demonstrates

✅ Hash linkage (tamper detection)  
✅ Proof-of-work (difficulty, nonce search)  
✅ Merkle tree (compact chain representation)  
✅ Chain validation (genesis, linkage, PoW, ordering)

❌ Not demonstrated: network propagation, forks, double-spend prevention, UTXO model, smart contracts, difficulty
adjustment

## References

- Bitcoin whitepaper: https://bitcoin.org/bitcoin.pdf
- Bitcoin block header structure: https://en.bitcoin.it/wiki/Block_hashing_algorithm
- Merkle trees in Bitcoin: https://en.bitcoin.it/wiki/Protocol_documentation#Merkle_Trees
- Ethereum Yellow Paper §4.3: Cryptographic primitives
