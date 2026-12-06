# Keccak-256

Ethereum's native hash function — the original Keccak sponge construction, **not** NIST SHA3-256.

## Keccak vs SHA3-256

| Property               | Keccak-256 (Ethereum)                             | SHA3-256 (NIST FIPS 202) |
|------------------------|---------------------------------------------------|--------------------------|
| Algorithm              | Keccak sponge                                     | Keccak sponge            |
| Domain separation byte | `0x01`                                            | `0x06`                   |
| Output                 | 256 bits                                          | 256 bits                 |
| Use in Ethereum        | `keccak256()` opcode, address derivation, EIP-712 | Not used on-chain        |
| Use in Bitcoin         | Not used                                          | Not used                 |

**Ethereum uses the original Keccak** submitted to the SHA3 competition (2008), not the finalized NIST standard (2015).
The two produce **different hashes** for the same input due to the domain byte difference.

## Sponge Construction

Keccak uses a **sponge function** with two phases:

1. **Absorbing:** XOR message blocks into the state, apply permutation `f`
2. **Squeezing:** Extract output blocks from the state, apply permutation `f` between extractions

```
   ┌───────────────────────────────┐
   │      1600-bit state           │
   │  ┌────────────┬──────────┐    │
   │  │  Rate (r)  │ Capacity │    │
   │  │ 1088 bits  │ 512 bits │    │
   │  └────────────┴──────────┘    │
   └───────────────────────────────┘
        ↑ absorb      squeeze ↓
```

**Parameters:**

- State size: 1600 bits (5×5 array of 64-bit lanes)
- Rate `r`: 1088 bits (136 bytes) — the portion that absorbs/squeezes data
- Capacity `c`: 512 bits (64 bytes) — never directly accessed, provides security margin
- Permutation: Keccak-f[1600] — 24 rounds of 5 steps (θ, ρ, π, χ, ι)

**Security:** The capacity `c = 512` bits provides 256-bit security (resistance to collision and preimage attacks).

## Keccak-f[1600] Permutation

Each of the 24 rounds applies 5-step mappings to the 5×5×64 state array:

| Step      | Operation                                              | Purpose                      |
|-----------|--------------------------------------------------------|------------------------------|
| θ (theta) | XOR each bit with parities of two columns              | Linear diffusion             |
| ρ (rho)   | Rotate each lane by offset depending on position       | Bit-position diffusion       |
| π (pi)    | Permute lane positions                                 | Lane diffusion               |
| χ (chi)   | Non-linear transformation: `a[i] ⊕ (¬a[i+1] ∧ a[i+2])` | Only non-linear step (S-box) |
| ι (iota)  | XOR round constant into first lane                     | Break symmetry               |

**Round constants:** 24 constants derived from a linear-feedback shift register (LFSR), ensuring each round is distinct.

## Padding Rule (Keccak, Domain 0x01)

Message `M` is padded to a multiple of the rate `r = 1088` bits:

```
M ‖ 0x01 ‖ 0x00…00 ‖ 0x80
```

- Append domain byte `0x01`
- Pad with zeros
- Append `0x80` as the final byte

For Keccak-256, one block is 136 bytes (1088 bits). If the message is 135 bytes or less, it fits in one block; longer
messages require multiple absorb phases.

**SHA3-256 uses `0x06` instead of `0x01`**, which is why the two produce different outputs.

## Ethereum Use Cases

| Context                | Hash Input                                           | Output           |
|------------------------|------------------------------------------------------|------------------|
| Address derivation     | `keccak256(public_key)` last 20 bytes                | Ethereum address |
| EVM opcode             | `KECCAK256` (opcode 0x20)                            | 32-byte hash     |
| EIP-712 typed data     | `keccak256(encode(domainSeparator, typeHash, data))` | Signature hash   |
| Transaction hash       | `keccak256(RLP(tx))`                                 | 32-byte tx ID    |
| Block hash             | `keccak256(RLP(header))`                             | 32-byte block ID |
| Solidity `keccak256()` | `keccak256(abi.encodePacked(...))`                   | 32-byte hash     |

**Bitcoin uses SHA-256** (not Keccak) for all hashing: block headers, transaction IDs, Merkle trees, HASH160 (RIPEMD160
(SHA256(x))).

## Comparison to SHA-256

| Property        | SHA-256                                 | Keccak-256                         |
|-----------------|-----------------------------------------|------------------------------------|
| Construction    | Merkle-Damgård                          | Sponge                             |
| State size      | 256 bits (8 × 32-bit words)             | 1600 bits (5×5 × 64-bit lanes)     |
| Compression     | 64 rounds of additions, rotations, XORs | 24 rounds of θ, ρ, π, χ, ι         |
| Padding         | `M ‖ 1 ‖ 0…0 ‖ len(M)`                  | `M ‖ 0x01 ‖ 0…0 ‖ 0x80`            |
| Security margin | ~128 bits (2^128 operations)            | 256 bits (capacity `c/2`)          |
| Performance     | Faster on 32-bit CPUs                   | Faster on 64-bit CPUs (lane-based) |

## Implementation Notes

- **State layout:** 5×5 array of 64-bit lanes, indexed `state[x][y]` where `x, y ∈ {0,1,2,3,4}`
- **Absorbing:** XOR message bytes into the first `r` bits of state, then apply Keccak-f[1600]
- **Squeezing:** Extract the first 256 bits (32 bytes) of state as the hash
- **Domain byte `0x01`** distinguishes Keccak from SHA3

## Security

- **Collision resistance:** No known collisions (2^256 operations required)
- **Preimage resistance:** No known preimage attacks (2^256 operations required)
- **Length-extension resistance:** Sponge construction is immune (unlike Merkle-Damgård SHA-256)
- **Quantum resistance:** None — Grover's algorithm reduces preimage security to 2^128 operations

## References

- Keccak submission (2008): https://keccak.team/keccak.html
- NIST FIPS 202 (SHA3, 2015): https://doi.org/10.6028/NIST.FIPS.202
- Ethereum Yellow Paper §4.3: Cryptographic primitives
- EIP-712 typed data signing: https://eips.ethereum.org/EIPS/eip-712
