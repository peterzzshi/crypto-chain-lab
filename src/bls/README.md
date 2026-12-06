# BLS Signatures (BLS12-381)

Boneh–Lynn–Shacham signatures over the BLS12-381 pairing-friendly curve. Native signature aggregation without
interaction.

## Pairing-Based Signatures

BLS signatures rely on a **bilinear pairing** `e: G1 × G2 → GT`:

```
e(aP, bQ) = e(P, Q)^(ab)
```

This bilinearity enables a verification equation that checks the relationship between a public key (G1), a message hash
(G2), and a signature (G2) in one pairing operation.

## Key Structure (Minimal-Pubkey-Size Variant)

| Component   | Group  | Size                  | Formula                |
|-------------|--------|-----------------------|------------------------|
| Private key | Scalar | 32 bytes              | Random `sk ∈ [1, r−1]` |
| Public key  | G1     | 48 bytes (compressed) | `pk = sk · G1`         |
| Signature   | G2     | 96 bytes (compressed) | `sig = sk · H(m)`      |

The minimal-pubkey variant (public key in G1, signature in G2) is used in Ethereum's consensus layer. The alternative
(public key in G2, signature in G1) saves bandwidth for signatures but bloats public keys.

## Signing

Given private key `sk`, message `m`:

1. Hash message to G2: `H(m) ∈ G2`
2. Compute signature: `sig = sk · H(m)`
3. Output `sig` (96 bytes compressed)

## Single-Signature Verification

Given public key `pk ∈ G1`, message `m`, signature `sig ∈ G2`:

Check the pairing equation:

```
e(G1, sig) == e(pk, H(m))
```

If the equation holds, the signature is valid. Expanding:

```
e(G1, sk · H(m)) == e(sk · G1, H(m))
```

Both sides equal `e(G1, H(m))^sk` by bilinearity, so a valid signature satisfies the equation.

## Aggregate Signatures (Non-Interactive)

BLS's key feature: **aggregate multiple signatures into one constant-size signature**.

Given `n` signers with public keys `pk₁, …, pkₙ` and signatures `sig₁, …, sigₙ` on the same message `m`:

1. **Aggregate signatures:** `sig_agg = sig₁ + sig₂ + … + sigₙ` (point addition in G2)
2. **Aggregate public keys:** `pk_agg = pk₁ + pk₂ + … + pkₙ` (point addition in G1)
3. **Verify aggregate:**
   ```
   e(G1, sig_agg) == e(pk_agg, H(m))
   ```

**Cost:** One pairing check verifies `n` signatures. No interaction required — signatures can be aggregated by anyone
who collects them.

## Comparison to ECDSA and Schnorr

| Property           | ECDSA                 | Schnorr (BIP-340)       | BLS (BLS12-381)                       |
|--------------------|-----------------------|-------------------------|---------------------------------------|
| Signature size     | 64 bytes              | 64 bytes                | 96 bytes (G2 compressed)              |
| Public key size    | 33 bytes (compressed) | 32 bytes (x-only)       | 48 bytes (G1 compressed)              |
| Aggregation        | None                  | MuSig2 (interactive)    | Native, non-interactive               |
| Pairing needed     | No                    | No                      | Yes (verification cost)               |
| Batch verification | No                    | Yes (amortised per sig) | Yes (one pairing per aggregate)       |
| Use case           | Ethereum tx, EIP-712  | Bitcoin Taproot         | Ethereum consensus, threshold signing |

## Ethereum Consensus Use Case

Ethereum's Beacon Chain uses BLS for validator attestations:

- 32 validators attest to a block → 32 signatures aggregated into one
- Verification: one pairing check instead of 32 ECDSA verifications
- Saves bandwidth and computational cost at scale (900k validators as of 2026)

## Hash-to-G2 (Simplified)

This implementation uses a **try-and-increment** approach:

1. Hash message with counter: `h = SHA256(m ‖ counter)`
2. Interpret `h` as a scalar (clear MSB to bound below 2^255)
3. If `h` is a valid scalar (< curve order `r`), compute `H(m) = h · G2`
4. Otherwise increment counter and retry

**Note:** This is simpler than the IETF hash-to-curve standard (RFC 9380), which uses domain separation and uniform
encoding. The simplified version is sufficient for educational purposes but should not be used in production without
proper domain separation.

## BLS12-381 Curve Parameters

| Parameter         | Value                              |
|-------------------|------------------------------------|
| Field modulus `q` | ~381-bit prime (curve name origin) |
| Group order `r`   | ~255-bit prime (scalar field)      |
| Embedding degree  | 12 (pairing targets `Fq¹²`)        |
| Security level    | ~128 bits (comparable to AES-128)  |

The curve was designed for optimal pairing performance at the 128-bit security level.

## Implementation Notes

- **G1 public keys, G2 signatures** (minimal-pubkey-size variant)
- **Compressed encoding:** G1 = 48 bytes, G2 = 96 bytes
- **Pairing cost:** Slower than ECDSA/Schnorr verification, but amortised across aggregates
- **This implementation uses the `bls12_381` crate** for field arithmetic and pairing operations

## Security

- **Computational Diffie-Hellman assumption** in G1 and G2
- **Decisional Bilinear Diffie-Hellman assumption** (pairing-specific)
- **Rogue key attacks:** Mitigated by proof-of-possession (each validator proves they know their private key before
  aggregation)
- **Post-quantum resistance:** None — pairings break under Shor's algorithm like all elliptic-curve schemes

## References

- Original paper: Boneh, Lynn, Shacham (2001) — "Short Signatures from the Weil Pairing"
- BLS12-381 spec: https://hackmd.io/@benjaminion/bls12-381
- Ethereum consensus spec: https://github.com/ethereum/consensus-specs
- IETF hash-to-curve: RFC 9380
