# Schnorr Signatures (BIP-340)

Bitcoin Taproot signature scheme over secp256k1. Linear signature equation, x-only public keys, batch verification.

## Signature Equation

**ECDSA:**

```
s = k⁻¹(z + rd) mod n
```

**Schnorr (BIP-340):**

```
s = k + ex mod n
```

No modular inverse, no division — just addition and multiplication. This linearity enables native key aggregation
(MuSig2) and simpler batch verification.

## Key Differences from ECDSA

| Property            | ECDSA                       | Schnorr (BIP-340)            |
|---------------------|-----------------------------|------------------------------|
| Signature equation  | `s = k⁻¹(z + rd) mod n`     | `s = k + ex mod n`           |
| Public key encoding | (x, y) — 33 or 65 bytes     | x-only — 32 bytes            |
| Nonce generation    | RFC 6979 HMAC-SHA256        | Tagged-hash BIP-340          |
| Batch verification  | No                          | Yes — amortised per-sig cost |
| Key aggregation     | Requires extra protocol     | MuSig2 — native              |
| Proof model         | Random oracle (ECDLP + ROM) | Provably secure in ROM       |
| Bitcoin status      | Legacy (P2PKH, P2SH)        | Taproot (P2TR)               |

## Tagged Hash (BIP-340 §3)

Domain separation via double SHA-256 of the tag, concatenated before the message:

```
tagged_hash(tag, msg) = SHA256(SHA256(tag) ‖ SHA256(tag) ‖ msg)
```

Tags used:

- `BIP0340/nonce` — nonce derivation: `k' = tagged_hash("BIP0340/nonce", d ‖ m)`
- `BIP0340/challenge` — challenge hash: `e = tagged_hash("BIP0340/challenge", R.x ‖ P.x ‖ m)`

This prevents cross-protocol attacks where a Schnorr signature for one purpose (e.g., Lightning channel state) is reused
in another (e.g., on-chain spend).

## Signing (BIP-340 §3.2)

Given private key `d` ∈ [1, n−1], message `m`:

1. Compute public key `P = d·G`; if `P.y` is odd, negate `d` (so the signer's pubkey is always even-y)
2. Compute nonce scalar: `k' = int(tagged_hash("BIP0340/nonce", bytes(d) ‖ m)) mod n`
3. If `k' = 0`, fail (negligible probability)
4. Compute nonce point `R = k'·G`; if `R.y` is odd, negate `k'` to `k = n − k'` (so `R` is even-y)
5. Compute challenge: `e = int(tagged_hash("BIP0340/challenge", bytes(R.x) ‖ bytes(P.x) ‖ m)) mod n`
6. Compute signature scalar: `s = (k + e·d) mod n`
7. Output signature: `(R.x, s)` — 64 bytes total

The signature reveals only `R.x` (32 bytes), not `R.y`. The verifier lifts `R.x` to the even-y point.

## Verification (BIP-340 §3.3)

Given public key `P.x` (32 bytes), message `m`, signature `(r, s)`:

1. Lift `P.x` to the even-y curve point `P`; fail if no such point exists
2. Lift `r` to the even-y curve point `R`; fail if no such point exists
3. Compute challenge: `e = int(tagged_hash("BIP0340/challenge", bytes(r) ‖ bytes(P.x) ‖ m)) mod n`
4. Check signature equation: `s·G == R + e·P`

If the equation holds, the signature is valid. The verifier never sees `R.y` or `P.y` — only the x-coordinates.

## Batch Verification

For `n` signatures `(r₁, s₁, P₁, m₁), …, (rₙ, sₙ, Pₙ, mₙ)`, verify in one multi-scalar multiplication:

```
(s₁ + s₂ + … + sₙ)·G == R₁ + R₂ + … + Rₙ + e₁·P₁ + e₂·P₂ + … + eₙ·Pₙ
```

Cost: one scalar multiplication per signature (amortised), vs `n` per signature for individual checks.

## Implementation Notes

- **Nonce generation is deterministic** — no entropy source needed, no nonce reuse risk
- **x-only encoding saves 1 byte per pubkey** (32 vs 33 compressed) — small but uniform across Taproot
- **Even-y enforcement** ensures canonical representation: each pubkey/nonce has exactly one encoding
- **This implementation uses affine coordinates** for clarity; production uses projective/Jacobian

## Security

- **ECDLP assumption:** Given `P = d·G`, finding `d` is computationally infeasible
- **Random oracle model:** `tagged_hash` is modeled as a random oracle
- **Provably secure** in the ROM under ECDLP (Pointcheval–Stern 2000, later tightened)
- **No known attacks** specific to BIP-340 (as of knowledge cutoff June 2026)

## References

- BIP-340: https://github.com/bitcoin/bips/blob/master/bip-0340.mediawiki
- BIP-341 (Taproot): https://github.com/bitcoin/bips/blob/master/bip-0341.mediawiki
- Pointcheval–Stern (2000): "Security Arguments for Digital Signatures and Blind Signatures"
