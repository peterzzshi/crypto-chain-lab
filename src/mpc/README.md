# Shamir Secret Sharing (2-of-3 Threshold Signing)

Split a secp256k1 private key into shares using polynomial secret sharing. Any 2 shares reconstruct the key; 1 share
reveals nothing.

## Threshold Cryptography

**Problem:** A single private key is a single point of failure — if compromised, the attacker has full signing
authority.

**Solution:** Split the key into `n` shares with threshold `t`, such that:

- Any `t` shares can reconstruct the key
- Fewer than `t` shares reveal nothing (information-theoretic security)

This is **not** multisig (where multiple independent keys sign the same transaction). This is **key splitting** — the
original key is divided, and any `t` shares reconstruct the original signing capability.

## Shamir's Secret Sharing

Encode the secret `d` as the constant term of a degree-`(t-1)` polynomial over a finite field:

```
f(x) = d + a₁x + a₂x² + … + a_{t-1}x^{t-1} mod n
```

where:

- `d` is the secret (secp256k1 private key)
- `a₁, …, a_{t-1}` are random coefficients in `[1, n−1]`
- `n` is the secp256k1 group order (prime)

**Share generation:**

- Evaluate `f(x)` at `n` distinct points: `(x₁, f(x₁)), (x₂, f(x₂)), …, (xₙ, f(xₙ))`
- Each share is `(x, y) = (x, f(x) mod n)`

**Reconstruction:**

- Given any `t` shares, use Lagrange interpolation to recover `f(0) = d`

## 2-of-3 Example

For threshold `t = 2` and `n = 3` shares, the polynomial is degree 1 (a line):

```
f(x) = d + a₁x mod n
```

Three shares:

```
Share 1: (x=1, y=f(1) = d + a₁ mod n)
Share 2: (x=2, y=f(2) = d + 2a₁ mod n)
Share 3: (x=3, y=f(3) = d + 3a₁ mod n)
```

Any 2 shares determine the line uniquely → recover `d = f(0)`.  
Any 1 share gives no information about `d` (the other coefficient `a₁` could be anything).

## Lagrange Interpolation at x=0

Given `t` shares `(x₁, y₁), …, (xₜ, yₜ)`, reconstruct the secret:

```
d = f(0) = Σᵢ yᵢ · Lᵢ(0) mod n
```

where the Lagrange basis polynomial at x=0 is:

```
Lᵢ(0) = Π_{j≠i} (0 - xⱼ) / (xᵢ - xⱼ) mod n
       = Π_{j≠i} (-xⱼ) · (xᵢ - xⱼ)⁻¹ mod n
```

**Modular inverse** via Fermat's little theorem (valid when `n` is prime):

```
(xᵢ - xⱼ)⁻¹ = (xᵢ - xⱼ)^(n-2) mod n
```

The secp256k1 group order `n` is prime, so this is correct for all Shamir operations.

## Implementation: 2-of-3 Split

This implementation:

1. **Split:** Divide the secp256k1 private key into 3 shares using `f(x) = d + a₁x mod n`
2. **Reconstruct:** Use shares 1 and 3 to recover `d` via Lagrange interpolation
3. **Verify:** Derive the secp256k1 public key from the reconstructed `d` and sign a message with ECDSA to prove
   correctness

**Coefficient generation:** Deterministic from SHA-256 for reproducibility in the demo:

```
a₁ = SHA256(d ‖ "mpc" ‖ 1) mod n
```

Production implementations use a cryptographic random number generator (CSPRNG).

## Security Properties

| Shares revealed | Information leaked about `d`            |
|-----------------|-----------------------------------------|
| 0               | None                                    |
| 1               | None (information-theoretically secure) |
| 2 (threshold)   | Full recovery of `d`                    |
| 3 (all)         | Full recovery of `d`                    |

**No computational assumption** — even an adversary with unbounded compute cannot learn `d` from fewer than `t` shares.
This is stronger than RSA or ECDSA, which rely on computational hardness assumptions.

## MPC Signing (Threshold Signatures)

Shamir sharing enables **threshold signing** without reconstructing the key in one place:

1. Split the key into `n` shares distributed to `n` parties
2. Any `t` parties collaborate to sign a message **without** reconstructing the full key
3. Each party computes a partial signature using their share
4. Partial signatures are combined into a valid signature

This prevents single-point key compromise: no party ever holds the full key.

**This demo reconstructs the key explicitly** for educational clarity — a production threshold signing protocol (e.g.,
FROST for Schnorr, GG20 for ECDSA) keeps shares separate throughout.

## Use Cases

- **Custody:** 2-of-3 split between user, recovery service, hardware wallet
- **Organizational signing:** 3-of-5 board members must approve a transaction
- **Distributed key generation (DKG):** Generate a shared key without any party learning the full key
- **Ethereum validators:** BLS threshold signatures for validator key backup

## Comparison to Multisig

| Property           | Shamir Threshold (MPC)            | Multisig                   |
|--------------------|-----------------------------------|----------------------------|
| Keys               | One key split into shares         | Multiple independent keys  |
| On-chain footprint | Same as single-sig                | Larger (each key visible)  |
| Signature size     | Same as single-sig                | One per signer             |
| Privacy            | Single-sig indistinguishable      | Reveals signing policy     |
| Coordination       | Shares must communicate off-chain | On-chain or off-chain      |
| Bitcoin support    | Requires FROST or GG20 protocol   | Native (P2SH, Taproot)     |
| Ethereum support   | Requires protocol                 | Native (contract multisig) |

Threshold signatures (MPC) are **indistinguishable** from single signatures on-chain, while multisig reveals the signing
policy.

## Implementation Notes

- **Field:** All arithmetic is modulo secp256k1 group order `n` (not the field modulus `p`)
- **Shares:** `(x, y)` pairs where `x ∈ {1, 2, 3}` and `y = f(x) mod n`
- **Reconstruction:** Lagrange interpolation at `x=0` using shares 1 and 3
- **Verification:** Derives secp256k1 public key `Q = d·G` and signs with ECDSA to confirm correctness

## References

- Shamir, Adi (1979): "How to Share a Secret"
- FROST (Schnorr threshold): https://eprint.iacr.org/2020/852
- GG20 (ECDSA threshold): https://eprint.iacr.org/2020/540
- secp256k1 group order: 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
