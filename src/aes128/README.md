# AES-128

Advanced Encryption Standard, 128-bit key variant (FIPS 197). Block cipher: encrypts 128-bit blocks, 10 rounds.

## Block Cipher Structure

**Input:** 16-byte plaintext block, 16-byte key  
**Output:** 16-byte ciphertext block  
**Rounds:** 10 (each round transforms the state via 4 operations)

The state is a **4×4 byte matrix** in column-major order:

```
State layout (column-major):
┌─────────────────┐
│ s0  s4  s8  s12 │
│ s1  s5  s9  s13 │
│ s2  s6  s10 s14 │
│ s3  s7  s11 s15 │
└─────────────────┘

Byte order in memory: s0, s1, s2, s3, s4, s5, …, s15
```

## Round Structure

Each of 10 rounds applies:

| Round       | Operations                                        | Purpose                        |
|-------------|---------------------------------------------------|--------------------------------|
| 0 (initial) | `AddRoundKey`                                     | XOR with round key 0           |
| 1–9         | `SubBytes → ShiftRows → MixColumns → AddRoundKey` | Confusion + diffusion          |
| 10 (final)  | `SubBytes → ShiftRows → AddRoundKey`              | No `MixColumns` in final round |

## Key Schedule

The 16-byte key expands into 11 round keys (176 bytes total):

```
RoundKey[0] = Key (16 bytes)
RoundKey[i] = ExpandKey(RoundKey[i-1], i)  for i = 1…10
```

Each round key is 16 bytes (4 words). Key expansion uses:

- **SubWord:** Apply S-box to each byte of a word
- **RotWord:** Rotate word left by 1 byte
- **Rcon:** Round constant (powers of x in GF(2⁸))

## SubBytes (S-box)

Substitutes each byte via a fixed 16×16 lookup table (the Rijndael S-box):

```
SubBytes(s[i,j]) = S-box[s[i,j]]
```

The S-box is derived from:

1. Multiplicative inverse in GF(2⁸)
2. Affine transformation

This is the **only non-linear operation** in AES (provides confusion).

## ShiftRows

Rotates each row of the state left by its row index:

```
Row 0: no shift
Row 1: shift left 1 byte
Row 2: shift left 2 bytes
Row 3: shift left 3 bytes
```

Example:

```
Before:                  After:
┌─────────────────┐      ┌─────────────────┐
│ s0  s4  s8  s12 │      │ s0  s4  s8  s12 │
│ s1  s5  s9  s13 │  →   │ s5  s9  s13 s1  │
│ s2  s6  s10 s14 │      │ s10 s14 s2  s6  │
│ s3  s7  s11 s15 │      │ s15 s3  s7  s11 │
└─────────────────┘      └─────────────────┘
```

Provides **diffusion** across columns.

## MixColumns

Treats each column as a polynomial in GF(2⁸) and multiplies by a fixed polynomial:

```
c(x) = 03·x³ + 01·x² + 01·x + 02
```

Each column `[s₀, s₁, s₂, s₃]` becomes:

```
s₀' = (02·s₀) ⊕ (03·s₁) ⊕ (01·s₂) ⊕ (01·s₃)
s₁' = (01·s₀) ⊕ (02·s₁) ⊕ (03·s₂) ⊕ (01·s₃)
s₂' = (01·s₀) ⊕ (01·s₁) ⊕ (02·s₂) ⊕ (03·s₃)
s₃' = (03·s₀) ⊕ (01·s₁) ⊕ (01·s₂) ⊕ (02·s₃)
```

**GF(2⁸) multiplication:** Multiply bytes as polynomials modulo the irreducible polynomial:

```
m(x) = x⁸ + x⁴ + x³ + x + 1  (hex 0x11b)
```

The operation `02·b` (multiply by 2) is a left-shift with conditional XOR:

- If MSB of `b` is 0: `02·b = b << 1`
- If MSB of `b` is 1: `02·b = (b << 1) ⊕ 0x1b`

The operation `03·b = (02·b) ⊕ b`.

**Final round omits MixColumns** to make encryption and decryption structurally symmetric.

## AddRoundKey

XOR the state with the round key:

```
state[i,j] ⊕= RoundKey[round][i,j]
```

This is the only step that incorporates the key — without it, AES would be a fixed permutation.

## Decryption

AES decryption reverses the encryption process:

| Encryption    | Decryption                                       |
|---------------|--------------------------------------------------|
| `AddRoundKey` | `AddRoundKey` (self-inverse)                     |
| `SubBytes`    | `InvSubBytes` (inverse S-box)                    |
| `ShiftRows`   | `InvShiftRows` (shift right)                     |
| `MixColumns`  | `InvMixColumns` (multiply by inverse polynomial) |

Round keys are applied in reverse order (RoundKey[10] first, RoundKey[0] last).

## Security

- **Key size:** 128 bits → 2^128 possible keys (brute-force infeasible)
- **Block size:** 128 bits (16 bytes) — requires a mode of operation (CBC, GCM) for longer messages
- **Known attacks:** None practical against full 10-round AES-128 as of 2026
- **Side-channel resistance:** Cache-timing attacks exist; use constant-time implementations in production

## AES-128 vs AES-192 vs AES-256

| Variant | Key size | Rounds | Security level                         |
|---------|----------|--------|----------------------------------------|
| AES-128 | 128 bits | 10     | ~128-bit (quantum: ~64-bit via Grover) |
| AES-192 | 192 bits | 12     | ~192-bit (quantum: ~96-bit)            |
| AES-256 | 256 bits | 14     | ~256-bit (quantum: ~128-bit)           |

AES-128 is sufficient for most use cases (NIST recommends it for SECRET classification). AES-256 is required for TOP
SECRET.

## Implementation Notes

- **State layout:** 4×4 byte matrix, column-major (`state[row][col]`)
- **GF(2⁸) arithmetic:** Multiplication via shift + conditional XOR with `0x1b`
- **This implementation is educational** — no cache-timing resistance, no hardware acceleration (AES-NI)

## References

- FIPS 197: https://csrc.nist.gov/publications/detail/fips/197/final
- Rijndael original paper: Daemen & Rijmen (2002)
- NIST key management guidelines: SP 800-57
