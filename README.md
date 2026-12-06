# Crypto Chain Lab

Implementing cryptographic primitives **from scratch** in Rust and exposing them as interactive WebAssembly demos — including a fully working Proof-of-Work blockchain built on top of those primitives.

## Why This Matters Now

Recent breakthroughs in [AI-accelerated cryptanalysis](https://www.nature.com/articles/d41586-026-03875-6) have demonstrated that cryptographic assumptions break faster than expected — theoretical attacks on [post-quantum standards in 77 seconds](https://ia.acs.org.au/article/2026/gone-in-77-seconds--ai-now-hacking-faster-than-humans.html), and [new mathematical approaches to problems previously considered intractable](https://www.nature.com/articles/d41586-026-03913-3).

This project implements cryptographic primitives from first principles to understand protocol evolution: classical (RSA, ECDSA) → modern (Schnorr, BLS) → threshold (MPC). As standards shift, foundational literacy becomes more valuable, not less.

**What you'll learn:**
- Why ECDSA vs Schnorr vs BLS — signature equation differences, aggregation properties, proof models
- How threshold signing (Shamir MPC) prevents single-point key compromise
- What blockchains actually validate (hash linkage, Merkle roots, difficulty)
- Where production libraries abstract complexity (and what they're abstracting)

## 🎯 What's inside

| Primitive            | What it shows                                                                                |
|----------------------|----------------------------------------------------------------------------------------------|
| **RSA**              | Key generation, modular exponentiation, encrypt/decrypt                                      |
| **SHA-256**          | Message padding, compression rounds, step-by-step state                                      |
| **Keccak-256**       | Sponge construction, Keccak-f[1600] permutation                                              |
| **ECC Weierstrass**  | Point addition, scalar multiplication on generic curves                                      |
| **secp256k1**        | Bitcoin's curve — public key derivation from a private key                                   |
| **ECDSA**            | RFC 6979 deterministic signing + verification on secp256k1                                   |
| **Schnorr (BIP-340)**| Linear signature scheme `s = k + ex mod n` with tagged-hash nonce, batch verification        |
| **BLS signatures**   | Pairing-based aggregate signatures on BLS12-381 — sign on G1, verify aggregates             |
| **Shamir 2-of-3**    | Threshold signing via polynomial secret sharing over secp256k1 scalar field                  |
| **AES-128**          | Key schedule, SubBytes/ShiftRows/MixColumns/AddRoundKey per round, decryption verification   |
| **Blockchain (PoW)** | Genesis + mining with SHA-256 or Keccak-256, Merkle root, chain validation, tamper detection |

## 🧭 Roadmap

The following extension is planned but requires a study phase before implementation:

| Planned extension | Milestone                                                                                                  | Status      | Priority |
|-------------------|------------------------------------------------------------------------------------------------------------|-------------|----------|
| ZK attestation    | Educational Groth16 verifier; prove age > 18 without revealing value; explore quantum-resistant ZK constructions | Not started | **High** (security + privacy + post-quantum intersection) |

**Note:** The cryptographic code is educational and should not be used for production key management or encryption.

## 🚀 Quick start

### Interactive web demo

**Live:** https://peterzzshi.github.io/crypto-chain-lab/

**Local:**
```bash
# Build WASM module
wasm-pack build --target web --out-dir web/pkg

# Start dev server
npm run dev
```
Then open http://localhost:3000/crypto-chain-lab/

### Production build

```bash
wasm-pack build --target web --out-dir web/pkg
npm run build
# Output: web/dist/
```

### CLI demos

```bash
cargo run -- rsa    --message "Hi" -p 251 -q 241
cargo run -- sha256 --message "Hello, World!"
```

## 📁 Project structure

```
src/
├── common/        shared validation utilities
├── rsa/           RSA from scratch
├── sha256/        SHA-256 from scratch
├── keccak256/     Keccak-256 from scratch
├── ecc/           Weierstrass ECC + secp256k1 + ECDSA
├── schnorr/       BIP-340 Schnorr signatures (tagged-hash nonce, batch verification)
├── bls/           BLS12-381 pairing-based signatures (sign on G1, aggregate verify)
├── mpc/           Shamir 2-of-3 threshold signing over secp256k1 scalar field
├── aes128/        AES-128 block cipher from scratch
├── blockchain/    PoW chain built on the primitives above
│   ├── hash.rs    dispatcher → SHA-256 or Keccak-256
│   ├── mining.rs  nonce loop with educational step output
│   ├── merkle.rs  Merkle root over block hashes
│   ├── chain.rs   genesis, mine_next_block, validate, tamper
│   └── types.rs   Block, Chain, MineBlockResult, ValidateResult
└── wasm/          wasm-bindgen exports (JSON serialization boundary)
web/ts/
├── app.ts             entry point, tab/select routing
├── blockchain.ts      stateful blockchain UI
├── demos.ts           primitive demo orchestration
├── wasm.ts            WASM bindings (main thread)
├── mining.worker.ts   Web Worker: off-thread PoW mining
└── ui.ts              pure HTML builders
tests/
├── rsa/                RSA unit + integration tests
├── ecc/                ECC unit tests
├── schnorr_tests.rs    Schnorr BIP-340 test vectors + signing/verification
├── bls_tests.rs        BLS sign/verify/aggregate (9 tests)
├── mpc_tests.rs        Shamir split/reconstruct edge cases (9 tests)
├── aes128_tests.rs     AES-128 known-answer + round-trip tests
└── blockchain/         blockchain integration tests (24 tests)
```

## 🏗️ Architecture

All cryptographic logic lives in Rust. The TypeScript layer is a thin UI shell:

```
Browser  ←→  TypeScript UI  ←→  WASM (Rust)  ←→  Primitives
```

- **No third-party crypto libraries** — every algorithm is implemented from spec
- **WASM boundary**: all state is serialised as JSON on each call; Rust is stateless
- **Functional style**: pure calculation functions, side effects separated
- **Mining runs off the main thread**: `mining.worker.ts` loads its own WASM instance and runs the nonce search in a Web Worker, so the UI stays responsive during proof-of-work; a synchronous fallback runs inline if Workers are unavailable


## 📝 License

MIT
