# Agent Instructions

Educational cryptography demo in Rust + WebAssembly.

## Project Purpose

Showcases cryptographic algorithm steps in the browser. Demonstrates Rust for Web3: Rust → WASM is the universal compile target for Solana (BPF), CosmWasm, Polkadot, NEAR, and ZK VMs (Risc0, SP1). The same primitives implemented here power every Ethereum and Bitcoin transaction.

## Architecture

Each algorithm lives in `src/<algo>/` with consistent sub-modules:
- `types.rs`, `constants.rs`, `math_utils.rs`, `validation.rs`
- `key_generation|compression.rs`, `demo.rs`, `mod.rs`

All WASM bindings are in `src/wasm/mod.rs` as `#[wasm_bindgen]` fns returning JSON strings.

Frontend: `web/ts/` TypeScript compiled to `web/js/` via SWC. Types and rendering in `web/ts/ui.ts`.

## Code Style

- **Functional style:** Prefer `map`, `filter`, `fold` over explicit loops where clear. Use iterators, avoid mutable state when practical.
- **Idiomatic Rust:** Follow Clippy suggestions, use `?` for error propagation, leverage type system for correctness.
- **No `unwrap()`/`expect()`** except in constant initialization helpers (document why it cannot fail).
- **No panic paths** in library code — return `Result<T, String>` at validation boundaries.
- **Comments only when code cannot convey intent** — no restatements, no multi-line doc blocks.
- **Clarity over performance:** Affine coordinates chosen over projective. Educational demonstration, not production optimization.
- **Educational visualization:** Algorithms expose `*_with_steps` variants for step-by-step output.

## Testing

- Run `cargo test` and `cargo clippy -- -D warnings` before completion — zero warnings required.
- Cross-check against known vectors: ECDSA uses k256 crate, AES/SHA-256 use NIST test vectors.
- Write tests for new functionality.
- Tests after feature complete; test behavior not implementation detail.

## WASM Boundary

- All WASM functions return JSON-serializable types only.
- Never expose raw Rust structs across the boundary.
- Use `wasm-bindgen` with serde for serialization.

## Build & Development

**Development server:**
```bash
trunk serve  # hot reload on http://localhost:8080
```

**Production build:**
```bash
trunk build --release  # outputs to web/dist/
```

**Verification commands:**
```bash
cargo fmt --check
cargo clippy -- -D warnings
cargo test
trunk build
```

**Dependencies:**
- Trunk: `brew install trunk` (macOS)
- wasm-bindgen-cli: Installed via `cargo install`
- SWC: `brew install swc` (TypeScript compilation)

## Git Workflow

- User commits manually — do not auto-commit.

## Documentation

- Read `ARCHITECTURE.md` before making algorithm changes — documents design decisions and tradeoffs.
- Keep `ARCHITECTURE.md` factual: implementation choices, measured results only.
- No interview narratives or production extrapolation in public repo.

