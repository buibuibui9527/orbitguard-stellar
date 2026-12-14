# AGENTS.md — OrbitGuard (Stellar Protocol 30)

This repository is engineered for deterministic evaluation by both human judges and autonomous AI agents.

## 1-Line Live Testnet Verification (Zero Setup)
```bash
node scripts/demo.mjs
```
This connects directly to Stellar Testnet Soroban RPC (`https://soroban-testnet.stellar.org`), confirms Protocol 30 health, cryptographically verifies every live on-chain transaction hash in `deployments/testnet.json`, and fetches live `#[contractevent]` audit logs via `getEvents`.

## Build & Test the Soroban Protocol 30 Contract (Rust)
Requires Rust 1.84+ with the `wasm32v1-none` target:
```bash
rustup target add wasm32v1-none
cargo test --workspace
cargo build --manifest-path contracts/orbitguard/Cargo.toml --target wasm32v1-none --release
```

## Connect Any MCP-Compatible AI Agent
Send JSON-RPC 2.0 requests (`initialize`, `tools/list`, `tools/call`) to the 24/7 live endpoint:
- **Endpoint**: `https://orbitguard-stellar.lushha21.workers.dev/mcp`
- **Available Tools**:
  - `orbitguard_network_status` — Live Stellar Protocol 30 ledger + deployed contract summary
  - `orbitguard_verify_proofs` — Cryptographically verifies all Testnet TX hashes on-chain
  - `orbitguard_audit_events` — Queries live `#[contractevent]` security audit feed via Soroban `getEvents`
  - `orbitguard_policy_preflight` — Runs OrbitGuard's on-chain spending invariants before an agent signs a spend

## Security Boundaries
- Never commit private keys (`.env`, `.env.local`, or Stellar secret keys `S...`).
- All spending invariants (`frozen`, `allowed_merchants`, `max_per_tx`, rolling `daily_limit`, `balance`) are enforced inside the Soroban contract (`contracts/orbitguard/src/lib.rs`), not only in the UI or SDK.
