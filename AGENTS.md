# AGENTS.md — OrbitGuard (Stellar Protocol 30)

This repository is engineered for deterministic evaluation by both human judges and autonomous AI agents.

## Live Demo & On-Chain Proofs (Zero Setup)
- **Live Interactive Web Demo & API**: https://orbitguard-stellar.lushha21.workers.dev/
- **Live MCP JSON-RPC 2.0 Endpoint**: https://orbitguard-stellar.lushha21.workers.dev/mcp
- **Deployed Stellar Testnet Contract & Proofs**: `deployments/testnet.json` (verified 7/7 on Horizon + 3/3 on Soroban)
- **Continuous Scheduled Audit Ledger**: `deployments/audit_ledger.jsonl`

## Setup, Environment Variables & Start Commands
### Prerequisites
- Node.js 20+ (no wallet or API keys required for read-only verification and unit tests)
- Optional (only if compiling Soroban WASM from scratch): Rust 1.84+ with `wasm32v1-none`

### Install & Run Verification / Test Suite
```bash
npm install
npm test              # Full E2E suite (local invariants + chain + live Testnet + live Worker)
npm run demo          # 1-line live Stellar Testnet verification (zero wallet, zero secrets)
```

### Environment Variables (Optional — No Secrets Required to Verify)
- `SOROBAN_RPC_URL` — defaults to `https://soroban-testnet.stellar.org`
- `HORIZON_URL` — defaults to `https://horizon-testnet.stellar.org`
- `CLOUDFLARE_API_TOKEN` & `CLOUDFLARE_ACCOUNT_ID` — only required if re-deploying the Cloudflare Worker via `npm run deploy:worker` (never commit secrets).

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
