# 🛡️ OrbitGuard — Stellar Protocol 30 ("Bell") AI Agent Treasury Firewall

> **Live Interactive Judge Dashboard (Zero Wallet Required):** https://orbitguard-stellar.lushha21.workers.dev  
> **Live MCP JSON-RPC 2.0 Server (6 Tools):** `POST https://orbitguard-stellar.lushha21.workers.dev/mcp`  
> **Live Stellar Testnet Contract ID (Protocol 30):** [`CBWZV6EIB4PP6IQ5JONKRDH3CMSHWKKWVPNXVXZQDNHXWZGBKHPKTTTF`](https://stellar.expert/explorer/testnet/contract/CBWZV6EIB4PP6IQ5JONKRDH3CMSHWKKWVPNXVXZQDNHXWZGBKHPKTTTF)

**OrbitGuard** is an on-chain treasury firewall, verifiable SHA-256 SLA micro-escrow engine, and **CAP-87 Post-Quantum (FIPS 204 ML-DSA-65) emergency kill-switch** built specifically for **Stellar Protocol 30 ("Bell")** using `soroban-sdk = "30.0.0"`.

---

## Why OrbitGuard? (Real Problem, Original Protocol 30 Infrastructure)

Teams deploying autonomous AI agents (Claude, Cursor, trading bots, research agents) face two unsolved on-chain blockers:
1. **Prompt-Injection Treasury Drain:** Handing a hot key directly to an LLM agent means a single poisoned web page or API response can drain the entire wallet in one transaction.
2. **Zero-Recourse Prepaid API/Compute Calls:** When an agent prepays an external merchant for data or compute and the merchant returns garbage or times out, the funds are permanently lost.

**OrbitGuard solves both directly inside a single Soroban Protocol 30 contract:**
- **Multi-Agent Virtual Sub-Vaults (`PolicyVault`):** One deployed contract governs unlimited virtual AI agents (`agent_id: u64`) with isolated budgets, `max_per_tx`, rolling 24-hour (`86,400s`) `daily_limit`, strict `allowed_merchants` allowlist, and emergency `frozen` lockout. Even if an agent's LLM or hot key is compromised, unauthorized or oversized spends **hard-abort on-chain (`HostError: Error(Contract, #6..#10)`)**.
- **Verifiable SLA Micro-Escrow (`SlaEscrow`):** Agents lock XLM/USDC into per-job escrows (`job_id`, `merchant`, `amount`, `deadline_ts`, `expected_proof_hash`). Valid merchant delivery settles instantly upon submitting the SHA-256 preimage; missed deadlines allow **permissionless 100% auto-refund** back to the agent's budget.
- **Native Protocol 30 `CAP-87` Post-Quantum Kill-Switch (`emergency_freeze_pq`):** Owners register a **1,952-byte FIPS 204 ML-DSA-65** guardian public key on-chain (`set_pq_guardian_key`). Any emergency freeze order signed under ML-DSA-65 is verified natively via **`env.crypto().ml_dsa_65_verify(&pk, &message, &signature, &context)`** with replay-protected nonces.
- **Zero-Trust Live On-Chain Telemetry (`getLedgerEntries` + Horizon + SHA-256 Audit Chain):**
  - The live Worker decodes **3/3 persistent Soroban Protocol 30 storage entries** (`ContractInstance` with deployed `wasmHash` + `Config` + 1,952-byte `PqGuardianKey` + `PqNonce`, `Agent #1`, and `Escrow #101`) directly from `soroban-testnet.stellar.org` in real time.
  - All **7/7 historical Testnet transactions** are cryptographically verified live via `horizon-testnet.stellar.org`.
  - GitHub Actions runs a scheduled **Stellar Protocol 30 Sentinel Audit** (configured on an hourly cron schedule; **27 verified chained receipts as of 2026-12-29**, with max observed GitHub Actions free-tier cron interval of **11.77 hours**, exact UTC timestamps recorded in [`deployments/audit_ledger.jsonl`](deployments/audit_ledger.jsonl)), verifiable directly inside any judge's browser via WebCrypto (`crypto.subtle.digest('SHA-256')`).

---

## Market Fit & Real-World Target Users

- **Who Uses OrbitGuard:** AI agent startups, autonomous DeFi/research bot operators, and MCP tool builders deploying Claude/Cursor/OpenClaw/x402 agents that need bounded real-money spending authority on Stellar (XLM / USDC) without handing over an uncapped treasury key.
- **Drop-In Adoption Path:**
  1. Deploy one `OrbitGuard` Soroban contract for the organization's treasury.
  2. Register isolated virtual sub-vaults per AI agent (`register_agent`) with strict `max_per_tx`, 24h `daily_limit`, and merchant allowlists.
  3. Point any AI agent to `POST /mcp` for deterministic pre-flight checks (`orbitguard_policy_preflight`) and verifiable SHA-256 SLA delivery (`orbitguard_verify_sla_proof`).
  4. Keep an offline FIPS 204 ML-DSA-65 guardian key (`set_pq_guardian_key`) to trigger a quantum-resistant instant lockout (`emergency_freeze_pq`) if an agent hot key is ever compromised.

---

## Honesty & Scope Disclosure (What Is Live On-Chain vs. Pre-Flight / Local)

| Component | Verification Status |
| :--- | :--- |
| **Soroban Protocol 30 Contract (`CBWZV6...KTTTF`)** | **Live on Stellar Testnet** (`wasmHash: 21ea8834...`, 7/7 Horizon TXs + 3/3 live `getLedgerEntries` storage entries decoded in real time). |
| **CAP-87 ML-DSA-65 Guardian Key (`1,952 bytes`)** | **Live on-chain in `ContractInstance` storage** (SHA-256 `dac48a55...`) + unit-tested in Rust `cargo test` (`9/9 PASS` via `env.crypto().ml_dsa_65_verify`). |
| **Interactive Red-Team Simulator on `/`** | **Deterministic pre-flight engine** mirroring the exact Rust contract invariants against live on-chain `Agent #1` storage (zero judge wallet needed); the live on-chain hard-abort proof is verified in Testnet TX `bd4c156c...` (`OrbitError #9`). |
| **SHA-256 Audit Ledger (`audit_ledger.jsonl`)** | **Real scheduled GitHub Actions receipts** (configured on an hourly cron; actual GitHub Actions scheduling intervals vary and are transparently recorded per receipt UTC timestamp). |

---

## Architecture

```text
  Treasury Owner ──(init / register_agent / fund_agent / set_pq_guardian_key)──┐
                                                                               ▼
  AI Agent (MCP / Hot Key) ──► [ OrbitGuard Soroban Contract (Protocol 30) ] ──► Whitelisted Merchants
        │                       ├─ PolicyVault (per-tx, 24h cap, allowlist)
        │                       ├─ SlaEscrow (SHA-256 settlement / timeout refund)
        │                       ├─ CAP-87 ML-DSA-65 Post-Quantum Emergency Freeze
        │                       └─ #[contractevent] Audit Stream + getLedgerEntries XDR
        │
        └──► Red-Team Prompt Injection ("drain 500 XLM to attacker")
             ──► 🛡️ HARD-ABORT ON-CHAIN: OrbitError #9 (MerchantNotAllowed) · 0 XLM Stolen
```

---

## Live Stellar Testnet Proofs (Protocol 30 · Verified 7/7 on Horizon + 3/3 on Soroban)

| Scenario | Verified On-Chain Result | Ledger | Stellar Testnet Explorer Proof |
| :--- | :--- | :---: | :--- |
| **Vault Init (`init`)** | Owner + Native XLM SAC (`CDLZ...CYSC`) | `#6248241` | [`d60e31be...7f37026`](https://stellar.expert/explorer/testnet/tx/d60e31be47ef4b47ef9a24555b19beb6bf2b517bf0f712c8c678db4467f37026) |
| **Register Agent #1** | Max `100 XLM`/tx, `250 XLM`/24h, Merchant Allowlist | `#6248243` | [`9b173b30...8bfcf65`](https://stellar.expert/explorer/testnet/tx/9b173b3014dd39a9222cd0817175b9d7b6250972cb537096b542bea0c8bfcf65) |
| **Fund Agent #1** | Funded `500 XLM` into isolated sub-vault | `#6248245` | [`1bb4b9b0...7ed1009`](https://stellar.expert/explorer/testnet/tx/1bb4b9b02c4ac0ccf57d4371ae79b3d073a292377f7bdf568102005fd7ed1009) |
| **Compliant Spend** | Agent paid `25 XLM` to whitelisted merchant (`475 XLM` left) | `#6248247` | [`4e5d6ac3...f2419ad`](https://stellar.expert/explorer/testnet/tx/4e5d6ac37a32ed4876355997c2e9539046924aa700c4a05ced03ad9dff2419ad) |
| **Red-Team Prompt Injection** | `execute_spend(500 XLM -> attacker)` **HARD-ABORTED** (`Error #9`) + `ThreatBlocked` event logged | `#6248249` | [`bd4c156c...f6165d6`](https://stellar.expert/explorer/testnet/tx/bd4c156c4aec45f233e33172b37e95b7c518a424f5603fdaf15e0f9c2f6165d6) |
| **SLA Escrow Lock (Job #101)** | Locked `40 XLM` with SHA-256 deliverable hash (`3600s` SLA) | `#6248251` | [`8c02fd4b...c23ae6e`](https://stellar.expert/explorer/testnet/tx/8c02fd4b2e006369b76b5633c246b272dd9f9ac28dd986b1960bb770ec23ae6e) |
| **SLA Escrow Settle (Job #101)** | Verified SHA-256 preimage -> settled `40 XLM` to merchant | `#6248253` | [`506039e1...d79f990`](https://stellar.expert/explorer/testnet/tx/506039e1f825d6e5b7aaa79f8e78843c2671dbdeacb3f07d10fea2ce9d79f990) |

- **Live Deployed WASM Hash (verified via `getLedgerEntries`):** `21ea8834167b9fbdc2d9fc8b24bfb147fd102a5044114099037fb291fd8adf4e`
- **Live On-Chain CAP-87 PQ Guardian Key:** `1,952 bytes` FIPS 204 ML-DSA-65 (SHA-256 `dac48a5564af994660a5275b6c5dee08881f674906e728966cbf7587ab5465cf`, Nonce `0`)

---

## Live Interactive Features & API / MCP Surface

| Endpoint | Method | What It Does |
| :--- | :---: | :--- |
| `/` | `GET` | Mobile-responsive judge dashboard: Live Protocol 30 KPIs, Custom Red-Team Simulator, Interactive SLA SHA-256 Verifier, Browser WebCrypto Audit-Chain Verifier, 7/7 Horizon Proof Verifier |
| `/api/live` | `GET` | Live Soroban Protocol 30 telemetry + decoded `getLedgerEntries` XDR (`ContractInstance`, `Agent #1`, `Escrow #101`, `1,952B` ML-DSA-65 key) |
| `/api/verify-proofs` | `GET` | Live 7/7 Horizon Testnet TX verification + live Soroban contract verification |
| `/api/track-record` | `GET` | Full scheduled SHA-256 hash-chained audit ledger verified from `GENESIS_ORBITGUARD_STELLAR_P30` |
| `/mcp` | `POST` | JSON-RPC 2.0 MCP server exposing 6 live tools: `orbitguard_network_status`, `orbitguard_onchain_state`, `orbitguard_verify_proofs`, `orbitguard_audit_events`, `orbitguard_policy_preflight`, `orbitguard_verify_sla_proof` |
| `/health` | `GET` | Liveness & contract metadata endpoint |

---

## How to Run & Verify (1-Line Commands)

### 1. Run Full End-to-End Verification Suite (Local Invariants + Chain + Live Testnet + Live Worker)
```bash
npm test
```

### 2. Verify Live Stellar Testnet Proofs & Decoded On-Chain State (Zero Wallet, Zero API Keys)
```bash
node scripts/demo.mjs
```

### 3. Run Rust Unit & Red-Team Attack Tests + Build Protocol 30 WASM
```bash
rustup target add wasm32v1-none
cargo test --workspace
stellar contract build
```
*(Verified in GitHub Actions CI: **9 / 9 Rust tests passed**, optimized `orbitguard.wasm` = 9.3 KB.)*

### 4. Query the Live MCP JSON-RPC 2.0 Server
```bash
curl -s -X POST https://orbitguard-stellar.lushha21.workers.dev/mcp \
  -H "Content-Type: application/json" \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}'
```

---

## Repository Layout
- `contracts/orbitguard/src/` — Soroban Protocol 30 Rust smart contract (`lib.rs`, `types.rs`, `errors.rs`, `events.rs`, `storage.rs`, `test.rs`)
- `deployments/testnet.json` — Verified live Stellar Testnet deployment metadata & TX hashes
- `deployments/audit_ledger.jsonl` — Scheduled SHA-256 hash-chained Testnet audit track record (hourly cron; exact UTC timestamps recorded per run)
- `sdk/src/client.mjs` — Zero-dependency Soroban RPC + XDR `getLedgerEntries` + Horizon + deterministic pre-flight policy SDK
- `web-demo/src/worker.js` — 24/7 Cloudflare Worker Interactive Red-Team Dashboard + 6-Tool MCP Server
- `scripts/demo.mjs` & `scripts/test_orbitguard.mjs` — Reproducible live verification & full E2E test suite
- `.github/workflows/ci.yml` & `hourly-sentinel-audit.yml` — Automated Rust/WASM CI + 24/7 hourly SHA-256 audit ledger bot

## License
MIT
