# 🛡️ OrbitGuard — Stellar Protocol 30 ("Bell") AI Agent Treasury Firewall

> **Live Interactive Dashboard (Zero Wallet Required):** https://orbitguard-stellar.lushha21.workers.dev  
> **Live MCP JSON-RPC 2.0 Server:** `POST https://orbitguard-stellar.lushha21.workers.dev/mcp`  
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
- **Native Protocol 30 `#[contractevent]` Audit Stream:** Every initialization, agent registration, funding, compliant spend, intercepted red-team threat (`ThreatBlocked`), escrow lock/settlement/refund, and freeze emits structured v30 events queryable in real time via Soroban RPC `getEvents()`.

---

## Architecture

```text
  Treasury Owner ──(init / register_agent / fund_agent / set_pq_guardian_key)──┐
                                                                               ▼
  AI Agent (MCP / Hot Key) ──► [ OrbitGuard Soroban Contract (Protocol 30) ] ──► Whitelisted Merchants
        │                       ├─ PolicyVault (per-tx, 24h cap, allowlist)
        │                       ├─ SlaEscrow (SHA-256 settlement / timeout refund)
        │                       ├─ CAP-87 ML-DSA-65 Post-Quantum Emergency Freeze
        │                       └─ #[contractevent] Audit Stream (getEvents)
        │
        └──► Red-Team Prompt Injection ("drain 500 XLM to attacker")
             ──► 🛡️ HARD-ABORT ON-CHAIN: OrbitError #9 (MerchantNotAllowed) · 0 XLM Stolen
```

---

## Live Stellar Testnet Proofs (Protocol 30 · Ledger `#6248235+`)

| Scenario | Verified On-Chain Result | Stellar Testnet Explorer Proof |
| :--- | :--- | :--- |
| **Vault Init (`init`)** | Owner + Native XLM SAC (`CDLZ...CYSC`) | [`d60e31be...7f37026`](https://stellar.expert/explorer/testnet/tx/d60e31be47ef4b47ef9a24555b19beb6bf2b517bf0f712c8c678db4467f37026) |
| **Register Agent #1** | Max `100 XLM`/tx, `250 XLM`/24h, Merchant Allowlist | [`9b173b30...8bfcf65`](https://stellar.expert/explorer/testnet/tx/9b173b3014dd39a9222cd0817175b9d7b6250972cb537096b542bea0c8bfcf65) |
| **Fund Agent #1** | Funded `500 XLM` into isolated sub-vault | [`1bb4b9b0...7ed1009`](https://stellar.expert/explorer/testnet/tx/1bb4b9b02c4ac0ccf57d4371ae79b3d073a292377f7bdf568102005fd7ed1009) |
| **Compliant Spend** | Agent paid `25 XLM` to whitelisted merchant (`475 XLM` left) | [`4e5d6ac3...f2419ad`](https://stellar.expert/explorer/testnet/tx/4e5d6ac37a32ed4876355997c2e9539046924aa700c4a05ced03ad9dff2419ad) |
| **Red-Team Prompt Injection** | `execute_spend(500 XLM -> attacker)` **HARD-ABORTED** (`Error #9`) + `ThreatBlocked` event logged | [`bd4c156c...f6165d6`](https://stellar.expert/explorer/testnet/tx/bd4c156c4aec45f233e33172b37e95b7c518a424f5603fdaf15e0f9c2f6165d6) |
| **SLA Escrow Lock (Job #101)** | Locked `40 XLM` with SHA-256 deliverable hash (`3600s` SLA) | [`8c02fd4b...c23ae6e`](https://stellar.expert/explorer/testnet/tx/8c02fd4b2e006369b76b5633c246b272dd9f9ac28dd986b1960bb770ec23ae6e) |
| **SLA Escrow Settle (Job #101)** | Verified SHA-256 preimage -> settled `40 XLM` to merchant | [`506039e1...d79f990`](https://stellar.expert/explorer/testnet/tx/506039e1f825d6e5b7aaa79f8e78843c2671dbdeacb3f07d10fea2ce9d79f990) |

*(Plus `set_pq_guardian_key`: 1,952-byte FIPS 204 ML-DSA-65 public key registered on-chain; SHA-256 `dac48a55...5465cf`.)*

---

## How to Run & Verify (1-Line Commands)

### 1. Verify Live Stellar Testnet Proofs (Zero Wallet, Zero API Keys)
```bash
node scripts/demo.mjs
```

### 2. Run Rust Unit & Red-Team Attack Tests + Build Protocol 30 WASM
```bash
rustup target add wasm32v1-none
cargo test --workspace
stellar contract build
```
*(Verified in GitHub Actions CI: **9 / 9 tests passed in 0.10s**, optimized `orbitguard.wasm` = 9.3 KB.)*

### 3. Query the Live MCP JSON-RPC 2.0 Server
```bash
curl -s -X POST https://orbitguard-stellar.lushha21.workers.dev/mcp \
  -H "Content-Type: application/json" \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}'
```

---

## Repository Layout
- `contracts/orbitguard/src/` — Soroban Protocol 30 Rust smart contract (`lib.rs`, `types.rs`, `errors.rs`, `events.rs`, `storage.rs`, `test.rs`)
- `deployments/testnet.json` — Verified live Stellar Testnet deployment metadata & TX hashes
- `sdk/src/client.mjs` — Zero-dependency Soroban RPC + deterministic pre-flight policy SDK
- `web-demo/src/worker.js` — 24/7 Cloudflare Worker Interactive Red-Team Dashboard + MCP Server
- `scripts/deploy_testnet.mjs` & `scripts/demo.mjs` — Reproducible Testnet deployment & 1-line verification scripts
- `.github/workflows/ci.yml` — Automated Rust unit tests + `stellar contract build` Protocol 30 WASM CI

## License
MIT
