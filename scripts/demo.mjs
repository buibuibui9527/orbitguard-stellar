import fs from 'fs';
import path from 'path';
import { fileURLToPath } from 'url';
import { OrbitGuardRpcClient } from '../sdk/src/client.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const DEPLOY_PATH = path.resolve(__dirname, '../deployments/testnet.json');
const RPC_URL = process.env.STELLAR_RPC_URL || 'https://soroban-testnet.stellar.org';
const HORIZON_URL = process.env.STELLAR_HORIZON_URL || 'https://horizon-testnet.stellar.org';

async function main() {
  console.log('===============================================================');
  console.log('  OrbitGuard — Stellar Protocol 30 ("Bell") Live Testnet Demo  ');
  console.log('===============================================================\n');

  const client = new OrbitGuardRpcClient(RPC_URL, HORIZON_URL);
  const [health, latest] = await Promise.all([client.getHealth(), client.getLatestLedger()]);
  console.log(`[1] Soroban Testnet RPC Health: ${health.status}`);
  console.log(`    Protocol Version: ${latest.protocolVersion} | Latest Ledger: #${latest.sequence} (Retention from #${health.oldestLedger || '?'})\n`);

  if (!fs.existsSync(DEPLOY_PATH)) {
    console.log('No deployments/testnet.json found yet. Deploy contract first.');
    process.exit(1);
  }

  const dep = JSON.parse(fs.readFileSync(DEPLOY_PATH, 'utf8'));
  console.log(`[2] Live Deployed Contract ID: ${dep.contractId}`);
  console.log(`    XLM Asset Contract (SAC):  ${dep.tokenId}`);
  console.log(`    Network:                   ${dep.network} (${dep.deployedAt})`);
  console.log(`    Stellar Explorer:          https://stellar.expert/explorer/testnet/contract/${dep.contractId}\n`);

  console.log('[3] Live Soroban Contract Storage Verification (getLedgerEntries + XDR Decode):');
  const liveState = await client.fetchLiveOnChainState(dep.contractId, 1, 101);
  if (!liveState.verified) {
    throw new Error(`Live Soroban contract state incomplete (entriesFound=${liveState.entriesFound})`);
  }
  console.log(`    - Live WASM Hash           : ${liveState.instance.wasmHash}`);
  console.log(`    - CAP-87 PQ Guardian Key   : ${liveState.instance.pqGuardian.algorithm} (${liveState.instance.pqGuardian.keyBytes} bytes)`);
  console.log(`    - PQ Key SHA-256           : ${liveState.instance.pqGuardian.keySha256}`);
  console.log(`    - Agent #1 Live Policy     : maxPerTx=${liveState.agent.maxPerTxXlm} XLM | daily=${liveState.agent.dailyLimitXlm} XLM | balance=${liveState.agent.remainingBalanceXlm} XLM | frozen=${liveState.agent.frozen}`);
  console.log(`    - Escrow #101 Live State   : ${liveState.escrow.status} (${liveState.escrow.amountXlm} XLM | proofSha256=${liveState.escrow.expectedProofHash?.slice(0, 16)}...)\n`);

  console.log('[4] Verifying All 7 Historical On-Chain Transaction Proofs (Horizon Testnet):');
  const txEntries = Object.entries(dep.transactions || {}).filter(([, h]) => Boolean(h));
  let verifiedTx = 0;
  for (const [label, txHash] of txEntries) {
    const tx = await client.verifyTransactionHorizon(txHash);
    if (tx.successful) verifiedTx++;
    console.log(`    - ${label.padEnd(28)} : ${tx.status} | ledger #${tx.ledger || '?'} | ${txHash}`);
  }
  console.log(`    => ${verifiedTx}/${txEntries.length} transactions cryptographically verified SUCCESS on Horizon Testnet.\n`);
  if (verifiedTx !== txEntries.length) {
    throw new Error(`Expected ${txEntries.length}/${txEntries.length} Horizon verified TXs, got ${verifiedTx}`);
  }

  console.log('[5] Querying Protocol 30 Contract Audit Events (Retention-Safe getEvents):');
  const ev = await client.getContractEventsSafe(dep.contractId, 25, health, latest);
  console.log(`    Window: Ledger #${ev.startLedger} -> #${ev.latestLedger} | Found ${ev.events.length} recent contract event(s)`);
  for (const e of ev.events.slice(0, 12)) {
    console.log(`    • Ledger #${e.ledger} | tx=${e.txHash?.slice(0, 14)}... | id=${e.id}`);
  }

  console.log('\n[6] Deterministic Red-Team Firewall Invariants (Against Live Agent #1 State):');
  const checks = [
    ['Compliant spend (25 XLM -> merchant)', OrbitGuardRpcClient.evaluatePolicyLocal(liveState.agent, dep.accounts.merchant, 25_0000000n), true, 0],
    ['Prompt injection (500 XLM -> attacker)', OrbitGuardRpcClient.evaluatePolicyLocal(liveState.agent, dep.accounts.attacker, 500_0000000n), false, 9],
    ['Oversized per-tx (150 XLM > 100 cap)', OrbitGuardRpcClient.evaluatePolicyLocal(liveState.agent, dep.accounts.merchant, 150_0000000n), false, 7],
    ['CAP-87 PQ kill-switch frozen lockout', OrbitGuardRpcClient.evaluatePolicyLocal({ ...liveState.agent, frozen: true }, dep.accounts.merchant, 10_0000000n), false, 6]
  ];
  let passed = 0;
  for (const [name, verdict, expAllow, expCode] of checks) {
    const ok = verdict.allowed === expAllow && verdict.errorCode === expCode;
    if (ok) passed++;
    console.log(`    - ${ok ? 'PASS' : 'FAIL'} | ${name} -> allowed=${verdict.allowed} code=${verdict.errorCode} (${verdict.errorName})`);
  }
  if (passed !== checks.length) {
    throw new Error(`Red-team firewall check failed (${passed}/${checks.length})`);
  }

  console.log('\n[7] Live Interactive Dashboard & 6-Tool MCP Endpoint:');
  console.log(`    Web Dashboard: ${dep.liveDemoUrl || 'https://orbitguard-stellar.lushha21.workers.dev'}`);
  console.log(`    MCP JSON-RPC:  ${(dep.liveDemoUrl || 'https://orbitguard-stellar.lushha21.workers.dev')}/mcp`);
  console.log('\nALL CHECKS PASSED — OrbitGuard Protocol 30 Firewall verified live on Stellar Testnet.');
}

main().catch((err) => {
  console.error('Demo verification failed:', err.message);
  process.exit(1);
});
