import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { OrbitGuardRpcClient } from '../sdk/src/client.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const DEPLOY_PATH = path.resolve(__dirname, '../deployments/testnet.json');
const LEDGER_PATH = path.resolve(__dirname, '../deployments/audit_ledger.jsonl');
const RPC_URL = process.env.STELLAR_RPC_URL || 'https://soroban-testnet.stellar.org';
const HORIZON_URL = process.env.STELLAR_HORIZON_URL || 'https://horizon-testnet.stellar.org';
const GENESIS_PREV = 'GENESIS_ORBITGUARD_STELLAR_P30';

function sha256(str) {
  return crypto.createHash('sha256').update(str).digest('hex');
}

async function main() {
  console.log('===============================================================');
  console.log('  OrbitGuard — Stellar Protocol 30 ("Bell") Live Testnet Demo  ');
  console.log('===============================================================\n');

  const client = new OrbitGuardRpcClient(RPC_URL, HORIZON_URL);
  const [health, latest, version] = await Promise.all([
    client.getHealth(),
    client.getLatestLedger(),
    client.getVersionInfo().catch(() => null)
  ]);

  console.log(`[1] Soroban Testnet RPC Health: ${health.status}`);
  console.log(`    Protocol Version: ${latest.protocolVersion} | Latest Ledger: #${latest.sequence} (Retention oldest: #${health.oldestLedger})`);
  if (version) {
    console.log(`    RPC / Core:       ${version.version} | ${version.captiveCoreVersion}`);
  }
  console.log('');

  if (!fs.existsSync(DEPLOY_PATH)) {
    console.error('No deployments/testnet.json found yet.');
    process.exit(1);
  }

  const dep = JSON.parse(fs.readFileSync(DEPLOY_PATH, 'utf8'));
  console.log(`[2] Live Deployed Contract ID: ${dep.contractId}`);
  console.log(`    XLM Asset Contract (SAC):  ${dep.tokenId}`);
  console.log(`    Network:                   ${dep.network} (${dep.deployedAt})`);
  console.log(`    Stellar Explorer:          https://stellar.expert/explorer/testnet/contract/${dep.contractId}\n`);

  console.log('[3] Live Soroban Protocol 30 On-Chain State (getLedgerEntries XDR):');
  const onChain = await client.fetchLiveOnChainState(dep.contractId, 1, 101);
  if (!onChain.verified) {
    throw new Error(`Expected 3 live contract ledger entries, got ${onChain.entriesFound}`);
  }
  console.log(`    - Entries Live:     ${onChain.entriesFound}/3 (ContractInstance, Agent #1, Escrow #101)`);
  console.log(`    - Deployed WASM:    ${onChain.instance.wasmHash}`);
  console.log(`    - Vault Config:     agents=${onChain.instance.config.total_agents}, escrows=${onChain.instance.config.total_escrows}, blocked=${onChain.instance.config.total_blocked_attempts}`);
  console.log(`    - CAP-87 PQ Key:    ${onChain.instance.pqGuardian.keyBytes} bytes ML-DSA-65 | SHA-256=${onChain.instance.pqGuardian.keySha256} | nonce=${onChain.instance.pqGuardian.nonce}`);
  console.log(`    - Agent #1 Live:    maxPerTx=${onChain.agent.maxPerTxXlm} XLM | daily=${onChain.agent.dailyLimitXlm} XLM | balance=${onChain.agent.remainingBalanceXlm} XLM | frozen=${onChain.agent.frozen}`);
  console.log(`    - Escrow #101 Live: status=${onChain.escrow.status} | amount=${onChain.escrow.amountXlm} XLM | expectedSha256=${onChain.escrow.expectedProofHash}\n`);

  console.log('[4] Verifying 7/7 On-Chain Transaction Proofs (Horizon Testnet):');
  let verifiedTx = 0;
  const txEntries = Object.entries(dep.transactions || {});
  for (const [label, txHash] of txEntries) {
    if (!txHash) continue;
    const tx = await client.verifyTransactionHorizon(txHash);
    if (tx.successful) verifiedTx++;
    console.log(`    - ${label.padEnd(26)} : ${tx.status.padEnd(7)} | ledger #${tx.ledger || '?'} | ${tx.createdAt || ''} | ${txHash.slice(0, 14)}...`);
  }
  console.log(`    => ${verifiedTx}/${txEntries.length} transactions cryptographically verified SUCCESS on Horizon Testnet.\n`);
  if (verifiedTx !== txEntries.length) {
    throw new Error(`Expected ${txEntries.length}/${txEntries.length} verified Horizon TXs, got ${verifiedTx}`);
  }

  console.log('[5] Querying Recent Protocol 30 Contract Audit Events (Safe Retention Window):');
  const ev = await client.getContractEventsSafe(dep.contractId, 20, health, latest);
  console.log(`    Window: ledgers #${ev.startLedger}..#${ev.latestLedger} (oldest retained #${ev.oldestLedger}) -> ${ev.events.length} recent events.`);

  if (fs.existsSync(LEDGER_PATH)) {
    const lines = fs.readFileSync(LEDGER_PATH, 'utf8').trim().split('\n').filter(Boolean).map(l => JSON.parse(l));
    let expectedPrev = GENESIS_PREV;
    let validLinks = 0;
    for (const row of lines) {
      const { receiptSha256, ...payload } = row;
      if (payload.prevReceiptSha256 === expectedPrev && sha256(`${expectedPrev}|${JSON.stringify(payload)}`) === receiptSha256) {
        validLinks++;
      }
      expectedPrev = receiptSha256;
    }
    console.log(`\n[6] Local SHA-256 Hourly Audit Ledger Integrity: ${validLinks}/${lines.length} valid chained receipts.`);
    if (validLinks !== lines.length) {
      throw new Error(`Audit ledger chain mismatch: ${validLinks}/${lines.length}`);
    }
  }

  console.log('\n[7] Live Interactive Dashboard & MCP Endpoint:');
  console.log(`    Web Dashboard: ${dep.liveDemoUrl || 'https://orbitguard-stellar.lushha21.workers.dev'}`);
  console.log(`    MCP JSON-RPC:  ${(dep.liveDemoUrl || 'https://orbitguard-stellar.lushha21.workers.dev')}/mcp`);
  console.log('\nALL CHECKS PASSED — OrbitGuard Protocol 30 Firewall verified live on Stellar Testnet.');
}

main().catch((err) => {
  console.error('Demo verification failed:', err.message);
  process.exit(1);
});
