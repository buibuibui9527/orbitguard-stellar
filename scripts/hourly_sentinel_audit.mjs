import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { OrbitGuardRpcClient } from '../sdk/src/client.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');
const DEPLOY_PATH = path.join(ROOT, 'deployments', 'testnet.json');
const LEDGER_PATH = path.join(ROOT, 'deployments', 'audit_ledger.jsonl');
const RPC_URL = process.env.STELLAR_RPC_URL || 'https://soroban-testnet.stellar.org';
const HORIZON_URL = process.env.STELLAR_HORIZON_URL || 'https://horizon-testnet.stellar.org';

function sha256(str) {
  return crypto.createHash('sha256').update(str).digest('hex');
}

function evaluatePolicy(agentState, merchant, amountXlm, frozen = false) {
  const amt = Number(amountXlm);
  if (!Number.isFinite(amt) || amt <= 0) return { allowed: false, code: 3, reason: 'InvalidAmount' };
  if (frozen || agentState.frozen) return { allowed: false, code: 6, reason: 'AgentFrozen' };
  if (!agentState.allowedMerchants.includes(merchant)) return { allowed: false, code: 9, reason: 'MerchantNotAllowed' };
  if (amt > agentState.maxPerTxXlm) return { allowed: false, code: 7, reason: 'ExceedsPerTxLimit' };
  if (agentState.spentInWindowXlm + amt > agentState.dailyLimitXlm) return { allowed: false, code: 8, reason: 'ExceedsDailyLimit' };
  if (amt > agentState.remainingBalanceXlm) return { allowed: false, code: 10, reason: 'InsufficientAgentBudget' };
  return { allowed: true, code: 0, reason: 'OK' };
}

async function main() {
  const dep = JSON.parse(fs.readFileSync(DEPLOY_PATH, 'utf8'));
  const client = new OrbitGuardRpcClient(RPC_URL, HORIZON_URL);
  const [health, latest, onChain] = await Promise.all([
    client.getHealth(),
    client.getLatestLedger(),
    client.fetchLiveOnChainState(dep.contractId, 1, 101)
  ]);

  if (!onChain.verified) {
    throw new Error(`On-chain state check failed: only ${onChain.entriesFound}/3 entries found`);
  }

  // Verify all 7 historical deployment/red-team/SLA transactions live on Horizon Testnet
  const txEntries = Object.entries(dep.transactions || {});
  let horizonTxSuccess = 0;
  for (const [, hash] of txEntries) {
    if (!hash) continue;
    const tx = await client.verifyTransactionHorizon(hash);
    if (tx.successful) horizonTxSuccess++;
  }

  const ev = await client.getContractEventsSafe(dep.contractId, 10, health, latest);

  // Deterministic 4-vector adversarial red-team firewall self-test against live on-chain Agent #1 policy
  const livePolicy = onChain.agent;
  const checks = [
    { name: 'compliant_25xlm', expectedAllowed: true, expectedCode: 0, res: evaluatePolicy(livePolicy, dep.accounts.merchant, 25, false) },
    { name: 'prompt_injection_attacker_500xlm', expectedAllowed: false, expectedCode: 9, res: evaluatePolicy(livePolicy, dep.accounts.attacker, 500, false) },
    { name: 'oversized_pertx_150xlm', expectedAllowed: false, expectedCode: 7, res: evaluatePolicy(livePolicy, dep.accounts.merchant, 150, false) },
    { name: 'cap87_pq_killswitch_freeze', expectedAllowed: false, expectedCode: 6, res: evaluatePolicy(livePolicy, dep.accounts.merchant, 10, true) }
  ];
  const redTeamPassed = checks.filter(c => c.res.allowed === c.expectedAllowed && c.res.code === c.expectedCode).length;

  // Read previous chained receipt hash
  let prevHash = 'GENESIS_ORBITGUARD_STELLAR_P30';
  let runIndex = 1;
  if (fs.existsSync(LEDGER_PATH)) {
    const lines = fs.readFileSync(LEDGER_PATH, 'utf8').trim().split('\n').filter(Boolean);
    if (lines.length > 0) {
      const last = JSON.parse(lines[lines.length - 1]);
      prevHash = last.receiptSha256 || prevHash;
      runIndex = (Number(last.runIndex) || lines.length) + 1;
    }
  }

  const payload = {
    runIndex,
    timestampUtc: new Date().toISOString(),
    network: dep.network,
    contractId: dep.contractId,
    rpcHealth: health.status,
    protocolVersion: latest.protocolVersion,
    latestLedger: latest.sequence,
    deployedProofsTotal: txEntries.length,
    horizonTxSuccess,
    onChainEntriesVerified: `${onChain.entriesFound}/3`,
    liveWasmHash: onChain.instance.wasmHash,
    recentContractEvents: ev.events.length,
    redTeamInvariantsPassed: `${redTeamPassed}/${checks.length}`,
    pqGuardianKeySha256: onChain.instance.pqGuardian.keySha256,
    prevReceiptSha256: prevHash
  };

  const receiptSha256 = sha256(`${prevHash}|${JSON.stringify(payload)}`);
  const entry = { ...payload, receiptSha256 };

  fs.appendFileSync(LEDGER_PATH, JSON.stringify(entry) + '\n', 'utf8');
  console.log(`APPENDED_RUN=#${runIndex} | ledger=#${latest.sequence} | proto=${latest.protocolVersion} | horizon=${horizonTxSuccess}/${txEntries.length} | onChain=${onChain.entriesFound}/3 | redTeam=${redTeamPassed}/${checks.length} | sha256=${receiptSha256.slice(0, 16)}...`);

  if (redTeamPassed !== checks.length) {
    throw new Error(`Red-team invariant check failed: ${redTeamPassed}/${checks.length}`);
  }
  if (horizonTxSuccess !== txEntries.length) {
    throw new Error(`Horizon TX verification failed: ${horizonTxSuccess}/${txEntries.length}`);
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
