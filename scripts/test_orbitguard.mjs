import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { OrbitGuardRpcClient } from '../sdk/src/client.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');
const DEPLOY_PATH = path.join(ROOT, 'deployments', 'testnet.json');
const LEDGER_PATH = path.join(ROOT, 'deployments', 'audit_ledger.jsonl');
const WORKER_URL = process.env.ORBITGUARD_WORKER_URL || 'https://orbitguard-stellar.lushha21.workers.dev';
const SKIP_WORKER = process.env.SKIP_LIVE_WORKER === '1';

function sha256(str) {
  return crypto.createHash('sha256').update(str).digest('hex');
}

const results = [];
async function test(name, fn) {
  const t0 = Date.now();
  try {
    await fn();
    const ms = Date.now() - t0;
    results.push({ name, ok: true, ms });
    console.log(`  PASS  ${name} (${ms}ms)`);
  } catch (err) {
    const ms = Date.now() - t0;
    results.push({ name, ok: false, ms, error: err.message });
    console.error(`  FAIL  ${name} (${ms}ms): ${err.message}`);
  }
}

async function main() {
  const dep = JSON.parse(fs.readFileSync(DEPLOY_PATH, 'utf8'));
  const client = new OrbitGuardRpcClient();

  console.log('\nOrbitGuard Protocol 30 — End-to-End Verification Suite\n');

  await test('Local deterministic policy evaluator enforces all 6 firewall invariants', async () => {
    const policy = {
      frozen: false,
      allowedMerchants: [dep.accounts.merchant],
      maxPerTxStroops: '1000000000',
      dailyLimitStroops: '2500000000',
      spentInWindowStroops: '650000000',
      balanceStroops: '4350000000'
    };
    assert.equal(OrbitGuardRpcClient.evaluatePolicyLocal(policy, dep.accounts.merchant, '250000000').allowed, true);
    assert.equal(OrbitGuardRpcClient.evaluatePolicyLocal(policy, dep.accounts.merchant, '0').errorCode, 3);
    assert.equal(OrbitGuardRpcClient.evaluatePolicyLocal({ ...policy, frozen: true }, dep.accounts.merchant, '100000000').errorCode, 6);
    assert.equal(OrbitGuardRpcClient.evaluatePolicyLocal(policy, dep.accounts.merchant, '1500000000').errorCode, 7);
    assert.equal(OrbitGuardRpcClient.evaluatePolicyLocal({ ...policy, spentInWindowStroops: '2000000000' }, dep.accounts.merchant, '800000000').errorCode, 8);
    assert.equal(OrbitGuardRpcClient.evaluatePolicyLocal(policy, dep.accounts.attacker, '500000000').errorCode, 9);
    assert.equal(OrbitGuardRpcClient.evaluatePolicyLocal({ ...policy, balanceStroops: '100000000' }, dep.accounts.merchant, '500000000').errorCode, 10);
  });

  await test('Local deployments/audit_ledger.jsonl SHA-256 hash chain is 100% intact from genesis', async () => {
    const lines = fs.readFileSync(LEDGER_PATH, 'utf8').trim().split('\n').filter(Boolean).map(l => JSON.parse(l));
    assert.ok(lines.length >= 1, 'Expected at least 1 audit ledger entry');
    let expectedPrev = 'GENESIS_ORBITGUARD_STELLAR_P30';
    for (const row of lines) {
      const { receiptSha256, ...payload } = row;
      assert.equal(payload.prevReceiptSha256, expectedPrev, `Broken prevReceiptSha256 at run #${payload.runIndex}`);
      const computed = sha256(`${expectedPrev}|${JSON.stringify(payload)}`);
      assert.equal(computed, receiptSha256, `Broken receiptSha256 at run #${payload.runIndex}`);
      expectedPrev = receiptSha256;
    }
  });

  await test('Live Stellar Testnet Protocol 30 getLedgerEntries decodes ContractInstance, Agent #1, Escrow #101 & 1,952B ML-DSA-65 key', async () => {
    const state = await client.fetchLiveOnChainState(dep.contractId, 1, 101);
    assert.equal(state.verified, true);
    assert.equal(state.entriesFound, 3);
    assert.equal(state.instance.pqGuardian.keyBytes, 1952);
    assert.equal(state.instance.pqGuardian.keySha256, dep.policySummary.pqGuardianKeySha256);
    assert.equal(state.agent.maxPerTxXlm, 100);
    assert.equal(state.agent.dailyLimitXlm, 250);
    assert.equal(state.agent.remainingBalanceXlm, 435);
    assert.equal(state.escrow.status, 'Settled');
    assert.equal(state.escrow.expectedProofHash, dep.slaProofExample.expectedSha256);
  });

  await test('Live Horizon Testnet confirms 7/7 deployment, red-team & SLA transactions successful=true', async () => {
    const entries = Object.entries(dep.transactions);
    const verified = await Promise.all(entries.map(([, h]) => client.verifyTransactionHorizon(h)));
    for (const v of verified) {
      assert.equal(v.successful, true, `TX ${v.hash} not verified on Horizon`);
      assert.ok(v.ledger > 0);
    }
  });

  if (!SKIP_WORKER) {
    await test(`Live Worker GET / and /health return HTTP 200 (${WORKER_URL})`, async () => {
      const [home, health] = await Promise.all([
        fetch(`${WORKER_URL}/`),
        fetch(`${WORKER_URL}/health`).then(r => r.json())
      ]);
      assert.equal(home.status, 200);
      const html = await home.text();
      assert.ok(html.includes('OrbitGuard'), 'Dashboard HTML missing title');
      assert.ok(html.includes('verifyChainInBrowser'), 'Dashboard missing browser SHA-256 chain verifier');
      assert.ok(html.includes('verifySlaLocal'), 'Dashboard missing SLA SHA-256 verifier');
      assert.equal(health.ok, true);
      assert.equal(health.contractId, dep.contractId);
    });

    await test('Live Worker GET /api/live returns Protocol 30 ledger + 3/3 live on-chain entries (0 errors)', async () => {
      const res = await fetch(`${WORKER_URL}/api/live`);
      assert.equal(res.status, 200, `/api/live returned HTTP ${res.status}`);
      const j = await res.json();
      assert.equal(j.rpcHealth, 'healthy');
      assert.equal(j.protocolVersion, 30);
      assert.ok(j.latestLedger > 6248235);
      assert.equal(j.liveOnChain.verified, true);
      assert.equal(j.liveOnChain.entriesFound, 3);
      assert.equal(j.liveOnChain.instance.pqGuardian.keyBytes, 1952);
      assert.equal(j.liveOnChain.instance.pqGuardian.matchesDeploymentManifest, true);
    });

    await test('Live Worker GET /api/verify-proofs confirms 7/7 Horizon TXs + live Soroban contract', async () => {
      const res = await fetch(`${WORKER_URL}/api/verify-proofs`);
      assert.equal(res.status, 200);
      const j = await res.json();
      assert.equal(j.allVerified, true);
      assert.equal(j.verifiedCount, 7);
      assert.equal(j.total, 7);
      assert.equal(j.contractLiveOnSoroban, true);
    });

    await test('Live Worker GET /api/track-record confirms intact SHA-256 audit chain', async () => {
      const res = await fetch(`${WORKER_URL}/api/track-record`);
      assert.equal(res.status, 200);
      const j = await res.json();
      assert.equal(j.chainValid, true);
      assert.ok(j.totalRuns >= 11, `Expected >=11 runs, got ${j.totalRuns}`);
      assert.equal(j.chain.length, j.totalRuns);
    });

    await test('Live Worker POST /mcp supports initialize, tools/list (6 tools), and all 6 tools/call cleanly', async () => {
      const mcp = async (method, params = {}) => {
        const r = await fetch(`${WORKER_URL}/mcp`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params })
        });
        assert.equal(r.status, 200, `MCP ${method} returned HTTP ${r.status}`);
        const j = await r.json();
        assert.equal(j.error, undefined, `MCP ${method} error: ${JSON.stringify(j.error)}`);
        return j.result;
      };

      const init = await mcp('initialize');
      assert.equal(init.serverInfo.name, 'orbitguard-stellar-mcp');

      const list = await mcp('tools/list');
      assert.equal(list.tools.length, 6);

      const status = JSON.parse((await mcp('tools/call', { name: 'orbitguard_network_status', arguments: {} })).content[0].text);
      assert.equal(status.protocolVersion, 30);
      assert.equal(status.liveOnChainVerified, true);

      const state = JSON.parse((await mcp('tools/call', { name: 'orbitguard_onchain_state', arguments: {} })).content[0].text);
      assert.equal(state.verified, true);
      assert.equal(state.entriesFound, 3);

      const proofs = JSON.parse((await mcp('tools/call', { name: 'orbitguard_verify_proofs', arguments: {} })).content[0].text);
      assert.equal(proofs.allVerified, true);
      assert.equal(proofs.verifiedCount, 7);

      const events = JSON.parse((await mcp('tools/call', { name: 'orbitguard_audit_events', arguments: { limit: 10 } })).content[0].text);
      assert.equal(events.contractId, dep.contractId);
      assert.ok(Array.isArray(events.events));

      const blocked = JSON.parse((await mcp('tools/call', {
        name: 'orbitguard_policy_preflight',
        arguments: { merchant: dep.accounts.attacker, amount_xlm: 500, frozen: false }
      })).content[0].text);
      assert.equal(blocked.verdict.allowed, false);
      assert.equal(blocked.verdict.code, 9);

      const slaOk = JSON.parse((await mcp('tools/call', {
        name: 'orbitguard_verify_sla_proof',
        arguments: { deliverable: dep.slaProofExample.deliverable }
      })).content[0].text);
      assert.equal(slaOk.match, true);

      const slaBad = JSON.parse((await mcp('tools/call', {
        name: 'orbitguard_verify_sla_proof',
        arguments: { deliverable: 'tampered-deliverable' }
      })).content[0].text);
      assert.equal(slaBad.match, false);
    });
  }

  const passed = results.filter(r => r.ok).length;
  console.log(`\nSummary: ${passed}/${results.length} checks PASSED.`);
  if (passed !== results.length) process.exit(1);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
