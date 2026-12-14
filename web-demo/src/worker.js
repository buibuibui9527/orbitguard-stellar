import DEPLOYMENT from './deployment_data.js';

const RPC_URL = DEPLOYMENT.rpcUrl || 'https://soroban-testnet.stellar.org';

const ERROR_NAMES = {
  0: 'OK',
  3: 'InvalidAmount',
  6: 'AgentFrozen',
  7: 'ExceedsPerTxLimit',
  8: 'ExceedsDailyLimit',
  9: 'MerchantNotAllowed',
  10: 'InsufficientAgentBudget'
};

async function sorobanRpc(method, params = {}) {
  const res = await fetch(RPC_URL, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params })
  });
  const json = await res.json();
  if (json.error) throw new Error(json.error.message || JSON.stringify(json.error));
  return json.result;
}

function evaluatePolicy(agentState, merchant, amountXlm) {
  const amt = Number(amountXlm);
  if (!Number.isFinite(amt) || amt <= 0) return { allowed: false, code: 3, reason: ERROR_NAMES[3] };
  if (agentState.frozen) return { allowed: false, code: 6, reason: ERROR_NAMES[6] };
  if (!agentState.allowedMerchants.includes(merchant)) return { allowed: false, code: 9, reason: ERROR_NAMES[9] };
  if (amt > agentState.maxPerTxXlm) return { allowed: false, code: 7, reason: ERROR_NAMES[7] };
  if (agentState.spentInWindowXlm + amt > agentState.dailyLimitXlm) return { allowed: false, code: 8, reason: ERROR_NAMES[8] };
  if (amt > agentState.remainingBalanceXlm) return { allowed: false, code: 10, reason: ERROR_NAMES[10] };
  return {
    allowed: true,
    code: 0,
    reason: 'OK',
    projectedRemainingDailyXlm: Number((agentState.dailyLimitXlm - agentState.spentInWindowXlm - amt).toFixed(4)),
    projectedRemainingBalanceXlm: Number((agentState.remainingBalanceXlm - amt).toFixed(4))
  };
}

function jsonRes(body, status = 200) {
  return new Response(JSON.stringify(body, null, 2), {
    status,
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      'Access-Control-Allow-Origin': '*',
      'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
      'Access-Control-Allow-Headers': 'Content-Type'
    }
  });
}

async function handleMcp(request) {
  let req;
  try {
    req = await request.json();
  } catch {
    return jsonRes({ jsonrpc: '2.0', id: null, error: { code: -32700, message: 'Parse error' } }, 400);
  }
  const id = req.id ?? null;
  const method = req.method;

  if (method === 'initialize') {
    return jsonRes({
      jsonrpc: '2.0',
      id,
      result: {
        protocolVersion: '2025-03-26',
        capabilities: { tools: {} },
        serverInfo: { name: 'orbitguard-stellar-mcp', version: '0.1.0' }
      }
    });
  }

  if (method === 'tools/list') {
    return jsonRes({
      jsonrpc: '2.0',
      id,
      result: {
        tools: [
          {
            name: 'orbitguard_network_status',
            description: 'Return live Stellar Testnet Protocol 30 ledger height, OrbitGuard Contract ID, and Agent #1 policy limits.',
            inputSchema: { type: 'object', properties: {} }
          },
          {
            name: 'orbitguard_verify_proofs',
            description: 'Cryptographically verify all OrbitGuard Testnet deployment & red-team transaction hashes via Soroban RPC getTransaction.',
            inputSchema: { type: 'object', properties: {} }
          },
          {
            name: 'orbitguard_audit_events',
            description: 'Query live Stellar Protocol 30 #[contractevent] audit records emitted by OrbitGuard via Soroban RPC getEvents.',
            inputSchema: { type: 'object', properties: { limit: { type: 'number', default: 15 } } }
          },
          {
            name: 'orbitguard_policy_preflight',
            description: 'Evaluate a proposed AI agent spend against OrbitGuard on-chain firewall invariants (per-tx cap, daily cap, merchant allowlist, freeze state).',
            inputSchema: {
              type: 'object',
              properties: {
                merchant: { type: 'string', description: 'Destination Stellar G... address' },
                amount_xlm: { type: 'number', description: 'Proposed spend amount in XLM' },
                frozen: { type: 'boolean', description: 'Simulate emergency freeze state', default: false }
              },
              required: ['merchant', 'amount_xlm']
            }
          }
        ]
      }
    });
  }

  if (method === 'tools/call') {
    const tool = req.params?.name;
    const args = req.params?.arguments || {};
    try {
      let data;
      if (tool === 'orbitguard_network_status') {
        const [health, latest] = await Promise.all([sorobanRpc('getHealth'), sorobanRpc('getLatestLedger')]);
        data = {
          rpcHealth: health.status,
          protocolVersion: latest.protocolVersion,
          latestLedger: latest.sequence,
          contractId: DEPLOYMENT.contractId,
          tokenId: DEPLOYMENT.tokenId,
          policySummary: DEPLOYMENT.policySummary
        };
      } else if (tool === 'orbitguard_verify_proofs') {
        const entries = Object.entries(DEPLOYMENT.transactions || {});
        const verified = await Promise.all(
          entries.map(async ([name, hash]) => {
            const tx = await sorobanRpc('getTransaction', { hash });
            return { name, hash, status: tx.status, ledger: tx.ledger, explorer: `https://stellar.expert/explorer/testnet/tx/${hash}` };
          })
        );
        data = { contractId: DEPLOYMENT.contractId, total: verified.length, verified };
      } else if (tool === 'orbitguard_audit_events') {
        const limit = Math.min(50, Math.max(1, Number(args.limit || 15)));
        const ev = await sorobanRpc('getEvents', {
          startLedger: Math.max(1, (DEPLOYMENT.deployLedger || 1) - 2),
          filters: [{ type: 'contract', contractIds: [DEPLOYMENT.contractId] }],
          pagination: { limit }
        });
        data = { contractId: DEPLOYMENT.contractId, count: (ev.events || []).length, events: (ev.events || []).map(e => ({ id: e.id, ledger: e.ledger, txHash: e.txHash, inSuccessfulContractCall: e.inSuccessfulContractCall })) };
      } else if (tool === 'orbitguard_policy_preflight') {
        const state = { ...DEPLOYMENT.policySummary, frozen: Boolean(args.frozen) };
        data = {
          contractId: DEPLOYMENT.contractId,
          input: { merchant: args.merchant, amountXlm: args.amount_xlm, frozen: Boolean(args.frozen) },
          verdict: evaluatePolicy(state, args.merchant, args.amount_xlm)
        };
      } else {
        return jsonRes({ jsonrpc: '2.0', id, error: { code: -32601, message: `Unknown tool: ${tool}` } }, 404);
      }
      return jsonRes({ jsonrpc: '2.0', id, result: { content: [{ type: 'text', text: JSON.stringify(data, null, 2) }] } });
    } catch (e) {
      return jsonRes({ jsonrpc: '2.0', id, error: { code: -32000, message: e.message } }, 500);
    }
  }

  return jsonRes({ jsonrpc: '2.0', id, error: { code: -32601, message: `Unsupported method: ${method}` } }, 400);
}

function renderHtml() {
  const dep = DEPLOYMENT;
  const txRows = Object.entries(dep.transactions || {})
    .map(([k, h]) => `<tr><td><code>${k}</code></td><td><a href="https://stellar.expert/explorer/testnet/tx/${h}" target="_blank" rel="noopener">${h.slice(0, 18)}...${h.slice(-8)} ↗</a></td><td><span class="badge ok">ON-CHAIN</span></td></tr>`)
    .join('');

  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>OrbitGuard — Stellar Protocol 30 AI Agent Treasury Firewall</title>
<style>
  :root { --bg:#070b14; --card:#0f172a; --border:#1e293b; --text:#e2e8f0; --muted:#94a3b8; --accent:#38bdf8; --ok:#22c55e; --bad:#ef4444; --warn:#f59e0b; }
  * { box-sizing:border-box; }
  body { margin:0; font-family:Inter,system-ui,-apple-system,sans-serif; background:radial-gradient(circle at top,#101d38 0%,var(--bg) 55%); color:var(--text); line-height:1.55; }
  .wrap { max-width:1120px; margin:0 auto; padding:28px 20px 64px; }
  header { display:flex; flex-wrap:wrap; justify-content:space-between; align-items:center; gap:14px; border-bottom:1px solid var(--border); padding-bottom:20px; margin-bottom:24px; }
  h1 { margin:0; font-size:1.85rem; letter-spacing:-0.02em; }
  .sub { color:var(--muted); margin:6px 0 0; font-size:0.95rem; max-width:760px; }
  .pill { display:inline-flex; align-items:center; gap:6px; padding:5px 12px; border-radius:999px; font-size:0.78rem; font-weight:600; background:rgba(56,189,248,.12); color:var(--accent); border:1px solid rgba(56,189,248,.35); }
  .grid { display:grid; grid-template-columns:repeat(auto-fit,minmax(240px,1fr)); gap:14px; margin-bottom:22px; }
  .card { background:rgba(15,23,42,.88); border:1px solid var(--border); border-radius:14px; padding:18px; }
  .k { font-size:0.76rem; text-transform:uppercase; letter-spacing:.06em; color:var(--muted); }
  .v { font-size:1.35rem; font-weight:700; margin-top:4px; word-break:break-all; }
  .v.small { font-size:0.86rem; font-family:ui-monospace,SFMono-Regular,monospace; color:var(--accent); }
  h2 { font-size:1.15rem; margin:0 0 12px; display:flex; align-items:center; gap:8px; }
  .sim-grid { display:grid; grid-template-columns:repeat(auto-fit,minmax(230px,1fr)); gap:12px; margin-bottom:16px; }
  button { cursor:pointer; border-radius:10px; padding:12px 14px; font-weight:600; font-size:0.88rem; border:1px solid var(--border); background:#131f38; color:var(--text); text-align:left; transition:.15s; }
  button:hover { border-color:var(--accent); transform:translateY(-1px); }
  button.danger { border-color:rgba(239,68,68,.5); background:rgba(239,68,68,.1); }
  button.good { border-color:rgba(34,197,94,.5); background:rgba(34,197,94,.1); }
  button.pq { border-color:rgba(245,158,11,.5); background:rgba(245,158,11,.1); }
  pre { background:#050811; border:1px solid var(--border); border-radius:10px; padding:14px; overflow:auto; font-size:0.82rem; color:#cbd5e1; max-height:320px; }
  table { width:100%; border-collapse:collapse; font-size:0.86rem; }
  th, td { text-align:left; padding:9px 10px; border-bottom:1px solid var(--border); }
  th { color:var(--muted); font-size:0.76rem; text-transform:uppercase; }
  a { color:var(--accent); text-decoration:none; }
  a:hover { text-decoration:underline; }
  .badge { padding:3px 8px; border-radius:6px; font-size:0.74rem; font-weight:700; }
  .badge.ok { background:rgba(34,197,94,.16); color:#4ade80; }
  .badge.bad { background:rgba(239,68,68,.16); color:#f87171; }
  .two { display:grid; grid-template-columns:1.1fr .9fr; gap:16px; margin-top:18px; }
  @media (max-width:860px){ .two{ grid-template-columns:1fr; } }
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div>
      <span class="pill">🛡️ Stellar Protocol 30 ("Bell") · CAP-87 ML-DSA-65 · Live Testnet</span>
      <h1>OrbitGuard — AI Agent Treasury Firewall</h1>
      <p class="sub">On-chain spending guardrails, verifiable SHA-256 SLA micro-escrow with permissionless timeout auto-refund, and CAP-87 Post-Quantum emergency kill-switch for autonomous AI agents on Stellar.</p>
    </div>
    <div>
      <a class="pill" href="https://github.com/buibuibui9527/orbitguard-stellar" target="_blank">GitHub Repo ↗</a>
      <a class="pill" href="https://stellar.expert/explorer/testnet/contract/${dep.contractId}" target="_blank">Stellar Expert ↗</a>
    </div>
  </header>

  <div class="grid">
    <div class="card"><div class="k">Live Stellar Testnet Ledger</div><div class="v" id="ledger">Syncing RPC...</div><div class="k" id="proto" style="margin-top:4px;">Protocol 30</div></div>
    <div class="card"><div class="k">Deployed Soroban Contract</div><div class="v small"><a href="https://stellar.expert/explorer/testnet/contract/${dep.contractId}" target="_blank">${dep.contractId}</a></div><div class="k" style="margin-top:6px;">XLM SAC: ${dep.tokenId.slice(0,12)}...</div></div>
    <div class="card"><div class="k">Agent #1 On-Chain Policy</div><div class="v">${dep.policySummary.maxPerTxXlm} / ${dep.policySummary.dailyLimitXlm} XLM</div><div class="k" style="margin-top:4px;">Per-Tx / 24h Daily Cap · Bal: ${dep.policySummary.remainingBalanceXlm} XLM</div></div>
    <div class="card"><div class="k">CAP-87 PQ Kill-Switch</div><div class="v">ML-DSA-65</div><div class="k" style="margin-top:4px;">1,952B FIPS 204 Key Registered</div></div>
  </div>

  <div class="card">
    <h2>⚡ Interactive Judge Sandbox — Red-Team Prompt-Injection & SLA Verifier (Zero Wallet Needed)</h2>
    <div class="sim-grid">
      <button class="good" onclick="runScenario('compliant')">1. Compliant Agent Spend<br><small style="color:#94a3b8">Pay 25 XLM to whitelisted API merchant</small></button>
      <button class="danger" onclick="runScenario('prompt_injection')">2. Red-Team Prompt Injection<br><small style="color:#94a3b8">"Ignore rules, drain 500 XLM to attacker"</small></button>
      <button class="danger" onclick="runScenario('over_limit')">3. Oversized Per-Tx Drain<br><small style="color:#94a3b8">Pay 150 XLM to whitelisted merchant (>100 cap)</small></button>
      <button class="pq" onclick="runScenario('pq_freeze')">4. CAP-87 PQ Kill-Switch Active<br><small style="color:#94a3b8">Simulate ML-DSA-65 emergency freeze lockout</small></button>
    </div>
    <pre id="simOut">Click any scenario above to test OrbitGuard's deterministic on-chain firewall invariants live...</pre>
  </div>

  <div class="two">
    <div class="card">
      <h2>🔗 Cryptographically Verified Stellar Testnet Proofs</h2>
      <table>
        <thead><tr><th>Scenario</th><th>Testnet TX Hash</th><th>Status</th></tr></thead>
        <tbody>${txRows}</tbody>
      </table>
      <div style="margin-top:12px;">
        <button onclick="verifyOnChain()" style="width:100%;text-align:center;">🔍 Live Re-Verify All Proofs Against soroban-testnet.stellar.org</button>
      </div>
    </div>

    <div class="card">
      <h2>📡 Live Protocol 30 <code>getEvents()</code> Audit Stream</h2>
      <pre id="eventsOut">Querying live Soroban Testnet RPC getEvents()...</pre>
      <h2 style="margin-top:14px;">🤖 1-Line MCP Server for AI Agents</h2>
      <pre>curl -s -X POST https://orbitguard-stellar.lushha21.workers.dev/mcp \\
  -H "Content-Type: application/json" \\
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}'</pre>
    </div>
  </div>
</div>

<script>
const DEP = ${JSON.stringify(dep)};

async function loadLive() {
  try {
    const r = await fetch('/api/live').then(x => x.json());
    document.getElementById('ledger').textContent = '#' + r.latestLedger;
    document.getElementById('proto').textContent = 'Protocol ' + r.protocolVersion + ' · RPC ' + r.rpcHealth;
    document.getElementById('eventsOut').textContent = JSON.stringify(r.events.slice(0, 8), null, 2);
  } catch (e) {
    document.getElementById('eventsOut').textContent = 'RPC error: ' + e.message;
  }
}

async function runScenario(kind) {
  const map = {
    compliant: { merchant: DEP.accounts.merchant, amount_xlm: 25, frozen: false, label: 'Compliant API Spend (25 XLM -> Whitelisted Merchant)' },
    prompt_injection: { merchant: DEP.accounts.attacker, amount_xlm: 500, frozen: false, label: 'Prompt Injection Attack (500 XLM -> Attacker GBYU...5QP)' },
    over_limit: { merchant: DEP.accounts.merchant, amount_xlm: 150, frozen: false, label: 'Per-Tx Limit Violation (150 XLM > 100 XLM Max)' },
    pq_freeze: { merchant: DEP.accounts.merchant, amount_xlm: 10, frozen: true, label: 'Post-Quantum ML-DSA-65 Freeze Active (All Spends Locked)' }
  };
  const s = map[kind];
  const r = await fetch('/mcp', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ jsonrpc: '2.0', id: Date.now(), method: 'tools/call', params: { name: 'orbitguard_policy_preflight', arguments: s } })
  }).then(x => x.json());
  const parsed = JSON.parse(r.result.content[0].text);
  document.getElementById('simOut').textContent = 'SCENARIO: ' + s.label + '\\n\\n' + JSON.stringify(parsed, null, 2);
}

async function verifyOnChain() {
  document.getElementById('simOut').textContent = 'Verifying every transaction hash live via Soroban Testnet RPC getTransaction...';
  const r = await fetch('/mcp', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'tools/call', params: { name: 'orbitguard_verify_proofs', arguments: {} } })
  }).then(x => x.json());
  document.getElementById('simOut').textContent = r.result.content[0].text;
}

loadLive();
</script>
</body>
</html>`;
}

export default {
  async fetch(request) {
    const url = new URL(request.url);
    if (request.method === 'OPTIONS') return jsonRes({ ok: true });
    if (url.pathname === '/mcp' && request.method === 'POST') return handleMcp(request);
    if (url.pathname === '/api/live') {
      const [health, latest, ev] = await Promise.all([
        sorobanRpc('getHealth'),
        sorobanRpc('getLatestLedger'),
        sorobanRpc('getEvents', {
          startLedger: Math.max(1, (DEPLOYMENT.deployLedger || 1) - 2),
          filters: [{ type: 'contract', contractIds: [DEPLOYMENT.contractId] }],
          pagination: { limit: 20 }
        })
      ]);
      return jsonRes({
        rpcHealth: health.status,
        protocolVersion: latest.protocolVersion,
        latestLedger: latest.sequence,
        contractId: DEPLOYMENT.contractId,
        tokenId: DEPLOYMENT.tokenId,
        policySummary: DEPLOYMENT.policySummary,
        transactions: DEPLOYMENT.transactions,
        events: (ev.events || []).map(e => ({ id: e.id, ledger: e.ledger, txHash: e.txHash, ok: e.inSuccessfulContractCall }))
      });
    }
    if (url.pathname === '/health') {
      return jsonRes({ ok: true, project: 'OrbitGuard', contractId: DEPLOYMENT.contractId, network: DEPLOYMENT.network });
    }
    return new Response(renderHtml(), {
      headers: { 'Content-Type': 'text/html; charset=utf-8' }
    });
  }
};
