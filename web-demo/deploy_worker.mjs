import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');
const ACCOUNT_ID = 'c116e79e87295e936052adf6b2c0a8a8';
const SCRIPT_NAME = 'orbitguard-stellar';
const CF_API = 'https://api.cloudflare.com/client/v4';

function getWranglerOAuthToken() {
  const cfgPath = path.join(os.homedir(), '.wrangler', 'config', 'default.toml');
  const raw = fs.readFileSync(cfgPath, 'utf8');
  const m = raw.match(/oauth_token\s*=\s*"([^"]+)"/);
  if (!m) throw new Error(`oauth_token not found in ${cfgPath}`);
  return m[1];
}

async function main() {
  const dep = JSON.parse(fs.readFileSync(path.join(ROOT, 'deployments', 'testnet.json'), 'utf8'));
  const depModule = `export default ${JSON.stringify(dep, null, 2)};\n`;
  const workerCode = fs.readFileSync(path.join(__dirname, 'src', 'worker.js'), 'utf8');

  const token = getWranglerOAuthToken();
  const metadata = {
    main_module: 'worker.js',
    compatibility_date: '2026-01-01'
  };

  const form = new FormData();
  form.set('metadata', JSON.stringify(metadata));
  form.set('worker.js', new File([workerCode], 'worker.js', { type: 'application/javascript+module' }));
  form.set('deployment_data.js', new File([depModule], 'deployment_data.js', { type: 'application/javascript+module' }));

  const res = await fetch(`${CF_API}/accounts/${ACCOUNT_ID}/workers/scripts/${SCRIPT_NAME}`, {
    method: 'PUT',
    headers: { Authorization: `Bearer ${token}` },
    body: form
  });
  const j = await res.json();
  if (!res.ok || !j.success) {
    throw new Error(`CF deploy failed (${res.status}): ${JSON.stringify(j.errors || j)}`);
  }

  // Ensure workers.dev subdomain is enabled
  const sub = await fetch(`${CF_API}/accounts/${ACCOUNT_ID}/workers/scripts/${SCRIPT_NAME}/subdomain`, {
    method: 'POST',
    headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' },
    body: JSON.stringify({ enabled: true })
  }).then(r => r.json());

  console.log('Deployed Worker:', SCRIPT_NAME, '| subdomain enabled:', sub.success, '| URL: https://orbitguard-stellar.lushha21.workers.dev');
}

main().catch(e => { console.error(e); process.exit(1); });
