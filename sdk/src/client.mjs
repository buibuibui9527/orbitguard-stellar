/**
 * OrbitGuard Protocol 30 ("Bell") Lightweight Soroban RPC + Horizon Client
 * Zero-dependency client compatible with Node.js 20+ and Cloudflare Workers.
 */

export const DEFAULT_TESTNET_RPC = 'https://soroban-testnet.stellar.org';
export const DEFAULT_TESTNET_HORIZON = 'https://horizon-testnet.stellar.org';

export const ORBIT_ERROR_CODES = {
  0: 'OK',
  1: 'AlreadyInitialized',
  2: 'NotInitialized',
  3: 'InvalidAmount',
  4: 'InvalidPolicy',
  5: 'AgentNotFound',
  6: 'AgentFrozen',
  7: 'ExceedsPerTxLimit',
  8: 'ExceedsDailyLimit',
  9: 'MerchantNotAllowed',
  10: 'InsufficientAgentBudget',
  11: 'EscrowAlreadyExists',
  12: 'EscrowNotFound',
  13: 'EscrowAlreadyResolved',
  14: 'InvalidDeadline',
  15: 'DeadlineNotReached',
  16: 'DeadlineExpired',
  17: 'InvalidProofHash',
  18: 'PqGuardianNotConfigured',
  19: 'InvalidNonce',
  20: 'MathOverflow'
};

export const ESCROW_STATUS_NAMES = {
  0: 'Locked',
  1: 'Settled',
  2: 'Refunded'
};

const B32_ALPHA = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

function base32Decode(str) {
  let bits = 0;
  let val = 0;
  const out = [];
  for (const ch of str) {
    const idx = B32_ALPHA.indexOf(ch);
    if (idx < 0) continue;
    val = (val << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      bits -= 8;
      out.push((val >>> bits) & 0xff);
    }
  }
  return Uint8Array.from(out);
}

function base32Encode(bytes) {
  let bits = 0;
  let val = 0;
  let out = '';
  for (const b of bytes) {
    val = (val << 8) | b;
    bits += 8;
    while (bits >= 5) {
      bits -= 5;
      out += B32_ALPHA[(val >>> bits) & 31];
    }
  }
  if (bits > 0) out += B32_ALPHA[(val << (5 - bits)) & 31];
  return out;
}

function crc16Xmodem(bytes) {
  let crc = 0;
  for (const b of bytes) {
    let code = ((crc >>> 8) ^ b) & 0xff;
    code ^= code >>> 4;
    crc = ((crc << 8) ^ (code << 12) ^ (code << 5) ^ code) & 0xffff;
  }
  return crc;
}

function encodeStrKey(versionByte, payload) {
  const arr = new Uint8Array(1 + payload.length + 2);
  arr[0] = versionByte;
  arr.set(payload, 1);
  const crc = crc16Xmodem(arr.subarray(0, 1 + payload.length));
  arr[1 + payload.length] = crc & 0xff;
  arr[2 + payload.length] = (crc >>> 8) & 0xff;
  return base32Encode(arr);
}

export function bytesToHex(u8) {
  return [...u8].map((b) => b.toString(16).padStart(2, '0')).join('');
}

function u8ToBase64(u8) {
  let bin = '';
  for (let i = 0; i < u8.length; i++) bin += String.fromCharCode(u8[i]);
  return btoa(bin);
}

function base64ToU8(b64) {
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function encodeScSymbol(str) {
  const bytes = new TextEncoder().encode(str);
  const pad = (4 - (bytes.length % 4)) % 4;
  const out = new Uint8Array(8 + bytes.length + pad);
  const dv = new DataView(out.buffer);
  dv.setUint32(0, 15); // SCV_SYMBOL
  dv.setUint32(4, bytes.length);
  out.set(bytes, 8);
  return out;
}

function encodeScU64(n) {
  const out = new Uint8Array(12);
  const dv = new DataView(out.buffer);
  dv.setUint32(0, 5); // SCV_U64
  dv.setBigUint64(4, BigInt(n));
  return out;
}

function encodeScVec(items) {
  const total = items.reduce((acc, x) => acc + x.length, 0);
  const out = new Uint8Array(12 + total);
  const dv = new DataView(out.buffer);
  dv.setUint32(0, 16); // SCV_VEC
  dv.setUint32(4, 1); // present
  dv.setUint32(8, items.length);
  let off = 12;
  for (const item of items) {
    out.set(item, off);
    off += item.length;
  }
  return out;
}

export function buildContractDataKeyBase64(contractId, scValBytes, durability = 1) {
  const raw = base32Decode(contractId);
  const cid = raw.slice(1, 33);
  const out = new Uint8Array(8 + 32 + scValBytes.length + 4);
  const dv = new DataView(out.buffer);
  dv.setUint32(0, 6); // LEDGER_ENTRY_CONTRACT_DATA
  dv.setUint32(4, 1); // SC_ADDRESS_TYPE_CONTRACT
  out.set(cid, 8);
  out.set(scValBytes, 40);
  dv.setUint32(40 + scValBytes.length, durability);
  return u8ToBase64(out);
}

class XdrReader {
  constructor(u8) {
    this.u8 = u8;
    this.dv = new DataView(u8.buffer, u8.byteOffset, u8.byteLength);
    this.off = 0;
  }
  u32() { const v = this.dv.getUint32(this.off); this.off += 4; return v; }
  i32() { const v = this.dv.getInt32(this.off); this.off += 4; return v; }
  u64() { const v = this.dv.getBigUint64(this.off); this.off += 8; return v; }
  i64() { const v = this.dv.getBigInt64(this.off); this.off += 8; return v; }
  bytes(n) {
    const slice = this.u8.slice(this.off, this.off + n);
    this.off += n + ((4 - (n % 4)) % 4);
    return slice;
  }
  varBytes() { return this.bytes(this.u32()); }
  str() { return new TextDecoder().decode(this.varBytes()); }
  scAddress() {
    const t = this.u32();
    if (t === 0) {
      this.u32(); // PUBLIC_KEY_TYPE_ED25519
      return encodeStrKey(6 << 3, this.bytes(32));
    }
    if (t === 1) {
      return encodeStrKey(2 << 3, this.bytes(32));
    }
    throw new Error(`Unknown ScAddress type ${t}`);
  }
  scVal() {
    const t = this.u32();
    switch (t) {
      case 0: return Boolean(this.u32());
      case 1: return null;
      case 2: this.u32(); return this.u32();
      case 3: return this.u32();
      case 4: return this.i32();
      case 5: return this.u64().toString();
      case 6: return this.i64().toString();
      case 9: { const hi = this.u64(); const lo = this.u64(); return ((hi << 64n) | lo).toString(); }
      case 10: { const hi = this.i64(); const lo = this.u64(); return ((hi << 64n) | lo).toString(); }
      case 13: return this.varBytes();
      case 14: return this.str();
      case 15: return this.str();
      case 16: {
        if (!this.u32()) return [];
        const len = this.u32();
        const arr = [];
        for (let i = 0; i < len; i++) arr.push(this.scVal());
        return arr;
      }
      case 17: {
        if (!this.u32()) return {};
        const len = this.u32();
        const obj = {};
        for (let i = 0; i < len; i++) {
          const k = this.scVal();
          const v = this.scVal();
          obj[typeof k === 'string' ? k : JSON.stringify(k)] = v;
        }
        return obj;
      }
      case 18: return this.scAddress();
      case 19: {
        const execType = this.u32();
        const wasmHash = execType === 0 ? bytesToHex(this.bytes(32)) : null;
        const storage = {};
        if (this.u32()) {
          const len = this.u32();
          for (let i = 0; i < len; i++) {
            const k = this.scVal();
            const v = this.scVal();
            storage[Array.isArray(k) ? k.join(':') : String(k)] = v;
          }
        }
        return { wasmHash, storage };
      }
      case 20: return 'LEDGER_KEY_CONTRACT_INSTANCE';
      default: throw new Error(`Unhandled ScVal discriminant ${t}`);
    }
  }
  contractData() {
    const type = this.u32();
    this.u32(); // ext
    const contract = this.scAddress();
    const key = this.scVal();
    const durability = this.u32();
    const val = this.scVal();
    return { type, contract, key, durability, val };
  }
}

export function decodeContractDataXdr(base64Xdr) {
  return new XdrReader(base64ToU8(base64Xdr)).contractData();
}

export async function sha256HexBytes(u8) {
  const digest = await crypto.subtle.digest('SHA-256', u8);
  return bytesToHex(new Uint8Array(digest));
}

export class OrbitGuardRpcClient {
  constructor(rpcUrl = DEFAULT_TESTNET_RPC, horizonUrl = DEFAULT_TESTNET_HORIZON) {
    this.rpcUrl = rpcUrl;
    this.horizonUrl = horizonUrl;
  }

  async rpc(method, params = {}) {
    const res = await fetch(this.rpcUrl, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params })
    });
    if (!res.ok) throw new Error(`Soroban RPC HTTP ${res.status}`);
    const json = await res.json();
    if (json.error) throw new Error(`Soroban RPC ${method}: ${json.error.message || JSON.stringify(json.error)}`);
    return json.result;
  }

  async getHealth() {
    return this.rpc('getHealth');
  }

  async getLatestLedger() {
    return this.rpc('getLatestLedger');
  }

  async getVersionInfo() {
    return this.rpc('getVersionInfo');
  }

  async getTransaction(hash) {
    return this.rpc('getTransaction', { hash });
  }

  async verifyTransactionHorizon(hash) {
    const res = await fetch(`${this.horizonUrl}/transactions/${hash}`, {
      headers: { Accept: 'application/json' }
    });
    if (!res.ok) {
      return { hash, status: 'NOT_FOUND', successful: false, httpStatus: res.status, source: 'horizon' };
    }
    const tx = await res.json();
    return {
      hash,
      status: tx.successful ? 'SUCCESS' : 'FAILED',
      successful: Boolean(tx.successful),
      ledger: tx.ledger,
      createdAt: tx.created_at,
      feeCharged: tx.fee_charged,
      operationCount: tx.operation_count,
      source: 'horizon-testnet.stellar.org',
      explorer: `https://stellar.expert/explorer/testnet/tx/${hash}`
    };
  }

  async getContractEventsSafe(contractId, limit = 20, health = null, latest = null) {
    const h = health || await this.getHealth();
    const l = latest || await this.getLatestLedger();
    const oldest = Number(h.oldestLedger || 1);
    const startLedger = Math.max(oldest, Number(l.sequence) - 2000);
    try {
      const ev = await this.rpc('getEvents', {
        startLedger,
        filters: [{ type: 'contract', contractIds: [contractId] }],
        pagination: { limit: Math.min(50, Math.max(1, Number(limit || 20))) }
      });
      return { startLedger, oldestLedger: oldest, latestLedger: l.sequence, events: ev.events || [] };
    } catch (err) {
      return { startLedger, oldestLedger: oldest, latestLedger: l.sequence, events: [], error: err.message };
    }
  }

  async fetchLiveOnChainState(contractId, agentId = 1, jobId = 101) {
    const kInst = buildContractDataKeyBase64(contractId, Uint8Array.from([0, 0, 0, 20]), 1);
    const kAgent = buildContractDataKeyBase64(contractId, encodeScVec([encodeScSymbol('Agent'), encodeScU64(agentId)]), 1);
    const kEscrow = buildContractDataKeyBase64(contractId, encodeScVec([encodeScSymbol('Escrow'), encodeScU64(jobId)]), 1);

    const res = await this.rpc('getLedgerEntries', { keys: [kInst, kAgent, kEscrow] });
    const entries = res.entries || [];
    let instance = null;
    let agent = null;
    let escrow = null;

    for (const entry of entries) {
      const decoded = decodeContractDataXdr(entry.xdr);
      if (decoded.key === 'LEDGER_KEY_CONTRACT_INSTANCE') {
        const pqBytes = decoded.val.storage?.PqGuardianKey;
        const pqSha256 = pqBytes instanceof Uint8Array ? await sha256HexBytes(pqBytes) : null;
        instance = {
          wasmHash: decoded.val.wasmHash,
          lastModifiedLedger: entry.lastModifiedLedgerSeq,
          config: decoded.val.storage?.Config || null,
          pqGuardian: {
            algorithm: 'FIPS 204 ML-DSA-65 (CAP-87)',
            keyBytes: pqBytes instanceof Uint8Array ? pqBytes.length : 0,
            keySha256: pqSha256,
            nonce: Number(decoded.val.storage?.PqNonce ?? 0)
          }
        };
      } else if (Array.isArray(decoded.key) && decoded.key[0] === 'Agent') {
        const a = decoded.val;
        agent = {
          agentId: Number(a.agent_id),
          agentSigner: a.agent_signer,
          allowedMerchants: a.allowed_merchants || [],
          maxPerTxStroops: a.max_per_tx,
          dailyLimitStroops: a.daily_limit,
          spentInWindowStroops: a.spent_in_window,
          balanceStroops: a.balance,
          maxPerTxXlm: Number(a.max_per_tx) / 1e7,
          dailyLimitXlm: Number(a.daily_limit) / 1e7,
          spentInWindowXlm: Number(a.spent_in_window) / 1e7,
          remainingBalanceXlm: Number(a.balance) / 1e7,
          windowStart: Number(a.window_start),
          frozen: Boolean(a.frozen),
          lastModifiedLedger: entry.lastModifiedLedgerSeq
        };
      } else if (Array.isArray(decoded.key) && decoded.key[0] === 'Escrow') {
        const e = decoded.val;
        escrow = {
          jobId: Number(e.job_id),
          agentId: Number(e.agent_id),
          merchant: e.merchant,
          amountStroops: e.amount,
          amountXlm: Number(e.amount) / 1e7,
          createdAt: Number(e.created_at),
          deadlineTs: Number(e.deadline_ts),
          expectedProofHash: e.expected_proof_hash instanceof Uint8Array ? bytesToHex(e.expected_proof_hash) : null,
          statusCode: Number(e.status),
          status: ESCROW_STATUS_NAMES[Number(e.status)] || 'Unknown',
          lastModifiedLedger: entry.lastModifiedLedgerSeq
        };
      }
    }

    return {
      verified: Boolean(instance && agent && escrow),
      latestLedger: res.latestLedger,
      entriesFound: entries.length,
      instance,
      agent,
      escrow
    };
  }

  /**
   * Local deterministic pre-flight policy evaluator matching contracts/orbitguard/src/lib.rs::evaluate_policy.
   * Mirrors on-chain invariants so AI agents can pre-check spend intents before paying network fees.
   */
  static evaluatePolicyLocal(policy, merchant, amountStroops) {
    const amt = BigInt(amountStroops);
    if (amt <= 0n) return { allowed: false, errorCode: 3, errorName: ORBIT_ERROR_CODES[3] };
    if (policy.frozen) return { allowed: false, errorCode: 6, errorName: ORBIT_ERROR_CODES[6] };
    if (!(policy.allowedMerchants || []).includes(merchant)) {
      return { allowed: false, errorCode: 9, errorName: ORBIT_ERROR_CODES[9] };
    }
    if (amt > BigInt(policy.maxPerTxStroops)) {
      return { allowed: false, errorCode: 7, errorName: ORBIT_ERROR_CODES[7] };
    }
    if (BigInt(policy.spentInWindowStroops) + amt > BigInt(policy.dailyLimitStroops)) {
      return { allowed: false, errorCode: 8, errorName: ORBIT_ERROR_CODES[8] };
    }
    if (amt > BigInt(policy.balanceStroops)) {
      return { allowed: false, errorCode: 10, errorName: ORBIT_ERROR_CODES[10] };
    }
    return {
      allowed: true,
      errorCode: 0,
      errorName: 'OK',
      remainingDailyStroops: (BigInt(policy.dailyLimitStroops) - BigInt(policy.spentInWindowStroops) - amt).toString(),
      remainingBalanceStroops: (BigInt(policy.balanceStroops) - amt).toString()
    };
  }
}
