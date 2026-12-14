/**
 * OrbitGuard Protocol 30 ("Bell") Lightweight Soroban RPC Client
 * Zero-dependency client compatible with Node.js 20+ and Cloudflare Workers.
 */

export const DEFAULT_TESTNET_RPC = 'https://soroban-testnet.stellar.org';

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

export class OrbitGuardRpcClient {
  constructor(rpcUrl = DEFAULT_TESTNET_RPC) {
    this.rpcUrl = rpcUrl;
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

  async getTransaction(hash) {
    return this.rpc('getTransaction', { hash });
  }

  async getContractEvents(contractId, startLedger, limit = 25) {
    return this.rpc('getEvents', {
      startLedger,
      filters: [{ type: 'contract', contractIds: [contractId] }],
      pagination: { limit }
    });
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
