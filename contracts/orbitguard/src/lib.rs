#![no_std]

mod errors;
mod events;
mod storage;
mod types;

use soroban_sdk::{contract, contractimpl, token, Address, Bytes, BytesN, Env, Vec};

pub use errors::OrbitError;
pub use events::{
    AgentFreezeToggled, AgentFunded, AgentRegistered, EscrowLocked, EscrowRefunded, EscrowSettled,
    PolicySpendExecuted, ThreatBlocked, VaultInitialized,
};
pub use types::{AgentPolicy, EscrowStatus, PolicyCheckResult, SlaEscrow, VaultConfig, DAY_SECONDS};

#[contract]
pub struct OrbitGuardContract;

#[contractimpl]
impl OrbitGuardContract {
    /// Initializes the OrbitGuard treasury firewall for a single owner and Stellar asset token.
    pub fn init(env: Env, owner: Address, token: Address) -> Result<(), OrbitError> {
        if storage::has_config(&env) {
            return Err(OrbitError::AlreadyInitialized);
        }
        owner.require_auth();

        let cfg = VaultConfig {
            owner: owner.clone(),
            token: token.clone(),
            total_agents: 0,
            total_escrows: 0,
            total_blocked_attempts: 0,
        };
        storage::set_config(&env, &cfg);

        VaultInitialized { owner, token }.publish(&env);
        Ok(())
    }

    /// Registers a virtual AI agent sub-account with strict on-chain spending limits and merchant allowlist.
    pub fn register_agent(
        env: Env,
        agent_id: u64,
        agent_signer: Address,
        max_per_tx: i128,
        daily_limit: i128,
        allowed_merchants: Vec<Address>,
    ) -> Result<AgentPolicy, OrbitError> {
        let mut cfg = storage::get_config(&env)?;
        cfg.owner.require_auth();

        if max_per_tx <= 0 || daily_limit <= 0 || max_per_tx > daily_limit {
            return Err(OrbitError::InvalidPolicy);
        }

        let is_new = storage::get_agent(&env, agent_id).is_err();
        let existing_balance = storage::get_agent(&env, agent_id)
            .map(|p| p.balance)
            .unwrap_or(0);

        let policy = AgentPolicy {
            agent_id,
            agent_signer: agent_signer.clone(),
            max_per_tx,
            daily_limit,
            window_start: env.ledger().timestamp(),
            spent_in_window: 0,
            balance: existing_balance,
            frozen: false,
            allowed_merchants,
        };
        storage::set_agent(&env, &policy);

        if is_new {
            cfg.total_agents = cfg
                .total_agents
                .checked_add(1)
                .ok_or(OrbitError::MathOverflow)?;
            storage::set_config(&env, &cfg);
        }

        AgentRegistered {
            agent_id,
            agent_signer,
            max_per_tx,
            daily_limit,
        }
        .publish(&env);

        Ok(policy)
    }

    /// Funds a registered virtual AI agent budget from any authorized funder via Stellar token transfer.
    pub fn fund_agent(env: Env, funder: Address, agent_id: u64, amount: i128) -> Result<i128, OrbitError> {
        if amount <= 0 {
            return Err(OrbitError::InvalidAmount);
        }
        funder.require_auth();

        let cfg = storage::get_config(&env)?;
        let mut policy = storage::get_agent(&env, agent_id)?;

        let token_client = token::Client::new(&env, &cfg.token);
        token_client.transfer(&funder, &env.current_contract_address(), &amount);

        policy.balance = policy
            .balance
            .checked_add(amount)
            .ok_or(OrbitError::MathOverflow)?;
        storage::set_agent(&env, &policy);

        AgentFunded {
            agent_id,
            funder,
            amount,
            new_balance: policy.balance,
        }
        .publish(&env);

        Ok(policy.balance)
    }

    /// Owner can withdraw unused agent funds back to the treasury owner at any time.
    pub fn withdraw_agent_budget(env: Env, agent_id: u64, amount: i128) -> Result<i128, OrbitError> {
        if amount <= 0 {
            return Err(OrbitError::InvalidAmount);
        }
        let cfg = storage::get_config(&env)?;
        cfg.owner.require_auth();

        let mut policy = storage::get_agent(&env, agent_id)?;
        if amount > policy.balance {
            return Err(OrbitError::InsufficientAgentBudget);
        }

        policy.balance = policy
            .balance
            .checked_sub(amount)
            .ok_or(OrbitError::MathOverflow)?;
        storage::set_agent(&env, &policy);

        let token_client = token::Client::new(&env, &cfg.token);
        token_client.transfer(&env.current_contract_address(), &cfg.owner, &amount);

        Ok(policy.balance)
    }

    /// Executes an AI agent spend if and only if every on-chain firewall invariant holds.
    /// Hard-aborts with a typed OrbitError if frozen, over per-tx/daily limit, non-whitelisted, or underfunded.
    pub fn execute_spend(
        env: Env,
        agent_id: u64,
        merchant: Address,
        amount: i128,
        memo_hash: BytesN<32>,
    ) -> Result<i128, OrbitError> {
        let cfg = storage::get_config(&env)?;
        let mut policy = storage::get_agent(&env, agent_id)?;
        policy.agent_signer.require_auth();

        Self::validate_and_consume(&env, &mut policy, &merchant, amount)?;
        storage::set_agent(&env, &policy);

        let token_client = token::Client::new(&env, &cfg.token);
        token_client.transfer(&env.current_contract_address(), &merchant, &amount);

        let remaining_daily = policy
            .daily_limit
            .checked_sub(policy.spent_in_window)
            .ok_or(OrbitError::MathOverflow)?;

        PolicySpendExecuted {
            agent_id,
            merchant,
            amount,
            memo_hash,
            remaining_daily,
            remaining_balance: policy.balance,
        }
        .publish(&env);

        Ok(policy.balance)
    }

    /// Read-only pre-flight policy check for AI agents / MCP servers before submitting a transaction.
    pub fn check_policy(
        env: Env,
        agent_id: u64,
        merchant: Address,
        amount: i128,
    ) -> Result<PolicyCheckResult, OrbitError> {
        let mut policy = storage::get_agent(&env, agent_id)?;
        Self::roll_window_if_expired(&env, &mut policy);

        let check = Self::evaluate_policy(&policy, &merchant, amount);
        let remaining_daily = policy.daily_limit.saturating_sub(policy.spent_in_window);

        Ok(match check {
            Ok(()) => PolicyCheckResult {
                allowed: true,
                error_code: 0,
                remaining_daily,
                available_balance: policy.balance,
            },
            Err(err) => PolicyCheckResult {
                allowed: false,
                error_code: err as u32,
                remaining_daily,
                available_balance: policy.balance,
            },
        })
    }

    /// Verifiable Red-Team / Security Telemetry entrypoint: evaluates a proposed agent action against
    /// on-chain policy without moving funds, and logs an immutable `ThreatBlocked` Protocol 30 event
    /// when a prompt-injection or unauthorized spend is intercepted.
    pub fn guard_audit_attempt(
        env: Env,
        agent_id: u64,
        target: Address,
        attempted_amount: i128,
    ) -> Result<PolicyCheckResult, OrbitError> {
        let mut cfg = storage::get_config(&env)?;
        let mut policy = storage::get_agent(&env, agent_id)?;
        Self::roll_window_if_expired(&env, &mut policy);

        let check = Self::evaluate_policy(&policy, &target, attempted_amount);
        let remaining_daily = policy.daily_limit.saturating_sub(policy.spent_in_window);

        match check {
            Ok(()) => Ok(PolicyCheckResult {
                allowed: true,
                error_code: 0,
                remaining_daily,
                available_balance: policy.balance,
            }),
            Err(err) => {
                let code = err as u32;
                cfg.total_blocked_attempts = cfg
                    .total_blocked_attempts
                    .checked_add(1)
                    .ok_or(OrbitError::MathOverflow)?;
                storage::set_config(&env, &cfg);

                ThreatBlocked {
                    agent_id,
                    target,
                    attempted_amount,
                    reason_code: code,
                }
                .publish(&env);

                Ok(PolicyCheckResult {
                    allowed: false,
                    error_code: code,
                    remaining_daily,
                    available_balance: policy.balance,
                })
            }
        }
    }

    /// Locks funds from an agent's budget into a verifiable SLA micro-escrow for an API/compute merchant.
    /// Subject to the exact same on-chain firewall rules (limits, allowlist, freeze status).
    pub fn lock_sla_escrow(
        env: Env,
        job_id: u64,
        agent_id: u64,
        merchant: Address,
        amount: i128,
        ttl_seconds: u64,
        expected_proof_hash: BytesN<32>,
    ) -> Result<SlaEscrow, OrbitError> {
        if ttl_seconds == 0 || ttl_seconds > 30 * DAY_SECONDS {
            return Err(OrbitError::InvalidDeadline);
        }
        if storage::has_escrow(&env, job_id) {
            return Err(OrbitError::EscrowAlreadyExists);
        }

        let mut cfg = storage::get_config(&env)?;
        let mut policy = storage::get_agent(&env, agent_id)?;
        policy.agent_signer.require_auth();

        Self::validate_and_consume(&env, &mut policy, &merchant, amount)?;
        storage::set_agent(&env, &policy);

        let now = env.ledger().timestamp();
        let deadline_ts = now
            .checked_add(ttl_seconds)
            .ok_or(OrbitError::MathOverflow)?;

        let escrow = SlaEscrow {
            job_id,
            agent_id,
            merchant: merchant.clone(),
            amount,
            created_at: now,
            deadline_ts,
            expected_proof_hash,
            status: EscrowStatus::Locked,
        };
        storage::set_escrow(&env, &escrow);

        cfg.total_escrows = cfg
            .total_escrows
            .checked_add(1)
            .ok_or(OrbitError::MathOverflow)?;
        storage::set_config(&env, &cfg);

        EscrowLocked {
            job_id,
            agent_id,
            merchant,
            amount,
            deadline_ts,
        }
        .publish(&env);

        Ok(escrow)
    }

    /// Merchant settles a locked SLA micro-escrow before the deadline by presenting the raw deliverable
    /// preimage whose SHA-256 hash matches `expected_proof_hash`.
    pub fn settle_sla_escrow(
        env: Env,
        job_id: u64,
        proof_preimage: Bytes,
    ) -> Result<SlaEscrow, OrbitError> {
        let cfg = storage::get_config(&env)?;
        let mut escrow = storage::get_escrow(&env, job_id)?;

        if escrow.status != EscrowStatus::Locked {
            return Err(OrbitError::EscrowAlreadyResolved);
        }
        escrow.merchant.require_auth();

        if env.ledger().timestamp() > escrow.deadline_ts {
            return Err(OrbitError::DeadlineExpired);
        }

        let actual_hash: BytesN<32> = env.crypto().sha256(&proof_preimage).into();
        if actual_hash != escrow.expected_proof_hash {
            return Err(OrbitError::InvalidProofHash);
        }

        escrow.status = EscrowStatus::Settled;
        storage::set_escrow(&env, &escrow);

        let token_client = token::Client::new(&env, &cfg.token);
        token_client.transfer(&env.current_contract_address(), &escrow.merchant, &escrow.amount);

        EscrowSettled {
            job_id,
            agent_id: escrow.agent_id,
            merchant: escrow.merchant.clone(),
            amount: escrow.amount,
        }
        .publish(&env);

        Ok(escrow)
    }

    /// Permissionless SLA timeout refund: once `deadline_ts` passes without valid merchant settlement,
    /// anyone (agent, owner, or keeper) can trigger an automatic 100% refund back to the agent's budget.
    pub fn refund_expired_escrow(env: Env, job_id: u64) -> Result<i128, OrbitError> {
        let mut escrow = storage::get_escrow(&env, job_id)?;

        if escrow.status != EscrowStatus::Locked {
            return Err(OrbitError::EscrowAlreadyResolved);
        }
        if env.ledger().timestamp() <= escrow.deadline_ts {
            return Err(OrbitError::DeadlineNotReached);
        }

        let mut policy = storage::get_agent(&env, escrow.agent_id)?;
        policy.balance = policy
            .balance
            .checked_add(escrow.amount)
            .ok_or(OrbitError::MathOverflow)?;
        storage::set_agent(&env, &policy);

        escrow.status = EscrowStatus::Refunded;
        storage::set_escrow(&env, &escrow);

        EscrowRefunded {
            job_id,
            agent_id: escrow.agent_id,
            amount: escrow.amount,
            new_balance: policy.balance,
        }
        .publish(&env);

        Ok(policy.balance)
    }

    /// Classical owner emergency kill-switch to immediately freeze or unfreeze an AI agent.
    pub fn set_agent_frozen(env: Env, agent_id: u64, frozen: bool) -> Result<(), OrbitError> {
        let cfg = storage::get_config(&env)?;
        cfg.owner.require_auth();

        let mut policy = storage::get_agent(&env, agent_id)?;
        policy.frozen = frozen;
        storage::set_agent(&env, &policy);

        AgentFreezeToggled {
            agent_id,
            frozen,
            via_pq_guardian: false,
        }
        .publish(&env);

        Ok(())
    }

    /// Registers a FIPS 204 ML-DSA-65 (Protocol 30 CAP-87) post-quantum guardian public key (1,952 bytes)
    /// capable of issuing quantum-resistant emergency freeze orders for any compromised AI agent.
    pub fn set_pq_guardian_key(env: Env, public_key: BytesN<1952>) -> Result<(), OrbitError> {
        let cfg = storage::get_config(&env)?;
        cfg.owner.require_auth();
        storage::set_pq_guardian(&env, &public_key);
        Ok(())
    }

    /// Protocol 30 CAP-87 Post-Quantum Emergency Freeze: verifies a native FIPS 204 ML-DSA-65 signature
    /// (`env.crypto().ml_dsa_65_verify`) over `"ORBITGUARD:PQ:FREEZE:v1:" || agent_id_be || nonce_be`
    /// and immediately locks the rogue agent without needing classical Ed25519 owner keys.
    pub fn emergency_freeze_pq(
        env: Env,
        agent_id: u64,
        nonce: u64,
        signature: BytesN<3309>,
    ) -> Result<(), OrbitError> {
        let pk = storage::get_pq_guardian(&env)?;
        let expected_nonce = storage::get_pq_nonce(&env);
        if nonce != expected_nonce {
            return Err(OrbitError::InvalidNonce);
        }

        let mut message = Bytes::from_slice(&env, b"ORBITGUARD:PQ:FREEZE:v1:");
        message.extend_from_slice(&agent_id.to_be_bytes());
        message.extend_from_slice(&nonce.to_be_bytes());
        let context = Bytes::from_slice(&env, b"orbitguard-cap87");

        // Native Stellar Protocol 30 ("Bell") CAP-87 host crypto verification (panics on invalid sig).
        env.crypto()
            .ml_dsa_65_verify(&pk, &message, &signature, &context);

        let next_nonce = expected_nonce
            .checked_add(1)
            .ok_or(OrbitError::MathOverflow)?;
        storage::set_pq_nonce(&env, next_nonce);

        let mut policy = storage::get_agent(&env, agent_id)?;
        policy.frozen = true;
        storage::set_agent(&env, &policy);

        AgentFreezeToggled {
            agent_id,
            frozen: true,
            via_pq_guardian: true,
        }
        .publish(&env);

        Ok(())
    }

    /// View helpers for dashboards, SDKs, and MCP servers.
    pub fn get_config(env: Env) -> Result<VaultConfig, OrbitError> {
        storage::get_config(&env)
    }

    pub fn get_agent(env: Env, agent_id: u64) -> Result<AgentPolicy, OrbitError> {
        storage::get_agent(&env, agent_id)
    }

    pub fn get_escrow(env: Env, job_id: u64) -> Result<SlaEscrow, OrbitError> {
        storage::get_escrow(&env, job_id)
    }

    pub fn get_pq_nonce(env: Env) -> u64 {
        storage::get_pq_nonce(&env)
    }

    fn roll_window_if_expired(env: &Env, policy: &mut AgentPolicy) {
        let now = env.ledger().timestamp();
        if now >= policy.window_start.saturating_add(DAY_SECONDS) {
            policy.window_start = now;
            policy.spent_in_window = 0;
        }
    }

    fn evaluate_policy(
        policy: &AgentPolicy,
        merchant: &Address,
        amount: i128,
    ) -> Result<(), OrbitError> {
        if amount <= 0 {
            return Err(OrbitError::InvalidAmount);
        }
        if policy.frozen {
            return Err(OrbitError::AgentFrozen);
        }
        if !policy.allowed_merchants.contains(merchant) {
            return Err(OrbitError::MerchantNotAllowed);
        }
        if amount > policy.max_per_tx {
            return Err(OrbitError::ExceedsPerTxLimit);
        }
        let next_spent = policy
            .spent_in_window
            .checked_add(amount)
            .ok_or(OrbitError::MathOverflow)?;
        if next_spent > policy.daily_limit {
            return Err(OrbitError::ExceedsDailyLimit);
        }
        if amount > policy.balance {
            return Err(OrbitError::InsufficientAgentBudget);
        }
        Ok(())
    }

    fn validate_and_consume(
        env: &Env,
        policy: &mut AgentPolicy,
        merchant: &Address,
        amount: i128,
    ) -> Result<(), OrbitError> {
        Self::roll_window_if_expired(env, policy);
        Self::evaluate_policy(policy, merchant, amount)?;

        policy.spent_in_window = policy
            .spent_in_window
            .checked_add(amount)
            .ok_or(OrbitError::MathOverflow)?;
        policy.balance = policy
            .balance
            .checked_sub(amount)
            .ok_or(OrbitError::MathOverflow)?;
        Ok(())
    }
}

#[cfg(test)]
mod test;
