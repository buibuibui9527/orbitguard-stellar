use soroban_sdk::{contracttype, Address, BytesN, Vec};

pub const DAY_SECONDS: u64 = 86_400;

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VaultConfig {
    pub owner: Address,
    pub token: Address,
    pub total_agents: u64,
    pub total_escrows: u64,
    pub total_blocked_attempts: u64,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AgentPolicy {
    pub agent_id: u64,
    pub agent_signer: Address,
    pub max_per_tx: i128,
    pub daily_limit: i128,
    pub window_start: u64,
    pub spent_in_window: i128,
    pub balance: i128,
    pub frozen: bool,
    pub allowed_merchants: Vec<Address>,
}

#[contracttype]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum EscrowStatus {
    Locked = 0,
    Settled = 1,
    Refunded = 2,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SlaEscrow {
    pub job_id: u64,
    pub agent_id: u64,
    pub merchant: Address,
    pub amount: i128,
    pub created_at: u64,
    pub deadline_ts: u64,
    pub expected_proof_hash: BytesN<32>,
    pub status: EscrowStatus,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PolicyCheckResult {
    pub allowed: bool,
    pub error_code: u32,
    pub remaining_daily: i128,
    pub available_balance: i128,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DataKey {
    Config,
    Agent(u64),
    Escrow(u64),
    PqGuardianKey,
    PqNonce,
}
