use soroban_sdk::{contractevent, Address, BytesN};

#[contractevent]
pub struct VaultInitialized {
    pub owner: Address,
    pub token: Address,
}

#[contractevent]
pub struct AgentRegistered {
    pub agent_id: u64,
    pub agent_signer: Address,
    pub max_per_tx: i128,
    pub daily_limit: i128,
}

#[contractevent]
pub struct AgentFunded {
    pub agent_id: u64,
    pub funder: Address,
    pub amount: i128,
    pub new_balance: i128,
}

#[contractevent]
pub struct PolicySpendExecuted {
    pub agent_id: u64,
    pub merchant: Address,
    pub amount: i128,
    pub memo_hash: BytesN<32>,
    pub remaining_daily: i128,
    pub remaining_balance: i128,
}

#[contractevent]
pub struct ThreatBlocked {
    pub agent_id: u64,
    pub target: Address,
    pub attempted_amount: i128,
    pub reason_code: u32,
}

#[contractevent]
pub struct EscrowLocked {
    pub job_id: u64,
    pub agent_id: u64,
    pub merchant: Address,
    pub amount: i128,
    pub deadline_ts: u64,
}

#[contractevent]
pub struct EscrowSettled {
    pub job_id: u64,
    pub agent_id: u64,
    pub merchant: Address,
    pub amount: i128,
}

#[contractevent]
pub struct EscrowRefunded {
    pub job_id: u64,
    pub agent_id: u64,
    pub amount: i128,
    pub new_balance: i128,
}

#[contractevent]
pub struct AgentFreezeToggled {
    pub agent_id: u64,
    pub frozen: bool,
    pub via_pq_guardian: bool,
}
