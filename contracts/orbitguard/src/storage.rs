use soroban_sdk::{BytesN, Env};

use crate::errors::OrbitError;
use crate::types::{AgentPolicy, DataKey, SlaEscrow, VaultConfig};

const INSTANCE_LIFETIME_THRESHOLD: u32 = 17_280; // ~1 day
const INSTANCE_BUMP_AMOUNT: u32 = 518_400; // ~30 days
const PERSISTENT_LIFETIME_THRESHOLD: u32 = 17_280;
const PERSISTENT_BUMP_AMOUNT: u32 = 518_400;

pub fn extend_instance(env: &Env) {
    env.storage()
        .instance()
        .extend_ttl(INSTANCE_LIFETIME_THRESHOLD, INSTANCE_BUMP_AMOUNT);
}

pub fn has_config(env: &Env) -> bool {
    env.storage().instance().has(&DataKey::Config)
}

pub fn get_config(env: &Env) -> Result<VaultConfig, OrbitError> {
    env.storage()
        .instance()
        .get(&DataKey::Config)
        .ok_or(OrbitError::NotInitialized)
}

pub fn set_config(env: &Env, cfg: &VaultConfig) {
    env.storage().instance().set(&DataKey::Config, cfg);
    extend_instance(env);
}

pub fn get_agent(env: &Env, agent_id: u64) -> Result<AgentPolicy, OrbitError> {
    let key = DataKey::Agent(agent_id);
    let policy: AgentPolicy = env
        .storage()
        .persistent()
        .get(&key)
        .ok_or(OrbitError::AgentNotFound)?;
    env.storage()
        .persistent()
        .extend_ttl(&key, PERSISTENT_LIFETIME_THRESHOLD, PERSISTENT_BUMP_AMOUNT);
    Ok(policy)
}

pub fn set_agent(env: &Env, policy: &AgentPolicy) {
    let key = DataKey::Agent(policy.agent_id);
    env.storage().persistent().set(&key, policy);
    env.storage()
        .persistent()
        .extend_ttl(&key, PERSISTENT_LIFETIME_THRESHOLD, PERSISTENT_BUMP_AMOUNT);
}

pub fn has_escrow(env: &Env, job_id: u64) -> bool {
    env.storage().persistent().has(&DataKey::Escrow(job_id))
}

pub fn get_escrow(env: &Env, job_id: u64) -> Result<SlaEscrow, OrbitError> {
    let key = DataKey::Escrow(job_id);
    let escrow: SlaEscrow = env
        .storage()
        .persistent()
        .get(&key)
        .ok_or(OrbitError::EscrowNotFound)?;
    env.storage()
        .persistent()
        .extend_ttl(&key, PERSISTENT_LIFETIME_THRESHOLD, PERSISTENT_BUMP_AMOUNT);
    Ok(escrow)
}

pub fn set_escrow(env: &Env, escrow: &SlaEscrow) {
    let key = DataKey::Escrow(escrow.job_id);
    env.storage().persistent().set(&key, escrow);
    env.storage()
        .persistent()
        .extend_ttl(&key, PERSISTENT_LIFETIME_THRESHOLD, PERSISTENT_BUMP_AMOUNT);
}

pub fn set_pq_guardian(env: &Env, public_key: &BytesN<1952>) {
    env.storage()
        .instance()
        .set(&DataKey::PqGuardianKey, public_key);
    if !env.storage().instance().has(&DataKey::PqNonce) {
        env.storage().instance().set(&DataKey::PqNonce, &0u64);
    }
    extend_instance(env);
}

pub fn get_pq_guardian(env: &Env) -> Result<BytesN<1952>, OrbitError> {
    env.storage()
        .instance()
        .get(&DataKey::PqGuardianKey)
        .ok_or(OrbitError::PqGuardianNotConfigured)
}

pub fn get_pq_nonce(env: &Env) -> u64 {
    env.storage().instance().get(&DataKey::PqNonce).unwrap_or(0u64)
}

pub fn set_pq_nonce(env: &Env, nonce: u64) {
    env.storage().instance().set(&DataKey::PqNonce, &nonce);
    extend_instance(env);
}
