#![cfg(test)]

use super::*;
use soroban_sdk::testutils::{Address as _, Ledger};
use soroban_sdk::{token, Address, Bytes, BytesN, Env, Vec};

fn setup_env() -> (
    Env,
    OrbitGuardContractClient<'static>,
    Address,
    Address,
    Address,
    Address,
    token::Client<'static>,
) {
    let env = Env::default();
    env.mock_all_auths();
    env.ledger().with_mut(|li| {
        li.timestamp = 1_797_300_000;
    });

    let token_admin = Address::generate(&env);
    let sac = env.register_stellar_asset_contract_v2(token_admin.clone());
    let token_addr = sac.address();
    let token_admin_client = token::StellarAssetClient::new(&env, &token_addr);
    let token_client = token::Client::new(&env, &token_addr);

    let contract_id = env.register(OrbitGuardContract, ());
    let client = OrbitGuardContractClient::new(&env, &contract_id);

    let owner = Address::generate(&env);
    let agent_signer = Address::generate(&env);
    let merchant = Address::generate(&env);
    let attacker = Address::generate(&env);

    token_admin_client.mint(&owner, &10_000_000_000); // 1,000 XLM (7 decimals)
    client.init(&owner, &token_addr);

    let mut merchants = Vec::new(&env);
    merchants.push_back(merchant.clone());

    // Max 100 XLM/tx, 250 XLM/day
    client.register_agent(&1, &agent_signer, &1_000_000_000, &2_500_000_000, &merchants);
    client.fund_agent(&owner, &1, &5_000_000_000);

    (env, client, owner, agent_signer, merchant, attacker, token_client)
}

#[test]
fn compliant_agent_spend_succeeds_and_updates_balances() {
    let (env, client, _owner, _agent, merchant, _attacker, token_client) = setup_env();
    let memo = BytesN::from_array(&env, &[7u8; 32]);

    let remaining = client.execute_spend(&1, &merchant, &500_000_000, &memo);
    assert_eq!(remaining, 4_500_000_000);
    assert_eq!(token_client.balance(&merchant), 500_000_000);

    let policy = client.get_agent(&1);
    assert_eq!(policy.spent_in_window, 500_000_000);
    assert_eq!(policy.balance, 4_500_000_000);
}

#[test]
fn prompt_injection_draining_to_unlisted_attacker_is_blocked_on_chain() {
    let (env, client, _owner, _agent, _merchant, attacker, token_client) = setup_env();
    let memo = BytesN::from_array(&env, &[9u8; 32]);

    let res = client.try_execute_spend(&1, &attacker, &500_000_000, &memo);
    assert_eq!(res, Err(Ok(OrbitError::MerchantNotAllowed)));
    assert_eq!(token_client.balance(&attacker), 0);

    // Audit logger permanently records the blocked threat without moving funds
    let audit = client.guard_audit_attempt(&1, &attacker, &500_000_000);
    assert!(!audit.allowed);
    assert_eq!(audit.error_code, OrbitError::MerchantNotAllowed as u32);
    assert_eq!(client.get_config().total_blocked_attempts, 1);
}

#[test]
fn per_tx_limit_blocks_oversized_prompt_injection_spend() {
    let (env, client, _owner, _agent, merchant, _attacker, token_client) = setup_env();
    let memo = BytesN::from_array(&env, &[1u8; 32]);

    let res = client.try_execute_spend(&1, &merchant, &1_500_000_000, &memo);
    assert_eq!(res, Err(Ok(OrbitError::ExceedsPerTxLimit)));
    assert_eq!(token_client.balance(&merchant), 0);
}

#[test]
fn daily_limit_blocks_rapid_drain_and_resets_after_24h() {
    let (env, client, _owner, _agent, merchant, _attacker, token_client) = setup_env();
    let memo = BytesN::from_array(&env, &[2u8; 32]);

    client.execute_spend(&1, &merchant, &1_000_000_000, &memo);
    client.execute_spend(&1, &merchant, &1_000_000_000, &memo);

    // Third spend of 600M exceeds 2.5B daily cap
    let blocked = client.try_execute_spend(&1, &merchant, &600_000_000, &memo);
    assert_eq!(blocked, Err(Ok(OrbitError::ExceedsDailyLimit)));

    // Advance 24h + 1s: window rolls cleanly
    env.ledger().with_mut(|li| {
        li.timestamp += DAY_SECONDS + 1;
    });

    client.execute_spend(&1, &merchant, &600_000_000, &memo);
    assert_eq!(token_client.balance(&merchant), 2_600_000_000);
}

#[test]
fn sla_escrow_settles_with_valid_sha256_proof_and_rejects_bad_proof() {
    let (env, client, _owner, _agent, merchant, _attacker, token_client) = setup_env();
    let deliverable = Bytes::from_slice(&env, b"{\"status\":\"ok\",\"sla_ms\":142}");
    let expected_hash: BytesN<32> = env.crypto().sha256(&deliverable).into();

    let locked = client.lock_sla_escrow(&101, &1, &merchant, &400_000_000, &300, &expected_hash);
    assert_eq!(locked.status, EscrowStatus::Locked);
    assert_eq!(client.get_agent(&1).balance, 4_600_000_000);

    // Wrong deliverable preimage must fail
    let bad = Bytes::from_slice(&env, b"fake-payload");
    assert_eq!(
        client.try_settle_sla_escrow(&101, &bad),
        Err(Ok(OrbitError::InvalidProofHash))
    );

    // Valid deliverable settles immediately to merchant
    let settled = client.settle_sla_escrow(&101, &deliverable);
    assert_eq!(settled.status, EscrowStatus::Settled);
    assert_eq!(token_client.balance(&merchant), 400_000_000);

    // Double settlement is blocked
    assert_eq!(
        client.try_settle_sla_escrow(&101, &deliverable),
        Err(Ok(OrbitError::EscrowAlreadyResolved))
    );
}

#[test]
fn sla_escrow_auto_refunds_agent_after_deadline_expiry() {
    let (env, client, _owner, _agent, merchant, _attacker, token_client) = setup_env();
    let deliverable = Bytes::from_slice(&env, b"delayed-result");
    let expected_hash: BytesN<32> = env.crypto().sha256(&deliverable).into();

    client.lock_sla_escrow(&202, &1, &merchant, &700_000_000, &120, &expected_hash);
    assert_eq!(client.get_agent(&1).balance, 4_300_000_000);

    // Early refund must be rejected
    assert_eq!(
        client.try_refund_expired_escrow(&202),
        Err(Ok(OrbitError::DeadlineNotReached))
    );

    // After SLA deadline passes, settlement is rejected and full budget refunds to agent
    env.ledger().with_mut(|li| {
        li.timestamp += 121;
    });
    assert_eq!(
        client.try_settle_sla_escrow(&202, &deliverable),
        Err(Ok(OrbitError::DeadlineExpired))
    );

    let restored = client.refund_expired_escrow(&202);
    assert_eq!(restored, 5_000_000_000);
    assert_eq!(token_client.balance(&merchant), 0);
    assert_eq!(client.get_escrow(&202).status, EscrowStatus::Refunded);
}

#[test]
fn emergency_freeze_blocks_all_spends_and_escrows_until_unfrozen() {
    let (env, client, _owner, _agent, merchant, _attacker, _token_client) = setup_env();
    let memo = BytesN::from_array(&env, &[3u8; 32]);

    client.set_agent_frozen(&1, &true);
    assert_eq!(
        client.try_execute_spend(&1, &merchant, &100_000_000, &memo),
        Err(Ok(OrbitError::AgentFrozen))
    );
    assert_eq!(
        client.try_lock_sla_escrow(&303, &1, &merchant, &100_000_000, &60, &memo),
        Err(Ok(OrbitError::AgentFrozen))
    );

    client.set_agent_frozen(&1, &false);
    let rem = client.execute_spend(&1, &merchant, &100_000_000, &memo);
    assert_eq!(rem, 4_900_000_000);
}

#[test]
fn pq_guardian_rejects_unconfigured_or_bad_nonce_and_stores_ml_dsa_65_key() {
    let (env, client, _owner, _agent, _merchant, _attacker, _token_client) = setup_env();
    let dummy_sig = BytesN::from_array(&env, &[0u8; 3309]);

    assert_eq!(
        client.try_emergency_freeze_pq(&1, &0, &dummy_sig),
        Err(Ok(OrbitError::PqGuardianNotConfigured))
    );

    let dummy_pk = BytesN::from_array(&env, &[5u8; 1952]);
    client.set_pq_guardian_key(&dummy_pk);
    assert_eq!(client.get_pq_nonce(), 0);

    // Wrong nonce rejected cleanly before signature check
    assert_eq!(
        client.try_emergency_freeze_pq(&1, &99, &dummy_sig),
        Err(Ok(OrbitError::InvalidNonce))
    );
}

#[test]
fn owner_can_withdraw_unused_budget_and_cannot_overdraw() {
    let (_env, client, owner, _agent, _merchant, _attacker, token_client) = setup_env();
    let before = token_client.balance(&owner);

    let after_agent = client.withdraw_agent_budget(&1, &2_000_000_000);
    assert_eq!(after_agent, 3_000_000_000);
    assert_eq!(token_client.balance(&owner), before + 2_000_000_000);

    assert_eq!(
        client.try_withdraw_agent_budget(&1, &4_000_000_000),
        Err(Ok(OrbitError::InsufficientAgentBudget))
    );
}
