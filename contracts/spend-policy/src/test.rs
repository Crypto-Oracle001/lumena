use super::*;
use soroban_sdk::testutils::{Address as _, Events as _, Ledger as _};
use soroban_sdk::{symbol_short, IntoVal, TryFromVal};

fn setup() -> (Env, SpendPolicyContractClient<'static>, Address) {
    let env = Env::default();
    env.mock_all_auths();
    let client = SpendPolicyContractClient::new(&env, &env.register(SpendPolicyContract, ()));
    let master = Address::generate(&env);
    client.initialize(&master);
    (env, client, master)
}

#[test]
fn initial_limit_and_decrease_are_allowed() {
    let (env, client, _master) = setup();
    let asset = Address::generate(&env);
    let account = Address::generate(&env);

    client.set_limit(&asset, &account, &100i128);
    assert_eq!(client.get_limit(&asset, &account), 100);

    client.set_limit(&asset, &account, &40i128);
    assert_eq!(client.get_limit(&asset, &account), 40);
}

#[test]
fn immediate_limit_increase_is_rejected() {
    let (env, client, _master) = setup();
    let asset = Address::generate(&env);
    let account = Address::generate(&env);

    client.set_limit(&asset, &account, &100i128);

    assert_eq!(
        client.try_set_limit(&asset, &account, &101i128),
        Err(Ok(Error::LimitIncreaseRejected))
    );
    assert_eq!(client.get_limit(&asset, &account), 100);
}

#[test]
fn increase_through_schedule_limit_applies_after_delay() {
    let (env, client, _master) = setup();
    let asset = Address::generate(&env);
    let account = Address::generate(&env);
    env.ledger().set_timestamp(1_000);

    client.set_limit(&asset, &account, &100i128);
    client.schedule_limit(&asset, &account, &200i128);

    assert_eq!(
        client.try_apply_pending_limit(&asset, &account),
        Err(Ok(Error::TimelockNotExpired))
    );

    env.ledger().set_timestamp(1_000 + LIMIT_CHANGE_DELAY);
    assert_eq!(client.apply_pending_limit(&asset, &account), 200i128);
    assert_eq!(client.get_limit(&asset, &account), 200);
}

#[test]
fn spends_in_expiring_bucket_stop_counting_after_rollover() {
    let (env, client, _master) = setup();
    let asset = Address::generate(&env);
    let account = Address::generate(&env);

    env.ledger().set_timestamp(0);
    client.set_limit(&asset, &account, &100i128);

    // Spend the full limit in the first bucket.
    client.spend(&asset, &account, &100i128);
    assert_eq!(
        client.try_spend(&asset, &account, &1i128),
        Err(Ok(Error::LimitExceeded))
    );

    // Advance past the rolling window; the old bucket no longer counts.
    env.ledger().set_timestamp(WINDOW_SECONDS);
    client.spend(&asset, &account, &100i128);
    assert_eq!(
        client.try_spend(&asset, &account, &1i128),
        Err(Ok(Error::LimitExceeded))
    );
}

#[test]
fn spends_in_current_bucket_accumulate() {
    let (env, client, _master) = setup();
    let asset = Address::generate(&env);
    let account = Address::generate(&env);

    env.ledger().set_timestamp(0);
    client.set_limit(&asset, &account, &100i128);

    client.spend(&asset, &account, &60i128);
    // Still inside the same bucket: spends accumulate.
    env.ledger().set_timestamp(1);
    client.spend(&asset, &account, &40i128);
    assert_eq!(
        client.try_spend(&asset, &account, &1i128),
        Err(Ok(Error::LimitExceeded))
    );
}

#[test]
fn bucket_rollover_boundary() {
    let (env, client, _master) = setup();
    let asset = Address::generate(&env);
    let account = Address::generate(&env);

    env.ledger().set_timestamp(0);
    client.set_limit(&asset, &account, &100i128);
    client.spend(&asset, &account, &100i128);

    // One second before the window expires the spend still counts.
    env.ledger().set_timestamp(WINDOW_SECONDS - 1);
    assert_eq!(
        client.try_spend(&asset, &account, &1i128),
        Err(Ok(Error::LimitExceeded))
    );

    // Exactly at the boundary the expiring bucket is dropped.
    env.ledger().set_timestamp(WINDOW_SECONDS);
    client.spend(&asset, &account, &100i128);
}

#[test]
fn many_spends_in_one_window_do_not_hit_entry_cap() {
    let (env, client, _master) = setup();
    let asset = Address::generate(&env);
    let account = Address::generate(&env);

    env.ledger().set_timestamp(0);
    client.set_limit(&asset, &account, &1_000_000i128);

    // Far more spends than the old MAX_ENTRIES cap, all within one window.
    for i in 0..(MAX_ENTRIES + 100) {
        env.ledger().set_timestamp(i as u64);
        client.spend(&asset, &account, &1i128);
    }

    // Accounting is bucketed, so no entry cap is ever reached.
    assert_eq!(
        client.try_spend(&asset, &account, &1_000_000i128),
        Err(Ok(Error::LimitExceeded))
    );
}

#[test]
fn spend_cost_is_constant_regardless_of_prior_spends() {
    let (env, client, _master) = setup();
    let asset = Address::generate(&env);
    let account = Address::generate(&env);

    env.ledger().set_timestamp(0);
    client.set_limit(&asset, &account, &1_000_000i128);

    // Measure the cost of a spend on a fresh account.
    let first = env.budget().reset_unlimited();
    client.spend(&asset, &account, &1i128);
    let first_cost = env.budget().cpu_instruction_cost();

    // Perform many more spends in the same window.
    for i in 1..500u64 {
        env.ledger().set_timestamp(i);
        client.spend(&asset, &account, &1i128);
    }

    // Measure the cost of a spend after many prior spends.
    env.budget().reset_unlimited();
    client.spend(&asset, &account, &1i128);
    let later_cost = env.budget().cpu_instruction_cost();

    // Bucketed accounting keeps per-call work O(1): cost must not grow with
    // the number of prior spends.
    assert_eq!(first_cost, later_cost);
}
