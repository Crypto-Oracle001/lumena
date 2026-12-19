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
fn set_limit_emits_limit_set_event() {
    let (env, client, _master) = setup();
    let asset = Address::generate(&env);
    let account = Address::generate(&env);

    client.set_limit(&asset, &account, &100i128);

    let events = env.events().all();
    let last = events.last().unwrap();
    assert_eq!(last.0, client.address);
    assert_eq!(
        last.1,
        (symbol_short!("limit_set"), asset.clone(), account.clone()).into_val(&env)
    );
    let data: (i128, i128) = TryFromVal::try_from_val(&env, &last.2).unwrap();
    assert_eq!(data, (0i128, 100i128));

    client.set_limit(&asset, &account, &40i128);

    let events = env.events().all();
    let last = events.last().unwrap();
    assert_eq!(
        last.1,
        (symbol_short!("limit_set"), asset.clone(), account.clone()).into_val(&env)
    );
    let data: (i128, i128) = TryFromVal::try_from_val(&env, &last.2).unwrap();
    assert_eq!(data, (100i128, 40i128));
}

#[test]
fn schedule_limit_emits_limit_sched_event() {
    let (env, client, _master) = setup();
    let asset = Address::generate(&env);
    let account = Address::generate(&env);
    env.ledger().set_timestamp(1_000);

    client.set_limit(&asset, &account, &100i128);
    client.schedule_limit(&asset, &account, &200i128);

    let events = env.events().all();
    let last = events.last().unwrap();
    assert_eq!(last.0, client.address);
    assert_eq!(
        last.1,
        (symbol_short!("limit_sched"), asset.clone(), account.clone()).into_val(&env)
    );
    let data: (i128, i128) = TryFromVal::try_from_val(&env, &last.2).unwrap();
    assert_eq!(data, (100i128, 200i128));
}

#[test]
fn apply_pending_limit_emits_limit_applied_event() {
    let (env, client, _master) = setup();
    let asset = Address::generate(&env);
    let account = Address::generate(&env);
    env.ledger().set_timestamp(1_000);

    client.set_limit(&asset, &account, &100i128);
    client.schedule_limit(&asset, &account, &200i128);

    // Timelock failure path must not emit limit_applied.
    let events_before = env.events().all().len();
    assert_eq!(
        client.try_apply_pending_limit(&asset, &account),
        Err(Ok(Error::TimelockNotExpired))
    );
    assert_eq!(env.events().all().len(), events_before);

    env.ledger().set_timestamp(1_000 + LIMIT_CHANGE_DELAY);
    assert_eq!(client.apply_pending_limit(&asset, &account), 200i128);

    let events = env.events().all();
    let last = events.last().unwrap();
    assert_eq!(last.0, client.address);
    assert_eq!(
        last.1,
        (symbol_short!("limit_applied"), asset.clone(), account.clone()).into_val(&env)
    );
    let data: (i128, i128) = TryFromVal::try_from_val(&env, &last.2).unwrap();
    assert_eq!(data, (100i128, 200i128));
}
