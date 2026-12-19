#![no_std]

use soroban_sdk::{
    contract, contracterror, contractimpl, contracttype, token, Address, Env, Symbol,
};

#[contracttype]
#[derive(Clone)]
pub enum DataKey {
    Owner,
    EpochLength,
    DefaultLimit,
    Deposit(Address, Address),
    Spent(Address, Address, u32),
    SpendLimit(Address, Address),
    Unlimited(Address, Address),
}

#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq, PartialOrd, Ord)]
#[repr(u32)]
pub enum PaymasterError {
    /// The contract has already been initialized.
    AlreadyInitialized = 1,
    /// An amount (deposit, withdrawal or fee) was zero or negative.
    InvalidAmount = 2,
    /// The sponsor's deposit cannot cover the requested fee.
    InsufficientDeposit = 3,
    /// The user's per-epoch spend limit would be exceeded.
    SpendLimitExceeded = 4,
    /// The caller is not authorized for this operation.
    Unauthorized = 5,
    /// The requested fee exceeds the configured maximum.
    FeeExceedsMax = 6,
    /// A spend limit was set to a negative value.
    InvalidLimit = 7,
    /// The epoch length was zero or out of the allowed range.
    InvalidEpochLength = 8,
    /// The default spend limit was zero or out of the allowed range.
    InvalidDefaultLimit = 9,
}

/// Minimum allowed epoch length (in ledgers).
pub const MIN_EPOCH_LENGTH: u32 = 1;
/// Maximum allowed epoch length (in ledgers).
pub const MAX_EPOCH_LENGTH: u32 = 17_280;
/// Default per-epoch spend limit applied to users without a configured limit.
pub const DEFAULT_SPEND_LIMIT: i128 = 1_000_000;
/// Maximum allowed per-epoch spend limit.
pub const MAX_SPEND_LIMIT: i128 = 1_000_000_000_000;

/// Semantic version of this contract, kept in sync with `Cargo.toml`.
pub const CONTRACT_VERSION: u32 = 1;

#[contract]
pub struct Paymaster;

#[contractimpl]
impl Paymaster {
    /// Initializes the paymaster.
    ///
    /// `epoch_length` must be in `[MIN_EPOCH_LENGTH, MAX_EPOCH_LENGTH]`; zero is
    /// rejected with `PaymasterError::InvalidEpochLength`.
    ///
    /// The default per-epoch spend limit is set to `DEFAULT_SPEND_LIMIT` (a
    /// non-zero value). Users without an explicitly configured limit are
    /// therefore bounded by this default; a limit of `0` is never treated as
    /// unlimited. Unlimited spending must be opted into explicitly via
    /// `set_unlimited`.
    pub fn initialize(env: Env, owner: Address, epoch_length: u32) -> Result<(), PaymasterError> {
        if env.storage().instance().has(&DataKey::Owner) {
            return Err(PaymasterError::AlreadyInitialized);
        }
        if epoch_length < MIN_EPOCH_LENGTH || epoch_length > MAX_EPOCH_LENGTH {
            return Err(PaymasterError::InvalidEpochLength);
        }
        owner.require_auth();
        env.storage().instance().set(&DataKey::Owner, &owner);
        env.storage()
            .instance()
            .set(&DataKey::EpochLength, &epoch_length);
        env.storage()
            .instance()
            .set(&DataKey::DefaultLimit, &DEFAULT_SPEND_LIMIT);
        Ok(())
    }

    pub fn owner(env: Env) -> Address {
        env.storage().instance().get(&DataKey::Owner).unwrap()
    }

    pub fn epoch_length(env: Env) -> u32 {
        env.storage()
            .instance()
            .get(&DataKey::EpochLength)
            .unwrap()
    }

    pub fn current_epoch(env: Env) -> u32 {
        let epoch_length = Self::epoch_length(env.clone());
        if epoch_length == 0 {
            return 0;
        }
        env.ledger().sequence() / epoch_length
    }

    /// Updates the epoch length. Owner-only; zero and out-of-range values are
    /// rejected with `PaymasterError::InvalidEpochLength`.
    pub fn set_epoch_length(env: Env, epoch_length: u32) -> Result<(), PaymasterError> {
        let owner: Address = env.storage().instance().get(&DataKey::Owner).unwrap();
        owner.require_auth();
        if epoch_length < MIN_EPOCH_LENGTH || epoch_length > MAX_EPOCH_LENGTH {
            return Err(PaymasterError::InvalidEpochLength);
        }
        env.storage()
            .instance()
            .set(&DataKey::EpochLength, &epoch_length);

        event_schema::publish(
            &env,
            Symbol::new(&env, "paymaster"),
            Symbol::new(&env, "set_epoch_length"),
            &owner,
            (epoch_length,),
        );

        Ok(())
    }

    /// Returns the default per-epoch spend limit applied to users without an
    /// explicitly configured limit.
    pub fn default_limit(env: Env) -> i128 {
        env.storage()
            .instance()
            .get(&DataKey::DefaultLimit)
            .unwrap_or(DEFAULT_SPEND_LIMIT)
    }

    /// Updates the default per-epoch spend limit. Owner-only; zero and
    /// out-of-range values are rejected with `PaymasterError::InvalidDefaultLimit`.
    pub fn set_default_limit(env: Env, limit: i128) -> Result<(), PaymasterError> {
        let owner: Address = env.storage().instance().get(&DataKey::Owner).unwrap();
        owner.require_auth();
        if limit <= 0 || limit > MAX_SPEND_LIMIT {
            return Err(PaymasterError::InvalidDefaultLimit);
        }
        env.storage().instance().set(&DataKey::DefaultLimit, &limit);

        event_schema::publish(
            &env,
            Symbol::new(&env, "paymaster"),
            Symbol::new(&env, "set_default_limit"),
            &owner,
            (limit,),
        );

        Ok(())
    }

    /// Sets the per-epoch spend limit for `user` on `token`. Owner-only.
    ///
    /// A limit of `0` is valid and means no spend is allowed; it does **not**
    /// mean unlimited. Use `set_unlimited` to explicitly allow unlimited spend.
    pub fn set_spend_limit(
        env: Env,
        user: Address,
        token: Address,
        limit: i128,
    ) -> Result<(), PaymasterError> {
        let owner: Address = env.storage().instance().get(&DataKey::Owner).unwrap();
        owner.require_auth();
        if limit < 0 || limit > MAX_SPEND_LIMIT {
            return Err(PaymasterError::InvalidLimit);
        }
        env.storage()
            .persistent()
            .set(&DataKey::SpendLimit(user.clone(), token.clone()), &limit);

        event_schema::publish(
            &env,
            Symbol::new(&env, "paymaster"),
            Symbol::new(&env, "set_limit"),
            &user,
            (token, limit),
        );

        Ok(())
    }

    /// Explicitly enables or disables unlimited spending for `user` on `token`.
    /// Owner-only.
    pub fn set_unlimited(
        env: Env,
        user: Address,
        token: Address,
        unlimited: bool,
    ) -> Result<(), PaymasterError> {
        let owner: Address = env.storage().instance().get(&DataKey::Owner).unwrap();
        owner.require_auth();
        env.storage()
            .persistent()
            .set(&DataKey::Unlimited(user.clone(), token.clone()), &unlimited);

        event_schema::publish(
            &env,
            Symbol::new(&env, "paymaster"),
            Symbol::new(&env, "set_unlimited"),
            &user,
            (token, unlimited),
        );

        Ok(())
    }

    /// Returns whether unlimited spending is enabled for `user` on `token`.
    pub fn is_unlimited(env: Env, user: Address, token: Address) -> bool {
        env.storage()
            .persistent()
            .get(&DataKey::Unlimited(user, token))
            .unwrap_or(false)
    }

    /// Returns the effective per-epoch spend limit for `user` on `token`.
    ///
    /// If no limit has been configured, the non-zero `default_limit` is
    /// returned. A configured limit of `0` means no spend is allowed.
    pub fn spend_limit(env: Env, user: Address, token: Address) -> i128 {
        env.storage()
            .persistent()
            .get(&DataKey::SpendLimit(user, token))
            .unwrap_or_else(|| Self::default_limit(env))
    }

    pub fn spent_this_epoch(env: Env, user: Address, token: Address) -> i128 {
        let epoch = Self::current_epoch(env.clone());
        env.storage()
            .persistent()
            .get(&DataKey::Spent(user, token, epoch))
            .unwrap_or(0)
    }

    pub fn deposit_balance(env: Env, sponsor: Address, token: Address) -> i128 {
        env.storage()
            .persistent()
            .get(&DataKey::Deposit(sponsor, token))
            .unwrap_or(0)
    }

    /// Allowlist a `(contract, function_name)` target that `sponsor` is
    /// permitted to sponsor invocations for. Owner-only.
    pub fn set_allowed_target(
        env: Env,
        sponsor: Address,
        contract: Address,
        function_name: Symbol,
    ) -> Result<(), PaymasterError> {
        let owner: Address = env.storage().instance().get(&DataKey::Owner).unwrap();
        owner.require_auth();
        env.storage().persistent().set(
            &DataKey::AllowedTarget(sponsor, contract, function_name),
            &true,
        );
        Ok(())
    }

    /// Remove a previously allowlisted `(contract, function_name)` target for
    /// `sponsor`. Owner-only.
    pub fn remove_allowed_target(
        env: Env,
        sponsor: Address,
        contract: Address,
        function_name: Symbol,
    ) -> Result<(), PaymasterError> {
        let owner: Address = env.storage().instance().get(&DataKey::Owner).unwrap();
        owner.require_auth();
        env.storage()
            .persistent()
            .remove(&DataKey::AllowedTarget(sponsor, contract, function_name));
        Ok(())
    }

    /// Returns whether `sponsor` is allowlisted to sponsor `(contract, function_name)`.
    pub fn is_allowed_target(
        env: Env,
        sponsor: Address,
        contract: Address,
        function_name: Symbol,
    ) -> bool {
        env.storage()
            .persistent()
            .get(&DataKey::AllowedTarget(sponsor, contract, function_name))
            .unwrap_or(false)
    }

    pub fn deposit(
        env: Env,
        sponsor: Address,
        token: Address,
        amount: i128,
    ) -> Result<i128, PaymasterError> {
        sponsor.require_auth();
        if amount <= 0 {
            return Err(PaymasterError::InvalidAmount);
        }

        let token_client = token::Client::new(&env, &token);
        token_client.transfer(&sponsor, &env.current_contract_address(), &amount);

        let key = DataKey::Deposit(sponsor.clone(), token.clone());
        let current: i128 = env.storage().persistent().get(&key).unwrap_or(0);
        let updated = current
            .checked_add(amount)
            .ok_or(PaymasterError::Overflow)?;
        env.storage().persistent().set(&key, &updated);

        event_schema::publish(
            &env,
            Symbol::new(&env, "paymaster"),
            Symbol::new(&env, "deposit"),
            &sponsor,
            (token, amount, updated),
        );

        Ok(updated)
    }

    /// Sponsor an invocation of `function_name` on `contract` on behalf of `user`.
    ///
    /// User consent: the `user` whose per-epoch allowance is consumed must
    /// authorize this call (`user.require_auth()`), so a sponsor cannot spend
    /// a user's allowance without the user's explicit consent. The sponsor
    /// must also authorize the call (`sponsor.require_auth()`), and the
    /// `(contract, function_name)` target must be allowlisted for the sponsor
    /// via `set_allowed_target`.
    pub fn sponsor_invocation(
        env: Env,
        sponsor: Address,
        user: Address,
        contract: Address,
        function_name: Symbol,
        token: Address,
        max_fee: i128,
    ) -> Result<i128, PaymasterError> {
        sponsor.require_auth();
        user.require_auth();

        if max_fee <= 0 {
            return Err(PaymasterError::InvalidAmount);
        }

        let allowed: bool = env
            .storage()
            .persistent()
            .get(&DataKey::AllowedTarget(
                sponsor.clone(),
                contract,
                function_name,
            ))
            .unwrap_or(false);
        if !allowed {
            return Err(PaymasterError::TargetNotAllowed);
        }

        let deposit_key = DataKey::Deposit(sponsor.clone(), token.clone());
        let balance: i128 = env.storage().persistent().get(&deposit_key).unwrap_or(0);
        if balance < max_fee {
            return Err(PaymasterError::InsufficientDeposit);
        }

        let epoch = Self::current_epoch(env.clone());
        let spent_key = DataKey::Spent(user.clone(), token.clone(), epoch);
        let spent: i128 = env.storage().persistent().get(&spent_key).unwrap_or(0);

        let unlimited: bool = env
            .storage()
            .persistent()
            .get(&DataKey::Unlimited(user.clone(), token.clone()))
            .unwrap_or(false);

        if !unlimited {
            let limit: i128 = Self::spend_limit(env.clone(), user.clone(), token.clone());
            if spent + max_fee > limit {
                return Err(PaymasterError::SpendLimitExceeded);
            }
        }

        let new_balance = balance
            .checked_sub(max_fee)
            .ok_or(PaymasterError::Underflow)?;

        env.storage().persistent().set(&deposit_key, &new_balance);
        env.storage().persistent().set(&spent_key, &new_spent);

        event_schema::publish(
            &env,
            Symbol::new(&env, "paymaster"),
            Symbol::new(&env, "sponsor"),
            &user,
            (sponsor, token, max_fee, epoch),
        );

        Ok(max_fee)
    }

    pub fn withdraw(env: Env, token: Address, amount: i128) -> i128 {
        let owner: Address = env.storage().instance().get(&DataKey::Owner).unwrap();
        owner.require_auth();

        if amount <= 0 {
            panic!("invalid amount");
        }

        let token_client = token::Client::new(&env, &token);
        token_client.transfer(&env.current_contract_address(), &owner, &amount);

        event_schema::publish(
            &env,
            Symbol::new(&env, "paymaster"),
            Symbol::new(&env, "withdraw"),
            &owner,
            (token, amount),
        );

        amount
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use soroban_sdk::testutils::Events;
    use soroban_sdk::{vec, Env, IntoVal, String, Symbol, Val};

    fn setup() -> (Env, PaymasterClient<'static>, Address, Address) {
        let env = Env::default();
        env.mock_all_auths();
        let contract_id = env.register_contract(None, Paymaster);
        let client = PaymasterClient::new(&env, &contract_id);
        let owner = Address::generate(&env);
        let token_admin = Address::generate(&env);
        let token_id = env.register_stellar_asset_contract(token_admin);
        client.initialize(&owner, &100);
        (env, client, owner, token_id)
    }

    #[test]
    fn unset_limit_uses_non_zero_default() {
        let (env, client, _owner, token) = setup();
        let user = Address::generate(&env);
        assert_eq!(client.spend_limit(&user, &token), DEFAULT_SPEND_LIMIT);
        assert!(client.spend_limit(&user, &token) > 0);
    }

    #[test]
    fn unset_limit_does_not_allow_unlimited_spend() {
        let (env, client, _owner, token) = setup();
        let sponsor = Address::generate(&env);
        let user = Address::generate(&env);
        let token_client = token::StellarAssetClient::new(&env, &token);
        token_client.mint(&sponsor, &(DEFAULT_SPEND_LIMIT * 2));
        client.deposit(&sponsor, &token, &(DEFAULT_SPEND_LIMIT * 2));

        let res = client.try_sponsor_invocation(
            &sponsor,
            &user,
            &Address::generate(&env),
            &Symbol::new(&env, "fn"),
            &token,
            &(DEFAULT_SPEND_LIMIT + 1),
        );
        assert_eq!(res, Err(Ok(PaymasterError::SpendLimitExceeded)));
    }

    #[test]
    fn zero_limit_does_not_mean_unlimited() {
        let (env, client, _owner, token) = setup();
        let sponsor = Address::generate(&env);
        let user = Address::generate(&env);
        let token_client = token::StellarAssetClient::new(&env, &token);
        token_client.mint(&sponsor, &1000);
        client.deposit(&sponsor, &token, &1000);
        client.set_spend_limit(&user, &token, &0);

        let res = client.try_sponsor_invocation(
            &sponsor,
            &user,
            &Address::generate(&env),
            &Symbol::new(&env, "fn"),
            &token,
            &1,
        );
        assert_eq!(res, Err(Ok(PaymasterError::SpendLimitExceeded)));
    }

    #[test]
    fn unlimited_flag_allows_spend() {
        let (env, client, _owner, token) = setup();
        let sponsor = Address::generate(&env);
        let user = Address::generate(&env);
        let token_client = token::StellarAssetClient::new(&env, &token);
        token_client.mint(&sponsor, &(DEFAULT_SPEND_LIMIT * 2));
        client.deposit(&sponsor, &token, &(DEFAULT_SPEND_LIMIT * 2));
        client.set_unlimited(&user, &token, &true);

        let fee = client.sponsor_invocation(
            &sponsor,
            &user,
            &Address::generate(&env),
            &Symbol::new(&env, "fn"),
            &token,
            &(DEFAULT_SPEND_LIMIT + 1),
        );
        assert_eq!(fee, DEFAULT_SPEND_LIMIT + 1);
    }

    #[test]
    fn zero_epoch_length_rejected() {
        let env = Env::default();
        env.mock_all_auths();
        let contract_id = env.register_contract(None, Paymaster);
        let client = PaymasterClient::new(&env, &contract_id);
        let owner = Address::generate(&env);
        let res = client.try_initialize(&owner, &0);
        assert_eq!(res, Err(Ok(PaymasterError::InvalidEpochLength)));
    }

    #[test]
    fn set_epoch_length_rejects_zero_and_out_of_range() {
        let (env, client, _owner, _token) = setup();
        assert_eq!(
            client.try_set_epoch_length(&0),
            Err(Ok(PaymasterError::InvalidEpochLength))
        );
        assert_eq!(
            client.try_set_epoch_length(&(MAX_EPOCH_LENGTH + 1)),
            Err(Ok(PaymasterError::InvalidEpochLength))
        );
        client.set_epoch_length(&50);
        assert_eq!(client.epoch_length(), 50);
    }

    #[test]
    fn deposit_emits_event() {
        let (env, client, _owner, token) = setup();
        let sponsor = Address::generate(&env);
        let token_client = token::StellarAssetClient::new(&env, &token);
        token_client.mint(&sponsor, &1000);
        client.deposit(&sponsor, &token, &1000);

        let events = env.events().all();
        let last = events.last().unwrap();
        assert_eq!(
            last.1,
            vec![
                &env,
                Symbol::new(&env, "paymaster").into_val(&env),
                Symbol::new(&env, "deposit").into_val(&env),
            ]
        );
        let payload: Val = (token, 1000i128, 1000i128).into_val(&env);
        assert_eq!(last.2, payload);
    }

    #[test]
    fn withdraw_emits_event() {
        let (env, client, owner, token) = setup();
        let sponsor = Address::generate(&env);
        let token_client = token::StellarAssetClient::new(&env, &token);
        token_client.mint(&sponsor, &1000);
        client.deposit(&sponsor, &token, &1000);
        client.withdraw(&token, &500);

        let events = env.events().all();
        let last = events.last().unwrap();
        assert_eq!(
            last.1,
            vec![
                &env,
                Symbol::new(&env, "paymaster").into_val(&env),
                Symbol::new(&env, "withdraw").into_val(&env),
            ]
        );
        let payload: Val = (token, 500i128).into_val(&env);
        assert_eq!(last.2, payload);
        let _ = owner;
    }

    #[test]
    fn set_spend_limit_emits_event() {
        let (env, client, _owner, token) = setup();
        let user = Address::generate(&env);
        client.set_spend_limit(&user, &token, &250);

        let events = env.events().all();
        let last = events.last().unwrap();
        assert_eq!(
            last.1,
            vec![
                &env,
                Symbol::new(&env, "paymaster").into_val(&env),
                Symbol::new(&env, "set_limit").into_val(&env),
            ]
        );
        let payload: Val = (token, 250i128).into_val(&env);
        assert_eq!(last.2, payload);
    }

    #[test]
    fn set_epoch_length_emits_event() {
        let (env, client, _owner, _token) = setup();
        client.set_epoch_length(&200);

        let events = env.events().all();
        let last = events.last().unwrap();
        assert_eq!(
            last.1,
            vec![
                &env,
                Symbol::new(&env, "paymaster").into_val(&env),
                Symbol::new(&env, "set_epoch_length").into_val(&env),
            ]
        );
        let payload: Val = (200u32,).into_val(&env);
        assert_eq!(last.2, payload);
    }
}
