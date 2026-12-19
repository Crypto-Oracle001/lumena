#![no_std]

use soroban_sdk::{
    contract, contracterror, contractimpl, contracttype, Address, Env, Symbol,
};

/// Number of seconds in a rolling window (24 hours).
const WINDOW_SECONDS: u64 = 24 * 60 * 60;

/// Delay applied to master-key limit changes (24 hours).
const LIMIT_CHANGE_DELAY: u64 = 24 * 60 * 60;

/// Number of fixed hourly buckets covering the rolling window.
const BUCKET_COUNT: u64 = 24;

/// Length of a single bucket in seconds.
const BUCKET_SECONDS: u64 = WINDOW_SECONDS / BUCKET_COUNT;

#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq, PartialOrd, Ord)]
#[repr(u32)]
pub enum Error {
    AlreadyInitialized = 1,
    NotInitialized = 2,
    Unauthorized = 3,
    ExceedsAllowance = 4,
    InvalidAmount = 5,
    NoPendingLimit = 6,
    DelayNotElapsed = 7,
    TimelockNotExpired = 9,
    LimitIncreaseRejected = 10,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PendingLimit {
    pub limit: i128,
    pub effective_time: u64,
}

#[contracttype]
#[derive(Clone)]
pub enum DataKey {
    Master,
    Limit(Address, Address),
    Pending(Address, Address),
    Bucket(Address, Address, u64),
}

#[contract]
pub struct SpendPolicyContract;

#[contractimpl]
impl SpendPolicyContract {
    /// Initialize the contract with the master key that can adjust limits.
    pub fn initialize(env: Env, master: Address) -> Result<(), Error> {
        if env.storage().instance().has(&DataKey::Master) {
            return Err(Error::AlreadyInitialized);
        }
        master.require_auth();
        env.storage().instance().set(&DataKey::Master, &master);
        Ok(())
    }

    /// Return the current master key.
    pub fn master(env: Env) -> Result<Address, Error> {
        env.storage()
            .instance()
            .get(&DataKey::Master)
            .ok_or(Error::NotInitialized)
    }

    /// Set the daily limit for (asset, account) immediately. Only the master
    /// key may call this. Immediate increases are rejected: a limit may only
    /// be set for the first time or lowered, so raises must go through the
    /// timelocked [`Self::schedule_limit`] path.
    ///
    /// Emits a `limit_set` event on the `spend_policy` topic with data
    /// `(asset, account, old_limit, new_limit)`, where `old_limit` is `0`
    /// when no limit was previously configured.
    pub fn set_limit(
        env: Env,
        asset: Address,
        account: Address,
        limit: i128,
    ) -> Result<(), Error> {
        let master = Self::master(env.clone())?;
        master.require_auth();
        if limit < 0 {
            return Err(Error::InvalidAmount);
        }
        let key = DataKey::Limit(asset.clone(), account.clone());
        let current: Option<i128> = env.storage().persistent().get(&key);
        let old_limit = current.unwrap_or(0);
        if let Some(current) = current {
            if limit > current {
                return Err(Error::LimitIncreaseRejected);
            }
        }
        env.storage().persistent().set(&key, &limit);

        event_schema::publish(
            &env,
            Symbol::new(&env, "spend_policy"),
            Symbol::new(&env, "limit_set"),
            &account,
            (asset, old_limit, limit),
        );

        Ok(())
    }

    /// Get the currently active daily limit for (asset, account).
    pub fn get_limit(env: Env, asset: Address, account: Address) -> i128 {
        env.storage()
            .persistent()
            .get(&DataKey::Limit(asset, account))
            .unwrap_or(0)
    }

    /// Schedule a limit change that takes effect 24 hours from now.
    ///
    /// Emits a `limit_sched` event on the `spend_policy` topic with data
    /// `(asset, account, old_limit, new_limit, effective_time)`, where
    /// `old_limit` is the currently active limit (or `0` if none).
    pub fn schedule_limit(
        env: Env,
        asset: Address,
        account: Address,
        limit: i128,
    ) -> Result<(), Error> {
        let master = Self::master(env.clone())?;
        master.require_auth();
        if limit < 0 {
            return Err(Error::InvalidAmount);
        }
        let old_limit = Self::get_limit(env.clone(), asset.clone(), account.clone());
        let effective_time = env.ledger().timestamp() + LIMIT_CHANGE_DELAY;
        let pending = PendingLimit {
            limit,
            effective_time,
        };
        env.storage()
            .persistent()
            .set(&DataKey::Pending(asset.clone(), account.clone()), &pending);

        event_schema::publish(
            &env,
            Symbol::new(&env, "spend_policy"),
            Symbol::new(&env, "limit_sched"),
            &account,
            (asset, old_limit, limit, effective_time),
        );

        Ok(())
    }

    /// Get the pending limit change for (asset, account), if any.
    pub fn get_pending_limit(
        env: Env,
        asset: Address,
        account: Address,
    ) -> Option<PendingLimit> {
        env.storage()
            .persistent()
            .get(&DataKey::Pending(asset, account))
    }

    /// Apply a scheduled limit change once its 24-hour delay has elapsed.
    ///
    /// Emits a `limit_applied` event on the `spend_policy` topic with data
    /// `(asset, account, old_limit, new_limit)`, where `old_limit` is the
    /// limit that was active before the change was applied.
    pub fn apply_pending_limit(
        env: Env,
        asset: Address,
        account: Address,
    ) -> Result<i128, Error> {
        let pending: PendingLimit = env
            .storage()
            .persistent()
            .get(&DataKey::Pending(asset.clone(), account.clone()))
            .ok_or(Error::NoPendingLimit)?;

        if env.ledger().timestamp() < pending.effective_time {
            return Err(Error::TimelockNotExpired);
        }

        let old_limit = Self::get_limit(env.clone(), asset.clone(), account.clone());

        env.storage()
            .persistent()
            .set(&DataKey::Limit(asset.clone(), account.clone()), &pending.limit);
        env.storage()
            .persistent()
            .remove(&DataKey::Pending(asset.clone(), account.clone()));

        event_schema::publish(
            &env,
            Symbol::new(&env, "spend_policy"),
            Symbol::new(&env, "limit_applied"),
            &account,
            (asset, old_limit, pending.limit),
        );

        Ok(pending.limit)
    }

    /// Compute the amount consumed within the rolling 24-hour window.
    pub fn consumed(env: Env, asset: Address, account: Address) -> i128 {
        let now = env.ledger().timestamp();
        Self::window_total(&env, &asset, &account, now)
    }

    /// Compute the remaining allowance within the rolling 24-hour window.
    pub fn remaining(env: Env, asset: Address, account: Address) -> i128 {
        let limit = Self::get_limit(env.clone(), asset.clone(), account.clone());
        let consumed = Self::consumed(env, asset, account);
        let remaining = limit - consumed;
        if remaining < 0 {
            0
        } else {
            remaining
        }
    }

    /// Record a spend for (asset, account), enforcing the rolling 24-hour limit.
    pub fn spend(
        env: Env,
        asset: Address,
        account: Address,
        amount: i128,
    ) -> Result<i128, Error> {
        account.require_auth();
        if amount <= 0 {
            return Err(Error::InvalidAmount);
        }

        let now = env.ledger().timestamp();
        let limit = Self::get_limit(env.clone(), asset.clone(), account.clone());

        let consumed = Self::window_total(&env, &asset, &account, now);

        let remaining = limit - consumed;
        if amount > remaining {
            return Err(Error::ExceedsAllowance);
        }

        let bucket = now / BUCKET_SECONDS;
        let key = DataKey::Bucket(asset.clone(), account.clone(), bucket);
        let current: i128 = env.storage().persistent().get(&key).unwrap_or(0);
        env.storage().persistent().set(&key, &(current + amount));

        event_schema::publish(
            &env,
            Symbol::new(&env, "spend_policy"),
            Symbol::new(&env, "spend"),
            &account,
            (asset, amount, now),
        );

        Ok(remaining - amount)
    }

    /// Sum the fixed set of buckets that fall inside the rolling 24-hour
    /// window ending at `now`. Expired buckets are cleared as they are
    /// encountered, so work is bounded by `BUCKET_COUNT` regardless of how
    /// many spends have occurred.
    fn window_total(env: &Env, asset: &Address, account: &Address, now: u64) -> i128 {
        let current_bucket = now / BUCKET_SECONDS;
        let mut total: i128 = 0;
        for offset in 0..BUCKET_COUNT {
            let bucket = current_bucket.saturating_sub(offset);
            let key = DataKey::Bucket(asset.clone(), account.clone(), bucket);
            let stored: Option<i128> = env.storage().persistent().get(&key);
            if let Some(value) = stored {
                if offset + 1 >= BUCKET_COUNT {
                    // Bucket has rolled out of the window; drop it.
                    env.storage().persistent().remove(&key);
                } else {
                    total += value;
                }
            }
        }
        total
    }
}

#[cfg(test)]
mod test;
