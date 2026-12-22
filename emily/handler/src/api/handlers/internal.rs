//! Handlers for internal endpoints.

use serde::{Deserialize, Serialize};
use tracing::{debug, error, info, warn};
use warp::http::StatusCode;

use crate::api::models::chainstate::Chainstate;
use crate::common::error::{Error, Inconsistency};
use crate::context::EmilyContext;
use crate::database::accessors;
use crate::database::entries::chainstate::{ApiStatus, ChainstateEntry};
use crate::database::entries::deposit::DepositEntryKey;
use crate::database::entries::withdrawal::WithdrawalEntryKey;

const MAX_SET_API_STATE_ATTEMPTS_DURING_REORG: u32 = 20;
const ENTRY_UPDATE_RETRIES: u32 = 4;

/// Request for executing a reorg.
#[derive(Debug, Deserialize, Serialize)]
pub struct ExecuteReorgRequest {
    /// New canonical chainstate tip.
    pub canonical_tip: Chainstate,
    /// Conflicting chainstates.
    pub conflicting_chainstates: Vec<Chainstate>,
}

/// Sets the api status to the provided status.
///
/// Setting `Reorg` to the tip of the reorg in progress resumes it, and
/// `Stable` is only set by the reorg in progress; otherwise it's a no-op.
async fn set_api_state_status(context: &EmilyContext, new_status: &ApiStatus) -> Result<(), Error> {
    for attempt_number in 0..MAX_SET_API_STATE_ATTEMPTS_DURING_REORG {
        let original_api_state = accessors::get_api_state(context).await?;
        let mut api_state = original_api_state.clone();

        // Update the api status.
        api_state.api_status = match (new_status, &original_api_state.api_status) {
            (ApiStatus::Reorg(_), ApiStatus::Stable(_)) => new_status.clone(),
            // Compare only `.key` (stacks height and hash) since old chainstate entries lack
            // `bitcoin_block_height`. A Stacks block always has the same Bitcoin height, so
            // ignoring it prevents false mismatches for old data.
            (ApiStatus::Reorg(new_reorg_tip), ApiStatus::Reorg(current_reorg_tip)) => {
                if new_reorg_tip.key == current_reorg_tip.key {
                    return Ok(());
                }
                let message =
                    "Trying to reorg with new chaintip while the API is already reorganizing";
                warn!(?new_reorg_tip, ?current_reorg_tip, message);
                return Err(Error::InconsistentState(Inconsistency::ItemUpdate(message)));
            }
            (ApiStatus::Stable(new_tip), ApiStatus::Reorg(current_reorg_tip))
                if new_tip.key == current_reorg_tip.key =>
            {
                new_status.clone()
            }
            // A late attempt must not move the tip back.
            (ApiStatus::Stable(_), _) => return Ok(()),
        };

        debug!(
            ?api_state,
            ?original_api_state,
            attempt = %attempt_number,
            max_attempts = %MAX_SET_API_STATE_ATTEMPTS_DURING_REORG,
            "Changing the API state"
        );

        // Attempt to set the API state.
        match accessors::set_api_state(context, &api_state).await {
            // We successfully set the API state.
            Ok(()) => {
                info!(?api_state, "Successfully set api state.");
                return Ok(());
            }
            // Retry if there was a version conflict.
            Err(Error::VersionConflict(error)) => {
                warn!(%error, ?api_state, "Failed to update API state, retrying")
            }
            // If some other error occurred then return from here; this shouldn't
            // happen and something has actually gone wrong.
            e @ Err(_) => e?,
        }
    }
    // Return.
    Err(Error::InternalServer)
}

/// Handler that executes a reorg.
///
/// This function isn't intended to be exposed into any specific endpoint
/// outside of what could maybe be a testing endpoint one day. It handles
/// the internal requests to execute a reorg.
///
/// Every step can be rerun, so a failed reorg is resumed by calling this
/// again with the same tip.
pub async fn execute_reorg_handler(
    context: &EmilyContext,
    request: ExecuteReorgRequest,
) -> Result<impl warp::reply::Reply, Error> {
    info!(
        stacks_canonical_chain_tip = ?request.canonical_tip,
        conflicting_blocks_start = ?request.conflicting_chainstates.first(),
        conflicting_blocks_end = ?request.conflicting_chainstates.last(),
        "Executing a reorg request"
    );
    let tip = &request.canonical_tip;
    let tip_entry: ChainstateEntry = tip.clone().into();

    set_api_state_status(context, &ApiStatus::Reorg(tip_entry.clone())).await?;

    // We have control of the API at this point. For each entry of the deposit
    // and withdrawal table we'll wipe out all the history that's no longer relevant.
    let deposits = accessors::get_all_deposit_entries_modified_from_height(
        context,
        tip.stacks_block_height,
        None,
    )
    .await?;
    for deposit in deposits {
        // Skip deposits an earlier attempt already reorganized.
        if is_on_tip(
            deposit.key.last_update_height,
            &deposit.last_update_block_hash,
            tip,
        ) {
            continue;
        }
        ensure_reorganizing_around(context, &tip_entry).await?;
        let key = deposit.primary_index_key;
        match reorganize_deposit(context, &key, tip).await {
            Ok(()) => debug!(?key, "Reorganized deposit"),
            Err(error) if is_retryable(&error) => return Err(error),
            Err(error) => error!(%error, ?key, "Skipping deposit that could not be reorganized"),
        }
    }

    let withdrawals = accessors::get_all_withdrawal_entries_modified_from_height(
        context,
        tip.stacks_block_height,
        None,
    )
    .await?;
    for withdrawal in withdrawals {
        // Skip withdrawals an earlier attempt already reorganized.
        if is_on_tip(
            withdrawal.key.last_update_height,
            &withdrawal.last_update_block_hash,
            tip,
        ) {
            continue;
        }
        ensure_reorganizing_around(context, &tip_entry).await?;
        let key = withdrawal.primary_index_key;
        match reorganize_withdrawal(context, &key, tip).await {
            Ok(()) => debug!(?key, "Reorganized withdrawal"),
            Err(error) if is_retryable(&error) => return Err(error),
            Err(error) => error!(%error, ?key, "Skipping withdrawal that could not be reorganized"),
        }
    }

    // Record the new tip so a retry of it doesn't reorg again.
    ensure_reorganizing_around(context, &tip_entry).await?;
    accessors::replace_chainstate_entry(context, &tip_entry).await?;
    set_api_state_status(context, &ApiStatus::Stable(tip_entry)).await?;

    // All good.
    Ok(warp::reply::with_status(
        warp::reply(),
        StatusCode::NO_CONTENT,
    ))
}

/// Whether an entry's latest update is the reorg tip itself.
fn is_on_tip(last_update_height: u64, last_update_block_hash: &str, tip: &Chainstate) -> bool {
    last_update_height == tip.stacks_block_height && last_update_block_hash == tip.stacks_block_hash
}

/// Errors a retry may fix. The rest would fail the same way every time.
fn is_retryable(error: &Error) -> bool {
    matches!(
        error,
        Error::TooManyInternalRetries
            | Error::AwsSdkDynamoDbGetItem(_)
            | Error::AwsSdkDynamoDbPutItem(_)
    )
}

/// Errors if another attempt already finished this reorg.
async fn ensure_reorganizing_around(
    context: &EmilyContext,
    tip: &ChainstateEntry,
) -> Result<(), Error> {
    match accessors::get_api_state(context).await?.api_status {
        ApiStatus::Reorg(reorg_tip) if reorg_tip.key == tip.key => Ok(()),
        _ => Err(Error::InconsistentState(Inconsistency::ItemUpdate(
            "The reorg is no longer in progress",
        ))),
    }
}

/// Wipes the history of a deposit above the reorg tip.
async fn reorganize_deposit(
    context: &EmilyContext,
    key: &DepositEntryKey,
    tip: &Chainstate,
) -> Result<(), Error> {
    for attempt in 0..ENTRY_UPDATE_RETRIES {
        let mut entry = accessors::get_deposit_entry(context, key).await?;
        entry.reorganize_around(tip)?;
        match accessors::set_deposit_entry(context, &mut entry).await {
            Err(Error::VersionConflict(error)) => warn!(
                %error,
                ?key,
                %attempt,
                max_attempts = %ENTRY_UPDATE_RETRIES,
                "Encountered race condition in updating entry",
            ),
            result => return result,
        }
    }
    Err(Error::TooManyInternalRetries)
}

/// Wipes the history of a withdrawal above the reorg tip.
async fn reorganize_withdrawal(
    context: &EmilyContext,
    key: &WithdrawalEntryKey,
    tip: &Chainstate,
) -> Result<(), Error> {
    for attempt in 0..ENTRY_UPDATE_RETRIES {
        let mut entry = accessors::get_withdrawal_entry_by_key(context, key).await?;
        entry.reorganize_around(tip)?;
        match accessors::set_withdrawal_entry(context, &mut entry).await {
            Err(Error::VersionConflict(error)) => warn!(
                %error,
                ?key,
                %attempt,
                max_attempts = %ENTRY_UPDATE_RETRIES,
                "Encountered race condition in updating entry",
            ),
            result => return result,
        }
    }
    Err(Error::TooManyInternalRetries)
}

// TODO: Unit tests.
