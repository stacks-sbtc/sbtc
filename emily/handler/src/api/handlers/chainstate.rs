//! Handlers for chainstate endpoints.
use crate::{
    api::{
        handlers::internal::{ExecuteReorgRequest, execute_reorg_handler},
        models::chainstate::Chainstate,
    },
    common::{
        NO_REORG_DEPTH,
        error::{Error, Inconsistency},
    },
    context::EmilyContext,
    database::{
        accessors,
        entries::chainstate::{ApiStatus, ChainstateEntry},
    },
};
use tracing::{debug, info, instrument, warn};
use warp::http::StatusCode;
use warp::reply::{Reply, json, with_status};

// TODO(TBD): Add conflict handling to the chainstate endpoint.

/// Get chain tip handler.
#[utoipa::path(
    get,
    operation_id = "getChainTip",
    path = "/chainstate",
    tag = "chainstate",
    responses(
        (status = 200, description = "Chain tip retrieved successfully", body = Chainstate),
        (status = 404, description = "Address not found", body = ErrorResponse),
        (status = 405, description = "Method not allowed", body = ErrorResponse),
        (status = 500, description = "Internal server error", body = ErrorResponse)
    )
)]
#[instrument(skip(context))]
pub async fn get_chain_tip(context: EmilyContext) -> impl warp::reply::Reply {
    debug!("Attempting to get chain tip");
    // Internal handler so `?` can be used correctly while still returning a reply.
    async fn handler(context: EmilyContext) -> Result<impl warp::reply::Reply, Error> {
        // TODO(390): Handle multiple being in the tip list here.
        let api_state = accessors::get_api_state(&context).await?;
        let chaintip: Chainstate = api_state.chaintip().into();
        Ok(with_status(json(&chaintip), StatusCode::OK))
    }
    // Handle and respond.
    handler(context)
        .await
        .map_or_else(Reply::into_response, Reply::into_response)
}

/// Get chainstate handler.
#[utoipa::path(
    get,
    operation_id = "getChainstateAtHeight",
    path = "/chainstate/{height}",
    params(
        ("height" = u64, Path, description = "Height of the blockchain data to receive."),
    ),
    tag = "chainstate",
    responses(
        (status = 200, description = "Chainstate retrieved successfully", body = Chainstate),
        (status = 400, description = "Invalid request body", body = ErrorResponse),
        (status = 404, description = "Address not found", body = ErrorResponse),
        (status = 405, description = "Method not allowed", body = ErrorResponse),
        (status = 500, description = "Internal server error", body = ErrorResponse)
    )
)]
#[instrument(skip(context))]
pub async fn get_chainstate_at_height(
    height: u64,
    context: EmilyContext,
) -> impl warp::reply::Reply {
    debug!("Attempting to get chainstate at height: {height:?}");
    // Internal handler so `?` can be used correctly while still returning a reply.
    async fn handler(context: EmilyContext, height: u64) -> Result<impl warp::reply::Reply, Error> {
        // Get chainstate at height.
        let chainstate: Chainstate = accessors::get_chainstate_entry_at_height(&context, &height)
            .await?
            .into();
        // Respond.
        Ok(with_status(json(&chainstate), StatusCode::OK))
    }
    // Handle and respond.
    handler(context, height)
        .await
        .map_or_else(Reply::into_response, Reply::into_response)
}

/// Set chainstate handler.
#[utoipa::path(
    post,
    operation_id = "setChainstate",
    path = "/chainstate",
    tag = "chainstate",
    request_body = Chainstate,
    responses(
        (status = 201, description = "Chainstate updated successfully", body = Chainstate),
        (status = 400, description = "Invalid request body", body = ErrorResponse),
        (status = 404, description = "Address not found", body = ErrorResponse),
        (status = 405, description = "Method not allowed", body = ErrorResponse),
        (status = 500, description = "Internal server error", body = ErrorResponse)
    ),
    security(("ApiGatewayKey" = []))
)]
#[instrument(skip(context))]
pub async fn set_chainstate(body: Chainstate, context: EmilyContext) -> impl warp::reply::Reply {
    debug!("Attempting to set chainstate: {body:?}");
    // Internal handler so `?` can be used correctly while still returning a reply.
    async fn handler(
        context: EmilyContext,
        body: Chainstate,
    ) -> Result<impl warp::reply::Reply, Error> {
        // Convert body to the correct type.
        let chainstate: Chainstate = body;
        add_chainstate_entry_or_reorg(&context, &chainstate).await?;
        // Respond.
        Ok(with_status(json(&chainstate), StatusCode::CREATED))
    }
    // Handle and respond.
    handler(context, body)
        .await
        .map_err(|error| {
            warn!("Failed to set chainstate with error: {}", error);
            error
        })
        .map_or_else(Reply::into_response, Reply::into_response)
}

/// Update chainstate handler.
#[utoipa::path(
    put,
    operation_id = "updateChainstate",
    path = "/chainstate",
    tag = "chainstate",
    request_body = Chainstate,
    responses(
        (status = 201, description = "Chainstate updated successfully", body = Chainstate),
        (status = 400, description = "Invalid request body", body = ErrorResponse),
        (status = 404, description = "Address not found", body = ErrorResponse),
        (status = 405, description = "Method not allowed", body = ErrorResponse),
        (status = 500, description = "Internal server error", body = ErrorResponse)
    ),
    security(("ApiGatewayKey" = []))
)]
#[instrument(skip(context))]
pub async fn update_chainstate(
    request: Chainstate,
    context: EmilyContext,
) -> impl warp::reply::Reply {
    debug!("Attempting to update chainstate: {request:?}");
    // Internal handler so `?` can be used correctly while still returning a reply.
    async fn handler(
        context: EmilyContext,
        body: Chainstate,
    ) -> Result<impl warp::reply::Reply, Error> {
        // Convert body to the correct type.
        let chainstate: Chainstate = body;
        add_chainstate_entry_or_reorg(&context, &chainstate).await?;
        // Respond.
        Ok(with_status(json(&chainstate), StatusCode::CREATED))
    }
    // Handle and respond.
    handler(context, request)
        .await
        .map_or_else(Reply::into_response, Reply::into_response)
}

/// Adds the chainstate to the table, and reorganizes the API if there's a
/// conflict that suggests it needs a reorg in order for this entry to be
/// consistent.
///
/// TODO(TBD): Consider moving this logic into database accessor structures.
pub async fn add_chainstate_entry_or_reorg(
    context: &EmilyContext,
    chainstate: &Chainstate,
) -> Result<(), Error> {
    // Finish a reorg that an earlier attempt left in progress.
    if let ApiStatus::Reorg(reorg_tip) = accessors::get_api_state(context).await?.api_status {
        let execute_reorg_request = ExecuteReorgRequest {
            canonical_tip: reorg_tip.into(),
            conflicting_chainstates: Vec::new(),
        };
        execute_reorg_handler(context, execute_reorg_request)
            .await
            .inspect_err(|error| warn!(%error, "Failed resuming reorg"))?;
    }

    // We don't want to reorg when given an old chainstate, because it is
    // unlikely that an actual reorg has taken place. It's much more likely
    // that something else is going on instead, such as Emily being connected
    // to a stacks node that has not fully synced with the canonical
    // stacks blockchain.
    let new_bitcoin_tip_height = chainstate.bitcoin_block_height;
    let current_bitcoin_tip_height = accessors::get_api_state(context)
        .await?
        .chaintip()
        .bitcoin_height;

    if let (Some(current_bitcoin_tip_height), Some(new_bitcoin_tip_height)) =
        (current_bitcoin_tip_height, new_bitcoin_tip_height)
        && new_bitcoin_tip_height < current_bitcoin_tip_height.saturating_sub(NO_REORG_DEPTH)
    {
        tracing::warn!(
            %new_bitcoin_tip_height,
            %current_bitcoin_tip_height,
            "Will not add chainstate with bitcoin tip height that is too old from the current bitcoin tip height"
        );
        return Ok(());
    }

    // Get chainstate as entry.
    let entry: ChainstateEntry = chainstate.clone().into();
    debug!("Attempting to add chainstate: {entry:?}");
    match accessors::add_chainstate_entry_with_retry(context, &entry, 15).await {
        Err(Error::InconsistentState(Inconsistency::Chainstates(conflicting_chainstates))) => {
            info!("Inconsistent chainstate found; attempting reorg for {entry:?}");
            let execute_reorg_request = ExecuteReorgRequest {
                canonical_tip: chainstate.clone(),
                conflicting_chainstates,
            };

            // Execute the reorg.
            execute_reorg_handler(context, execute_reorg_request)
                .await
                .inspect_err(|error| warn!(%error, "Failed executing reorg"))?;
        }
        e @ Err(_) => return e,
        _ => {}
    };
    // Return.
    Ok(())
}

// TODO(393): Add handler unit tests.
