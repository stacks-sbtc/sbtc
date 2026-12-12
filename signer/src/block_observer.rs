//! # Block observer
//!
//! This module contains the block observer implementation for the sBTC signer.
//! The block observer is responsible for populating the signer database with
//! information from the Bitcoin and Stacks blockchains, and notifying
//! the signer event loop whenever the state has been updated.
//!
//! The following information is extracted by the block observer:
//! - Bitcoin blocks
//! - Stacks blocks
//! - Deposit requests
//! - sBTC transactions
//! - Withdraw requests
//! - Deposit accept transactions
//! - Withdraw accept transactions
//! - Withdraw reject transactions
//! - Update signer set transactions
//! - Set aggregate key transactions

use std::future::Future;
use std::time::Duration;

use crate::bitcoin::BitcoinBlockHashStreamProvider;
use crate::bitcoin::BitcoinInteract;
use crate::bitcoin::rpc::BitcoinBlockHeader;
use crate::bitcoin::rpc::BitcoinTxInfo;
use crate::bitcoin::utxo::TxDeconstructor as _;
use crate::context::Context;
use crate::context::SbtcLimits;
use crate::context::SignerEvent;
use crate::emily_client::EmilyInteract as _;
use crate::error::Error;
use crate::keys::PublicKey;
use crate::keys::SignerScriptPubKey as _;
use crate::metrics::BITCOIN_BLOCKCHAIN;
use crate::metrics::Metrics;
use crate::stacks::api::SignerSetInfo;
use crate::stacks::api::StacksInteract as _;
use crate::stacks::contracts::SMART_CONTRACTS;
use crate::storage::DbRead;
use crate::storage::DbWrite;
use crate::storage::Transactable as _;
use crate::storage::TransactionHandle as _;
use crate::storage::model;
use crate::storage::model::BitcoinBlockHash;
use crate::storage::model::BitcoinBlockRef;
use crate::storage::model::EncryptedDkgShares;
use crate::storage::model::SignerKeySet;
use crate::storage::model::StacksBlockRef;
use crate::storage::model::TxPrevout;
use crate::storage::model::TxPrevoutType;
use crate::util::FutureExt as _;
use bitcoin::Amount;
use bitcoin::BlockHash;
use bitcoin::OutPoint;
use bitcoin::ScriptBuf;
use bitcoin::hashes::Hash as _;
use futures::stream::StreamExt as _;
use sbtc::deposits::CreateDepositRequest;
use sbtc::deposits::DepositInfo;
use sha2::Digest as _;
use std::collections::HashSet;

use crate::MAX_DEPOSIT_VALIDATIONS_PER_BLOCK;
use crate::WITHDRAWAL_BLOCKS_EXPIRY;
use crate::WITHDRAWAL_FINALITY_MIN_BITCOIN_BLOCKS;

/// Block observer
#[derive(Debug)]
pub struct BlockObserver<Context, BlockSource> {
    /// Signer context
    pub context: Context,
    /// Provider of Bitcoin block hashes.
    pub bitcoin_block_source: BlockSource,
}

/// A full "deposit", containing the bitcoin transaction and a fully
/// extracted and verified `scriptPubKey` from one of the transaction's
/// UTXOs.
#[derive(Debug, Clone)]
pub struct Deposit {
    /// The transaction spent to the signers as a deposit for sBTC.
    pub tx_info: BitcoinTxInfo,
    /// The deposit information included in one of the output
    /// `scriptPubKey`s of the above transaction.
    pub info: DepositInfo,
    /// The block hash of the Bitcoin block that includes this transaction.
    pub block_hash: BlockHash,
}

impl DepositRequestValidator for CreateDepositRequest {
    async fn validate<C>(&self, client: &C, is_mainnet: bool) -> Result<Option<Deposit>, Error>
    where
        C: BitcoinInteract,
    {
        // Fetch the UTXO info for a confirmed outpoint
        let Some(response) = client.get_utxo_info(&self.outpoint).await? else {
            return Ok(None);
        };

        if response.is_coinbase {
            return Err(Error::BitcoinTxCoinbase(self.outpoint.txid));
        }

        // This is usually the block hash confirming the transaction
        // associated with the outpoint. However, it can be incorrect if
        // our bitcoin node detects a reorg in the middle of the above
        // function call and the reorg affects the outpoint in question.
        // The call below to get_tx_info will detect this and we will
        // either return Ok(None) or an error, which is fine, it will get
        // sorted out at the arrival of the next bitcoin block.
        let block_hash = response.block_hash;

        // The `get_tx_info` call here should not return None, we know that
        // it has been included in a block.
        let Some(tx_info) = client.get_tx_info(&self.outpoint.txid, &block_hash).await? else {
            return Ok(None);
        };

        // Check that the necessary data is present for the transaction
        // info struct.
        tx_info.validate()?;

        Ok(Some(Deposit {
            info: self.validate_tx(&tx_info.tx, is_mainnet)?,
            tx_info,
            block_hash,
        }))
    }
}

/// A trait to add validation functionality to the [`CreateDepositRequest`]
/// type.
pub trait DepositRequestValidator {
    /// Validate this deposit request from the transaction.
    ///
    /// This function fetches the transaction using the given client and
    /// checks that the transaction has been submitted. The transaction
    /// need not be confirmed.
    fn validate<C>(
        &self,
        client: &C,
        is_mainnet: bool,
    ) -> impl Future<Output = Result<Option<Deposit>, Error>>
    where
        C: BitcoinInteract;
}

impl<C, BlockSource> BlockObserver<C, BlockSource>
where
    C: Context,
    BlockSource: BitcoinBlockHashStreamProvider,
{
    /// Create a new [`BlockObserver`] with the given context and Bitcoin block
    /// provider.
    pub fn new(context: C, bitcoin_block_source: BlockSource) -> Self {
        Self { context, bitcoin_block_source }
    }

    /// Run the block observer
    #[tracing::instrument(skip_all, name = "block-observer", fields(bitcoin_tip_hash = tracing::field::Empty))]
    pub async fn run(self) -> Result<(), Error> {
        let span = tracing::Span::current();
        let term = self.context.get_termination_handle();
        let mut bitcoin_blocks = self.bitcoin_block_source.get_block_hash_stream();

        loop {
            if term.shutdown_signalled() {
                tracing::debug!("block observer has received a shutdown signal");
                break;
            }

            // Bitcoin blocks will generally arrive in ~10 minute intervals, so
            // we don't need to be so aggressive in our timeout here.
            let poll = bitcoin_blocks
                .next()
                .with_timeout(Duration::from_millis(100));

            match poll.await {
                Ok(Some(Ok(block_hash))) => {
                    span.record("bitcoin_tip_hash", tracing::field::display(block_hash));

                    tracing::info!("observed new bitcoin block from stream");
                    metrics::counter!(
                        Metrics::BlocksObservedTotal,
                        "blockchain" => BITCOIN_BLOCKCHAIN,
                    )
                    .increment(1);

                    if let Err(error) = self.write_registry_signer_key_set().await {
                        tracing::error!(%error, "could not write the registry signer key set");
                    }

                    if let Err(error) = self.process_bitcoin_chain_tip(block_hash).await {
                        tracing::error!(%error, "could not process bitcoin blocks");
                    }

                    let Ok(chain_tip) = self.resolve_block_ref(block_hash).await else {
                        tracing::error!("could not get bitcoin block ref from the block hash");
                        continue;
                    };

                    if let Err(error) = self.check_pending_dkg_shares(&chain_tip).await {
                        tracing::error!(%error, "could not check pending dkg shares");
                        continue;
                    }

                    // This updates the signer state with the stacks chain tip.
                    if let Err(error) = self.process_stacks_blocks().await {
                        tracing::error!(%error, "could not process stacks blocks");
                        continue;
                    }

                    tracing::debug!("updating the signer state");
                    if let Err(error) = self.update_signer_state(chain_tip).await {
                        tracing::error!(%error, "could not update the signer state");
                        continue;
                    }

                    tracing::info!("loading latest deposit requests from Emily");
                    if let Err(error) = self.load_latest_deposit_requests(&chain_tip).await {
                        tracing::error!(%error, "could not load latest deposit requests from Emily");
                    }

                    self.context
                        .signal(SignerEvent::BitcoinBlockObserved(chain_tip).into())?;
                }
                Ok(Some(Err(error))) => {
                    tracing::error!(%error, "error decoding new bitcoin block hash from stream");
                    continue;
                }
                _ => continue,
            };
        }

        tracing::info!("block observer has stopped");

        Ok(())
    }
}

/// The rank of a deposit request at the given bitcoin chain tip.
fn deposit_request_rank(outpoint: &OutPoint, chain_tip: &BitcoinBlockHash) -> [u8; 32] {
    let mut hasher = sha2::Sha256::new();
    hasher.update(outpoint.txid.to_byte_array());
    hasher.update(outpoint.vout.to_be_bytes());
    hasher.update(chain_tip.as_ref());
    hasher.finalize().into()
}

impl<C: Context, B> BlockObserver<C, B> {
    /// Fetch deposit requests from Emily and store the ones that pass
    /// validation into the database.
    ///
    /// Requests already stored within the context window are skipped, and
    /// so are requests without a confirmed unspent output in that window.
    /// Of the rest, we validate the [`MAX_DEPOSIT_VALIDATIONS_PER_BLOCK`]
    /// with the lowest [`deposit_request_rank`] at the given chain tip.
    #[tracing::instrument(skip_all)]
    async fn load_latest_deposit_requests(&self, chain_tip: &BitcoinBlockRef) -> Result<(), Error> {
        let requests = self.context.get_emily_client().get_deposits().await?;
        let context_window = self.context.config().signer.context_window;
        let known = self
            .context
            .get_storage()
            .get_confirmed_deposit_outpoints(context_window)
            .await?;

        let fetched = requests.len();
        let mut selected: Vec<CreateDepositRequest> = requests
            .into_iter()
            .filter(|request| !known.contains(&request.outpoint))
            .collect();

        // Fake requests are free to register, and outputs older than the
        // context window can't be swept, so neither may take a slot. A
        // batched lookup drops both cheaply.
        let outpoints: Vec<OutPoint> = selected.iter().map(|request| request.outpoint).collect();
        let confirmed = self
            .context
            .get_bitcoin_client()
            .find_confirmed_utxos(&outpoints)
            .await?;
        let max_confirmations = u32::from(context_window);
        selected.retain(|request| {
            confirmed
                .get(&request.outpoint)
                .is_some_and(|confirmations| *confirmations <= max_confirmations)
        });

        // Sort the deposit requests pseudorandomly.
        selected.sort_by_cached_key(|request| {
            deposit_request_rank(&request.outpoint, &chain_tip.block_hash)
        });
        selected.truncate(MAX_DEPOSIT_VALIDATIONS_PER_BLOCK);

        tracing::debug!(
            fetched,
            selected = selected.len(),
            "selected deposit requests"
        );
        self.load_requests(&selected).await
    }

    /// Validate the given deposit requests and store the ones that pass
    /// validation into the database.
    ///
    /// There are three types of errors that can happen during validation
    /// 1. The transaction fails primary validation. This means the deposit
    ///    script itself does not align with what we expect. If probably
    ///    does not follow our protocol.
    /// 2. The transaction passes step (1), but we don't recognize the
    ///    x-only public key in the deposit script.
    /// 3. We cannot find the associated transaction confirmed on a bitcoin
    ///    block, or when we encountered some unexpected error when
    ///    reaching out to bitcoin-core or our database.
    #[tracing::instrument(skip_all)]
    pub async fn load_requests(&self, requests: &[CreateDepositRequest]) -> Result<(), Error> {
        let mut deposit_requests = Vec::new();
        let mut deposit_request_txs = Vec::new();
        let bitcoin_client = self.context.get_bitcoin_client();
        let is_mainnet = self.context.config().signer.network.is_mainnet();

        for request in requests {
            let deposit = request
                .validate(&bitcoin_client, is_mainnet)
                .await
                .inspect_err(|error| tracing::warn!(%error, "could not validate deposit request"));

            // We log the error above, so we just need to extract the
            // deposit now.
            Metrics::increment_deposit_total(&deposit);
            let Ok(Some(deposit)) = deposit else { continue };

            self.process_bitcoin_blocks_until(deposit.block_hash)
                .await?;

            let tx = model::BitcoinTxRef {
                txid: deposit.tx_info.compute_txid().into(),
                block_hash: deposit.block_hash.into(),
            };

            deposit_requests.push(model::DepositRequest::from(deposit));
            deposit_request_txs.push(tx);
        }

        let db = self.context.get_storage_mut();
        db.write_bitcoin_transactions(deposit_request_txs).await?;
        db.write_deposit_requests(deposit_requests).await?;

        tracing::debug!("finished processing deposit requests");
        Ok(())
    }

    /// Set the sbtc start height, if it has not been set already.
    async fn set_sbtc_bitcoin_start_height(&self) -> Result<(), Error> {
        if self.context.state().is_sbtc_bitcoin_start_height_set() {
            return Ok(());
        }

        let nakamoto_start_height = self
            .context
            .get_stacks_client()
            .get_epoch_status()
            .await?
            .nakamoto_start_height();

        self.context
            .state()
            .set_sbtc_bitcoin_start_height(nakamoto_start_height);

        Ok(())
    }

    /// Find the parent blocks from the given block that are also missing
    /// from our database. The results are returned from blocks with the
    /// least height to the greatest height.
    ///
    /// # Notes
    ///
    /// This function does two things:
    /// 1. Set the `sbtc_bitcoin_start_height` if it has not been set already. If
    ///    it is not set, then we fetch the stacks nakamoto start height
    ///    from stacks-core and use that value.
    /// 2. Continually fetches block headers from bitcoin-core until it
    ///    encounters a known block header or if the height of the block is
    ///    less than or equal to the `sbtc_bitcoin_start_height`.
    ///
    /// If there are many unknown blocks then this function can take some
    /// time. Since each header is 80 bytes, we should be able to fetch
    /// headers for the entire bitcoin blockchain (~900k blocks at the time
    /// of writing) into memory.
    #[tracing::instrument(skip_all, fields(%block_hash))]
    pub async fn next_headers_to_process(
        &self,
        mut block_hash: BlockHash,
    ) -> Result<Vec<BitcoinBlockHeader>, Error> {
        self.set_sbtc_bitcoin_start_height().await?;

        let start_height = self.context.state().get_sbtc_bitcoin_start_height();
        let mut headers = std::collections::VecDeque::new();
        let db = self.context.get_storage();
        let bitcoin_client = self.context.get_bitcoin_client();

        while !db.is_known_bitcoin_block_hash(&block_hash.into()).await? {
            let Some(header) = bitcoin_client.get_block_header(&block_hash).await? else {
                tracing::error!(%block_hash, "bitcoin-core does not know about block header");
                return Err(Error::BitcoinCoreUnknownBlockHeader(block_hash));
            };

            // We don't even try to write blocks to the database if the
            // height is less than the start height.
            if header.height < start_height {
                break;
            }

            let at_start_height = header.height == start_height;
            block_hash = header.previous_block_hash;
            headers.push_front(header);

            // We can write the block at the start height to the database.
            if at_start_height {
                break;
            }
        }

        Ok(headers.into())
    }

    /// Process the bitcoin chain tip by fetching all unknown block headers
    /// from the given chain tip back until the nakamoto start height. Then
    /// mark all blocks reachable from the chain tip as canonical in the
    /// database.
    ///
    /// # Notes
    ///
    /// This function must only be called with the bitcoin chain tip since
    /// it updates all blocks that are reachable from the given block hash
    /// as canonical and may update blocks not reachable as non-canonical.
    #[tracing::instrument(skip_all)]
    async fn process_bitcoin_chain_tip(&self, chain_tip: BlockHash) -> Result<(), Error> {
        self.process_bitcoin_blocks_until(chain_tip).await?;

        let db = self.context.get_storage_mut();

        tracing::info!("updating canonical bitcoin blockchain to chain tip");
        let chain_tip: model::BitcoinBlockHash = chain_tip.into();

        // This is a safeguard to prevent us from updating the is_canonical
        // column of all blocks in the database if the given chain tip has
        // not been written to the database.
        if !db.is_known_bitcoin_block_hash(&chain_tip).await? {
            tracing::error!("chain tip not found in database, not setting is_canonical column");
            return Err(Error::UnknownBitcoinChainTip(chain_tip));
        }
        db.set_canonical_bitcoin_blockchain(&chain_tip).await
    }

    /// Process bitcoin blocks until we get caught up to the given
    /// `block_hash`.
    ///
    /// This function starts at the given block hash and:
    /// 1. Works backwards, fetching block headers until it fetches one
    ///    that is already in the database or reaches a block that is at or
    ///    below the `sbtc_bitcoin_start_height`.
    /// 2. Starts from the header associated with the block with the least
    ///    height and writes the blocks and sweep transactions into the
    ///    database.
    /// 3. Bails if an error is encountered when fetching block headers or
    ///    when processing blocks.
    ///
    /// This means that if we stop processing blocks midway though,
    /// subsequent calls to this function will properly pick up from where
    /// we left off and update the database.
    async fn process_bitcoin_blocks_until(&self, block_hash: BlockHash) -> Result<(), Error> {
        let block_headers = self.next_headers_to_process(block_hash).await?;

        for block_header in block_headers {
            self.process_bitcoin_block(block_header).await?;
        }

        Ok(())
    }

    /// Write the bitcoin block and any transactions that spend to any of
    /// the signers `scriptPubKey`s to the database.
    #[tracing::instrument(skip_all, fields(block_hash = %block_header.hash))]
    async fn process_bitcoin_block(&self, block_header: BitcoinBlockHeader) -> Result<(), Error> {
        let block = self
            .context
            .get_bitcoin_client()
            .get_block(&block_header.hash)
            .await?
            .ok_or(Error::BitcoinCoreMissingBlock(block_header.hash))?;
        let db_block = model::BitcoinBlock::from(&block);

        let storage = self.context.get_storage_mut();

        // When a signer is not part of the bootstrap signing set but is
        // joining the set as a new signer, it will not have the signers
        // original scriptPubKey in its database, so it relies on the config
        // to inform them of what it is.
        let bootstrap_script_pubkey = self.context.config().signer.bootstrap_aggregate_key;

        // Begin a storage transaction.
        let storage_tx = storage.begin_transaction().await?;

        // Write the bitcoin block to the database (in the transaction).
        storage_tx.write_bitcoin_block(&db_block).await?;

        // Extract the sBTC-related transactions from the block and write them
        // to the database (within the transaction).
        extract_sbtc_transactions(
            &storage_tx,
            bootstrap_script_pubkey,
            block_header.hash,
            &block.transactions,
        )
        .await?;

        // Commit the storage transaction.
        storage_tx.commit().await?;

        tracing::debug!("finished processing bitcoin block");
        Ok(())
    }

    /// Get a bitcoin block ref from a block hash.
    async fn resolve_block_ref(&self, chain_tip: BlockHash) -> Result<BitcoinBlockRef, Error> {
        self.context
            .get_storage()
            .get_bitcoin_block(&chain_tip.into())
            .await
            .inspect_err(|error| tracing::error!(%error, "could not get bitcoin chain tip"))?
            .map(model::BitcoinBlockRef::from)
            .ok_or_else(|| Error::UnknownBitcoinBlock(chain_tip))
            .inspect_err(|error| tracing::error!(%error, "could not get bitcoin chain tip"))
    }

    /// Process all recent stacks blocks.
    ///
    /// # Note
    ///
    /// This function updates the current stacks chain tip in the signer
    /// state.
    #[tracing::instrument(skip_all)]
    async fn process_stacks_blocks(&self) -> Result<(), Error> {
        tracing::info!("processing stacks block");
        let stacks_client = self.context.get_stacks_client();
        let db = self.context.get_storage_mut();
        let tenure_info = stacks_client.get_tenure_info().await?;

        let consensus_hash = tenure_info.consensus_hash;

        tracing::debug!("fetching unknown ancestral blocks from stacks-core");
        crate::stacks::api::update_db_with_unknown_ancestors(&stacks_client, &db, consensus_hash)
            .await?;

        tracing::debug!("finished processing stacks block");

        let stacks_chain_tip = StacksBlockRef {
            block_hash: tenure_info.tip_block_id,
            block_height: tenure_info.tip_height,
        };
        tracing::info!("updating the signer state with the current stacks chain tip");
        self.context.state().set_stacks_chain_tip(stacks_chain_tip);
        Ok(())
    }

    /// Update the sBTC peg limits from Emily
    async fn update_sbtc_limits(&self, chain_tip: BitcoinBlockHash) -> Result<(), Error> {
        let limits = self.context.get_emily_client().get_limits().await?;
        let sbtc_deployed = self.context.state().sbtc_contracts_deployed();

        let max_mintable = if limits.total_cap_exists() && sbtc_deployed {
            let sbtc_supply = self
                .context
                .get_stacks_client()
                .get_sbtc_total_supply(&self.context.config().signer.deployer)
                .await?;
            // The maximum amount of sBTC that can be minted is the total cap
            // minus the current supply.
            limits
                .total_cap()
                .checked_sub(sbtc_supply)
                .unwrap_or(Amount::ZERO)
        } else {
            Amount::MAX_MONEY
        };

        let rolling_limits = limits.rolling_withdrawal_limits();
        let withdrawn_total = self
            .context
            .get_storage()
            .compute_withdrawn_total(&chain_tip, rolling_limits.blocks)
            .await?;

        let limits = SbtcLimits::new(
            Some(limits.total_cap()),
            Some(limits.per_deposit_minimum()),
            Some(limits.per_deposit_cap()),
            Some(limits.per_withdrawal_cap()),
            Some(rolling_limits.blocks),
            Some(rolling_limits.cap),
            Some(withdrawn_total),
            Some(max_mintable),
        );
        let signer_state = self.context.state();
        if limits == signer_state.get_current_limits() {
            tracing::trace!(%limits, "sBTC limits have not changed");
        } else {
            tracing::debug!(%limits, "updated sBTC limits from Emily");
            signer_state.update_current_limits(limits);
        }
        Ok(())
    }

    /// Update the `SignerState` object with the current signer set,
    /// signatures required, and aggregate key data.
    ///
    /// # Notes
    ///
    /// The query used for fetching the cached information can take quite a
    /// lot of some time to complete on mainnet. So this function updates
    /// the signers state once so that the other event loops do not need to
    /// execute them. The cached information is the current signer set
    /// info. It gets this information from the last successful
    /// key-rotation contract call if it exists.
    async fn set_signer_set_info(&self) -> Result<(), Error> {
        let info = get_signer_set_info(&self.context).await?;

        let state = self.context.state();
        if let Some(info) = info {
            state.update_registry_signer_set_info(info);
        }

        Ok(())
    }

    /// Write the key set of the signer set in the sbtc-registry to the
    /// database.
    ///
    /// # Notes
    ///
    /// The block observer only records transactions that touch a
    /// scriptPubKey that it already knows about. Without this, a signer
    /// that joins the signer set, or whose bootstrap signer set differs
    /// from the registry, may have no record of a signers' UTXO locked by
    /// the registry signer set until a sweep spends it. This means that we
    /// need to write this key set before processing new bitcoin blocks.
    async fn write_registry_signer_key_set(&self) -> Result<(), Error> {
        let Some(info) = get_signer_set_info(&self.context).await? else {
            return Ok(());
        };

        let public_keys = info.signer_set.iter().map(Into::into);
        let key_set = sbtc::SignerKeySet::derive(public_keys, info.signatures_required)?;
        let key_set_id = key_set.id();

        tracing::debug!(%key_set_id, "writing the registry signer key set");

        self.context
            .get_storage_mut()
            .write_signer_key_set(&SignerKeySet::from(key_set))
            .await
    }

    /// Update the cached exclusive upper bound for final withdrawal-request
    /// burn-view heights.
    ///
    /// If there is no Stacks chain tip or the query fails, this logs the
    /// error and clears the height. This makes withdrawals ineligible while
    /// allowing the remaining signer state to be updated. The minimum
    /// withdrawal height is derived from the Bitcoin tip that the current
    /// signer state update is processing.
    async fn set_withdrawal_finality_height(&self, chain_tip: &BitcoinBlockRef) {
        let state = self.context.state();
        state.set_withdrawal_finality_height(None);

        let Some(stacks_chain_tip) = state.stacks_chain_tip() else {
            tracing::error!(
                error = %Error::NoStacksChainTip,
                "could not update the withdrawal finality height; disabling withdrawals"
            );
            return;
        };

        let minimum_withdrawal_height = chain_tip
            .block_height
            .saturating_sub(WITHDRAWAL_BLOCKS_EXPIRY);
        let result = self
            .context
            .get_storage()
            .get_withdrawal_finality_height(
                &stacks_chain_tip.block_hash,
                WITHDRAWAL_FINALITY_MIN_BITCOIN_BLOCKS,
                minimum_withdrawal_height,
            )
            .await;

        let withdrawal_finality_height = match result {
            Ok(height) => height,
            Err(error) => {
                tracing::error!(
                    %error,
                    "could not update the withdrawal finality height; disabling withdrawals"
                );
                return;
            }
        };

        tracing::info!(
            ?withdrawal_finality_height,
            "using this withdrawal finality height"
        );
        state.set_withdrawal_finality_height(withdrawal_finality_height);
    }

    /// Update the `SignerState` object with data that is unlikely to
    /// change until the arrival of the next bitcoin block.
    ///
    /// # Notes
    ///
    /// The function updates the following:
    /// * The withdrawal finality height, clearing it if the query fails.
    /// * sBTC limits from Emily.
    /// * The current signer set.
    /// * The current aggregate key.
    /// * The current bitcoin chain tip.
    async fn update_signer_state(&self, chain_tip: BitcoinBlockRef) -> Result<(), Error> {
        tracing::info!("updating the signer state with the withdrawal finality height");
        self.set_withdrawal_finality_height(&chain_tip).await;

        tracing::info!("loading sbtc limits from Emily");
        self.update_sbtc_limits(chain_tip.block_hash).await?;

        tracing::info!("updating the signer state with the current signer set");
        self.set_signer_set_info().await?;

        tracing::info!("updating the signer state with the current bitcoin chain tip");
        self.context.state().set_bitcoin_chain_tip(chain_tip);
        Ok(())
    }

    /// Checks if the latest dkg share is pending and is no longer valid
    async fn check_pending_dkg_shares(&self, chain_tip: &BitcoinBlockRef) -> Result<(), Error> {
        let db = self.context.get_storage_mut();

        let last_dkg = db.get_latest_encrypted_dkg_shares().await?;

        if let Some(ref shares) = last_dkg {
            tracing::info!(
                aggregate_key = %shares.aggregate_key,
                status = ?shares.dkg_shares_status,
                "checking latest DKG shares"
            );
        }

        let Some(
            last_dkg @ EncryptedDkgShares {
                dkg_shares_status: model::DkgSharesStatus::Unverified,
                ..
            },
        ) = last_dkg
        else {
            return Ok(());
        };

        let verification_window = self.context.config().signer.dkg_verification_window;

        let max_verification_height = last_dkg
            .started_at_bitcoin_block_height
            .saturating_add(verification_window as u64);

        if max_verification_height < chain_tip.block_height {
            tracing::info!(
                aggregate_key = %last_dkg.aggregate_key,
                "latest DKG shares are unverified and the verification window expired, marking them as failed"
            );
            db.revoke_dkg_shares(last_dkg.aggregate_key).await?;
        }

        Ok(())
    }
}

/// Extract all BTC transactions from the block where one of the UTXOs
/// can be spent by the signers.
///
/// # Note
///
/// When using the postgres storage, we need to make sure that this
/// function is called after the `Self::write_bitcoin_block` function
/// because of the foreign key constraints.
pub async fn extract_sbtc_transactions<Storage>(
    db: &Storage,
    bootstrap_aggregate_key: Option<PublicKey>,
    block_hash: BlockHash,
    txs: &[BitcoinTxInfo],
) -> Result<(), Error>
where
    Storage: DbRead + DbWrite,
{
    // Convert the bootstrap script public key to a `ScriptBuf` if it is
    // provided. This is used to check if the transaction outputs are
    // spent to the bootstrap signers' addresses.
    let bootstrap_script_pubkey = bootstrap_aggregate_key.map(|key| key.signers_script_pubkey());

    // Define a closure to extract the sBTC transactions from the given
    // transactions and write them to the database.
    let extract_fut = || async {
        // We store all the scriptPubKeys associated with the signers'
        // aggregate public key.
        let signer_script_pubkeys: HashSet<ScriptBuf> = db
            .get_signers_script_pubkeys()
            .await?
            .into_iter()
            .map(ScriptBuf::from_bytes)
            .chain(bootstrap_script_pubkey.clone())
            .collect();

        // Look through all the UTXOs in the given transaction slice and
        // keep the transactions where a UTXO is locked with a
        // `scriptPubKey` controlled by the signers.
        let mut sbtc_txs = Vec::new();
        for tx_info in txs {
            let txid = tx_info.compute_txid();
            tracing::trace!(%txid, "attempting to extract sbtc transaction");
            if tx_info.tx.is_coinbase() {
                continue;
            }

            // Bail if bitcoin-core doesn't return all the data that we
            // care about for a non-coinbase transaction. This will happen
            // if bitcoin core hasn't computed the undo data for the block
            // with these transactions, of it there is a bug in bitcoin
            // core.
            tx_info.validate()?;

            // If any of the outputs are spent to one of the signers'
            // addresses, then we care about it
            let outputs_spent_to_signers = tx_info
                .tx
                .output
                .iter()
                .any(|tx_out| signer_script_pubkeys.contains(&tx_out.script_pubkey));

            // We might not know about the new scriptPubKey, but we are
            // supposed to know about all existing scriptPubKeys, so we
            // check the inputs as well.
            let inputs_spent_by_signers = tx_info
                .vin
                .iter()
                .filter_map(|vin| vin.prevout.as_ref())
                .any(|prevout| signer_script_pubkeys.contains(&prevout.script_pubkey.script));

            if !outputs_spent_to_signers && !inputs_spent_by_signers {
                continue;
            }

            sbtc_txs.push(model::BitcoinTxRef {
                txid: txid.into(),
                block_hash: block_hash.into(),
            });

            for prevout in tx_info.to_inputs(&signer_script_pubkeys) {
                db.write_tx_prevout(&prevout).await?;
                match prevout.prevout_type {
                    TxPrevoutType::Deposit => {
                        metrics::counter!(
                            Metrics::DepositsSweptTotal,
                            "blockchain" => BITCOIN_BLOCKCHAIN,
                        )
                        .increment(1);
                    }
                    TxPrevoutType::SignersInput => {
                        if let Some(key_set) = signer_key_set_from_signer_input(tx_info, &prevout) {
                            db.write_signer_key_set(&key_set).await?;
                        }
                    }
                }
            }

            let (tx_outputs, withdrawal_outputs) = tx_info.to_outputs(&signer_script_pubkeys)?;
            for output in tx_outputs {
                db.write_tx_output(&output).await?;
            }
            for output in withdrawal_outputs {
                db.write_withdrawal_tx_output(&output).await?;
            }
        }

        // Write these transactions into storage.
        db.write_bitcoin_transactions(sbtc_txs).await?;
        Ok(())
    };

    // The first time, we get all sweep transactions with inputs that
    // we know about. However, we could have locked the UTXO with a new
    // scriptPubKey, and we have no way of knowing that ahead of time.
    // The first pass over will populate the database with the new
    // scriptPubKeys.
    extract_fut().await?;

    // This will catch cases where the signers have locked up their
    // UTXO with a new scriptPubKey and there are a chain of
    // transactions in the block.
    extract_fut().await
}

/// Recover a v2 signer key set from a known signer input's witness.
///
/// The signers' input is always the first input in a signer-created sweep.
/// The reconstructed single-leaf scriptPubKey must match the classified
/// prevout before the key set is returned.
fn signer_key_set_from_signer_input(
    tx_info: &BitcoinTxInfo,
    prevout: &TxPrevout,
) -> Option<SignerKeySet> {
    if prevout.prevout_type != TxPrevoutType::SignersInput {
        return None;
    }
    let script = tx_info.tx.input.first()?.witness.tapscript()?;
    let key_set = sbtc::SignerKeySet::parse(script).ok()?;
    let script_pubkey = key_set.script_pubkey();
    (model::ScriptPubKey::from(script_pubkey) == prevout.script_pubkey).then_some(key_set.into())
}

/// Return the signing set that can make sBTC-related contract calls along
/// with the registry's current versioned key field.
///
/// Before v2 activation this field is the aggregate public key from DKG. A
/// v2 rotation stores an opaque Bitcoin block hash instead. If there are no
/// rotate-keys transactions on the canonical Stacks blockchain, this returns
/// `None`.
#[tracing::instrument(skip_all)]
pub async fn get_signer_set_info<C>(ctx: &C) -> Result<Option<SignerSetInfo>, Error>
where
    C: Context,
{
    let stacks = ctx.get_stacks_client();
    let address = &ctx.config().signer.deployer;
    // If the sBTC contracts have not been deployed, then we don't have any
    // signer set info in the registry.
    if !are_sbtc_contracts_deployed(ctx).await? {
        return Ok(None);
    }

    // This returns Ok(None) if API call returns a response with values
    // that are only set when we first deploy the sBTC contracts.
    stacks.get_current_signer_set_info(address).await
}

/// Check if all the sBTC smart contracts have been deployed.
async fn are_sbtc_contracts_deployed<C>(ctx: &C) -> Result<bool, Error>
where
    C: Context,
{
    // First check if we already know if the contracts have been deployed.
    // If we get false, then it could be that we are just starting the
    // application, so we'll need to check our node.
    if ctx.state().sbtc_contracts_deployed() {
        return Ok(true);
    }

    let stacks = ctx.get_stacks_client();
    let deployer = &ctx.config().signer.deployer;

    for contract in SMART_CONTRACTS {
        if !contract.is_deployed(&stacks, deployer).await? {
            return Ok(false);
        }
    }

    // If we get here, then all the smart contracts have been deployed.
    // Let's store that fact so that we don't need to query our Stacks node
    // again.
    ctx.state().set_sbtc_contracts_deployed();
    Ok(true)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use bitcoin::Amount;
    use bitcoin::BlockHash;
    use bitcoin::OutPoint;
    use bitcoin::Sequence;
    use bitcoin::Transaction;
    use bitcoin::TxIn;
    use bitcoin::TxOut;
    use bitcoin::Witness;
    use bitcoin::absolute;
    use bitcoin::taproot::LeafVersion;
    use bitcoin::transaction;
    use fake::Dummy as _;
    use fake::Fake as _;
    use model::BitcoinTxId;
    use model::ScriptPubKey;
    use rand::Rng as _;
    use rand::rngs::StdRng;
    use rand::seq::SliceRandom as _;
    use stacks_common::types::chainstate::StacksAddress;

    use crate::bitcoin::rpc::GetTxResponse;
    use crate::context::SignerSignal;
    use crate::keys::PublicKey;
    use crate::storage;
    use crate::storage::model::BitcoinBlockHash;
    use crate::storage::model::BitcoinBlockHeight;
    use crate::storage::model::DkgSharesStatus;
    use crate::testing::block_observer::TestHarness;
    use crate::testing::context::*;
    use crate::testing::get_rng;

    use super::*;

    /// Check that a missing Stacks chain tip clears the previous withdrawal
    /// finality height.
    #[tokio::test]
    async fn finality_update_without_stacks_tip_clears_previous_height() {
        let ctx = TestContext::default_mocked();
        let previous_height = BitcoinBlockHeight::from(42u64);
        ctx.state()
            .set_withdrawal_finality_height(Some(previous_height));
        assert_eq!(
            ctx.state().withdrawal_finality_height(),
            Some(previous_height)
        );

        let block_observer = BlockObserver {
            context: ctx.clone(),
            bitcoin_block_source: (),
        };

        let bitcoin_chain_tip: BitcoinBlockRef = model::BitcoinBlock::new_genesis().into();
        block_observer
            .set_withdrawal_finality_height(&bitcoin_chain_tip)
            .await;

        assert!(ctx.state().withdrawal_finality_height().is_none());
    }

    /// Check that a successful finality query replaces the cached height.
    #[tokio::test]
    async fn finality_update_stores_query_result() {
        let storage = storage::memory::Store::new_shared();
        let bitcoin_0 = model::BitcoinBlock::new_genesis();
        storage.write_bitcoin_block(&bitcoin_0).await.unwrap();

        let mut bitcoin_parent = bitcoin_0;
        for _ in 1..=25 {
            let block = bitcoin_parent.new_child();
            storage.write_bitcoin_block(&block).await.unwrap();
            bitcoin_parent = block;
        }
        let bitcoin_25 = bitcoin_parent;
        let bitcoin_26 = bitcoin_25.new_child();
        storage.write_bitcoin_block(&bitcoin_26).await.unwrap();

        bitcoin_parent = bitcoin_26.clone();
        for _ in 27..=30 {
            let block = bitcoin_parent.new_child();
            storage.write_bitcoin_block(&block).await.unwrap();
            bitcoin_parent = block;
        }
        storage
            .set_canonical_bitcoin_blockchain(&bitcoin_parent.block_hash)
            .await
            .unwrap();

        let parent_tenure = model::StacksBlock::new_genesis().anchored_to(&bitcoin_25);
        let checkpoint_start = parent_tenure.new_child().anchored_to(&bitcoin_26);
        let checkpoint_second = checkpoint_start.new_child();
        let checkpoint_third = checkpoint_second.new_child();
        for block in [
            &parent_tenure,
            &checkpoint_start,
            &checkpoint_second,
            &checkpoint_third,
        ] {
            storage.write_stacks_block(block).await.unwrap();
        }

        let ctx = TestContext::builder()
            .with_storage(storage)
            .with_mocked_clients()
            .build();
        ctx.state()
            .set_stacks_chain_tip(checkpoint_third.clone().into());
        let block_observer = BlockObserver {
            context: ctx.clone(),
            bitcoin_block_source: (),
        };

        let bitcoin_chain_tip: BitcoinBlockRef = bitcoin_parent.into();
        block_observer
            .set_withdrawal_finality_height(&bitcoin_chain_tip)
            .await;

        assert_eq!(
            ctx.state().withdrawal_finality_height(),
            Some(bitcoin_25.block_height)
        );
    }

    /// Check that a storage error clears the previous finality height.
    #[tokio::test]
    async fn finality_update_storage_error_clears_previous_height() {
        let pool = sqlx::postgres::PgPoolOptions::new()
            .connect_lazy("postgres://postgres:postgres@localhost/postgres")
            .unwrap();
        pool.close().await;
        let storage = storage::postgres::PgStore::from(pool);
        let ctx = TestContext::builder()
            .with_storage(storage)
            .with_mocked_clients()
            .build();
        let stacks_chain_tip: StacksBlockRef = fake::Faker.fake();
        ctx.state().set_stacks_chain_tip(stacks_chain_tip);
        ctx.state()
            .set_withdrawal_finality_height(Some(BitcoinBlockHeight::from(42u64)));
        let block_observer = BlockObserver {
            context: ctx.clone(),
            bitcoin_block_source: (),
        };

        let bitcoin_chain_tip: BitcoinBlockRef = fake::Faker.fake();
        block_observer
            .set_withdrawal_finality_height(&bitcoin_chain_tip)
            .await;

        assert!(ctx.state().withdrawal_finality_height().is_none());
    }

    #[test]
    fn recovers_v2_key_set_only_from_a_known_signer_input() {
        let mut rng = get_rng();
        let public_keys = (0..3)
            .map(|_| {
                secp256k1::SECP256K1
                    .generate_keypair(&mut rng)
                    .1
                    .x_only_public_key()
                    .0
            })
            .collect::<BTreeSet<_>>();
        let key_set = sbtc::SignerKeySet::new(public_keys, 2).unwrap();
        let signing_script = key_set.signing_script();
        let control_block = key_set
            .taproot()
            .control_block(&(signing_script.clone(), LeafVersion::TapScript))
            .unwrap();
        let witness = Witness::from_slice(&[signing_script.to_bytes(), control_block.serialize()]);
        let tx_info = BitcoinTxInfo {
            fee: None,
            tx: Transaction {
                version: transaction::Version::TWO,
                lock_time: absolute::LockTime::ZERO,
                input: vec![TxIn {
                    previous_output: OutPoint::null(),
                    script_sig: ScriptBuf::new(),
                    sequence: Sequence::MAX,
                    witness,
                }],
                output: Vec::new(),
            },
            vin: vec![crate::bitcoin::rpc::BitcoinTxVin {
                txid: Some(bitcoin::Txid::all_zeros()),
                vout: Some(u32::MAX),
                prevout: Some(crate::bitcoin::rpc::BitcoinTxVinPrevout {
                    value: Amount::from_sat(1_000),
                    script_pubkey: crate::bitcoin::rpc::OutputScriptPubKey {
                        script: key_set.script_pubkey(),
                    },
                }),
            }],
        };

        let signer_input = tx_info
            .to_inputs(&HashSet::from([key_set.script_pubkey()]))
            .into_iter()
            .next()
            .unwrap();
        assert_eq!(
            signer_key_set_from_signer_input(&tx_info, &signer_input),
            Some(key_set.into())
        );

        let mut deposit_input = signer_input.clone();
        deposit_input.prevout_type = TxPrevoutType::Deposit;
        assert!(signer_key_set_from_signer_input(&tx_info, &deposit_input).is_none());

        let mut mismatched_input = signer_input;
        mismatched_input.script_pubkey = ScriptBuf::new().into();
        assert!(signer_key_set_from_signer_input(&tx_info, &mismatched_input).is_none());
    }

    #[test_log::test(tokio::test)]
    async fn should_be_able_to_extract_bitcoin_blocks_given_a_block_header_stream() {
        let mut rng = get_rng();
        let storage = storage::memory::Store::new_shared();
        let test_harness = TestHarness::generate(&mut rng, 20, 0..5);
        let min_height = test_harness.min_block_height();
        let ctx = TestContext::builder()
            .with_storage(storage.clone())
            .with_stacks_client(test_harness.clone())
            .with_emily_client(test_harness.clone())
            .with_bitcoin_client(test_harness.clone())
            .modify_settings(|settings| settings.signer.sbtc_bitcoin_start_height = min_height)
            .build();

        // There must be at least one signal receiver alive when the block observer
        // later tries to send a signal, hence this line.
        let _signal_rx = ctx.get_signal_receiver();

        let block_observer = BlockObserver {
            context: ctx.clone(),
            bitcoin_block_source: test_harness.clone(),
        };

        // Let's get the bitcoin chain tip so that we know when to stop
        // waiting for the block observers signal.
        let chain_tip: BitcoinBlockHash = test_harness
            .bitcoin_blocks()
            .iter()
            .max_by_key(|block| block.height)
            .unwrap()
            .block_hash
            .into();

        let handle = tokio::spawn(block_observer.run());
        // Because of how the test is setup, the first few observed bitcoin
        // blocks end with the block observer failing to signal because we
        // cannot get the stacks chain tip. This isn't a bug because the
        // response from get_tenure_headers is always anchored to the chain
        // tip, while the block stream send blocks in ascending order
        // making the stacks blocks appear to not be part of the canonical
        // chain, when in reality they are all just anchored to a block
        // that is ahead of the bitcoin block being processed.
        ctx.wait_for_signal(Duration::from_secs(3), |signal| {
            matches!(
                signal,
                SignerSignal::Event(SignerEvent::BitcoinBlockObserved(block_ref))
                    if block_ref.block_hash == chain_tip
            )
        })
        .await
        .expect("block observer failed to complete within timeout");

        for block in test_harness.bitcoin_blocks() {
            let persisted = storage
                .get_bitcoin_block(&block.block_hash.into())
                .await
                .expect("storage error")
                .expect("block wasn't persisted");

            assert_eq!(persisted.block_hash, block.block_hash.into())
        }

        handle.abort();
    }

    /// Test that `BlockObserver::load_latest_deposit_requests` takes
    /// deposits from emily, validates them and only keeps the ones that
    /// pass validation and have been confirmed.
    #[tokio::test]
    async fn validated_confirmed_deposits_get_added_to_state() {
        let mut rng = get_rng();
        let mut test_harness = TestHarness::generate(&mut rng, 20, 0..5);
        // We want the test harness to fetch a block from our
        // "bitcoin-core", which in this case is the test harness. So we
        // use a block hash that the test harness knows about.
        let block_hash = test_harness
            .bitcoin_blocks()
            .first()
            .map(|block| block.block_hash);

        let lock_time = 150;
        let max_fee = i64::MAX as u64;
        let amount = 500_000;

        // We're going to create two deposit requests, the first one valid
        // and the second one invalid. Emily will return both the valid and
        // invalid requests (even though it should've validated them) and
        // BitcoinClient will return the right transaction for both of
        // them.
        let tx_setup0 = sbtc::testing::deposits::tx_setup(lock_time, max_fee, &[amount]);
        let deposit_request0 = CreateDepositRequest {
            outpoint: bitcoin::OutPoint {
                txid: tx_setup0.tx.compute_txid(),
                vout: 0,
            },
            deposit_script: tx_setup0.deposits.first().unwrap().deposit_script(),
            reclaim_script: tx_setup0.reclaims.first().unwrap().reclaim_script(),
            recipient: None,
            max_fee: None,
        };
        let req0 = deposit_request0.clone();
        // When we validate the deposit request, we fetch the transaction
        // from bitcoin-core's blockchain. The stubs out that response.
        let get_tx_resp0 = GetTxResponse {
            tx: tx_setup0.tx.clone(),
            block_hash,
            confirmations: None,
            block_time: None,
        };

        let tx_setup1 = sbtc::testing::deposits::tx_setup(300, 2000, &[amount]);
        // This one is an invalid deposit request because the deposit
        // script is wrong
        let deposit_request1 = CreateDepositRequest {
            outpoint: bitcoin::OutPoint {
                txid: tx_setup1.tx.compute_txid(),
                vout: 0,
            },
            deposit_script: bitcoin::ScriptBuf::new(),
            reclaim_script: tx_setup1.reclaims.first().unwrap().reclaim_script(),
            recipient: None,
            max_fee: None,
        };
        // The transaction is also in the mempool, even though it is an
        // invalid deposit.
        let get_tx_resp1 = GetTxResponse {
            tx: tx_setup1.tx.clone(),
            block_hash: None,
            confirmations: None,
            block_time: None,
        };

        // This deposit transaction is a fine deposit, it just hasn't been
        // confirmed yet.
        let tx_setup2 = sbtc::testing::deposits::tx_setup(400, 3000, &[amount]);
        let get_tx_resp2 = GetTxResponse {
            tx: tx_setup2.tx.clone(),
            block_hash: None,
            confirmations: None,
            block_time: None,
        };

        let deposit_request2 = CreateDepositRequest {
            outpoint: bitcoin::OutPoint {
                txid: tx_setup2.tx.compute_txid(),
                vout: 0,
            },
            deposit_script: tx_setup2.deposits.first().unwrap().deposit_script(),
            reclaim_script: tx_setup2.reclaims.first().unwrap().reclaim_script(),
            recipient: None,
            max_fee: None,
        };

        // This deposit transaction is a fine deposit, it just hasn't been
        // confirmed yet.
        let max_fee = u64::MAX;
        let tx_setup3 = sbtc::testing::deposits::tx_setup(400, max_fee, &[amount]);
        let get_tx_resp3 = GetTxResponse {
            tx: tx_setup3.tx.clone(),
            block_hash,
            confirmations: None,
            block_time: None,
        };

        let deposit_request3 = CreateDepositRequest {
            outpoint: bitcoin::OutPoint {
                txid: tx_setup3.tx.compute_txid(),
                vout: 0,
            },
            deposit_script: tx_setup3.deposits.first().unwrap().deposit_script(),
            reclaim_script: tx_setup3.reclaims.first().unwrap().reclaim_script(),
            recipient: None,
            max_fee: None,
        };
        let req3 = deposit_request3.clone();

        // Let's add the "responses" to the field that feeds the
        // response to the `BitcoinClient::get_tx` call.
        test_harness.add_deposits(&[
            (get_tx_resp0.tx.compute_txid(), get_tx_resp0),
            (get_tx_resp1.tx.compute_txid(), get_tx_resp1),
            (get_tx_resp2.tx.compute_txid(), get_tx_resp2),
            (get_tx_resp3.tx.compute_txid(), get_tx_resp3),
        ]);

        // Add the deposit requests to the pending deposits which
        // would be returned by Emily.
        let requests = [
            deposit_request0,
            deposit_request1,
            deposit_request2,
            deposit_request3,
        ];
        test_harness.add_pending_deposits(&requests);
        let min_height = test_harness.min_block_height();

        // Now we finish setting up the block observer.
        let storage = storage::memory::Store::new_shared();
        let ctx = TestContext::builder()
            .with_storage(storage.clone())
            .with_stacks_client(test_harness.clone())
            .with_emily_client(test_harness.clone())
            .with_bitcoin_client(test_harness.clone())
            .modify_settings(|settings| settings.signer.sbtc_bitcoin_start_height = min_height)
            .build();

        let block_observer = BlockObserver {
            context: ctx,
            bitcoin_block_source: (),
        };

        {
            let db = storage.lock().await;
            assert_eq!(db.deposit_requests.len(), 0);
        }

        let chain_tip: BitcoinBlockRef = fake::Faker.fake_with_rng(&mut rng);
        block_observer
            .load_latest_deposit_requests(&chain_tip)
            .await
            .unwrap();
        // Only the transactions from tx_setup0 and tx_setup3 were valid.
        // Note that, since we are not using a real block hash stored in
        // the database. Our DbRead function won't actually find it. And in
        // prod we won't actually store the deposit request transaction.
        let (deposit0, deposit3) = {
            let db = storage.lock().await;
            assert_eq!(db.deposit_requests.len(), 2);
            let mut values = db.deposit_requests.values().cloned().collect::<Vec<_>>();
            values.sort_by_key(|req| req.max_fee);
            values.reverse();
            (values.pop().unwrap(), values.pop().unwrap())
        };

        assert_eq!(deposit0.outpoint(), req0.outpoint);
        assert_eq!(deposit0.max_fee, i64::MAX as u64);
        assert_eq!(deposit3.outpoint(), req3.outpoint);
        assert_eq!(deposit3.max_fee, u64::MAX);
    }

    /// Test that `BlockObserver::extract_deposit_requests` after
    /// `BlockObserver::load_latest_deposit_requests` stores validated
    /// deposit requests into "storage".
    #[tokio::test]
    async fn extract_deposit_requests_stores_validated_deposits() {
        let mut rng = get_rng();
        let mut test_harness = TestHarness::generate(&mut rng, 20, 0..5);

        // We want the test harness to fetch a block from our
        // "bitcoin-core", which in this case is the test harness. So we
        // use a block hash that the test harness knows about.
        let block_hash = test_harness
            .bitcoin_blocks()
            .first()
            .map(|block| block.block_hash);
        let lock_time = 150;
        let max_fee = 32000;
        let amount = 500_000;

        // We're going to create two deposit requests, the first one valid
        // and the second one invalid. Emily will return both the valid and
        // invalid requests (even though it should've validated them) and
        // BitcoinClient will return the right transaction for both of
        // them.
        let tx_setup0 = sbtc::testing::deposits::tx_setup(lock_time, max_fee, &[amount]);
        let deposit_request0 = CreateDepositRequest {
            outpoint: bitcoin::OutPoint {
                txid: tx_setup0.tx.compute_txid(),
                vout: 0,
            },
            deposit_script: tx_setup0.deposits.first().unwrap().deposit_script(),
            reclaim_script: tx_setup0.reclaims.first().unwrap().reclaim_script(),
            recipient: None,
            max_fee: None,
        };
        // When we validate the deposit request, we fetch the transaction
        // from bitcoin-core's blockchain. The stubs out that
        // response.
        let get_tx_resp0 = GetTxResponse {
            tx: tx_setup0.tx.clone(),
            block_hash,
            confirmations: None,
            block_time: None,
        };

        // Let's add the "responses" to the field that feeds the
        // response to the `BitcoinClient::get_tx` call.
        test_harness.add_deposit(get_tx_resp0.tx.compute_txid(), get_tx_resp0);
        // Add the deposit request to the pending deposits which
        // would be returned by Emily.
        test_harness.add_pending_deposit(deposit_request0);

        let min_height = test_harness.min_block_height();
        // Now we finish setting up the block observer.
        let storage = storage::memory::Store::new_shared();
        let ctx = TestContext::builder()
            .with_storage(storage.clone())
            .with_stacks_client(test_harness.clone())
            .with_emily_client(test_harness.clone())
            .with_bitcoin_client(test_harness.clone())
            .modify_settings(|settings| settings.signer.sbtc_bitcoin_start_height = min_height)
            .build();

        let block_observer = BlockObserver {
            context: ctx,
            bitcoin_block_source: (),
        };

        let chain_tip: BitcoinBlockRef = fake::Faker.fake_with_rng(&mut rng);
        block_observer
            .load_latest_deposit_requests(&chain_tip)
            .await
            .unwrap();

        let storage = storage.lock().await;
        assert_eq!(storage.deposit_requests.len(), 1);
        let db_outpoint: (BitcoinTxId, u32) = (tx_setup0.tx.compute_txid().into(), 0);
        assert!(storage.deposit_requests.contains_key(&db_outpoint));

        assert!(
            storage
                .bitcoin_transactions_to_blocks
                .contains_key(&db_outpoint.0)
        );
    }

    /// Emily requests past the per-block cap wait for a later block, and
    /// requests already stored don't take a slot.
    #[tokio::test]
    async fn deposit_validations_are_capped_per_block() {
        let mut rng = get_rng();
        let mut test_harness = TestHarness::generate(&mut rng, 20, 0..5);
        let deposit_block = test_harness.bitcoin_blocks()[5].block_hash;

        // Without the stored-request filter, the second call ranks the
        // same 100 requests first again.
        let amounts = [500_000; MAX_DEPOSIT_VALIDATIONS_PER_BLOCK * 3 / 2];
        let setup = sbtc::testing::deposits::tx_setup(150, 32_000, &amounts);
        let txid = setup.tx.compute_txid();
        let requests: Vec<CreateDepositRequest> = (0..)
            .zip(setup.deposits.iter().zip(&setup.reclaims))
            .map(|(vout, (deposit, reclaim))| CreateDepositRequest {
                outpoint: OutPoint { txid, vout },
                deposit_script: deposit.deposit_script(),
                reclaim_script: reclaim.reclaim_script(),
                recipient: None,
                max_fee: None,
            })
            .collect();

        let response = GetTxResponse {
            tx: setup.tx.clone(),
            block_hash: Some(deposit_block),
            confirmations: None,
            block_time: None,
        };
        test_harness.add_deposit(txid, response);
        test_harness.add_pending_deposits(&requests);

        let storage = storage::memory::Store::new_shared();
        let block_observer = observer_on_harness_chain(&test_harness, &storage).await;
        let chain_tip = test_harness.bitcoin_blocks().last().unwrap();
        let chain_tip = BitcoinBlockRef {
            block_hash: chain_tip.block_hash.into(),
            block_height: chain_tip.height,
        };

        block_observer
            .load_latest_deposit_requests(&chain_tip)
            .await
            .unwrap();
        let stored = stored_outpoints(&storage).await;
        assert_eq!(stored.len(), MAX_DEPOSIT_VALIDATIONS_PER_BLOCK);

        block_observer
            .load_latest_deposit_requests(&chain_tip)
            .await
            .unwrap();
        let all: BTreeSet<_> = requests.iter().map(|request| request.outpoint).collect();
        assert_eq!(stored_outpoints(&storage).await, all);
    }

    /// A real deposit transaction in the simulation below.
    struct SimDeposit {
        tx: Transaction,
        requests: Vec<CreateDepositRequest>,
        listed_at: usize,
        confirmed_at: usize,
        block_hash: BlockHash,
    }

    /// A deposit transaction with `outputs` outputs, built from `rng` so
    /// that a seed replays it.
    fn seeded_deposit_tx(
        rng: &mut impl rand::Rng,
        outputs: u32,
    ) -> (Transaction, Vec<CreateDepositRequest>) {
        let key: PublicKey = fake::Faker.fake_with_rng(rng);
        let deposit = sbtc::deposits::DepositScriptInputs {
            signers_public_key: (&key).into(),
            recipient: StacksAddress::burn_address(false).into(),
            max_fee: 32_000,
        };
        let reclaim = sbtc::deposits::ReclaimScriptInputs::try_new(150, ScriptBuf::new()).unwrap();
        let script_pubkey =
            sbtc::deposits::to_script_pubkey(deposit.deposit_script(), reclaim.reclaim_script());
        let output = TxOut {
            value: Amount::from_sat(500_000),
            script_pubkey,
        };
        let tx = Transaction {
            version: transaction::Version::TWO,
            lock_time: absolute::LockTime::ZERO,
            input: Vec::new(),
            output: vec![output; outputs as usize],
        };
        let txid = tx.compute_txid();
        let requests = (0..outputs)
            .map(|vout| CreateDepositRequest {
                outpoint: OutPoint::new(txid, vout),
                deposit_script: deposit.deposit_script(),
                reclaim_script: reclaim.reclaim_script(),
                recipient: None,
                max_fee: None,
            })
            .collect();
        (tx, requests)
    }

    /// A request for a transaction that bitcoin-core has never seen.
    fn fake_request(
        rng: &mut impl rand::Rng,
        template: &CreateDepositRequest,
    ) -> CreateDepositRequest {
        let txid: BitcoinTxId = fake::Faker.fake_with_rng(rng);
        CreateDepositRequest {
            outpoint: OutPoint::new(txid.into(), 0),
            ..template.clone()
        }
    }

    /// Up to `count` fake requests that rank ahead of every request in
    /// `real` at `chain_tip`, ground from at most 100,000 tries.
    fn ground_fakes(
        rng: &mut impl rand::Rng,
        template: &CreateDepositRequest,
        real: &[CreateDepositRequest],
        chain_tip: &BitcoinBlockHash,
        count: usize,
    ) -> Vec<CreateDepositRequest> {
        let first_real = real
            .iter()
            .map(|request| deposit_request_rank(&request.outpoint, chain_tip))
            .min();
        std::iter::repeat_with(|| fake_request(rng, template))
            .take(100_000)
            .filter(|fake| {
                first_real
                    .is_none_or(|first| deposit_request_rank(&fake.outpoint, chain_tip) < first)
            })
            .take(count)
            .collect()
    }

    /// The real requests Emily lists at `step`.
    fn listed_requests(deposits: &[SimDeposit], step: usize) -> Vec<CreateDepositRequest> {
        deposits
            .iter()
            .filter(|deposit| deposit.listed_at <= step)
            .flat_map(|deposit| deposit.requests.iter().cloned())
            .collect()
    }

    /// The harness chain with each deposit transaction confirmed or in the
    /// mempool at `step`, and Emily listing `emily`.
    fn harness_at(
        base: &TestHarness,
        deposits: &[SimDeposit],
        step: usize,
        emily: &[CreateDepositRequest],
    ) -> TestHarness {
        let mut harness = base.clone();
        for deposit in deposits {
            let response = GetTxResponse {
                tx: deposit.tx.clone(),
                block_hash: (deposit.confirmed_at <= step).then_some(deposit.block_hash),
                confirmations: None,
                block_time: None,
            };
            harness.add_deposit(deposit.tx.compute_txid(), response);
        }
        harness.add_pending_deposits(emily);
        harness
    }

    /// Fresh fakes the attacker grinds for each new chain tip.
    const GROUND_FAKES: usize = MAX_DEPOSIT_VALIDATIONS_PER_BLOCK * 3 / 2;

    /// An observer run with fake Emily requests next to a reference run
    /// without them, over the same chain tips.
    struct Simulation {
        rng: StdRng,
        base: TestHarness,
        deposits: Vec<SimDeposit>,
        template: CreateDepositRequest,
        fakes: Vec<CreateDepositRequest>,
        attacked: storage::memory::SharedStore,
        reference: storage::memory::SharedStore,
    }

    impl Simulation {
        /// Emily's list for the attacked run, newest first, after the
        /// attacker grinds fakes for `chain_tip`.
        fn attacked_list(
            &mut self,
            step: usize,
            chain_tip: &BitcoinBlockHash,
        ) -> Vec<CreateDepositRequest> {
            let real = listed_requests(&self.deposits, step);
            let template = &self.template;
            let ground = ground_fakes(&mut self.rng, template, &real, chain_tip, GROUND_FAKES);
            self.fakes.extend(ground);
            self.fakes.iter().rev().chain(&real).cloned().collect()
        }

        /// One block in both runs, which must then store the same
        /// confirmed deposits and nothing else.
        async fn block(&mut self, step: usize) {
            let chain_tip: BitcoinBlockRef = fake::Faker.fake_with_rng(&mut self.rng);
            let attacked_list = self.attacked_list(step, &chain_tip.block_hash);
            let real = listed_requests(&self.deposits, step);
            for (list, store) in [(&attacked_list, &self.attacked), (&real, &self.reference)] {
                let harness = harness_at(&self.base, &self.deposits, step, list);
                let block_observer = observer_on_harness_chain(&harness, store).await;
                block_observer
                    .load_latest_deposit_requests(&chain_tip)
                    .await
                    .unwrap();
            }

            let stored = stored_outpoints(&self.attacked).await;
            assert_eq!(
                stored,
                stored_outpoints(&self.reference).await,
                "step {step}"
            );
            for outpoint in &stored {
                let txid = outpoint.txid;
                let deposit = self.deposits.iter().find(|d| d.tx.compute_txid() == txid);
                assert!(
                    deposit.is_some_and(|d| d.confirmed_at <= step),
                    "step {step}"
                );
            }
        }

        /// One block of the attacked run with bitcoin-core down, which must
        /// cost one failed batched lookup and surface as an error.
        async fn outage_block(&mut self, step: usize) {
            let chain_tip: BitcoinBlockRef = fake::Faker.fake_with_rng(&mut self.rng);
            let list = self.attacked_list(step, &chain_tip.block_hash);
            let harness = harness_at(&self.base, &self.deposits, step, &list);
            let ctx = TestContext::builder()
                .with_storage(self.attacked.clone())
                .with_stacks_client(harness.clone())
                .with_emily_client(harness)
                .with_mocked_bitcoin_client()
                .build();
            ctx.with_bitcoin_client(|client| {
                client
                    .expect_find_confirmed_utxos()
                    .times(1)
                    .returning(|_| {
                        let error = bitcoincore_rpc::Error::ReturnedError("down".into());
                        Box::pin(std::future::ready(Err(Error::BitcoinCoreRpc(error))))
                    });
            })
            .await;

            let before = stored_outpoints(&self.attacked).await;
            let block_observer = BlockObserver {
                context: ctx,
                bitcoin_block_source: (),
            };
            block_observer
                .load_latest_deposit_requests(&chain_tip)
                .await
                .unwrap_err();
            assert_eq!(
                stored_outpoints(&self.attacked).await,
                before,
                "step {step}"
            );
        }
    }

    /// Seeded simulation of free fake Emily requests, a standing pool plus
    /// fakes ground to rank first at each chain tip. They must not change
    /// which deposits get stored, and every deposit is stored once a
    /// bitcoin-core outage ends.
    #[tokio::test]
    async fn fake_requests_do_not_delay_confirmed_deposits() {
        const STEPS: usize = 8;
        const OUTAGE_STEPS: usize = 2;
        const POOL_FAKES: usize = 2_000;

        let mut rng = get_rng();
        let base = TestHarness::generate(&mut rng, 20, 0..5);
        let blocks = base.bitcoin_blocks().to_vec();

        // 240 real requests, so the cap binds among them. A transaction
        // can confirm before Emily lists it, or wait in the mempool.
        let deposits: Vec<SimDeposit> = (0..6)
            .map(|_| {
                let (tx, requests) = seeded_deposit_tx(&mut rng, 40);
                SimDeposit {
                    tx,
                    requests,
                    listed_at: rng.gen_range(0..STEPS),
                    confirmed_at: rng.gen_range(0..STEPS),
                    block_hash: blocks.choose(&mut rng).unwrap().block_hash,
                }
            })
            .collect();
        let all_real: BTreeSet<OutPoint> = listed_requests(&deposits, STEPS)
            .iter()
            .map(|request| request.outpoint)
            .collect();

        let template = deposits[0].requests[0].clone();
        let fakes = std::iter::repeat_with(|| fake_request(&mut rng, &template))
            .take(POOL_FAKES)
            .collect();
        let mut sim = Simulation {
            rng,
            base,
            deposits,
            template,
            fakes,
            attacked: storage::memory::Store::new_shared(),
            reference: storage::memory::Store::new_shared(),
        };

        for step in 0..STEPS {
            sim.block(step).await;
        }
        for step in STEPS..STEPS + OUTAGE_STEPS {
            sim.outage_block(step).await;
        }

        // Every deposit is listed and confirmed by now, so each block
        // stores up to the cap of the rest.
        let stored = stored_outpoints(&sim.attacked).await;
        let heal_steps =
            (all_real.len() - stored.len()).div_ceil(MAX_DEPOSIT_VALIDATIONS_PER_BLOCK);
        let start = STEPS + OUTAGE_STEPS;
        for step in start..start + heal_steps {
            sim.block(step).await;
        }
        assert_eq!(stored_outpoints(&sim.attacked).await, all_real);
    }

    /// Signers at the same chain tip validate the same Emily requests,
    /// wherever those requests appear in Emily's list, and a different
    /// chain tip gives a different selection.
    #[tokio::test]
    async fn deposit_selection_depends_only_on_the_chain_tip() {
        let mut rng = get_rng();
        let mut test_harness = TestHarness::generate(&mut rng, 20, 0..5);
        let deposit_block = test_harness.bitcoin_blocks()[5].block_hash;

        let amounts = [500_000; MAX_DEPOSIT_VALIDATIONS_PER_BLOCK * 3 / 2];
        let setup = sbtc::testing::deposits::tx_setup(150, 32_000, &amounts);
        let txid = setup.tx.compute_txid();
        let requests: Vec<CreateDepositRequest> = (0..)
            .zip(setup.deposits.iter().zip(&setup.reclaims))
            .map(|(vout, (deposit, reclaim))| CreateDepositRequest {
                outpoint: OutPoint { txid, vout },
                deposit_script: deposit.deposit_script(),
                reclaim_script: reclaim.reclaim_script(),
                recipient: None,
                max_fee: None,
            })
            .collect();

        let response = GetTxResponse {
            tx: setup.tx.clone(),
            block_hash: Some(deposit_block),
            confirmations: None,
            block_time: None,
        };
        test_harness.add_deposit(txid, response);

        // Emily lists newest first, so requests added between two
        // signers' calls shift where every other request appears. Reading
        // the list reversed checks that the rank ignores list position.
        let mut reversed_harness = test_harness.clone();
        test_harness.add_pending_deposits(&requests);
        let reversed: Vec<_> = requests.iter().rev().cloned().collect();
        reversed_harness.add_pending_deposits(&reversed);

        let tip_a: BitcoinBlockRef = fake::Faker.fake_with_rng(&mut rng);
        let tip_b: BitcoinBlockRef = fake::Faker.fake_with_rng(&mut rng);

        let runs = [
            (&test_harness, tip_a),
            (&reversed_harness, tip_a),
            (&test_harness, tip_b),
        ];
        let mut selections = Vec::new();
        for (harness, chain_tip) in runs {
            let storage = storage::memory::Store::new_shared();
            let block_observer = observer_on_harness_chain(harness, &storage).await;
            block_observer
                .load_latest_deposit_requests(&chain_tip)
                .await
                .unwrap();
            selections.push(stored_outpoints(&storage).await);
        }

        assert_eq!(selections[0].len(), MAX_DEPOSIT_VALIDATIONS_PER_BLOCK);
        assert_eq!(selections[0], selections[1]);
        assert_ne!(selections[0], selections[2]);
    }

    /// Deposits confirmed before the context window, which signers can't
    /// sweep, take no slot, while one in the window's oldest block does.
    #[tokio::test]
    async fn deposits_older_than_the_context_window_take_no_slot() {
        const CONTEXT_WINDOW: u16 = 5;
        let mut rng = get_rng();
        let mut test_harness = TestHarness::generate(&mut rng, 20, 0..5);
        let blocks = test_harness.bitcoin_blocks().to_vec();
        // The harness chain is linear, so this block has `depth` confirmations.
        let block_at_depth = |depth: u16| blocks[blocks.len() - usize::from(depth)].block_hash;

        let (old_tx, old) = seeded_deposit_tx(&mut rng, 150);
        let (edge_tx, edge) = seeded_deposit_tx(&mut rng, 1);
        for (tx, depth) in [(old_tx, CONTEXT_WINDOW + 1), (edge_tx, CONTEXT_WINDOW)] {
            let response = GetTxResponse {
                tx: tx.clone(),
                block_hash: Some(block_at_depth(depth)),
                confirmations: None,
                block_time: None,
            };
            test_harness.add_deposit(tx.compute_txid(), response);
        }
        test_harness.add_pending_deposits(&old);
        test_harness.add_pending_deposits(&edge);

        let storage = storage::memory::Store::new_shared();
        let ctx = TestContext::builder()
            .with_storage(storage.clone())
            .with_stacks_client(test_harness.clone())
            .with_emily_client(test_harness.clone())
            .with_bitcoin_client(test_harness.clone())
            .modify_settings(|settings| {
                settings.signer.sbtc_bitcoin_start_height = test_harness.min_block_height();
                settings.signer.context_window = CONTEXT_WINDOW;
            })
            .build();
        let block_observer = BlockObserver {
            context: ctx,
            bitcoin_block_source: (),
        };
        let chain_tip = blocks.last().unwrap();
        block_observer
            .process_bitcoin_chain_tip(chain_tip.block_hash)
            .await
            .unwrap();
        let chain_tip = BitcoinBlockRef {
            block_hash: chain_tip.block_hash.into(),
            block_height: chain_tip.height,
        };
        block_observer
            .load_latest_deposit_requests(&chain_tip)
            .await
            .unwrap();

        let expected = BTreeSet::from([edge[0].outpoint]);
        assert_eq!(stored_outpoints(&storage).await, expected);
    }

    /// An observer over the bitcoin chain of `test_harness`, which it
    /// stores and marks canonical.
    async fn observer_on_harness_chain(
        test_harness: &TestHarness,
        storage: &storage::memory::SharedStore,
    ) -> BlockObserver<
        TestContext<storage::memory::SharedStore, TestHarness, TestHarness, TestHarness>,
        (),
    > {
        let min_height = test_harness.min_block_height();
        let ctx = TestContext::builder()
            .with_storage(storage.clone())
            .with_stacks_client(test_harness.clone())
            .with_emily_client(test_harness.clone())
            .with_bitcoin_client(test_harness.clone())
            .modify_settings(|settings| settings.signer.sbtc_bitcoin_start_height = min_height)
            .build();
        let block_observer = BlockObserver {
            context: ctx,
            bitcoin_block_source: (),
        };
        let chain_tip = test_harness.bitcoin_blocks().last().unwrap().block_hash;
        block_observer
            .process_bitcoin_chain_tip(chain_tip)
            .await
            .unwrap();
        block_observer
    }

    async fn stored_outpoints(storage: &storage::memory::SharedStore) -> BTreeSet<OutPoint> {
        let store = storage.lock().await;
        let outpoints = store
            .deposit_requests
            .values()
            .map(model::DepositRequest::outpoint);
        outpoints.collect()
    }

    /// Test that `BlockObserver::extract_sbtc_transactions` takes the
    /// stored signer `scriptPubKey`s and stores all transactions from a
    /// bitcoin block that match one of those `scriptPubkey`s.
    #[tokio::test]
    async fn sbtc_transactions_get_stored() {
        let mut rng = get_rng();
        let mut test_harness = TestHarness::generate(&mut rng, 20, 0..5);

        let block_hash = BlockHash::from_byte_array([1u8; 32]);
        // We're going to do the following:
        // 1. pretend that the below bytes represent the signers
        //    `scriptPubKey`. We store it in our datastore along with some
        //    "DKG shares".
        // 2. We then create two transactions, one spending to our
        //    scriptPubKey and another not spending to it.
        // 3. We try "extracting" a block with one transaction that does
        //    not spend to the signers. This one transaction should not be
        //    extracted (we should not see it in storage).
        // 4. We try "extracting" a block with two transactions where one
        //    of them spends to the signers. The one transaction should be
        //    stored in our storage.
        let signers_script_pubkey: ScriptPubKey = fake::Faker.fake_with_rng(&mut rng);

        // We start by storing our `scriptPubKey`.
        let storage = storage::memory::Store::new_shared();
        let aggregate_key = PublicKey::dummy_with_rng(&fake::Faker, &mut rng);
        let shares = model::EncryptedDkgShares {
            aggregate_key,
            tweaked_aggregate_key: aggregate_key.signers_tweaked_pubkey().unwrap(),
            script_pubkey: signers_script_pubkey.clone(),
            encrypted_private_shares: Vec::new(),
            public_shares: Vec::new(),
            signer_set_public_keys: vec![aggregate_key],
            signature_share_threshold: 1,
            dkg_shares_status: DkgSharesStatus::Unverified,
            started_at_bitcoin_block_hash: block_hash.into(),
            started_at_bitcoin_block_height: 1u64.into(),
        };
        storage.write_encrypted_dkg_shares(&shares).await.unwrap();

        // Now let's create two transactions, one spending to the signers
        // and another not spending to the signers. We use
        // sbtc::testing::deposits::tx_setup just to quickly create a
        // transaction; any one will do since we will be adding the UTXO
        // that spends to the signer afterward.
        let mut tx_setup0 = sbtc::testing::deposits::tx_setup(0, 0, &[100]);
        tx_setup0.tx.output.push(TxOut {
            value: Amount::ONE_BTC,
            script_pubkey: signers_script_pubkey.into(),
        });

        // This one does not spend to the signers :(
        let tx_setup1 = sbtc::testing::deposits::tx_setup(1, 10, &[2000]);
        let txid0 = tx_setup0.tx.compute_txid();
        let txid1 = tx_setup1.tx.compute_txid();

        let response0 = GetTxResponse {
            tx: tx_setup0.tx.clone(),
            block_hash: Some(block_hash),
            confirmations: None,
            block_time: None,
        };
        let response1 = GetTxResponse {
            tx: tx_setup1.tx.clone(),
            block_hash: Some(block_hash),
            confirmations: None,
            block_time: None,
        };
        test_harness.add_deposit(txid0, response0);
        test_harness.add_deposit(txid1, response1);

        // First we try extracting the transactions from a block that does
        // not contain any transactions spent to the signers
        let txs = [tx_setup1.tx.fake_with_rng(&mut rng)];
        extract_sbtc_transactions(&storage, None, block_hash, &txs)
            .await
            .unwrap();

        // We need to change the scope so that the mutex guard is dropped.
        {
            let store = storage.lock().await;
            // Under the hood, bitcoin transactions get stored in the
            // `bitcoin_block_to_transactions` field, so lets check there
            let stored_transactions = store.bitcoin_block_to_transactions.get(&block_hash.into());

            // Nothing should be stored so the map get call should return
            // None.
            assert!(stored_transactions.is_none());
        }

        // Now we try again, but we include the transaction that spends to
        // the signer. This one should turn out differently.
        let txs = [
            tx_setup0.tx.fake_with_rng(&mut rng),
            tx_setup1.tx.fake_with_rng(&mut rng),
        ];
        extract_sbtc_transactions(&storage, None, block_hash, &txs)
            .await
            .unwrap();

        let store = storage.lock().await;
        let stored_transactions = store.bitcoin_block_to_transactions.get(&block_hash.into());

        // Is our one transaction stored? This block hash should now have
        // only one transaction with the expected txid.
        let tx_ids = stored_transactions.unwrap();
        let expected_tx_id = tx_setup0.tx.compute_txid().into();
        assert_eq!(tx_ids.len(), 1);
        assert!(tx_ids.contains(&expected_tx_id));
    }
}
