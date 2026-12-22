//! # Transaction signer
//!
//! This module contains the transaction signer, which is the component of the sBTC signer
//! responsible for participating in signing rounds.
//!
//! For more details, see the [`TxSignerEventLoop`] documentation.

use std::collections::HashSet;
use std::num::NonZeroUsize;

use blockstack_lib::types::chainstate::StacksAddress;

use crate::bitcoin::utxo::BitcoinSignerSet;
use crate::bitcoin::validation::BitcoinTxContext;
use crate::context::Context;
use crate::context::P2PEvent;
use crate::context::SignerCommand;
use crate::context::SignerEvent;
use crate::context::SignerSignal;
use crate::context::TxCoordinatorEvent;
use crate::context::TxSignerEvent;
use crate::ecdsa::SignEcdsa as _;
use crate::error::Error;
use crate::keys::PrivateKey;
use crate::keys::PublicKey;
use crate::keys::PublicKeyXOnly;
use crate::message;
use crate::message::BitcoinPreSignAck;
use crate::message::BitcoinSignatureRequest;
use crate::message::BitcoinSignatureResponse;
use crate::message::Payload;
use crate::message::StacksTransactionSignRequest;
use crate::message::WstsMessageId;
use crate::metrics::Metrics;
use crate::network;
use crate::stacks::api::SignerSetInfo;
use crate::stacks::contracts::AsContractCall as _;
use crate::stacks::contracts::ContractCall;
use crate::stacks::contracts::ReqContext;
use crate::stacks::contracts::SmartContract;
use crate::stacks::contracts::StacksTx;
use crate::stacks::wallet::MultisigTx;
use crate::stacks::wallet::SignerWallet;
use crate::storage::DbRead;
use crate::storage::DbWrite as _;
use crate::storage::model;
use crate::storage::model::BitcoinBlockHash;
use crate::storage::model::RegistryKey;
use crate::storage::model::SigHash;
use crate::storage::model::StacksTxId;
use crate::wsts_state_machine::SignerStateMachine;
use crate::wsts_state_machine::StateMachineId;

use bitcoin::TapSighash;
use bitcoin::hashes::Hash as _;
use futures::StreamExt as _;
use lru::LruCache;
use wsts::net::Message as WstsNetMessage;
use wsts::net::SignatureType;

pub use crate::BITCOIN_SIGN_REQUEST_LRU_SIZE;

/// LRU cache max size for the stacks signature requests. This is the number of
/// bitcoin tenures for which we keep track of the signed stacks transactions.
pub const STACKS_SIGN_REQUEST_LRU_SIZE: NonZeroUsize = NonZeroUsize::new(2).expect("2 is non zero");

/// # Transaction signer event loop
///
/// This struct contains the implementation of the transaction signer
/// logic. The event loop subscribes to storage update notifications from
/// the block observer, and listens to signer messages over the signer
/// network.
///
/// ## On block observer notification
///
/// When the signer receives a notification from the block observer,
/// indicating that new blocks have been added to the signer state, it must
/// go over each of the pending requests and decide whether to accept or
/// reject it. The decision is then persisted and broadcast to the other
/// signers. The following flowchart illustrates the flow.
///
/// ```mermaid
/// flowchart TD
///     SU[Block observer notification] --> FPR(Fetch pending requests)
///     FPR --> NR(Next request)
///     NR --> |deposit/withdraw| DAR(Decide to accept/reject)
///     NR ----> |none| DONE[Done]
///     DAR --> PD(Persist decision)
///     PD --> BD(Broadcast decision)
///     BD --> NR
/// ```
///
/// ## On signer message
///
/// When the signer receives a message from another signer, it needs to do
/// a few different things depending on the type of the message.
///
/// - **Signer decision**: When receiving a signer decision, the
///   transaction signer only needs to persist the decision to its
///   database.
/// - **Stacks sign request**: When receiving a request to sign a stacks
///   transaction, the signer must verify that it has decided to sign the
///   transaction, and if it has, send a transaction signature back over
///   the network.
/// - **Bitcoin sign request**: When receiving a request to sign a bitcoin
///   transaction, the signer must verify that it has decided to accept all
///   requests that the transaction fulfills. Once verified, the
///   transaction signer creates a dedicated WSTS state machine to
///   participate in a signing round for this transaction. Thereafter, the
///   signer sends a bitcoin transaction sign ack message back over the
///   network to signal its readiness.
/// - **WSTS message**: When receiving a WSTS message, the signer will look
///   up the corresponding state machine and dispatch the WSTS message to
///   it.
///
/// The following flowchart illustrates the process.
///
/// ```mermaid
/// flowchart TD
///     SM[Signer message received] --> |Signer decision| PD(Persist decision)
///
///     SM --> |Stacks sign request| CD1(Check decision)
///     CD1 --> SS(Send signature)
///
///     SM --> |Bitcoin sign request| CD2(Check decision)
///     CD2 --> WSM(Create WSTS state machine)
///     WSM --> ACK(Send Ack message)
///
///     SM --> |WSTS message| RWSM(Relay to WSTS state machine)
/// ```
#[derive(Debug)]
pub struct TxSignerEventLoop<Context, Network> {
    /// The signer context.
    pub context: Context,
    /// Interface to the signer network.
    pub network: Network,
    /// Private key of the signer for network communication.
    pub signer_private_key: PrivateKey,
    /// WSTS state machines for active signing rounds.
    pub wsts_state_machines: LruCache<StateMachineId, SignerStateMachine>,
    /// Last bitcoin block for which the signer has already processed
    /// presign request.
    pub last_presign_block: Option<BitcoinBlockHash>,
    /// How many bitcoin blocks back from the chain tip the signer will look for requests.
    pub context_window: u16,
    /// Stacks transactions signed during a bitcoin tenure. We don't allow
    /// signing for the same request multiple times in a tenure.
    pub stacks_sign_request: LruCache<model::BitcoinBlockHash, HashSet<StacksSignRequestId>>,
    /// The v1 Bitcoin sighashes for which this signer has started a nonce round.
    /// A sighash authorization can start a signing round only once.
    pub bitcoin_sign_request: LruCache<(model::BitcoinBlockHash, SigHash), ()>,
}

/// This struct represents a signature hash and the public key that locks
/// it.
///
/// The struct is only created when the signer has validated the bitcoin
/// transaction and has agreed to sign the sighash.
pub struct AcceptedSigHash {
    /// The signature hash to be signed.
    sighash: SigHash,
    /// The public key that is used to lock the above signature hash.
    public_key: PublicKeyXOnly,
}

/// The WSTS signature type required for an approved bitcoin prevout.
fn expected_signature_type(prevout_type: model::TxPrevoutType) -> SignatureType {
    match prevout_type {
        model::TxPrevoutType::SignersInput => SignatureType::Taproot,
        model::TxPrevoutType::Deposit => SignatureType::Schnorr,
    }
}

/// Load the signer-set information used to validate a Bitcoin pre-sign
/// request.
async fn bitcoin_tx_context<C>(
    context: &C,
    chain_tip: &model::BitcoinBlockRef,
) -> Result<BitcoinTxContext, Error>
where
    C: Context,
{
    Ok(BitcoinTxContext {
        chain_tip: chain_tip.block_hash,
        chain_tip_height: chain_tip.block_height,
        withdrawal_finality_height: context.state().withdrawal_finality_height(),
        signer_public_key: context.config().signer.public_key(),
        signer_set: BitcoinSignerSet::load(context, chain_tip).await?,
    })
}

/// The wallet that sends the given Stacks transaction.
async fn stacks_signing_wallet<C>(context: &C, tx: &StacksTx) -> Result<SignerWallet, Error>
where
    C: Context,
{
    match tx {
        StacksTx::StxTransfer(transfer) => transfer.load_origin_wallet(context).await,
        _ => SignerWallet::load(context).await,
    }
}

/// An enum identifying requests for which we can sign for on stacks only once
/// per tenure.
#[derive(Clone, Debug, Hash, PartialEq, Eq)]
pub enum StacksSignRequestId {
    /// A complete deposit transaction
    CompleteDeposit(bitcoin::OutPoint),
    /// An accept or reject withdrawal for a request id. Since we can only sign
    /// for one of them at any time, we don't differentiate.
    CompleteWithdrawal(u64),
    /// A rotate keys transaction for an aggregate key
    RotateKeys(RegistryKey),
    /// A new contract deployment
    SmartContract(SmartContract),
    /// An STX transfer from a previous signer principal
    StxTransfer(StacksAddress),
}

impl StacksSignRequestId {
    fn from_sign_request(request: &StacksTransactionSignRequest) -> Self {
        match &request.contract_tx {
            StacksTx::ContractCall(ContractCall::CompleteDepositV1(contract)) => {
                StacksSignRequestId::CompleteDeposit(contract.outpoint)
            }
            StacksTx::ContractCall(ContractCall::AcceptWithdrawalV1(contract)) => {
                StacksSignRequestId::CompleteWithdrawal(contract.id.request_id)
            }
            StacksTx::ContractCall(ContractCall::RejectWithdrawalV1(contract)) => {
                StacksSignRequestId::CompleteWithdrawal(contract.id.request_id)
            }
            StacksTx::ContractCall(ContractCall::RotateKeysV1(contract)) => {
                StacksSignRequestId::RotateKeys(contract.aggregate_key)
            }
            StacksTx::SmartContract(contract) => StacksSignRequestId::SmartContract(*contract),
            StacksTx::StxTransfer(transfer) => {
                StacksSignRequestId::StxTransfer(transfer.origin.clone())
            }
        }
    }
}

impl std::fmt::Display for StacksSignRequestId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            StacksSignRequestId::CompleteDeposit(outpoint) => {
                write!(f, "CompleteDeposit({outpoint})")
            }
            StacksSignRequestId::CompleteWithdrawal(request_id) => {
                write!(f, "CompleteWithdrawal({request_id})")
            }
            StacksSignRequestId::RotateKeys(public_key) => write!(f, "RotateKeys({public_key})"),
            StacksSignRequestId::SmartContract(smart_contract) => {
                write!(f, "SmartContract({smart_contract})")
            }
            StacksSignRequestId::StxTransfer(origin) => write!(f, "StxTransfer({origin})"),
        }
    }
}

/// This function defines which messages this event loop is interested
/// in.
fn run_loop_message_filter(signal: &SignerSignal) -> bool {
    match signal {
        SignerSignal::Event(SignerEvent::P2P(P2PEvent::MessageReceived(msg))) => !matches!(
            msg.payload,
            message::Payload::SignerDepositDecision(_)
                | message::Payload::SignerWithdrawalDecision(_)
                | message::Payload::StacksTransactionSignature(_)
                | message::Payload::BitcoinPreSignAck(_)
                | message::Payload::BitcoinSignatureResponse(_)
                | message::Payload::RotationReadiness(_)
        ),
        SignerSignal::Command(SignerCommand::Shutdown)
        | SignerSignal::Event(SignerEvent::TxCoordinator(TxCoordinatorEvent::MessageGenerated(
            _,
        ))) => true,
        _ => false,
    }
}

impl<C, N> TxSignerEventLoop<C, N>
where
    C: Context,
    N: network::MessageTransfer,
{
    /// Creates a new instance of the [`TxSignerEventLoop`] using the given
    /// [`Context`] (and its `config()`),
    /// [`MessageTransfer`](network::MessageTransfer).
    pub fn new(context: C, network: N) -> Result<Self, Error> {
        // The _ as usize cast is fine, since we know that
        // MAX_SIGNER_STATE_MACHINES is less than u32::MAX, and we only support
        // running this binary on 32 or 64-bit CPUs.
        let max_state_machines = NonZeroUsize::new(crate::MAX_SIGNER_STATE_MACHINES as usize)
            .ok_or(Error::TypeConversion)?;

        let config = context.config();
        let signer_private_key = config.signer.private_key;
        let context_window = config.signer.context_window;

        Ok(Self {
            context,
            network,
            signer_private_key,
            context_window,
            wsts_state_machines: LruCache::new(max_state_machines),
            last_presign_block: None,
            stacks_sign_request: LruCache::new(STACKS_SIGN_REQUEST_LRU_SIZE),
            bitcoin_sign_request: LruCache::new(BITCOIN_SIGN_REQUEST_LRU_SIZE),
        })
    }

    /// Run the signer event loop
    #[tracing::instrument(
        skip_all,
        fields(public_key = %self.signer_public_key()),
        name = "tx-signer"
    )]
    pub async fn run(mut self) -> Result<(), Error> {
        if let Err(error) = self.context.signal(TxSignerEvent::EventLoopStarted.into()) {
            tracing::error!(%error, "error signalling event loop start");
            return Err(error);
        };
        let mut signal_stream = self.context.as_signal_stream(run_loop_message_filter);

        while let Some(message) = signal_stream.next().await {
            match message {
                SignerSignal::Command(SignerCommand::Shutdown) => break,
                SignerSignal::Command(SignerCommand::P2PPublish(_)) => {}
                SignerSignal::Event(event) => match event {
                    SignerEvent::TxCoordinator(TxCoordinatorEvent::MessageGenerated(msg))
                    | SignerEvent::P2P(P2PEvent::MessageReceived(msg)) => {
                        match self.handle_signer_message(&msg).await {
                            Ok(()) => {}
                            // These errors can occur when we receive a duplicate message that has
                            // already been processed, resulting in a harmless rejection. It's nice
                            // to know when it happens, but it isn't a problem that requires action,
                            // unlike some of our other errors.
                            Err(
                                error @ (Error::InvalidPresignRequest(_)
                                | Error::StacksRequestAlreadySigned(..)
                                | Error::MissingStateMachine(_)),
                            ) => {
                                tracing::warn!(%error, "minor error processing signer message");
                            }
                            Err(error) => {
                                tracing::error!(%error, "error processing signer message");
                            }
                        }
                    }
                    _ => {}
                },
            }
        }

        tracing::info!("transaction signer event loop has been stopped");
        Ok(())
    }

    #[tracing::instrument(skip_all, fields(
        bitcoin_tip_hash = tracing::field::Empty,
        bitcoin_tip_height = tracing::field::Empty,
    ))]
    async fn handle_signer_message(&mut self, msg: &network::Msg) -> Result<(), Error> {
        let chain_tip_report = self
            .inspect_msg_chain_tip(msg.signer_public_key, &msg.bitcoin_chain_tip)
            .await?;
        let MsgChainTipReport {
            sender_is_coordinator,
            chain_tip_status,
            chain_tip,
        } = chain_tip_report;

        let span = tracing::Span::current();
        let tracing_chain_tip = tracing::field::display(chain_tip.block_hash);
        span.record("bitcoin_tip_hash", tracing_chain_tip);
        span.record("bitcoin_tip_height", *chain_tip.block_height);

        tracing::trace!(
            %sender_is_coordinator,
            %chain_tip_status,
            sender = %msg.signer_public_key,
            payload = %msg.inner.payload,
            "handling message from signer"
        );

        let payload = &msg.inner.payload;
        match (payload, sender_is_coordinator, chain_tip_status) {
            (Payload::StacksTransactionSignRequest(request), true, ChainTipStatus::Canonical) => {
                self.handle_stacks_transaction_sign_request(
                    request,
                    &chain_tip,
                    &msg.signer_public_key,
                )
                .await?;
            }

            (Payload::WstsMessage(wsts_msg), _, ChainTipStatus::Canonical) => {
                self.handle_wsts_message(wsts_msg, msg.signer_public_key, &chain_tip_report)
                    .await?;
            }

            (Payload::BitcoinPreSignRequest(requests), true, ChainTipStatus::Canonical) => {
                let instant = std::time::Instant::now();
                let presign_result = self
                    .handle_bitcoin_pre_sign_request(requests, &chain_tip)
                    .await;

                Metrics::increment_presign_validation(instant.elapsed(), &presign_result);
                presign_result?;
            }
            (Payload::BitcoinSignatureRequest(request), true, ChainTipStatus::Canonical) => {
                self.handle_bitcoin_signature_request(request, &chain_tip)
                    .await?;
            }
            // Message types ignored by the transaction signer
            (Payload::StacksTransactionSignature(_), _, _)
            | (Payload::BitcoinSignatureResponse(_), _, _)
            | (Payload::SignerDepositDecision(_), _, _)
            | (Payload::SignerWithdrawalDecision(_), _, _) => (),

            // Any other combination should be logged
            _ => {
                tracing::warn!(?msg, ?chain_tip_report, "unexpected message");
            }
        };

        Ok(())
    }

    /// Validate and answer an independent v2 Bitcoin signature request.
    async fn handle_bitcoin_signature_request(
        &mut self,
        request: &BitcoinSignatureRequest,
        chain_tip: &model::BitcoinBlockRef,
    ) -> Result<(), Error> {
        let Some(signing_info) = self
            .context
            .get_storage()
            .will_sign_bitcoin_tx_sighash(&request.sighash, &chain_tip.block_hash)
            .await?
        else {
            return Err(Error::UnknownSigHash(request.sighash));
        };

        let is_v2 = matches!(signing_info.key_set_id, model::KeySetId::V2(_));
        if !signing_info.will_sign || !is_v2 {
            return Err(Error::InvalidSigHash(
                request.sighash,
                signing_info.validation_result,
            ));
        }

        let secret_key = sbtc::derive_signing_secret_key(self.signer_private_key.into());
        let keypair = secp256k1::Keypair::from_secret_key(secp256k1::SECP256K1, &secret_key);
        let message = secp256k1::Message::from_digest(request.sighash.to_byte_array());

        let response = BitcoinSignatureResponse {
            sighash: request.sighash,
            signature: secp256k1::SECP256K1.sign_schnorr(&message, &keypair),
        };

        self.send_message(response, &chain_tip.block_hash).await
    }

    /// Find out the status of the given chain tip
    #[tracing::instrument(skip_all)]
    async fn inspect_msg_chain_tip(
        &self,
        msg_sender: PublicKey,
        msg_bitcoin_chain_tip: &model::BitcoinBlockHash,
    ) -> Result<MsgChainTipReport, Error> {
        let chain_tip = self
            .context
            .state()
            .bitcoin_chain_tip()
            .ok_or(Error::NoChainTip)?;

        let signer_set = self.context.coordinator_signer_set();
        let sender_is_coordinator = crate::transaction_coordinator::given_key_is_coordinator(
            msg_sender,
            &chain_tip.block_hash,
            &signer_set,
        );

        let chain_tip_status = if msg_bitcoin_chain_tip == &chain_tip.block_hash {
            ChainTipStatus::Canonical
        } else {
            ChainTipStatus::NonCanonical
        };

        Ok(MsgChainTipReport {
            sender_is_coordinator,
            chain_tip_status,
            chain_tip,
        })
    }

    /// Processes the [`BitcoinPreSignRequest`] message.
    /// The signer reconstructs the sighashes for the provided requests
    /// based on the current state of its UTXO and fee details obtained
    /// from the coordinator.
    /// It validates the transactions and records its intent to sign them
    /// in the database. Nothing is recorded for a transaction that fails
    /// validation, or for any transaction after it in the package.
    #[tracing::instrument(skip_all)]
    pub async fn handle_bitcoin_pre_sign_request(
        &mut self,
        request: &message::BitcoinPreSignRequest,
        chain_tip: &model::BitcoinBlockRef,
    ) -> Result<(), Error> {
        let db = self.context.get_storage_mut();

        if self.last_presign_block == Some(chain_tip.block_hash) {
            return Err(Error::InvalidPresignRequest(chain_tip.block_hash));
        }
        self.last_presign_block = Some(chain_tip.block_hash);

        let btc_ctx = bitcoin_tx_context(&self.context, chain_tip).await?;

        tracing::debug!(%request, "validating bitcoin transaction pre-sign");
        let sighashes = request
            .construct_package_sighashes(&self.context, &btc_ctx)
            .await?;

        // We only write rows for transactions that we will sign. The rows
        // tell us which requests a transaction services, and we use them
        // when deciding whether a withdrawal may be rejected, so a
        // coordinator should not be able to add rows by proposing invalid
        // transactions. See https://github.com/stacks-sbtc/sbtc/issues/1427.
        //
        // Each transaction in the package spends the signers' UTXO created
        // by the transaction before it, so a transaction cannot confirm
        // unless all of the transactions before it do. We stop at the first
        // invalid transaction.
        let valid_tx_count = sighashes.iter().take_while(|s| s.is_valid_tx()).count();
        let (valid_txs, invalid_txs) = sighashes.split_at(valid_tx_count);

        if let Some(invalid_tx) = invalid_txs.first() {
            let inputs: Vec<_> = invalid_tx
                .to_input_rows()
                .into_iter()
                .map(|row| {
                    (
                        bitcoin::OutPoint::new(row.prevout_txid.into(), row.prevout_output_index),
                        row.validation_result,
                    )
                })
                .collect();
            let withdrawals: Vec<_> = invalid_tx
                .to_withdrawal_rows()
                .into_iter()
                .map(|row| (row.request_id, row.validation_result))
                .collect();

            tracing::warn!(
                txid = %invalid_tx.tx.compute_txid(),
                package_size = sighashes.len(),
                %valid_tx_count,
                ?inputs,
                ?withdrawals,
                "pre-sign transaction failed validation; skipping it and the following transactions"
            );
        }

        let deposits_sighashes: Vec<model::BitcoinTxSigHash> =
            valid_txs.iter().flat_map(|s| s.to_input_rows()).collect();

        let withdrawals_outputs: Vec<model::BitcoinWithdrawalOutput> = valid_txs
            .iter()
            .flat_map(|s| s.to_withdrawal_rows())
            .collect();

        tracing::debug!("storing sighashes to the database");
        db.write_bitcoin_txs_sighashes(&deposits_sighashes).await?;

        db.write_bitcoin_withdrawals_outputs(&withdrawals_outputs)
            .await?;

        self.send_message(BitcoinPreSignAck, &chain_tip.block_hash)
            .await?;

        Ok(())
    }

    /// Processes the [`StacksTransactionSignRequest`] message.
    /// Validate the request and if valid then sign and broadcast the signed tx.
    #[tracing::instrument(skip_all)]
    pub async fn handle_stacks_transaction_sign_request(
        &mut self,
        request: &StacksTransactionSignRequest,
        chain_tip: &model::BitcoinBlockRef,
        origin_public_key: &PublicKey,
    ) -> Result<(), Error> {
        let instant = std::time::Instant::now();
        let validation_result = self
            .assert_valid_stacks_tx_sign_request(request, chain_tip, origin_public_key)
            .await;

        Metrics::increment_stacks_validation(instant.elapsed(), request, &validation_result);
        validation_result?;

        // We need to set the nonce in order to get the exact transaction
        // that we need to sign.
        let wallet = stacks_signing_wallet(&self.context, &request.contract_tx).await?;
        wallet.set_nonce(request.nonce);

        let multi_sig = MultisigTx::new_tx(&request.contract_tx, &wallet, request.tx_fee);
        let txid: StacksTxId = multi_sig.tx().txid().into();

        if txid != request.txid {
            return Err(Error::SignerCoordinatorTxidMismatch(txid, request.txid));
        }

        let signature = crate::signature::sign_stacks_tx(multi_sig.tx(), &self.signer_private_key);

        let msg = message::StacksTransactionSignature { txid, signature };

        self.send_message(msg, &chain_tip.block_hash).await?;

        // Mark the sign request as signed for this tenure
        let request_id = StacksSignRequestId::from_sign_request(request);
        self.stacks_sign_request
            .get_or_insert_mut(chain_tip.block_hash, Default::default)
            .insert(request_id);

        Ok(())
    }

    /// Check that the transaction is indeed valid. We specific checks that
    /// are run depend on the transaction being signed.
    #[tracing::instrument(skip_all, fields(sender = %origin_public_key, txid = %request.txid), err)]
    pub async fn assert_valid_stacks_tx_sign_request(
        &mut self,
        request: &StacksTransactionSignRequest,
        chain_tip: &model::BitcoinBlockRef,
        origin_public_key: &PublicKey,
    ) -> Result<(), Error> {
        // Ensure we didn't already sign for this request
        let request_id = StacksSignRequestId::from_sign_request(request);
        let already_signed = self
            .stacks_sign_request
            .get(&chain_tip.block_hash)
            .map(|set| set.contains(&request_id))
            .unwrap_or(false);
        if already_signed {
            return Err(Error::StacksRequestAlreadySigned(
                request_id,
                *chain_tip.block_hash,
            ));
        }

        // Ensure that the Stacks fee is within the acceptable range.
        let highest_acceptable_fee = self.context.config().signer.stacks_fees_max_ustx.get();
        if request.tx_fee > highest_acceptable_fee {
            return Err(Error::StacksFeeLimitExceeded(
                request.tx_fee,
                highest_acceptable_fee,
            ));
        }

        let public_key = self.signer_public_key();
        let state = self.context.state();

        // There is one check that applies to all Stacks transactions, and
        // that check is that the current signer is in the signing set
        // associated authorized wallet in the sbtc registry.
        //
        // The configured bootstrap signer set is the signing set until the
        // first key rotation, as it is in the tx-coordinator.
        let config = &self.context.config().signer;
        let signer_set_info = state
            .registry_signer_set_info()
            .unwrap_or_else(|| SignerSetInfo {
                aggregate_key: chain_tip.block_hash.into(),
                signer_set: config.bootstrap_signing_set.clone(),
                signatures_required: config.bootstrap_signatures_required,
            });

        if !signer_set_info.signer_set.contains(&public_key) {
            return Err(Error::ValidationSignerSet(signer_set_info.aggregate_key));
        }

        let stacks_chain_tip = state.stacks_chain_tip().ok_or(Error::NoStacksChainTip)?;

        let req_ctx = ReqContext {
            chain_tip: *chain_tip,
            stacks_chain_tip: stacks_chain_tip.block_hash,
            context_window: self.context_window,
            origin: *origin_public_key,
            signatures_required: signer_set_info.signatures_required,
            deployer: self.context.config().signer.deployer.clone(),
        };
        let ctx = &self.context;

        tracing::info!("running validation on stacks transaction");
        match &request.contract_tx {
            StacksTx::ContractCall(ContractCall::AcceptWithdrawalV1(contract)) => {
                contract.validate(ctx, &req_ctx).await?
            }
            StacksTx::ContractCall(ContractCall::CompleteDepositV1(contract)) => {
                contract.validate(ctx, &req_ctx).await?
            }
            StacksTx::ContractCall(ContractCall::RejectWithdrawalV1(contract)) => {
                contract.validate(ctx, &req_ctx).await?
            }
            StacksTx::ContractCall(ContractCall::RotateKeysV1(contract)) => {
                contract.validate(ctx, &req_ctx).await?
            }
            StacksTx::SmartContract(smart_contract) => {
                smart_contract.validate(ctx, &req_ctx).await?
            }
            StacksTx::StxTransfer(transfer) => transfer.validate(ctx, request.tx_fee).await?,
        };

        tracing::info!("stacks validation finished successfully");
        Ok(())
    }

    /// Process WSTS messages for signing v1 inputs.
    #[tracing::instrument(skip_all, fields(
        wsts_msg_id = %msg.id,
        wsts_msg_type = %msg.type_id(),
        wsts_signer_id = tracing::field::Empty,
        wsts_dkg_id = tracing::field::Empty,
        wsts_sign_id = tracing::field::Empty,
        wsts_sign_iter_id = tracing::field::Empty,
        txid = tracing::field::Empty,
        sender_public_key = %msg_public_key,
    ))]
    pub async fn handle_wsts_message(
        &mut self,
        msg: &message::WstsMessage,
        msg_public_key: PublicKey,
        chain_tip_report: &MsgChainTipReport,
    ) -> Result<(), Error> {
        // Constants for tracing.
        const WSTS_DKG_ID: &str = "wsts_dkg_id";
        const WSTS_SIGNER_ID: &str = "wsts_signer_id";
        const WSTS_SIGN_ID: &str = "wsts_sign_id";
        const WSTS_SIGN_ITER_ID: &str = "wsts_sign_iter_id";
        // Get the current tracing span.
        let span = tracing::Span::current();

        let MsgChainTipReport { chain_tip, .. } = chain_tip_report;

        // Signers no longer run or verify DKG, so the only WSTS rounds left
        // are the ones for signing sweep transactions.
        let WstsMessageId::Sweep(txid) = msg.id else {
            tracing::warn!("ignoring a WSTS message that is not for a sweep transaction");
            return Ok(());
        };
        span.record("txid", txid.to_string());

        match &msg.inner {
            // === NONCE REQUEST ===
            WstsNetMessage::NonceRequest(request) => {
                span.record(WSTS_DKG_ID, request.dkg_id);
                span.record(WSTS_SIGN_ID, request.sign_id);
                span.record(WSTS_SIGN_ITER_ID, request.sign_iter_id);

                if !chain_tip_report.is_from_canonical_coordinator() {
                    tracing::warn!(
                        ?chain_tip_report,
                        "received coordinator message from a non canonical coordinator"
                    );
                    return Ok(());
                }

                tracing::debug!(signature_type = ?request.signature_type, "processing message");
                let db = self.context.get_storage();

                // The data to sign is expected to be an input sighash that
                // we know.
                let sighash = TapSighash::from_slice(&request.message)
                    .map_err(Error::SigHashConversion)?
                    .into();
                let request_id = (chain_tip.block_hash, sighash);

                // Reject a repeated nonce request before querying the
                // database. The cache entry is added below only after the
                // first request has passed authorization.
                if self.bitcoin_sign_request.contains(&request_id) {
                    return Err(Error::BitcoinSigningRoundAlreadyStarted(
                        sighash,
                        chain_tip.block_hash,
                    ));
                }

                let accepted_sighash = Self::validate_bitcoin_sign_request(
                    &db,
                    &request.message,
                    request.signature_type,
                    &chain_tip.block_hash,
                )
                .await;

                Metrics::increment_bitcoin_validation(&accepted_sighash);

                let accepted_sighash = accepted_sighash?;
                let state_machine_id =
                    StateMachineId::BitcoinSign(accepted_sighash.sighash, *chain_tip);

                // Reserve this authorization before processing the request
                // so that failures cannot lead to fresh nonce generation on
                // a retry.
                self.bitcoin_sign_request.put(request_id, ());

                let state_machine = SignerStateMachine::load(
                    &db,
                    accepted_sighash.public_key,
                    self.signer_private_key,
                )
                .await?;

                self.wsts_state_machines
                    .put(state_machine_id, state_machine);

                // Process the message.
                self.relay_message(
                    &state_machine_id,
                    msg.id,
                    msg_public_key,
                    None,
                    &msg.inner,
                    &chain_tip.block_hash,
                )
                .await?;
            }

            // === SIGNATURE-SHARE REQUEST ===
            WstsNetMessage::SignatureShareRequest(request) => {
                span.record(WSTS_DKG_ID, request.dkg_id);
                span.record(WSTS_SIGN_ID, request.sign_id);
                span.record(WSTS_SIGN_ITER_ID, request.sign_iter_id);

                if !chain_tip_report.is_from_canonical_coordinator() {
                    tracing::warn!(
                        ?chain_tip_report,
                        "received coordinator message from a non canonical coordinator"
                    );
                    return Ok(());
                }

                tracing::debug!(signature_type = ?request.signature_type, "processing message");
                let db = self.context.get_storage();

                // The data to sign is expected to be an input sighash that
                // we know.
                let sighash = TapSighash::from_slice(&request.message)
                    .map_err(Error::SigHashConversion)?
                    .into();
                let state_machine_id = StateMachineId::BitcoinSign(sighash, *chain_tip);

                // A sweep state machine exists only between the first nonce
                // request and the first signature-share request. Reject
                // missing, completed, or replayed rounds before querying
                // the database.
                if !self.wsts_state_machines.contains(&state_machine_id) {
                    return Err(Error::MissingStateMachine(Box::new(state_machine_id)));
                }

                // Validate the sighash and signature type.
                Self::validate_bitcoin_sign_request(
                    &db,
                    &request.message,
                    request.signature_type,
                    &chain_tip.block_hash,
                )
                .await?;

                // Process the message in the signer state machine.
                let response = self
                    .relay_message(
                        &state_machine_id,
                        msg.id,
                        msg_public_key,
                        None,
                        &msg.inner,
                        &chain_tip.block_hash,
                    )
                    .await;

                // We are not interested in `SignatureShareResponse`
                // messages, so we are done with the state machine.
                self.wsts_state_machines.pop(&state_machine_id);

                response?;
            }

            // === NONCE RESPONSE ===
            WstsNetMessage::NonceResponse(request) => {
                span.record(WSTS_DKG_ID, request.dkg_id);
                span.record(WSTS_SIGNER_ID, request.signer_id);
                span.record(WSTS_SIGN_ID, request.sign_id);
                span.record(WSTS_SIGN_ITER_ID, request.sign_iter_id);

                let sighash = TapSighash::from_slice(&request.message)
                    .map_err(Error::SigHashConversion)?
                    .into();
                let state_machine_id = StateMachineId::BitcoinSign(sighash, *chain_tip);

                if !self.wsts_state_machines.contains(&state_machine_id) {
                    tracing::warn!(
                        %state_machine_id,
                        "received a sweep NonceResponse without an active signing round"
                    );
                    return Ok(());
                }

                self.relay_message(
                    &state_machine_id,
                    msg.id,
                    msg_public_key,
                    Some(request.signer_id),
                    &msg.inner,
                    &chain_tip.block_hash,
                )
                .await?;
            }

            // === SIGNATURE-SHARE RESPONSE ===
            //
            // Only the coordinator needs the signature shares.
            WstsNetMessage::SignatureShareResponse(_) => {}

            // === DKG ===
            WstsNetMessage::DkgBegin(_)
            | WstsNetMessage::DkgPublicShares(_)
            | WstsNetMessage::DkgPrivateBegin(_)
            | WstsNetMessage::DkgPrivateShares(_)
            | WstsNetMessage::DkgEndBegin(_)
            | WstsNetMessage::DkgEnd(_) => {
                tracing::warn!("ignoring a DKG message; signers no longer run DKG");
            }
        }

        Ok(())
    }

    /// This function is used to verify that the sender in the message
    /// matches the signer in the corresponding state machine.
    fn validate_sender(
        &mut self,
        state_machine_id: &StateMachineId,
        signer_id: u32,
        sender_public_key: &PublicKey,
    ) -> Result<(), Error> {
        let state_machine = match self.wsts_state_machines.get(state_machine_id) {
            Some(state_machine) => state_machine,
            None => return Err(Error::MissingStateMachine(Box::new(*state_machine_id))),
        };

        let wsts_public_key = state_machine
            .get_signer_public_key(signer_id)
            .ok_or(Error::MissingPublicKey)?;

        if &wsts_public_key != sender_public_key {
            let sender = Box::new(*sender_public_key);
            let wsts = Box::new(wsts_public_key);
            return Err(Error::PublicKeyMismatch { wsts, sender });
        }

        Ok(())
    }

    /// Check whether we will sign the message, which is supposed to be a
    /// bitcoin sighash, and that the requested signature type matches the
    /// prevout this sighash was approved for.
    ///
    /// We only sign sighashes that were approved in a pre-sign request
    /// while the given bitcoin block was the chain tip.
    async fn validate_bitcoin_sign_request<D>(
        db: &D,
        msg: &[u8],
        signature_type: SignatureType,
        chain_tip: &model::BitcoinBlockHash,
    ) -> Result<AcceptedSigHash, Error>
    where
        D: DbRead,
    {
        let sighash = TapSighash::from_slice(msg)
            .map_err(Error::SigHashConversion)?
            .into();

        match db.will_sign_bitcoin_tx_sighash(&sighash, chain_tip).await? {
            Some(signing_info) if signing_info.will_sign => {
                let model::KeySetId::V1(public_key) = signing_info.key_set_id else {
                    return Err(Error::InvalidSigHash(
                        sighash,
                        signing_info.validation_result,
                    ));
                };
                if signature_type != expected_signature_type(signing_info.prevout_type) {
                    return Err(Error::SignatureTypeMismatch {
                        sighash,
                        prevout_type: signing_info.prevout_type,
                        signature_type,
                    });
                }
                Ok(AcceptedSigHash { public_key, sighash })
            }
            Some(signing_info) => Err(Error::InvalidSigHash(
                sighash,
                signing_info.validation_result,
            )),
            None => Err(Error::UnknownSigHash(sighash)),
        }
    }

    /// Process a WSTS message in the given signer state machine, and send
    /// its responses to our peers.
    #[tracing::instrument(skip_all)]
    async fn relay_message(
        &mut self,
        state_machine_id: &StateMachineId,
        wsts_id: WstsMessageId,
        sender: PublicKey,
        signer_id: Option<u32>,
        msg: &WstsNetMessage,
        bitcoin_chain_tip: &model::BitcoinBlockHash,
    ) -> Result<(), Error> {
        // Validate that the sender is a valid member of the signing set and
        // has the correct id according to the signer state machine.
        if let Some(signer_id) = signer_id {
            self.validate_sender(state_machine_id, signer_id, &sender)?;
        }

        // Process the message in the WSTS signer state machine.
        let outbound_messages = match self.wsts_state_machines.get_mut(state_machine_id) {
            Some(state_machine) => state_machine.process(msg)?,
            None => {
                tracing::warn!("missing signing round");
                return Err(Error::MissingStateMachine(Box::new(*state_machine_id)));
            }
        };

        // The WSTS state machines assume we read our own messages, so if the
        // state machine emitted any outbound messages then we need to process
        // them manually. We ignore any extra messages emitted from these calls.
        for outbound_message in outbound_messages.iter() {
            // Process in the signer state machine.
            self.wsts_state_machines
                .get_mut(state_machine_id)
                .ok_or_else(|| Error::MissingStateMachine(Box::new(*state_machine_id)))?
                .process(outbound_message)?;
        }

        // If the state machine emitted any outbound events, we need to send
        // them to our peers as well.
        for outbound in outbound_messages {
            // Publish the message to the network.
            let msg = message::WstsMessage { id: wsts_id, inner: outbound };
            self.send_message(msg, bitcoin_chain_tip).await?;
        }

        Ok(())
    }

    #[tracing::instrument(skip_all)]
    async fn send_message(
        &mut self,
        msg: impl Into<message::Payload>,
        bitcoin_chain_tip: &model::BitcoinBlockHash,
    ) -> Result<(), Error> {
        let payload: message::Payload = msg.into();
        tracing::trace!(%payload, "broadcasting message");

        let msg = payload
            .to_message(*bitcoin_chain_tip)
            .sign_ecdsa(&self.signer_private_key);

        self.network.broadcast(msg.clone()).await?;
        self.context
            .signal(TxSignerEvent::MessageGenerated(Box::new(msg)).into())?;

        Ok(())
    }

    fn signer_public_key(&self) -> PublicKey {
        PublicKey::from_private_key(&self.signer_private_key)
    }
}

/// Relevant information for validating incoming messages
/// relating to a particular chain tip.
#[derive(Debug, Clone, Copy)]
pub struct MsgChainTipReport {
    /// Whether the sender of the incoming message is the coordinator for this chain tip.
    pub sender_is_coordinator: bool,
    /// The status of the chain tip relative to the signers' perspective.
    pub chain_tip_status: ChainTipStatus,
    /// The bitcoin chain tip.
    pub chain_tip: model::BitcoinBlockRef,
}

impl MsgChainTipReport {
    /// Checks if the message is for the canonical chain tip from the coordinator
    pub fn is_from_canonical_coordinator(&self) -> bool {
        self.chain_tip_status == ChainTipStatus::Canonical && self.sender_is_coordinator
    }
}

/// The status of a peer's chain tip relative to our canonical chain tip.
#[derive(Debug, Clone, Copy, PartialEq, strum::Display)]
#[strum(serialize_all = "SCREAMING_SNAKE_CASE")]
pub enum ChainTipStatus {
    /// The chain tip is the tip of the canonical fork.
    Canonical,
    /// The chain tip of the sender does not match our canonical chain tip.
    NonCanonical,
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::num::NonZeroUsize;
    use std::time::Duration;

    use crate::bitcoin::utxo::SignerUtxoKeySet;

    use bitcoin::Txid;
    use blockstack_lib::clarity::vm::types::PrincipalData;
    use fake::{Fake as _, Faker};
    use network::InMemoryNetwork;
    use secp256k1::Keypair;
    use test_case::test_case;

    use crate::bitcoin::MockBitcoinInteract;
    use crate::emily_client::MockEmilyInteract;
    use crate::keys::{PublicKey, PublicKeyXOnly};
    use crate::stacks::api::MockStacksInteract;
    use crate::stacks::api::SignerSetInfo;
    use crate::stacks::contracts::StxTransferV1;
    use crate::storage::memory::SharedStore;
    use crate::storage::model;
    use crate::testing::context::*;
    use crate::testing::get_rng;
    use crate::transaction_coordinator::TxCoordinatorEventLoop;

    use super::*;

    #[tokio::test]
    async fn v2_bitcoin_context_uses_registry_set_without_dkg_shares() {
        let activation_height = model::BitcoinBlockHeight::from(100_u64);
        let context = TestContext::builder()
            .with_in_memory_storage()
            .with_mocked_clients()
            .modify_settings(|settings| {
                settings.signer.v2_signing_block_height = Some(activation_height);
            })
            .build();
        let mut rng = get_rng();
        let signer_public_key: PublicKey = Faker.fake_with_rng(&mut rng);
        let signer_set = BTreeSet::from([signer_public_key]);
        context
            .state()
            .update_registry_signer_set_info(SignerSetInfo {
                aggregate_key: model::RegistryKey::V2(Faker.fake_with_rng(&mut rng)),
                signer_set: signer_set.clone(),
                signatures_required: 1,
            });
        let chain_tip = model::BitcoinBlockRef {
            block_hash: Faker.fake_with_rng(&mut rng),
            block_height: activation_height,
        };

        let btc_context = bitcoin_tx_context(&context, &chain_tip).await.unwrap();

        assert_eq!(
            btc_context.signer_public_key,
            context.config().signer.public_key()
        );
        std::assert_matches!(
            btc_context.signer_set.output_key_set(),
            SignerUtxoKeySet::V2(_)
        );
        let BitcoinSignerSet::V2 { signer_public_keys, .. } = btc_context.signer_set else {
            panic!("expected a v2 signer set");
        };
        assert_eq!(signer_public_keys, signer_set);
    }

    #[tokio::test]
    async fn v1_bitcoin_context_uses_dkg_voters_and_registry_output_key() {
        let activation_height = model::BitcoinBlockHeight::from(100_u64);
        let context = TestContext::builder()
            .with_in_memory_storage()
            .with_mocked_clients()
            .modify_settings(|settings| {
                settings.signer.v2_signing_block_height = Some(activation_height);
            })
            .build();
        let mut rng = get_rng();
        let mut shares: model::EncryptedDkgShares = Faker.fake_with_rng(&mut rng);
        shares.dkg_shares_status = model::DkgSharesStatus::Verified;
        context
            .get_storage_mut()
            .write_encrypted_dkg_shares(&shares)
            .await
            .unwrap();

        let registry_key: PublicKey = Faker.fake_with_rng(&mut rng);
        context
            .state()
            .update_registry_signer_set_info(SignerSetInfo {
                aggregate_key: registry_key.into(),
                signer_set: BTreeSet::from([Faker.fake_with_rng(&mut rng)]),
                signatures_required: 1,
            });
        let chain_tip = model::BitcoinBlockRef {
            block_hash: Faker.fake_with_rng(&mut rng),
            block_height: model::BitcoinBlockHeight::from(99_u64),
        };

        let btc_context = bitcoin_tx_context(&context, &chain_tip).await.unwrap();

        assert_eq!(
            btc_context.signer_set.output_key_set(),
            SignerUtxoKeySet::V1(registry_key.into())
        );
        let BitcoinSignerSet::V1 {
            aggregate_key,
            signer_public_keys,
            signatures_required,
        } = btc_context.signer_set
        else {
            panic!("expected a v1 signer set");
        };
        assert_eq!(aggregate_key, registry_key);
        assert_eq!(signer_public_keys, shares.signer_set_public_keys());
        assert_eq!(signatures_required, shares.signature_share_threshold);
    }

    /// Before the first key rotation, signers validate against the
    /// configured bootstrap signer set.
    #[tokio::test]
    async fn v2_stacks_sign_request_uses_bootstrap_set_without_registry() {
        let activation_height = model::BitcoinBlockHeight::from(100_u64);
        let context = TestContext::builder()
            .with_in_memory_storage()
            .with_mocked_clients()
            .modify_settings(|settings| {
                settings.signer.v2_signing_block_height = Some(activation_height);
            })
            .build();
        context
            .with_stacks_client(|client| {
                client.expect_get_contract_source().returning(|_, _| {
                    Box::pin(async {
                        Ok(
                            blockstack_lib::net::api::getcontractsrc::ContractSrcResponse {
                                source: String::new(),
                                publish_height: 1,
                                marf_proof: None,
                            },
                        )
                    })
                });
            })
            .await;
        let stacks_block: model::StacksBlock = Faker.fake();
        context.state().set_stacks_chain_tip(stacks_block.into());

        let chain_tip = model::BitcoinBlockRef {
            block_hash: Faker.fake(),
            block_height: activation_height,
        };
        let request = StacksTransactionSignRequest {
            contract_tx: StacksTx::SmartContract(SmartContract::SbtcRegistry),
            nonce: 0,
            tx_fee: 1,
            txid: Faker.fake(),
        };
        let origin = context.config().signer.public_key();

        let network = InMemoryNetwork::new();
        let new_signer = |signer_private_key| TxSignerEventLoop {
            context: context.clone(),
            network: network.connect(),
            signer_private_key,
            context_window: 1,
            wsts_state_machines: LruCache::new(NonZeroUsize::new(100).unwrap()),
            last_presign_block: None,
            stacks_sign_request: LruCache::new(STACKS_SIGN_REQUEST_LRU_SIZE),
            bitcoin_sign_request: LruCache::new(BITCOIN_SIGN_REQUEST_LRU_SIZE),
        };

        // A signer in the bootstrap set gets past the signer set check,
        // and here fails the contract check that comes after it.
        let mut signer = new_signer(context.config().signer.private_key);
        let result = signer
            .assert_valid_stacks_tx_sign_request(&request, &chain_tip, &origin)
            .await;
        std::assert_matches!(result, Err(Error::ContractAlreadyDeployed(_)));

        // A signer outside the bootstrap set is rejected.
        let mut signer = new_signer(PrivateKey::new(&mut rand::rngs::OsRng));
        let result = signer
            .assert_valid_stacks_tx_sign_request(&request, &chain_tip, &origin)
            .await;
        std::assert_matches!(result, Err(Error::ValidationSignerSet(_)));
    }

    type MemorySigner = TxSignerEventLoop<
        TestContext<
            SharedStore,
            WrappedMock<MockBitcoinInteract>,
            WrappedMock<MockStacksInteract>,
            WrappedMock<MockEmilyInteract>,
        >,
        network::in_memory::MpmcBroadcaster,
    >;

    async fn check_bitcoin_sign_request(
        prevout_type: model::TxPrevoutType,
        signature_type: SignatureType,
    ) -> (SigHash, Result<AcceptedSigHash, Error>) {
        let chain_tip = Faker.fake_with_rng(&mut get_rng());
        check_bitcoin_sign_request_at(prevout_type, signature_type, chain_tip, chain_tip).await
    }

    /// Approve a sighash while `approved_at` is the chain tip and then
    /// validate a sign request for it while `signed_at` is the chain tip.
    async fn check_bitcoin_sign_request_at(
        prevout_type: model::TxPrevoutType,
        signature_type: SignatureType,
        approved_at: model::BitcoinBlockHash,
        signed_at: model::BitcoinBlockHash,
    ) -> (SigHash, Result<AcceptedSigHash, Error>) {
        let context = TestContext::builder()
            .with_in_memory_storage()
            .with_mocked_clients()
            .build();
        let db = context.get_storage_mut();
        let mut rng = get_rng();
        let sighash: SigHash = Faker.fake_with_rng(&mut rng);
        let key_set_id =
            PublicKeyXOnly::from(PublicKey::from(Keypair::new_global(&mut rng).public_key()))
                .into();
        db.write_bitcoin_txs_sighashes(&[model::BitcoinTxSigHash {
            txid: Faker.fake_with_rng(&mut rng),
            chain_tip: approved_at,
            prevout_txid: Faker.fake_with_rng(&mut rng),
            prevout_output_index: 0,
            sighash,
            prevout_type,
            validation_result: crate::bitcoin::validation::InputValidationResult::Ok,
            is_valid_tx: true,
            will_sign: true,
            key_set_id,
        }])
        .await
        .unwrap();
        let result = MemorySigner::validate_bitcoin_sign_request(
            &db,
            sighash.as_byte_array(),
            signature_type,
            &signed_at,
        )
        .await;
        (sighash, result)
    }

    #[tokio::test]
    async fn bitcoin_sign_request_rejects_sighash_approved_at_another_chain_tip() {
        let mut rng = get_rng();
        let approved_at = Faker.fake_with_rng(&mut rng);
        let signed_at = Faker.fake_with_rng(&mut rng);

        let (sighash, result) = check_bitcoin_sign_request_at(
            model::TxPrevoutType::SignersInput,
            SignatureType::Taproot,
            approved_at,
            signed_at,
        )
        .await;

        assert!(matches!(result, Err(Error::UnknownSigHash(rejected)) if rejected == sighash));
    }

    #[test_case(model::TxPrevoutType::Deposit, SignatureType::Schnorr ; "deposit-schnorr")]
    #[test_case(model::TxPrevoutType::SignersInput, SignatureType::Taproot ; "signers-input-taproot")]
    #[tokio::test]
    async fn bitcoin_sign_request_accepts_matching_signature_type(
        prevout_type: model::TxPrevoutType,
        signature_type: SignatureType,
    ) {
        let (sighash, result) = check_bitcoin_sign_request(prevout_type, signature_type).await;
        let accepted = result.expect("matching signature type should be accepted");
        assert_eq!(accepted.sighash, sighash);
    }

    #[test_case(model::TxPrevoutType::Deposit, SignatureType::Taproot ; "deposit-taproot")]
    #[test_case(model::TxPrevoutType::SignersInput, SignatureType::Schnorr ; "signers-input-schnorr")]
    #[test_case(model::TxPrevoutType::Deposit, SignatureType::Frost ; "deposit-frost")]
    #[test_case(model::TxPrevoutType::SignersInput, SignatureType::Frost ; "signers-input-frost")]
    #[tokio::test]
    async fn bitcoin_sign_request_rejects_mismatched_signature_type(
        prevout_type: model::TxPrevoutType,
        signature_type: SignatureType,
    ) {
        let (sighash, result) = check_bitcoin_sign_request(prevout_type, signature_type).await;
        let error = match result {
            Err(error) => error,
            Ok(_) => panic!("mismatched signature type should be rejected"),
        };
        assert!(matches!(
            error,
            Error::SignatureTypeMismatch {
                sighash: rejected,
                prevout_type: rejected_prevout,
                signature_type: rejected_type,
            } if rejected == sighash
                && rejected_prevout == prevout_type
                && rejected_type == signature_type
        ));
    }

    #[test_case(
        WstsNetMessage::NonceRequest(wsts::net::NonceRequest {
            dkg_id: 0,
            sign_id: 0,
            sign_iter_id: 0,
            message: vec![],
            signature_type: wsts::net::SignatureType::Schnorr,
        }); "NonceRequest")]
    #[test_case(
        WstsNetMessage::SignatureShareRequest(wsts::net::SignatureShareRequest {
            dkg_id: 0,
            sign_id: 0,
            sign_iter_id: 0,
            message: vec![],
            signature_type: wsts::net::SignatureType::Schnorr,
            nonce_responses: vec![],
        }); "SignatureShareRequest")]
    #[tokio::test]
    async fn test_handle_wsts_message_non_canonical(wsts_message: WstsNetMessage) {
        let context = TestContext::builder()
            .with_in_memory_storage()
            .with_mocked_clients()
            .modify_settings(|settings| {
                settings.signer.bootstrap_signatures_required = 1;
            })
            .build();

        let storage = context.get_storage_mut();
        let network = InMemoryNetwork::new();

        let bitcoin_chain_tip: model::BitcoinBlockHash = Faker.fake();

        // Write a bitcoin block at the given height, simulating the chain tip.
        storage
            .write_bitcoin_block(&model::BitcoinBlock {
                block_height: 100u64.into(),
                parent_hash: Faker.fake(),
                block_hash: bitcoin_chain_tip,
            })
            .await
            .unwrap();

        // Create our signer instance.
        let mut signer = TxSignerEventLoop {
            context,
            network: network.connect(),
            signer_private_key: PrivateKey::new(&mut rand::rngs::OsRng),
            context_window: 1,
            wsts_state_machines: LruCache::new(NonZeroUsize::new(100).unwrap()),
            last_presign_block: None,
            stacks_sign_request: LruCache::new(STACKS_SIGN_REQUEST_LRU_SIZE),
            bitcoin_sign_request: LruCache::new(BITCOIN_SIGN_REQUEST_LRU_SIZE),
        };

        let msg = message::WstsMessage {
            id: Txid::all_zeros().into(),
            inner: wsts_message,
        };

        // Create a chain tip report for the message as if it was coming from a
        // non canonical chain tip
        let chain_tip_report = MsgChainTipReport {
            sender_is_coordinator: true,
            chain_tip_status: ChainTipStatus::NonCanonical,
            chain_tip: Faker.fake(),
        };

        // We shouldn't get an error as we stop to process the message early
        signer
            .handle_wsts_message(&msg, Faker.fake(), &chain_tip_report)
            .await
            .expect("expected success");
    }

    /// Verifies that the TxCoordinatorEventLoop::is_coordinator and
    /// TxSignerEventLoop::inspect_msg_chain_tip functions are consistent
    /// when the registry signer set is set and they have varying degrees
    /// of overlap with the bootstrap signing set.
    #[test_case(0; "no overlap")]
    #[test_case(1; "one key overlaps")]
    #[test_case(2; "two keys overlap")]
    #[test_case(3; "all keys overlap")]
    #[tokio::test]
    async fn test_is_coordinator_consistency_with_chain_tip_report(overlap: usize) {
        let mut rng = get_rng();

        // Create bootstrap signing set with 3 signers
        let bootstrap_keypairs = [
            Keypair::new_global(&mut rng),
            Keypair::new_global(&mut rng),
            Keypair::new_global(&mut rng),
        ];
        let bootstrap_signer_set: BTreeSet<PublicKey> = bootstrap_keypairs
            .iter()
            .map(|kp| kp.public_key().into())
            .collect();

        // Create registry signer set: `overlap` keys from the bootstrap
        // key pairs, adding + (3 - overlap) new keys
        let num_new_keys = bootstrap_keypairs.len() - overlap;
        let registry_keypairs = std::iter::repeat_with(|| Keypair::new_global(&mut rng))
            .take(num_new_keys)
            .chain(bootstrap_keypairs.iter().take(overlap).cloned())
            .collect::<Vec<Keypair>>();

        let registry_signer_set: BTreeSet<PublicKey> = registry_keypairs
            .iter()
            .map(|kp| kp.public_key().into())
            .collect();

        let context = TestContext::builder()
            .with_in_memory_storage()
            .with_mocked_clients()
            .modify_settings(|settings| {
                settings.signer.bootstrap_signing_set = bootstrap_signer_set.clone();
            })
            .build();

        let signer_set_info = SignerSetInfo {
            signer_set: registry_signer_set.clone(),
            aggregate_key: (*registry_signer_set.first().unwrap()).into(),
            signatures_required: 2,
        };
        context
            .state()
            .update_registry_signer_set_info(signer_set_info);

        let network = InMemoryNetwork::new();

        for _ in 0..100 {
            let bitcoin_chain_tip: model::BitcoinBlockHash = Faker.fake_with_rng(&mut rng);

            let chain_tip_ref = model::BitcoinBlockRef {
                block_hash: bitcoin_chain_tip,
                block_height: 100u64.into(),
            };

            // Set the chain tip in the context state or else the message
            // report function will return an Error.
            context.state().set_bitcoin_chain_tip(chain_tip_ref);

            for kp in &registry_keypairs {
                let coordinator_public_key = kp.public_key().into();

                // The private key for the tx-signer shouldn't matter
                let tx_coordinator = TxCoordinatorEventLoop {
                    network: network.connect(),
                    context: context.clone(),
                    context_window: 10000,
                    private_key: kp.secret_key().into(),
                    signing_round_max_duration: Duration::from_secs(10),
                    bitcoin_presign_request_max_duration: Duration::from_secs(10),
                    is_epoch3: true,
                };

                let tx_signer = TxSignerEventLoop {
                    network: network.connect(),
                    context: context.clone(),
                    context_window: 10000,
                    wsts_state_machines: LruCache::new(NonZeroUsize::new(100).unwrap()),
                    signer_private_key: kp.secret_key().into(),
                    last_presign_block: None,
                    stacks_sign_request: LruCache::new(STACKS_SIGN_REQUEST_LRU_SIZE),
                    bitcoin_sign_request: LruCache::new(BITCOIN_SIGN_REQUEST_LRU_SIZE),
                };

                // The is_coordinator function checks whether the
                // tx_coordinator is the signer set's coordinator, and the
                // `inspect_msg_chain_tip` does the same thing when given
                // the coordinator's public key.
                let is_coordinator_result = tx_coordinator.is_coordinator(&bitcoin_chain_tip);

                let report = tx_signer
                    .inspect_msg_chain_tip(coordinator_public_key, &bitcoin_chain_tip)
                    .await
                    .unwrap();

                assert_eq!(is_coordinator_result, report.sender_is_coordinator);

                // If the coordinator's public key is not in the registry
                // then it should never be the coordinator.
                if !registry_signer_set.contains(&coordinator_public_key) {
                    assert!(!report.sender_is_coordinator);
                }
            }
        }
    }

    /// Verifies that the TxCoordinatorEventLoop::is_coordinator and
    /// TxSignerEventLoop::inspect_msg_chain_tip functions are consistent
    /// when the registry signer set is not set.
    #[tokio::test]
    async fn test_is_coordinator_consistency_without_registry_signer_set() {
        let mut rng = get_rng();

        // Create test key pairs
        let keypairs = [
            Keypair::new_global(&mut rng),
            Keypair::new_global(&mut rng),
            Keypair::new_global(&mut rng),
        ];
        let signer_set = keypairs.iter().map(|kp| kp.public_key().into()).collect();

        // Create a bitcoin chain tip
        let bitcoin_chain_tip: model::BitcoinBlockHash = Faker.fake_with_rng(&mut rng);

        let context = TestContext::builder()
            .with_in_memory_storage()
            .with_mocked_clients()
            .modify_settings(|settings| {
                settings.signer.bootstrap_signing_set = signer_set;
            })
            .build();

        let chain_tip_ref = model::BitcoinBlockRef {
            block_hash: bitcoin_chain_tip,
            block_height: 100u64.into(),
        };

        // Set the chain tip in the context state
        context.state().set_bitcoin_chain_tip(chain_tip_ref);

        let network = InMemoryNetwork::new();

        // Test each signer key pair
        for kp in keypairs {
            let coordinator_public_key = kp.public_key().into();

            // Create TxCoordinatorEventLoop
            let tx_coordinator = TxCoordinatorEventLoop {
                network: network.connect(),
                context: context.clone(),
                context_window: 10000,
                private_key: kp.secret_key().into(),
                signing_round_max_duration: Duration::from_secs(10),
                bitcoin_presign_request_max_duration: Duration::from_secs(10),
                is_epoch3: true,
            };

            // Create TxSignerEventLoop - use a different signer for variety
            let tx_signer = TxSignerEventLoop {
                network: network.connect(),
                context: context.clone(),
                context_window: 10000,
                wsts_state_machines: LruCache::new(NonZeroUsize::new(100).unwrap()),
                signer_private_key: kp.secret_key().into(),
                last_presign_block: None,
                stacks_sign_request: LruCache::new(STACKS_SIGN_REQUEST_LRU_SIZE),
                bitcoin_sign_request: LruCache::new(BITCOIN_SIGN_REQUEST_LRU_SIZE),
            };

            // Check if the coordinator event loop says this signer is coordinator
            let is_coordinator_result = tx_coordinator.is_coordinator(&bitcoin_chain_tip);

            // Check what inspect_msg_chain_tip says about the coordinator's public key
            let report = tx_signer
                .inspect_msg_chain_tip(coordinator_public_key, &bitcoin_chain_tip)
                .await
                .unwrap();

            // Verify consistency: is_coordinator should match sender_is_coordinator
            assert_eq!(is_coordinator_result, report.sender_is_coordinator);
        }
    }

    #[tokio::test]
    async fn stacks_signing_wallet_uses_the_origin_for_stx_transfers() {
        let mut rng = get_rng();
        let ctx = TestContext::builder()
            .with_in_memory_storage()
            .with_mocked_clients()
            .build();
        let network = ctx.config().signer.network;
        let mut random_keys = |count| -> BTreeSet<PublicKey> {
            std::iter::repeat_with(|| Faker.fake_with_rng(&mut rng))
                .take(count)
                .collect()
        };

        ctx.state().update_registry_signer_set_info(SignerSetInfo {
            aggregate_key: Faker.fake_with_rng(&mut get_rng()),
            signer_set: random_keys(3),
            signatures_required: 2,
        });
        let current = SignerWallet::load(&ctx).await.unwrap();

        let origin_signer_set = random_keys(3);
        let origin = SignerWallet::new(&origin_signer_set, 2, network, 0).unwrap();
        let rotation = model::KeyRotationEvent {
            address: PrincipalData::from(origin.address().clone()).into(),
            signer_set: origin_signer_set.into_iter().collect(),
            signatures_required: 2,
            ..Faker.fake_with_rng(&mut get_rng())
        };
        ctx.get_storage_mut()
            .write_rotate_keys_transaction(&rotation)
            .await
            .unwrap();
        let transfer = StxTransferV1 {
            origin: origin.address().clone(),
            recipient: current.address().clone(),
            amount: 1_000,
        };

        let request = StacksTx::from(transfer.clone());
        let wallet = stacks_signing_wallet(&ctx, &request).await.unwrap();
        assert_eq!(wallet.address(), origin.address());

        // The signer rebuilds the coordinator's transaction exactly.
        origin.set_nonce(7);
        wallet.set_nonce(7);
        let coordinator_tx = MultisigTx::new_tx(&transfer, &origin, 100_000);
        let signer_tx = MultisigTx::new_tx(&request, &wallet, 100_000);
        assert_eq!(coordinator_tx.tx().txid(), signer_tx.tx().txid());

        let deploy = StacksTx::SmartContract(SmartContract::SbtcRegistry);
        let wallet = stacks_signing_wallet(&ctx, &deploy).await.unwrap();
        assert_eq!(wallet.address(), current.address());
    }
}
