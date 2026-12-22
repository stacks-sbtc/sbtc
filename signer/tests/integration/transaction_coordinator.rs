use std::collections::BTreeSet;
use std::collections::HashSet;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::AtomicU8;
use std::sync::atomic::Ordering;
use std::time::Duration;

use assert_matches::assert_matches;
use bitcoin::Address;
use bitcoin::AddressType;
use bitcoin::Amount;
use bitcoin::BlockHash;
use bitcoin::ScriptBuf;
use bitcoin::Transaction;
use bitcoin::hashes::Hash as _;
use bitcoin::relative::Height;
use bitcoincore_rpc::RpcApi as _;
use bitcoincore_rpc_json::GetChainTipsResultTip;
use bitvec::array::BitArray;
use blockstack_lib::chainstate::nakamoto::NakamotoBlock;
use blockstack_lib::chainstate::nakamoto::NakamotoBlockHeader;
use blockstack_lib::chainstate::stacks::StacksTransaction;
use blockstack_lib::chainstate::stacks::TokenTransferMemo;
use blockstack_lib::chainstate::stacks::TransactionPayload;
use blockstack_lib::net::api::getsortition::SortitionInfo;
use clarity::types::chainstate::StacksAddress;
use clarity::types::chainstate::StacksBlockId;
use clarity::vm::Value as ClarityValue;
use clarity::vm::types::PrincipalData;
use clarity::vm::types::SequenceData;
use clarity::vm::types::StacksAddressExtensions as _;
use clarity::vm::types::StandardPrincipalData;
use emily_client::apis::deposit_api;
use fake::Fake as _;
use fake::Faker;
use futures::StreamExt as _;
use lru::LruCache;
use more_asserts::assert_lt;
use rand::rngs::OsRng;

use sbtc::deposits::CreateDepositRequest;
use sbtc::deposits::DepositInfo;
use sbtc::deposits::DepositScriptInputsV2;
use sbtc::deposits::DepositSigningInfo;
use sbtc::deposits::ReclaimScriptInputs;
use sbtc::testing::containers::TestContainersBuilder;
use sbtc::testing::regtest;
use sbtc::testing::regtest::AsUtxo as _;
use sbtc::testing::regtest::Recipient;
use sbtc::testing::regtest::p2wpkh_sign_transaction;
use secp256k1::Keypair;
use secp256k1::SECP256K1;
use signer::MAX_BITCOIN_FEE_RATE;
use signer::MIN_BITCOIN_FEE_RATE;
use signer::bitcoin::BitcoinInteract;
use signer::bitcoin::op_return::OpReturnVersion;
use signer::bitcoin::poller::BitcoinChainTipPoller;
use signer::bitcoin::rpc::BitcoinCoreClient;
use signer::bitcoin::utxo::BitcoinInputsOutputs as _;
use signer::bitcoin::utxo::BitcoinSignerSet;
use signer::bitcoin::utxo::DepositRequest;
use signer::bitcoin::utxo::Fees;
use signer::bitcoin::utxo::InputSigners;
use signer::bitcoin::utxo::RequestRef;
use signer::bitcoin::utxo::TxDeconstructor as _;
use signer::bitcoin::validation::WithdrawalValidationResult;
use signer::block_observer;
use signer::context::RequestDeciderEvent;
use signer::context::SignerEvent;
use signer::context::SignerSignal;
use signer::message::Payload;
use signer::network::MessageTransfer as _;
use signer::stacks::api::SignerSetInfo;
use signer::stacks::api::StacksClient;
use signer::stacks::api::StacksEpochStatus;
use signer::stacks::api::StacksInteract;
use signer::stacks::wallet::SignerWallet;
use signer::storage::model::BitcoinBlockHeight;
use signer::storage::model::KeyRotationEvent;
use signer::storage::model::RegistryKey;
use signer::storage::model::WithdrawalTxOutput;
use signer::testing::btc::build_emily_request;
use signer::testing::btc::get_canonical_chain_tip;
use signer::testing::get_rng;

use signer::testing::FuturesIterExt as _;
use signer::transaction_coordinator::given_key_is_coordinator;
use signer::transaction_signer::STACKS_SIGN_REQUEST_LRU_SIZE;
use signer::util::FutureExt as _;
use signer::util::Sleep;
use testing_emily_client::apis::chainstate_api;
use testing_emily_client::apis::testing_api;
use testing_emily_client::apis::withdrawal_api;
use testing_emily_client::models::Chainstate;
use testing_emily_client::models::WithdrawalStatus as TestingEmilyWithdrawalStatus;

use signer::WITHDRAWAL_BLOCKS_EXPIRY;
use signer::WITHDRAWAL_FINALITY_MIN_BITCOIN_BLOCKS;
use signer::WITHDRAWAL_FINALITY_MIN_STACKS_BLOCKS;
use signer::context::SbtcLimits;
use signer::context::TxCoordinatorEvent;
use signer::keys::PrivateKey;
use signer::network::in_memory2::SignerNetwork;
use signer::network::in_memory2::WanNetwork;
use signer::request_decider::RequestDeciderEventLoop;
use signer::rotation_readiness::RotationReadinessEventLoop;
use signer::stacks::contracts::AcceptWithdrawalV1;
use signer::stacks::contracts::AsContractCall;
use signer::stacks::contracts::RejectWithdrawalV1;
use signer::stacks::contracts::RotateKeysV1;
use signer::storage::DbRead as _;
use signer::storage::DbWrite as _;
use signer::storage::model::BitcoinBlockHash;
use signer::storage::model::BitcoinTxSigHash;
use signer::storage::model::StacksTxId;
use signer::storage::model::WithdrawalRequest;
use signer::storage::postgres::PgStore;
use signer::testing::IterTestExt as _;
use signer::testing::signers::SignerInfo;
use signer::testing::stacks::DUMMY_SORTITION_INFO;
use signer::testing::stacks::DUMMY_TENURE_INFO;
use signer::testing::storage::DbReadTestExt as _;
use signer::testing::storage::DbWriteTestExt as _;
use signer::testing::transaction_coordinator::select_coordinator;
use stacks_common::types::chainstate::BurnchainHeaderHash;
use stacks_common::types::chainstate::ConsensusHash;
use stacks_common::types::chainstate::SortitionId;
use test_case::test_case;
use test_log::test;
use tokio_stream::wrappers::BroadcastStream;
use url::Url;

use signer::block_observer::BlockObserver;
use signer::context::Context;
use signer::emily_client::EmilyClient;
use signer::error::Error;
use signer::keys::PublicKey;
use signer::network;
use signer::network::in_memory::InMemoryNetwork;
use signer::stacks::api::AccountInfo;
use signer::stacks::api::MockStacksInteract;
use signer::stacks::api::SubmitTxResponse;
use signer::stacks::api::TenureBlockHeaders;
use signer::stacks::contracts::CompleteDepositV1;
use signer::stacks::contracts::SMART_CONTRACTS;
use signer::storage::model;
use signer::testing;
use signer::testing::context::*;
use signer::testing::transaction_signer::TxSignerEventLoopHarness;
use signer::transaction_coordinator;
use signer::transaction_coordinator::TxCoordinatorEventLoop;
use signer::transaction_signer::TxSignerEventLoop;
use tokio::sync::broadcast::Sender;
use tokio::sync::broadcast::error::TryRecvError;

use crate::complete_deposit::make_complete_deposit;
use crate::containers::BitcoinContainerExt as _;
use crate::contracts::SignerStxState;
use crate::setup::AsBlockRef as _;
use crate::setup::IntoEmilyTestingConfig as _;
use crate::setup::SweepAmounts;
use crate::setup::SweepRequestKind;
use crate::setup::TestSignerSet;
use crate::setup::TestSweepSetup2;
use crate::setup::WithdrawalTriple;
use crate::setup::backfill_bitcoin_blocks;
use crate::setup::clean_emily_setup;
use crate::setup::fetch_canonical_bitcoin_blockchain;
use crate::setup::fill_signers_utxo;
use crate::setup::new_emily_setup;
use crate::setup::set_deposit_completed;
use crate::setup::set_deposit_incomplete;
use crate::utxo_construction::generate_withdrawal;
use crate::utxo_construction::make_v2_deposit_request;

pub type IntegrationTestContext<Stacks> =
    TestContext<PgStore, BitcoinCoreClient, Stacks, EmilyClient>;

/// A signer with a mocked stacks client: its context, database, keypair and
/// network.
type MockedStacksSigner<'a> = (
    IntegrationTestContext<WrappedMock<MockStacksInteract>>,
    PgStore,
    &'a Keypair,
    SignerNetwork,
);

/// Store the v2 key set of the given signers, and return it along with the
/// registry's signer set info for these signers.
async fn store_signer_set(
    db: &PgStore,
    signer_info: &[SignerInfo],
    signatures_required: u16,
) -> (sbtc::SignerKeySet, SignerSetInfo) {
    let public_keys = testing::signers::signer_keys(signer_info);
    let key_set = testing::signers::v2_key_set(&public_keys, signatures_required);
    db.write_signer_key_set(&key_set.clone().into())
        .await
        .unwrap();

    let chain_tip = db.get_bitcoin_canonical_chain_tip().await.unwrap().unwrap();
    let signer_set_info = SignerSetInfo {
        aggregate_key: chain_tip.into(),
        signer_set: public_keys.into_iter().collect(),
        signatures_required,
    };
    (key_set, signer_set_info)
}

/// Return a deposit request locked by the given v2 key set.
fn make_v2_deposit_model<R>(
    rng: &mut R,
    key_set: &sbtc::SignerKeySet,
    recipient: PrincipalData,
    amount: u64,
    max_fee: u64,
) -> model::DepositRequest
where
    R: rand::Rng + ?Sized,
{
    let deposit_inputs = DepositScriptInputsV2::new(
        key_set.public_keys().clone(),
        key_set.signatures_required(),
        recipient.clone(),
        max_fee,
    )
    .unwrap();

    model::DepositRequest {
        spend_script: deposit_inputs.deposit_script().to_bytes(),
        recipient: recipient.into(),
        amount,
        max_fee,
        lock_time: 150,
        key_set_id: key_set.id().into(),
        ..Faker.fake_with_rng(rng)
    }
}

async fn push_utxo_donation<C>(ctx: &C, script_pubkey: ScriptBuf, block_hash: &bitcoin::BlockHash)
where
    C: Context + Send + Sync,
{
    let tx = Transaction {
        version: bitcoin::transaction::Version::ONE,
        lock_time: bitcoin::absolute::LockTime::ZERO,
        input: vec![],
        output: vec![bitcoin::TxOut {
            value: bitcoin::Amount::from_sat(1_337_000_000_000),
            script_pubkey,
        }],
    };

    let bitcoin_transaction = model::BitcoinTxRef {
        txid: tx.compute_txid().into(),
        block_hash: (*block_hash).into(),
    };

    ctx.get_storage_mut()
        .write_bitcoin_transaction(&bitcoin_transaction)
        .await
        .unwrap();
}

pub async fn mock_reqwests_status_code_error(status_code: usize) -> reqwest::Error {
    let mut server: mockito::ServerGuard = mockito::Server::new_async().await;
    let _mock = server.mock("GET", "/").with_status(status_code).create();
    reqwest::get(server.url())
        .await
        .unwrap()
        .error_for_status()
        .expect_err("expected error")
}

fn assert_stacks_transaction_kind<T>(tx: &StacksTransaction)
where
    T: AsContractCall,
{
    let TransactionPayload::ContractCall(contract_call) = &tx.payload else {
        panic!("expected a contract call, got something else");
    };

    assert_eq!(contract_call.contract_name.as_str(), T::CONTRACT_NAME);
    assert_eq!(contract_call.function_name.as_str(), T::FUNCTION_NAME);
}

/// Return the Bitcoin txid of the deposit in a `complete-deposit-wrapper`
/// call.
///
/// The contract stores that txid in little-endian order.
fn completed_deposit_txid(tx: &StacksTransaction) -> Option<model::BitcoinTxId> {
    let TransactionPayload::ContractCall(call) = &tx.payload else {
        return None;
    };
    if call.function_name.as_str() != CompleteDepositV1::FUNCTION_NAME {
        return None;
    }
    let ClarityValue::Sequence(SequenceData::Buffer(buffer)) = call.function_args.first()? else {
        return None;
    };
    let Ok(mut bytes) = <[u8; 32]>::try_from(buffer.data.as_slice()) else {
        return None;
    };
    bytes.reverse();
    Some(model::BitcoinTxId::from(bytes))
}

/// Return the signer set that the registry holds after the given
/// transaction is confirmed, if it is a rotate keys contract call.
fn rotated_signer_set(tx: &StacksTransaction) -> Option<SignerSetInfo> {
    let TransactionPayload::ContractCall(call) = &tx.payload else {
        return None;
    };
    if call.function_name.as_str() != RotateKeysV1::FUNCTION_NAME {
        return None;
    }
    let [keys, registry_key, signatures_required] = call.function_args.as_slice() else {
        panic!("a rotate keys contract call has three arguments");
    };
    let buffer = |value: &ClarityValue| value.clone().expect_buff(33).unwrap();
    let signer_set = keys
        .clone()
        .expect_list()
        .unwrap()
        .iter()
        .map(|key| PublicKey::from_slice(&buffer(key)).unwrap())
        .collect();
    let signatures_required = signatures_required.clone().expect_u128().unwrap();

    Some(SignerSetInfo {
        aggregate_key: RegistryKey::from_slice(&buffer(registry_key)).unwrap(),
        signer_set,
        signatures_required: signatures_required.try_into().unwrap(),
    })
}

/// Trait for `IntegrationTestContext` wrappers
pub trait SignerContextProvider<S> {
    fn context(&self) -> &IntegrationTestContext<S>;
}

impl<S, K> SignerContextProvider<S> for (IntegrationTestContext<S>, PgStore, K, SignerNetwork) {
    fn context(&self) -> &IntegrationTestContext<S> {
        &self.0
    }
}

impl<S> SignerContextProvider<S> for IntegrationTestContext<S> {
    fn context(&self) -> &IntegrationTestContext<S> {
        self
    }
}

/// Start the event loops of a signer, and wait until they are running.
///
/// This starts the transaction coordinator, transaction signer, request
/// decider, and block observer. The `timeout` bounds how long the
/// coordinator waits for the other signers in each signing round and
/// pre-sign request.
///
/// # Notes
///
/// All signers must be connected to the network before this is called for
/// any of them, since messages are not replayed to signers that connect
/// later.
pub async fn start_event_loops<C>(
    ctx: &C,
    keypair: &Keypair,
    network: &SignerNetwork,
    poller: &BitcoinChainTipPoller,
    timeout: Duration,
) where
    C: Context + 'static,
{
    let signer_private_key = PrivateKey::from(keypair.secret_key());
    let start_count = Arc::new(AtomicU8::new(0));

    let ev = TxCoordinatorEventLoop {
        network: network.spawn(),
        context: ctx.clone(),
        context_window: 10000,
        private_key: signer_private_key,
        signing_round_max_duration: timeout,
        bitcoin_presign_request_max_duration: timeout,
        is_epoch3: true,
    };
    let counter = start_count.clone();
    tokio::spawn(async move {
        counter.fetch_add(1, Ordering::Relaxed);
        ev.run().await
    });

    let ev = TxSignerEventLoop {
        network: network.spawn(),
        context: ctx.clone(),
        context_window: 10000,
        signer_private_key,
        last_presign_block: None,
        stacks_sign_request: LruCache::new(STACKS_SIGN_REQUEST_LRU_SIZE),
    };
    let counter = start_count.clone();
    tokio::spawn(async move {
        counter.fetch_add(1, Ordering::Relaxed);
        ev.run().await
    });

    let ev = RequestDeciderEventLoop {
        network: network.spawn(),
        context: ctx.clone(),
        context_window: 10000,
        deposit_decisions_retry_window: 1,
        withdrawal_decisions_retry_window: 1,
        blocklist_checker: Some(()),
        signer_private_key,
    };
    let counter = start_count.clone();
    tokio::spawn(async move {
        counter.fetch_add(1, Ordering::Relaxed);
        ev.run().await
    });

    let block_observer = BlockObserver {
        context: ctx.clone(),
        bitcoin_block_source: poller.clone(),
    };
    let counter = start_count.clone();
    tokio::spawn(async move {
        counter.fetch_add(1, Ordering::Relaxed);
        block_observer.run().await
    });

    let ev = RotationReadinessEventLoop {
        context: ctx.clone(),
        network: network.spawn(),
    };
    let counter = start_count.clone();
    tokio::spawn(async move {
        counter.fetch_add(1, Ordering::Relaxed);
        ev.run().await
    });

    while start_count.load(Ordering::SeqCst) < 5 {
        Sleep::for_millis(10).await;
    }
}

/// Wait for all signers to finish their coordinator duties and do this
/// concurrently so that we don't miss anything (not sure if we need to do
/// it concurrently).
pub async fn wait_for_tenure_completed<T, S>(signers: &[T], block_hash: BitcoinBlockHash)
where
    T: SignerContextProvider<S>,
    S: StacksInteract + Clone + Send + Sync + 'static,
{
    let wait_duration = Duration::from_secs(15);

    let match_fn = |signal: &SignerSignal| {
        matches!(
            signal,
            SignerSignal::Event(SignerEvent::TxCoordinator(TxCoordinatorEvent::TenureCompleted(block_ref)))
                if block_ref.block_hash == block_hash
        )
    };

    signers
        .iter()
        .map(|signer| async {
            signer
                .context()
                .wait_for_signal(wait_duration, match_fn)
                .await
                .unwrap();
        })
        .join_all()
        .await;

    // It's not entirely clear why this sleep is helpful, but it appears to
    // be necessary in CI.
    Sleep::for_secs(2).await;
}

fn mock_deploy_all_contracts() -> Box<dyn FnOnce(&mut MockStacksInteract)> {
    Box::new(move |client: &mut MockStacksInteract| {
        // TODO: There are a few changes that we plan to make soon that
        // will require us to add or change the mocks here.
        // 1. We should probably return an error when asking for the
        //    current aggregate key and the smart contracts have not been
        //    deployed.
        client.expect_get_contract_source().returning(|_, _| {
            Box::pin(async {
                Err(Error::StacksNodeResponse(
                    mock_reqwests_status_code_error(404).await,
                ))
            })
        });

        // TODO: add another mock for get_current_signer_set_info when that
        // lands on main.
        client
            .expect_get_current_signers_aggregate_key()
            .returning(|_| Box::pin(std::future::ready(Ok(None))));
    })
}

#[test(tokio::test)]
async fn process_complete_deposit() {
    let db = testing::storage::new_test_database().await;
    let mut rng = get_rng();

    let stack = TestContainersBuilder::start_bitcoin().await;
    let bitcoin = stack.bitcoin().await;
    let rpc = bitcoin.rpc();
    let faucet = &bitcoin.get_faucet();

    let signers = TestSignerSet::new(&mut rng);
    let amounts = SweepAmounts {
        amount: 1_000_000,
        max_fee: 500_000,
        kind: SweepRequestKind::DepositV2,
    };
    let mut setup = TestSweepSetup2::new_setup(signers, bitcoin.get_client(), faucet, &[amounts]);
    setup.submit_sweep_tx(faucet);

    backfill_bitcoin_blocks(&db, rpc, &setup.sweep_block_hash().unwrap()).await;
    setup.store_deposit_txs(&db).await;
    setup.store_sweep_tx(&db).await;
    setup.store_key_set(&db).await;
    setup.store_deposit_request(&db).await;
    setup.store_deposit_decisions(&db).await;

    // Ensure a stacks tip exists
    let stacks_block = model::StacksBlock {
        block_hash: Faker.fake_with_rng(&mut OsRng),
        block_height: Faker.fake_with_rng(&mut OsRng),
        parent_hash: Faker.fake_with_rng(&mut OsRng),
        bitcoin_anchor: setup.sweep_block_hash().unwrap(),
    };
    db.write_stacks_block(&stacks_block).await.unwrap();

    let num_signers = 7;
    let signing_threshold: u16 = 5;
    let context_window: u16 = 10;

    let mut context = TestContext::builder()
        .with_storage(db.clone())
        .with_bitcoin_client(bitcoin.get_client())
        .with_mocked_stacks_client()
        .with_mocked_emily_client()
        .modify_settings(|settings| {
            settings.signer.bootstrap_signatures_required = signing_threshold;
        })
        .build();

    let nonce = 12;
    // Mock required stacks client functions
    context
        .with_stacks_client(|client| {
            client.expect_get_account().once().returning(move |_| {
                Box::pin(async move {
                    Ok(AccountInfo {
                        balance: 0,
                        locked: 0,
                        unlock_height: 0u64.into(),
                        // The nonce is used to create the stacks tx
                        nonce,
                    })
                })
            });

            // Dummy value
            client
                .expect_estimate_fees()
                .once()
                .returning(move |_, _, _| Box::pin(async move { Ok(25505) }));

            client
                .expect_is_deposit_completed()
                .returning(move |_, _| Box::pin(async move { Ok(false) }));
        })
        .await;

    let network = network::in_memory::InMemoryNetwork::new();
    let signer_info = testing::signers::generate_signer_info(&mut rng, num_signers);

    let bitcoin_chain_tip = db
        .get_bitcoin_canonical_chain_tip_ref()
        .await
        .unwrap()
        .unwrap();
    let (key_set, signer_set_info) = store_signer_set(&db, &signer_info, signing_threshold).await;

    let signer_set_public_keys = signer_set_info.signer_set.clone();
    let state = context.state();
    state.update_registry_signer_set_info(signer_set_info.clone());
    state.update_current_signer_set(signer_set_public_keys);
    state.set_bitcoin_chain_tip(bitcoin_chain_tip);

    // Ensure we have a signers UTXO (as a donation, to not mess with the current
    // temporary `get_swept_deposit_requests` implementation)
    let sweep_block_hash = setup.sweep_block_hash().unwrap();
    push_utxo_donation(&context, key_set.script_pubkey(), &sweep_block_hash).await;

    assert_eq!(
        context
            .get_storage()
            .get_swept_deposit_requests(
                &bitcoin_chain_tip.block_hash,
                &stacks_block.block_hash,
                context_window
            )
            .await
            .expect("failed to get swept deposits")
            .len(),
        1
    );

    let (broadcasted_transaction_tx, _broadcasted_transaction_rx) =
        tokio::sync::broadcast::channel(1);

    // This task logs all transactions broadcasted by the coordinator.
    let mut wait_for_transaction_rx = broadcasted_transaction_tx.subscribe();
    let wait_for_transaction_task =
        tokio::spawn(async move { wait_for_transaction_rx.recv().await });

    // Setup the stacks client mock to broadcast the transaction to our channel.
    context
        .with_stacks_client(|client| {
            client.expect_submit_tx().once().returning(move |tx| {
                let tx = tx.clone();
                let txid = tx.txid().into();
                let broadcasted_transaction_tx = broadcasted_transaction_tx.clone();
                Box::pin(async move {
                    broadcasted_transaction_tx
                        .send(tx)
                        .expect("Failed to send result");
                    Ok(SubmitTxResponse::Acceptance(txid))
                })
            });
            client
                .expect_get_current_signer_set_info()
                .returning(move |_| {
                    Box::pin(std::future::ready(Ok(Some(signer_set_info.clone()))))
                });
        })
        .await;

    // Get the private key of the coordinator of the signer set.
    let private_key = select_coordinator(&setup.sweep_block_hash().unwrap(), &signer_info);
    let config = context.config_mut();
    config.signer.bootstrap_signing_set = signer_info
        .first()
        .map(|signer| signer.signer_public_keys.clone())
        .unwrap();

    // Bootstrap the tx coordinator event loop
    context.state().set_sbtc_contracts_deployed();
    let tx_coordinator = transaction_coordinator::TxCoordinatorEventLoop {
        context: context.clone(),
        network: network.connect(),
        private_key,
        context_window,
        signing_round_max_duration: Duration::from_secs(10),
        bitcoin_presign_request_max_duration: Duration::from_secs(10),
        is_epoch3: true,
    };
    let tx_coordinator_handle = tokio::spawn(async move { tx_coordinator.run().await });

    // TODO: here signers use all the same storage, should we use separate ones?
    let _event_loop_handles: Vec<_> = signer_info
        .clone()
        .into_iter()
        .map(|signer_info| {
            let event_loop_harness = TxSignerEventLoopHarness::create(
                context.clone(),
                network.connect(),
                context_window,
                signer_info.signer_private_key,
            );

            event_loop_harness.start()
        })
        .collect();

    // Yield to get signers ready
    Sleep::for_millis(100).await;

    let stacks_chain_tip = db
        .get_stacks_chain_tip(&bitcoin_chain_tip.block_hash)
        .await
        .unwrap()
        .unwrap()
        .into();
    context.state().set_stacks_chain_tip(stacks_chain_tip);

    // Wake coordinator up
    context
        .signal(RequestDeciderEvent::NewRequestsHandled(bitcoin_chain_tip).into())
        .expect("failed to signal");

    // Await the `wait_for_tx_task` to receive the first transaction broadcasted.
    let broadcasted_tx = tokio::time::timeout(Duration::from_secs(10), wait_for_transaction_task)
        .await
        .unwrap()
        .expect("failed to receive message")
        .expect("no message received");

    // Stop event loops
    tx_coordinator_handle.abort();

    broadcasted_tx.verify().unwrap();

    assert_eq!(broadcasted_tx.get_origin_nonce(), nonce);

    let (complete_deposit, _) = make_complete_deposit(&setup);
    let TransactionPayload::ContractCall(contract_call) = broadcasted_tx.payload else {
        panic!("unexpected tx payload")
    };
    assert_eq!(
        contract_call.contract_name.to_string(),
        CompleteDepositV1::CONTRACT_NAME
    );
    assert_eq!(
        contract_call.function_name.to_string(),
        CompleteDepositV1::FUNCTION_NAME
    );
    assert_eq!(
        contract_call.function_args,
        complete_deposit.as_contract_args()
    );

    testing::storage::drop_db(db).await;
}

/// Mock the stacks client to return dummy data for the given context.
async fn mock_stacks_core<D, B, E>(
    ctx: &mut TestContext<D, B, WrappedMock<MockStacksInteract>, E>,
    chain_tip_info: GetChainTipsResultTip,
    db: PgStore,
    broadcast_stacks_tx: Sender<StacksTransaction>,
) {
    ctx.with_stacks_client(|client| {
        // We report the tallest stacks block on the canonical bitcoin
        // blockchain as the stacks chain tip, so that tests can grow the
        // stacks blockchain by writing stacks blocks to the database.
        let tip_db = db.clone();
        client.expect_get_tenure_info().returning(move || {
            let db = tip_db.clone();
            Box::pin(async move {
                let mut tenure_info = DUMMY_TENURE_INFO.clone();
                let Some(bitcoin_chain_tip) = db.get_bitcoin_canonical_chain_tip().await? else {
                    return Ok(tenure_info);
                };
                if let Some(stacks_chain_tip) = db.get_stacks_chain_tip(&bitcoin_chain_tip).await? {
                    tenure_info.tip_block_id = stacks_chain_tip.block_hash;
                    tenure_info.tip_height = stacks_chain_tip.block_height;
                }
                Ok(tenure_info)
            })
        });

        client.expect_get_block().returning(|_| {
            let response = Ok(NakamotoBlock {
                header: NakamotoBlockHeader::empty(),
                txs: vec![],
            });
            Box::pin(std::future::ready(response))
        });

        let chain_tip = model::BitcoinBlockHash::from(chain_tip_info.hash);
        client.expect_get_tenure_headers().returning(move |_| {
            let mut tenure = TenureBlockHeaders::nearly_empty().unwrap();
            tenure.anchor_block_hash = chain_tip;
            Box::pin(std::future::ready(Ok(tenure)))
        });

        client.expect_get_epoch_status().returning(|| {
            Box::pin(std::future::ready(Ok(StacksEpochStatus::PostNakamoto {
                nakamoto_start_height: BitcoinBlockHeight::from(232_u32),
            })))
        });

        client
            .expect_estimate_fees()
            .returning(|_, _, _| Box::pin(std::future::ready(Ok(25))));

        // The coordinator will try to further process the deposit to submit
        // the stacks tx, but we are not interested (for the current test iteration).
        client.expect_get_account().returning(|_| {
            let response = Ok(AccountInfo {
                balance: 0,
                locked: 0,
                unlock_height: 0u64.into(),
                // this is the only part used to create the Stacks transaction.
                nonce: 12,
            });
            Box::pin(std::future::ready(response))
        });
        client.expect_get_sortition_info().returning(move |_| {
            let response = Ok(SortitionInfo {
                burn_block_hash: BurnchainHeaderHash::from(chain_tip),
                burn_block_height: chain_tip_info.height,
                burn_header_timestamp: 0,
                sortition_id: SortitionId([0; 32]),
                parent_sortition_id: SortitionId([0; 32]),
                consensus_hash: ConsensusHash([0; 20]),
                was_sortition: true,
                miner_pk_hash160: None,
                stacks_parent_ch: None,
                last_sortition_ch: None,
                committed_block_hash: None,
                vrf_seed: None,
            });
            Box::pin(std::future::ready(response))
        });

        // The coordinator broadcasts a rotate keys transaction if the
        // signer set in its config differs from the one in the registry.
        // So we need to update our mocked registry whenever one of the
        // signers broadcasts such a transaction.
        let mut stacks_txs = broadcast_stacks_tx.subscribe();
        let mut registry_info: Option<SignerSetInfo> = None;
        client
            .expect_get_current_signer_set_info()
            .returning(move |_| {
                loop {
                    match stacks_txs.try_recv() {
                        Ok(tx) => registry_info = rotated_signer_set(&tx).or(registry_info.take()),
                        Err(TryRecvError::Lagged(_)) => continue,
                        Err(TryRecvError::Empty | TryRecvError::Closed) => break,
                    }
                }
                Box::pin(std::future::ready(Ok(registry_info.clone())))
            });

        // Only the client that corresponds to the coordinator will
        // submit a transaction, so we don't make explicit the
        // expectation here.
        client.expect_submit_tx().returning(move |tx| {
            let tx = tx.clone();
            let txid = tx.txid().into();
            let broadcast_stacks_tx = broadcast_stacks_tx.clone();
            Box::pin(async move {
                broadcast_stacks_tx.send(tx).unwrap();
                Ok(SubmitTxResponse::Acceptance(txid))
            })
        });
        // The coordinator will get the total supply of sBTC to
        // determine the amount of mintable sBTC.
        client
            .expect_get_sbtc_total_supply()
            .returning(move |_| Box::pin(async move { Ok(Amount::ZERO) }));

        client
            .expect_is_deposit_completed()
            .returning(move |_, _| Box::pin(async move { Ok(false) }));

        // We use this during validation to check if the withdrawal
        // request completed in the smart contract.
        client
            .expect_is_withdrawal_completed()
            .returning(|_, _| Box::pin(std::future::ready(Ok(false))));
    })
    .await;
}

/// Tests that the coordinator deploys the smart contracts in the correct
/// order if none are deployed.
#[tokio::test]
async fn deploy_smart_contracts_coordinator() {
    let (_, signer_key_pairs): (_, [Keypair; 3]) = testing::wallet::regtest_bootstrap_wallet();

    let stack = TestContainersBuilder::start_bitcoin().await;
    let bitcoin = stack.bitcoin().await;
    let rpc = bitcoin.rpc();
    let faucet = &bitcoin.get_faucet();

    let (emily_client, emily_tables) = new_emily_setup().await;

    let network = WanNetwork::default();

    let chain_tip_info = get_canonical_chain_tip(rpc);

    // =========================================================================
    // Step 1 - Create a database, an associated context, and a Keypair for
    //          each of the signers in the signing set.
    // -------------------------------------------------------------------------
    // - We load the database with a bitcoin blocks going back to some
    //   genesis block.
    // =========================================================================
    let mut signers = Vec::new();
    for kp in signer_key_pairs.iter() {
        let db = testing::storage::new_test_database().await;
        let ctx = TestContext::builder()
            .with_storage(db.clone())
            .with_bitcoin_client(bitcoin.get_client())
            .with_emily_client(emily_client.clone())
            .with_mocked_stacks_client()
            .modify_settings(|settings| {
                settings.signer.private_key = kp.secret_key().into();
            })
            .build();

        backfill_bitcoin_blocks(&db, rpc, &chain_tip_info.hash).await;

        let network = network.connect(&ctx);

        signers.push((ctx, db, kp, network));
    }

    // =========================================================================
    // Step 2 - Setup the stacks client mocks.
    // -------------------------------------------------------------------------
    // - Set up the mocks to that the block observer fetches at least one
    //   Stacks block. This is necessary because we need the stacks chain
    //   tip in the transaction coordinator.
    // - Set up the current-aggregate-key response to be `None`. This means
    //   that each coordinator will broadcast a rotate keys transaction.
    // =========================================================================
    let (broadcast_stacks_tx, rx) = tokio::sync::broadcast::channel(10);
    let stacks_tx_stream = BroadcastStream::new(rx);

    for (ctx, db, _, _) in signers.iter_mut() {
        let broadcast_stacks_tx = broadcast_stacks_tx.clone();
        let db = db.clone();

        ctx.with_stacks_client(|client| mock_deploy_all_contracts()(client))
            .await;
        mock_stacks_core(ctx, chain_tip_info.clone(), db, broadcast_stacks_tx).await;
    }

    // =========================================================================
    // Step 3 - Start the TxCoordinatorEventLoop, TxSignerEventLoop and
    //          BlockObserver processes for each signer.
    // -------------------------------------------------------------------------
    // - We only proceed with the test after all processes have started.
    // =========================================================================
    let poller = bitcoin.start_chain_tip_poller().await;
    let timeout = Duration::from_secs(10);

    for (ctx, _, kp, network) in signers.iter() {
        start_event_loops(ctx, kp, network, &poller, timeout).await;
    }

    // =========================================================================
    // Step 4 - Wait for the key rotation
    // -------------------------------------------------------------------------
    // - Once they are all running, generate a bitcoin block to kick off
    //   the database updating process.
    // - The registry has no signer set, so the coordinator should submit
    //   a rotate keys transaction for the signer set in its config.
    // =========================================================================
    let chain_tip = faucet.generate_block().into();
    wait_for_tenure_completed(&signers, chain_tip).await;

    let sleep_fut = tokio::time::sleep(Duration::from_secs(5));
    let broadcast_stacks_txs: Vec<StacksTransaction> = stacks_tx_stream
        .take_until(sleep_fut)
        .collect::<Vec<_>>()
        .await
        .into_iter()
        .collect::<Result<Vec<_>, _>>()
        .unwrap();

    assert_eq!(broadcast_stacks_txs.len(), SMART_CONTRACTS.len());

    // Check that the contracts were deployed
    for (deployed, broadcasted_tx) in SMART_CONTRACTS.iter().zip(broadcast_stacks_txs) {
        // Await the `wait_for_tx_task` to receive the first transaction broadcasted.
        broadcasted_tx.verify().unwrap();

        let TransactionPayload::SmartContract(contract, _) = broadcasted_tx.payload else {
            panic!("unexpected tx payload")
        };
        assert_eq!(contract.name.as_str(), deployed.contract_name());
        assert_eq!(&contract.code_body.to_string(), deployed.contract_body());
    }

    for (_, db, _, _) in signers {
        testing::storage::drop_db(db).await;
    }
    clean_emily_setup(emily_tables).await;
}

/// Test that three signers can successfully sign and broadcast a bitcoin
/// transaction.
///
/// The test setup is as follows:
/// 1. There are three "signers" contexts. Each context points to its own
///    real postgres database, and they have their own private key. Each
///    database is populated with the same data.
/// 2. Each context is given to a block observer, a tx signer, and a tx
///    coordinator, where these event loops are spawned as separate tasks.
/// 3. The signers communicate with our in-memory network struct.
/// 4. A real Emily server is running in the background.
/// 5. A real bitcoin-core node is running in the background.
/// 6. Stacks-core is mocked.
///
/// After the setup, the signers observe a bitcoin block and update their
/// databases. The coordinator then constructs a bitcoin transaction and
/// gets it signed. After it is signed the coordinator broadcasts it to
/// bitcoin-core.
///
/// To start the test environment do:
/// ```bash
/// make integration-env-up-ci
/// ```
///
/// then, once everything is up and running, run the test.
#[tokio::test]
async fn sign_bitcoin_transaction() {
    let (_, signer_key_pairs): (_, [Keypair; 3]) = testing::wallet::regtest_bootstrap_wallet();

    let stack = TestContainersBuilder::start_bitcoin().await;
    let bitcoin = stack.bitcoin().await;
    let rpc = bitcoin.rpc();
    let faucet = &bitcoin.get_faucet();

    let (emily_client, emily_tables) = new_emily_setup().await;

    let network = WanNetwork::default();

    // Ensure we can estimate fees
    faucet.generate_fee_data();

    let chain_tip_info = get_canonical_chain_tip(rpc);

    // =========================================================================
    // Step 1 - Create a database, an associated context, and a Keypair for
    //          each of the signers in the signing set.
    // -------------------------------------------------------------------------
    // - We load the database with a bitcoin blocks going back to some
    //   genesis block.
    // =========================================================================
    let mut signers = Vec::new();
    for kp in signer_key_pairs.iter() {
        let db = testing::storage::new_test_database().await;
        let ctx = TestContext::builder()
            .with_storage(db.clone())
            .with_bitcoin_client(bitcoin.get_client())
            .with_emily_client(emily_client.clone())
            .with_mocked_stacks_client()
            .modify_settings(|settings| {
                settings.signer.private_key = kp.secret_key().into();
                settings.signer.bitcoin_processing_delay = Duration::from_millis(200);
            })
            .build();

        backfill_bitcoin_blocks(&db, rpc, &chain_tip_info.hash).await;

        let network = network.connect(&ctx);

        signers.push((ctx, db, kp, network));
    }

    // =========================================================================
    // Step 2 - Setup the stacks client mocks.
    // -------------------------------------------------------------------------
    // - Set up the mocks to that the block observer fetches at least one
    //   Stacks block. This is necessary because we need the stacks chain
    //   tip in the transaction coordinator.
    // - Set up the current-aggregate-key response to be `None`. This means
    //   that each coordinator will broadcast a rotate keys transaction.
    // =========================================================================
    let (broadcast_stacks_tx, rx) = tokio::sync::broadcast::channel(10);
    let stacks_tx_stream = BroadcastStream::new(rx);

    for (ctx, db, _, _) in signers.iter_mut() {
        let broadcast_stacks_tx = broadcast_stacks_tx.clone();
        let db = db.clone();

        mock_stacks_core(ctx, chain_tip_info.clone(), db, broadcast_stacks_tx).await;
    }

    // =========================================================================
    // Step 3 - Start the TxCoordinatorEventLoop, TxSignerEventLoop and
    //          BlockObserver processes for each signer.
    // -------------------------------------------------------------------------
    // - We only proceed with the test after all processes have started.
    // =========================================================================
    let poller = bitcoin.start_chain_tip_poller().await;
    let timeout = Duration::from_secs(10);

    for (ctx, _, kp, network) in signers.iter() {
        ctx.state().set_sbtc_contracts_deployed();
        start_event_loops(ctx, kp, network, &poller, timeout).await;
    }

    // =========================================================================
    // Step 4 - Wait for the key rotation
    // -------------------------------------------------------------------------
    // - Once they are all running, generate a bitcoin block to kick off
    //   the database updating process.
    // - The registry has no signer set, so the coordinator should submit
    //   a rotate keys transaction for the signer set in its config.
    // =========================================================================
    let chain_tip = faucet.generate_block().into();

    // We first need to wait for bitcoin-core to send us all the
    // notifications so that we are up-to-date with the chain tip.
    wait_for_tenure_completed(&signers, chain_tip).await;

    let (ctx, _, _, _) = signers.first().unwrap();
    let key_set = ctx.config().signer.v2_signer_key_set().unwrap();

    // =========================================================================
    // Step 5 - Prepare for deposits
    // -------------------------------------------------------------------------
    // - Before the signers can process anything, they need a UTXO to call
    //   their own. For that we make a donation, and confirm it. The
    //   signers should pick it up.
    // - Give a "depositor" some UTXOs so that they can make a deposit for
    //   sBTC.
    // =========================================================================
    let script_pub_key = key_set.script_pubkey();
    let network = bitcoin::Network::Regtest;
    let address = Address::from_script(&script_pub_key, network).unwrap();

    faucet.send_to(100_000, &address);

    let depositor = Recipient::new(AddressType::P2tr);

    // Start off with some initial UTXOs to work with.

    faucet.send_to(50_000_000, &depositor.address);
    let chain_tip = faucet.generate_block().into();
    wait_for_tenure_completed(&signers, chain_tip).await;

    // =========================================================================
    // Step 6 - Make a proper deposit
    // -------------------------------------------------------------------------
    // - Use the UTXOs confirmed in step (5) to construct a proper deposit
    //   request transaction. Submit it and inform Emily about it.
    // =========================================================================
    // Now lets make a deposit transaction and submit it
    let utxo = depositor.get_utxos(rpc, None).pop().unwrap();

    let amount = 2_500_000;
    let max_fee = amount / 2;
    let (deposit_tx, deposit_request, deposit_info) =
        make_v2_deposit_request(&depositor, amount, utxo, max_fee, &key_set);
    rpc.send_raw_transaction(&deposit_tx).unwrap();

    assert_eq!(deposit_tx.compute_txid(), deposit_request.outpoint.txid);

    let body = build_emily_request(&deposit_info, &deposit_tx);
    let _ = deposit_api::create_deposit(emily_client.config(), body)
        .await
        .unwrap();

    // =========================================================================
    // Step 7 - Confirm the deposit and wait for the signers to do their
    //          job.
    // -------------------------------------------------------------------------
    // - Confirm the deposit request. This will trigger the block observer
    //   to reach out to Emily about deposits. It will have one so the
    //   signers should do basic validations and store the deposit request.
    // - Each TxSigner process should vote on the deposit request and
    //   submit the votes to each other.
    // - The coordinator should submit a sweep transaction. We check the
    //   mempool for its existence.
    // =========================================================================
    let chain_tip = faucet.generate_block().into();
    wait_for_tenure_completed(&signers, chain_tip).await;

    let (ctx, _, _, _) = signers.first().unwrap();
    let mut txids = ctx.bitcoin_client.inner_client().get_raw_mempool().unwrap();
    assert_eq!(txids.len(), 1);

    let block_hash = faucet.generate_block().into();
    wait_for_tenure_completed(&signers, block_hash).await;

    // =========================================================================
    // Step 8 - Assertions
    // -------------------------------------------------------------------------
    // - The first transaction should be a rotate keys contract call. And
    //   because of how we set up our mocked stacks client, each
    //   coordinator submits a rotate keys transaction before they do
    //   anything else.
    // - The last transaction should be to mint sBTC using the
    //   complete-deposit contract call.
    // - Is the sweep transaction in our database.
    // - Does the sweep transaction spend to the signers' scriptPubKey.
    // =========================================================================
    let sleep_fut = Sleep::for_secs(5);
    let broadcast_stacks_txs: Vec<StacksTransaction> = stacks_tx_stream
        .take_until(sleep_fut)
        .collect::<Vec<_>>()
        .await
        .into_iter()
        .collect::<Result<Vec<_>, _>>()
        .unwrap();

    more_asserts::assert_ge!(broadcast_stacks_txs.len(), 2);
    // Check that the first N - 1 are all rotate keys contract calls.
    let rotate_keys_count = broadcast_stacks_txs.len() - 1;
    for tx in broadcast_stacks_txs.iter().take(rotate_keys_count) {
        assert_stacks_transaction_kind::<RotateKeysV1>(tx);
    }
    // Check that the Nth transaction is the complete-deposit contract
    // call.
    let tx = broadcast_stacks_txs.last().unwrap();
    assert_stacks_transaction_kind::<CompleteDepositV1>(tx);

    // Now lets check the bitcoin transaction, first we get it.
    let txid = txids.pop().unwrap();
    let tx_info = ctx
        .bitcoin_client
        .get_tx_info(&txid, &block_hash)
        .unwrap()
        .unwrap();
    // We check that the scriptPubKey of the first input is the signers'
    let actual_script_pub_key = tx_info.prevout(0).unwrap().script_pubkey.as_bytes();

    assert_eq!(actual_script_pub_key, script_pub_key.as_bytes());
    assert_eq!(&tx_info.tx.output[0].script_pubkey, &script_pub_key);

    // Lastly we check that out database has the sweep transaction
    let script_pubkey = sqlx::query_scalar::<_, model::ScriptPubKey>(
        r#"
        SELECT script_pubkey
        FROM sbtc_signer.bitcoin_tx_outputs
        WHERE txid = $1
          AND output_type = 'signers_output'
        "#,
    )
    .bind(txid.to_byte_array())
    .fetch_one(ctx.storage.pool())
    .await
    .unwrap();

    for (_, db, _, _) in signers {
        assert!(db.is_signer_script_pub_key(&script_pubkey).await.unwrap());
        testing::storage::drop_db(db).await;
    }
    clean_emily_setup(emily_tables).await;
}

/// Restart the signers with a new signature threshold in their config.
///
/// This stops the event loops of the given signers, and starts new ones
/// that use the same databases and clients.
async fn restart_with_threshold<'a>(
    signers: Vec<MockedStacksSigner<'a>>,
    signatures_required: u16,
    chain_tip_info: &GetChainTipsResultTip,
    network: &WanNetwork,
    poller: &BitcoinChainTipPoller,
    broadcast_stacks_tx: &Sender<StacksTransaction>,
) -> Vec<MockedStacksSigner<'a>> {
    for (ctx, _, _, _) in signers.iter() {
        ctx.get_termination_handle().signal_shutdown();
    }
    // The block observer checks for the shutdown signal every 100
    // milliseconds.
    Sleep::for_secs(1).await;

    let mut restarted_signers = Vec::new();
    for (old_ctx, db, kp, _) in signers {
        let mut ctx = TestContext::builder()
            .with_storage(db.clone())
            .with_bitcoin_client(old_ctx.inner_bitcoin_client())
            .with_emily_client(old_ctx.inner_emily_client())
            .with_mocked_stacks_client()
            .modify_settings(|settings| {
                settings.signer = old_ctx.config().signer.clone();
                settings.signer.bootstrap_signatures_required = signatures_required;
            })
            .build();

        // The mocked registry only knows about rotations that happen after
        // this point, so we carry over what the signer already knew.
        let registry_info = old_ctx.state().registry_signer_set_info().unwrap();
        ctx.state().update_registry_signer_set_info(registry_info);
        ctx.state().set_sbtc_contracts_deployed();
        mock_stacks_core(
            &mut ctx,
            chain_tip_info.clone(),
            db.clone(),
            broadcast_stacks_tx.clone(),
        )
        .await;

        let network = network.connect(&ctx);
        start_event_loops(&ctx, kp, &network, poller, Duration::from_secs(10)).await;
        restarted_signers.push((ctx, db, kp, network));
    }
    restarted_signers
}

/// Test that three signers can successfully sign and broadcast a bitcoin
/// transaction where the inputs are locked by different key sets.
///
/// The test setup is as follows:
/// 1. There are three "signers" contexts. Each context points to its own
///    real postgres database, and they have their own private key. Each
///    database is populated with the same data.
/// 2. Each context is given to a block observer, a tx signer, and a tx
///    coordinator, where these event loops are spawned as separate tasks.
/// 3. The signers communicate with our in-memory network struct.
/// 4. A real Emily server is running in the background.
/// 5. A real bitcoin-core node is running in the background.
/// 6. Stacks-core is mocked.
///
/// In this test the signers do quite a few things:
/// 1. Sign and broadcast a rotate keys transaction.
/// 2. Sweep some deposited funds into their UTXO.
/// 3. Mint sBTC to the recipient.
/// 4. Restart with a new signature threshold in their config, and sign and
///    broadcast another rotate keys transaction.
/// 5. Sweep two more deposits in one bitcoin transaction. These deposits
///    are locked with different key sets.
/// 6. Have the signers UTXO locked by the key set from the second key
///    rotation.
///
/// To start the test environment do:
/// ```bash
/// make integration-env-up-ci
/// ```
///
/// then, once everything is up and running, run the test.
#[tokio::test]
async fn sign_bitcoin_transaction_multiple_locking_keys() {
    let (_, signer_key_pairs): (_, [Keypair; 3]) = testing::wallet::regtest_bootstrap_wallet();

    let stack = TestContainersBuilder::start_bitcoin().await;
    let bitcoin = stack.bitcoin().await;
    let rpc = bitcoin.rpc();
    let faucet = &bitcoin.get_faucet();

    let (emily_client, emily_tables) = new_emily_setup().await;

    let network = WanNetwork::default();

    // Ensure we can estimate fees
    faucet.generate_fee_data();

    let chain_tip_info = get_canonical_chain_tip(rpc);

    // =========================================================================
    // Step 1 - Create a database, an associated context, and a Keypair for
    //          each of the signers in the signing set.
    // -------------------------------------------------------------------------
    // - We load the database with a bitcoin blocks going back to some
    //   genesis block.
    // =========================================================================
    let mut signers = Vec::new();
    for kp in signer_key_pairs.iter() {
        let db = testing::storage::new_test_database().await;
        let ctx = TestContext::builder()
            .with_storage(db.clone())
            .with_bitcoin_client(bitcoin.get_client())
            .with_emily_client(emily_client.clone())
            .with_mocked_stacks_client()
            .modify_settings(|settings| {
                settings.signer.private_key = kp.secret_key().into();
                settings.signer.bitcoin_processing_delay = Duration::from_secs(1);
            })
            .build();

        backfill_bitcoin_blocks(&db, rpc, &chain_tip_info.hash).await;

        let network = network.connect(&ctx);

        signers.push((ctx, db, kp, network));
    }

    // =========================================================================
    // Step 2 - Setup the stacks client mocks.
    // -------------------------------------------------------------------------
    // - Set up the mocks to that the block observer fetches at least one
    //   Stacks block. This is necessary because we need the stacks chain
    //   tip in the transaction coordinator.
    // - Set up the current-aggregate-key response to be `None`. This means
    //   that each coordinator will broadcast a rotate keys transaction.
    // =========================================================================
    let (broadcast_stacks_tx, rx) = tokio::sync::broadcast::channel(10);
    let mut stacks_tx_stream = BroadcastStream::new(rx);

    for (ctx, db, _, _) in signers.iter_mut() {
        let broadcast_stacks_tx = broadcast_stacks_tx.clone();
        let db = db.clone();

        mock_stacks_core(ctx, chain_tip_info.clone(), db, broadcast_stacks_tx).await;
    }

    // =========================================================================
    // Step 3 - Start the TxCoordinatorEventLoop, TxSignerEventLoop and
    //          BlockObserver processes for each signer.
    // -------------------------------------------------------------------------
    // - We only proceed with the test after all processes have started.
    // =========================================================================
    let poller = bitcoin.start_chain_tip_poller().await;
    let timeout = Duration::from_secs(10);

    for (ctx, _, kp, network) in signers.iter() {
        ctx.state().set_sbtc_contracts_deployed();
        start_event_loops(ctx, kp, network, &poller, timeout).await;
    }

    // =========================================================================
    // Step 4 - Give deposits seed funds.
    // -------------------------------------------------------------------------
    // - Give "depositors" some UTXOs so that they can make deposits for
    //   sBTC.
    // =========================================================================
    let depositor1 = Recipient::new(AddressType::P2tr);
    let depositor2 = Recipient::new(AddressType::P2tr);

    // Start off with some initial UTXOs to work with.
    faucet.send_to(50_000_000, &depositor1.address);
    faucet.send_to(50_000_000, &depositor2.address);

    // =========================================================================
    // Step 5 - Wait for the key rotation
    // -------------------------------------------------------------------------
    // - Once they are all running, generate a bitcoin block to kick off
    //   the database updating process.
    // - The registry has no signer set, so the coordinator should submit
    //   a rotate keys transaction for the signer set in its config.
    // =========================================================================

    // This should kick off the key rotation. We first need to wait for bitcoin-core to
    // send us all the notifications so that we are up-to-date with the
    // chain tip.
    let chain_tip = faucet.generate_block().into();
    wait_for_tenure_completed(&signers, chain_tip).await;

    let (ctx, _, _, _) = signers.first().unwrap();
    let key_set1 = ctx.config().signer.v2_signer_key_set().unwrap();

    // =========================================================================
    // Step 6 - Prepare for deposits
    // -------------------------------------------------------------------------
    // - Before the signers can process anything, they need a UTXO to call
    //   their own. For that we make a donation, and confirm it. The
    //   signers should pick it up.
    // =========================================================================
    let script_pub_key1 = key_set1.script_pubkey();
    let address = Address::from_script(&script_pub_key1, bitcoin::Network::Regtest).unwrap();

    faucet.send_to(100_000, &address);

    // =========================================================================
    // Step 7 - Make a proper deposit
    // -------------------------------------------------------------------------
    // - Use the UTXOs confirmed in step (5) to construct a proper deposit
    //   request transaction. Submit it and inform Emily about it.
    // =========================================================================
    // Now lets make a deposit transaction and submit it
    let utxo = depositor1.get_utxos(rpc, None).pop().unwrap();

    let amount = 2_500_000;
    let max_fee = amount / 2;
    let (deposit_tx, deposit_request, deposit_info) =
        make_v2_deposit_request(&depositor1, amount, utxo, max_fee, &key_set1);
    rpc.send_raw_transaction(&deposit_tx).unwrap();

    let mut expected_deposit_txids: HashSet<model::BitcoinTxId> =
        HashSet::from([deposit_tx.compute_txid().into()]);

    assert_eq!(deposit_tx.compute_txid(), deposit_request.outpoint.txid);

    let body = build_emily_request(&deposit_info, &deposit_tx);
    let _ = deposit_api::create_deposit(emily_client.config(), body)
        .await
        .unwrap();

    // =========================================================================
    // Step 8 - Confirm the deposit and wait for the signers to do their
    //          job.
    // -------------------------------------------------------------------------
    // - Confirm the deposit request. The arrival of a new bitcoin block
    //   will trigger the block observer to reach out to Emily about
    //   deposits. Emily will have one so the signers should do basic
    //   validations and store the deposit request.
    // - Each TxSigner process should vote on the deposit request and
    //   submit the votes to each other.
    // - The coordinator should submit a sweep transaction. We check the
    //   mempool for its existence.
    // =========================================================================
    let chain_tip = faucet.generate_block().into();
    wait_for_tenure_completed(&signers, chain_tip).await;

    let (ctx, _, _, _) = signers.first().unwrap();
    let mut txids = ctx.bitcoin_client.inner_client().get_raw_mempool().unwrap();
    assert_eq!(txids.len(), 1);

    let block_hash = faucet.generate_block().into();
    wait_for_tenure_completed(&signers, block_hash).await;

    // Now lets check the bitcoin transaction, first we get it.
    let txid = txids.pop().unwrap();
    let tx_info = ctx
        .bitcoin_client
        .get_tx_info(&txid, &block_hash)
        .unwrap()
        .unwrap();
    // We check that the scriptPubKey of the first input is the signers'
    let actual_script_pub_key = tx_info.prevout(0).unwrap().script_pubkey.as_bytes();

    assert_eq!(actual_script_pub_key, script_pub_key1.as_bytes());
    assert_eq!(&tx_info.tx.output[0].script_pubkey, &script_pub_key1);

    // Now we check that each database has the sweep transaction and is
    // recognized as a signer script_pubkey.
    for (_, db, _, _) in signers.iter() {
        let script_pubkey = sqlx::query_scalar::<_, model::ScriptPubKey>(
            r#"
            SELECT script_pubkey
            FROM sbtc_signer.bitcoin_tx_outputs
            WHERE txid = $1
              AND output_type = 'signers_output'
            "#,
        )
        .bind(txid.to_byte_array())
        .fetch_one(db.pool())
        .await
        .unwrap();

        assert!(db.is_signer_script_pub_key(&script_pubkey).await.unwrap());
    }

    // =========================================================================
    // Step 9 - Rotate keys again
    // -------------------------------------------------------------------------
    // - Restart the signers with a new threshold. They should rotate keys
    //   after they see the next bitcoin block.
    // =========================================================================
    let signers = restart_with_threshold(
        signers,
        3,
        &chain_tip_info,
        &network,
        &poller,
        &broadcast_stacks_tx,
    )
    .await;

    // After the next bitcoin block, each of the signers will think that a
    // key rotation is needed. So we need to wait for it.
    let chain_tip = faucet.generate_block().into();

    // We first need to wait for bitcoin-core to send us all the
    // notifications so that we are up-to-date with the chain tip.
    wait_for_tenure_completed(&signers, chain_tip).await;

    let (ctx, _, _, _) = signers.first().unwrap();
    let key_set2 = ctx.config().signer.v2_signer_key_set().unwrap();

    // =========================================================================
    // Step 10 - Make two proper deposits
    // -------------------------------------------------------------------------
    // - Use the UTXOs generated in step (4) to construct two proper
    //   deposit request transactions. Submit them to the bitcoin network
    //   and then inform Emily.
    // - The two deposits are locked using two different key sets,
    //   the old one and the new one.
    // =========================================================================
    // Now lets make a deposit transaction and submit it
    let utxo = depositor2.get_utxos(rpc, None).pop().unwrap();

    let amount = 3_500_000;
    let max_fee = amount / 2;
    let (deposit_tx, _, deposit_info) =
        make_v2_deposit_request(&depositor2, amount, utxo, max_fee, &key_set2);
    rpc.send_raw_transaction(&deposit_tx).unwrap();
    expected_deposit_txids.insert(deposit_tx.compute_txid().into());

    let body = build_emily_request(&deposit_info, &deposit_tx);
    deposit_api::create_deposit(emily_client.config(), body)
        .await
        .unwrap();

    let utxo = depositor1.get_utxos(rpc, None).pop().unwrap();
    let amount = 4_500_000;
    let max_fee = amount / 2;
    let (deposit_tx, _, deposit_info) =
        make_v2_deposit_request(&depositor1, amount, utxo, max_fee, &key_set1);
    rpc.send_raw_transaction(&deposit_tx).unwrap();
    expected_deposit_txids.insert(deposit_tx.compute_txid().into());

    let body = build_emily_request(&deposit_info, &deposit_tx);
    deposit_api::create_deposit(emily_client.config(), body)
        .await
        .unwrap();

    // =========================================================================
    // Step 11 - Confirm the deposit and wait for the signers to do their
    //           job.
    // -------------------------------------------------------------------------
    // - Confirm the deposit request. This will trigger the block observer
    //   to reach out to Emily about deposits. It will have two so the
    //   signers should do basic validations and store the deposit request.
    // - Each TxSigner process should vote on the deposit request and
    //   submit the votes to each other.
    // - The coordinator should submit a sweep transaction. We check the
    //   mempool for its existence.
    // =========================================================================
    let chain_tip = faucet.generate_block().into();
    wait_for_tenure_completed(&signers, chain_tip).await;

    let (ctx, _, _, _) = signers.first().unwrap();
    let mut txids = ctx.bitcoin_client.inner_client().get_raw_mempool().unwrap();

    assert_eq!(txids.len(), 1);

    let block_hash = faucet.generate_block().into();
    wait_for_tenure_completed(&signers, block_hash).await;

    // =========================================================================
    // Step 12 - Assertions
    // -------------------------------------------------------------------------
    // - The signers should sign and broadcast a rotate keys contract call
    //   for each of the two thresholds in their config.
    // - After each sweep transaction is confirmed, the coordinator should
    //   also broadcast a complete-deposit contract call. There should be
    //   duplicates here as well since the signers do not receive events
    //   about the success of the contract call.
    // - They should have sweep transactions in their database.
    // - Check that the sweep transaction spend to the signers'
    //   scriptPubKey.
    // =========================================================================
    let mut broadcast_stacks_txs = Vec::new();
    let mut completed_deposit_txids = HashSet::new();
    tokio::time::timeout(Duration::from_secs(15), async {
        while completed_deposit_txids != expected_deposit_txids {
            let tx = stacks_tx_stream
                .next()
                .await
                .expect("stacks transaction stream ended")
                .expect("stacks transaction stream lagged");

            if let Some(txid) = completed_deposit_txid(&tx) {
                completed_deposit_txids.insert(txid);
            }
            broadcast_stacks_txs.push(tx);
        }
    })
    .await
    .expect("timed out waiting for complete-deposit transactions");

    let mut complete_deposit_txs: Vec<StacksTransaction> = broadcast_stacks_txs
        .iter()
        .filter(|tx| match &tx.payload {
            TransactionPayload::ContractCall(cc) => {
                cc.function_name.as_str() == CompleteDepositV1::FUNCTION_NAME
            }
            _ => false,
        })
        .cloned()
        .collect();

    // We should try to mint for each of the three deposits. But since the
    // signers continually submit Stacks transaction for each swept
    // deposit, we need to deduplicate the contract calls before checking.
    complete_deposit_txs.sort_by_key(completed_deposit_txid);
    complete_deposit_txs.dedup_by_key(|tx| completed_deposit_txid(tx));

    // The threshold changed once, so we should observe two rotate-keys
    // contract calls.
    let rotate_keys_txs: Vec<StacksTransaction> = broadcast_stacks_txs
        .iter()
        .filter(|tx| match &tx.payload {
            TransactionPayload::ContractCall(cc) => {
                cc.function_name.as_str() == RotateKeysV1::FUNCTION_NAME
            }
            _ => false,
        })
        .cloned()
        .collect();

    // These should all be rotate-keys contract calls.
    for tx in rotate_keys_txs.iter() {
        assert_stacks_transaction_kind::<RotateKeysV1>(tx);
    }
    // The threshold changed once, so two rotate-keys contract calls.
    assert_eq!(rotate_keys_txs.len(), 2);

    // Check that these are all complete-deposit contract calls.
    for tx in complete_deposit_txs.iter() {
        assert_stacks_transaction_kind::<CompleteDepositV1>(tx);
    }
    // There were three deposits, so three distinct complete-deposit
    // contract calls.
    assert_eq!(complete_deposit_txs.len(), 3);

    // Now lets check the bitcoin transaction, first we get it.
    let txid = txids.pop().unwrap();
    let tx_info = ctx
        .bitcoin_client
        .get_tx_info(&txid, &block_hash)
        .expect("Error getting transaction info")
        .expect("Expected to be able to get the transaction info from bitcoin-core");
    // We check that the scriptPubKey of the first input is the signers'
    // old ScriptPubkey
    let actual_script_pub_key = tx_info.prevout(0).unwrap().script_pubkey.as_bytes();
    assert_eq!(actual_script_pub_key, script_pub_key1.as_bytes());

    // The scriptPubkey of the new signer UTXO should be from the new
    // key set.
    let script_pub_key2 = key_set2.script_pubkey();
    assert_eq!(&tx_info.tx.output[0].script_pubkey, &script_pub_key2);
    // The transaction should sweep two deposits, so 3 inputs total because
    // of the signers' UTXO.
    assert_eq!(tx_info.inputs().len(), 3);
    // No withdrawals, so 2 outputs
    assert_eq!(tx_info.outputs().len(), 2);

    for (_, db, _, _) in signers {
        // Lastly we check that our database has the sweep transaction
        let script_pubkey = sqlx::query_scalar::<_, model::ScriptPubKey>(
            r#"
            SELECT script_pubkey
            FROM sbtc_signer.bitcoin_tx_outputs
            WHERE txid = $1
              AND output_type = 'signers_output'
            "#,
        )
        .bind(txid.to_byte_array())
        .fetch_one(db.pool())
        .await
        .unwrap();

        assert!(db.is_signer_script_pub_key(&script_pubkey).await.unwrap());
        testing::storage::drop_db(db).await;
    }
    clean_emily_setup(emily_tables).await;
}

/// Test that coordinator stops their duties after submitting a rotate-keys
/// contract call.
///
/// The test setup is as follows:
/// 1. There are three "signers" contexts. Each context points to its own
///    real postgres database, and they have their own private key. Each
///    database is populated with the same data.
/// 2. Each context is given to a block observer, a tx signer, and a tx
///    coordinator, where these event loops are spawned as separate tasks.
/// 3. The signers communicate with our in-memory network struct.
/// 4. A real Emily server is running in the background.
/// 5. A real bitcoin-core node is running in the background.
/// 6. Stacks-core is mocked.
///
/// In this test the signers do quite a few things:
/// 1. Sign and broadcast a rotate keys transaction.
/// 2. Sweep some deposited funds into their UTXO.
/// 3. Mint sBTC to the recipient.
/// 4. Restart with a new signature threshold in their config.
/// 5. Submit another deposit request, but check that it does not get swept
///    during the same tenure as the second key rotation.
/// 6. Have the signers UTXO locked by the key set from the second key
///    rotation.
///
/// To start the test environment do:
/// ```bash
/// make integration-env-up-ci
/// ```
///
/// then, once everything is up and running, run the test.
#[test(tokio::test)]
async fn skip_signer_activites_after_key_rotation() {
    let (_, signer_key_pairs): (_, [Keypair; 3]) = testing::wallet::regtest_bootstrap_wallet();

    let stack = TestContainersBuilder::start_bitcoin().await;
    let bitcoin = stack.bitcoin().await;
    let rpc = bitcoin.rpc();
    let faucet = &bitcoin.get_faucet();

    let (emily_client, emily_tables) = new_emily_setup().await;

    let network = WanNetwork::default();

    // Ensure we can estimate fees
    faucet.generate_fee_data();

    let chain_tip_info = get_canonical_chain_tip(rpc);

    // =========================================================================
    // Step 1 - Create a database, an associated context, and a Keypair for
    //          each of the signers in the signing set.
    // -------------------------------------------------------------------------
    // - We load the database with a bitcoin blocks going back to some
    //   genesis block.
    // =========================================================================
    let mut signers = Vec::new();
    for kp in signer_key_pairs.iter() {
        let db = testing::storage::new_test_database().await;
        let ctx = TestContext::builder()
            .with_storage(db.clone())
            .with_bitcoin_client(bitcoin.get_client())
            .with_emily_client(emily_client.clone())
            .with_mocked_stacks_client()
            .modify_settings(|settings| {
                settings.signer.private_key = kp.secret_key().into();
                settings.signer.bitcoin_processing_delay = Duration::from_millis(200);
            })
            .build();

        backfill_bitcoin_blocks(&db, rpc, &chain_tip_info.hash).await;

        let network = network.connect(&ctx);

        signers.push((ctx, db, kp, network));
    }

    // =========================================================================
    // Step 2 - Setup the stacks client mocks.
    // -------------------------------------------------------------------------
    // - Set up the mocks to that the block observer fetches at least one
    //   Stacks block. This is necessary because we need the stacks chain
    //   tip in the transaction coordinator.
    // - Set up the current-aggregate-key response to be `None`. This means
    //   that each coordinator will broadcast a rotate keys transaction.
    // =========================================================================
    let (broadcast_stacks_tx, rx) = tokio::sync::broadcast::channel(10);
    let stacks_tx_stream = BroadcastStream::new(rx);

    for (ctx, db, _, _) in signers.iter_mut() {
        let broadcast_stacks_tx = broadcast_stacks_tx.clone();
        let db = db.clone();

        mock_stacks_core(ctx, chain_tip_info.clone(), db, broadcast_stacks_tx).await;
    }

    // =========================================================================
    // Step 3 - Start the TxCoordinatorEventLoop, TxSignerEventLoop and
    //          BlockObserver processes for each signer.
    // -------------------------------------------------------------------------
    // - We only proceed with the test after all processes have started.
    // =========================================================================
    let poller = bitcoin.start_chain_tip_poller().await;
    let timeout = Duration::from_secs(10);

    for (ctx, _, kp, network) in signers.iter() {
        ctx.state().set_sbtc_contracts_deployed();
        start_event_loops(ctx, kp, network, &poller, timeout).await;
    }

    // =========================================================================
    // Step 4 - Give deposits seed funds.
    // -------------------------------------------------------------------------
    // - Give "depositors" some UTXOs so that they can make deposits for
    //   sBTC.
    // =========================================================================
    let depositor1 = Recipient::new(AddressType::P2tr);
    let depositor2 = Recipient::new(AddressType::P2tr);

    // Start off with some initial UTXOs to work with.
    faucet.send_to(50_000_000, &depositor1.address);
    faucet.send_to(50_000_000, &depositor2.address);

    // =========================================================================
    // Step 5 - Wait for the key rotation
    // -------------------------------------------------------------------------
    // - Once they are all running, generate a bitcoin block to kick off
    //   the database updating process.
    // - The registry has no signer set, so the coordinator should submit
    //   a rotate keys transaction for the signer set in its config.
    // =========================================================================

    // This should kick off the key rotation.
    let chain_tip = faucet.generate_block().into();

    // We first need to wait for bitcoin-core to send us all the
    // notifications so that we are up-to-date with the chain tip.
    wait_for_tenure_completed(&signers, chain_tip).await;

    let (ctx, _, _, _) = signers.first().unwrap();
    let key_set1 = ctx.config().signer.v2_signer_key_set().unwrap();

    // =========================================================================
    // Step 6 - Prepare for deposits
    // -------------------------------------------------------------------------
    // - Before the signers can process anything, they need a UTXO to call
    //   their own. For that we make a donation, and confirm it. The
    //   signers should pick it up.
    // =========================================================================
    let script_pub_key1 = key_set1.script_pubkey();
    let address = Address::from_script(&script_pub_key1, bitcoin::Network::Regtest).unwrap();

    faucet.send_to(100_000, &address);

    // =========================================================================
    // Step 7 - Make a proper deposit
    // -------------------------------------------------------------------------
    // - Use the UTXOs confirmed in step (5) to construct a proper deposit
    //   request transaction. Submit it and inform Emily about it.
    // =========================================================================
    // Now lets make a deposit transaction and submit it
    let utxo = depositor1.get_utxos(rpc, None).pop().unwrap();

    let amount = 2_500_000;
    let max_fee = amount / 2;
    let (deposit_tx, deposit_request, deposit_info) =
        make_v2_deposit_request(&depositor1, amount, utxo, max_fee, &key_set1);
    rpc.send_raw_transaction(&deposit_tx).unwrap();

    assert_eq!(deposit_tx.compute_txid(), deposit_request.outpoint.txid);

    let body = build_emily_request(&deposit_info, &deposit_tx);
    let _ = deposit_api::create_deposit(emily_client.config(), body)
        .await
        .unwrap();

    // =========================================================================
    // Step 8 - Confirm the deposit and wait for the signers to do their
    //          job.
    // -------------------------------------------------------------------------
    // - Confirm the deposit request. The arrival of a new bitcoin block
    //   will trigger the block observer to reach out to Emily about
    //   deposits. Emily will have one so the signers should do basic
    //   validations and store the deposit request.
    // - Each TxSigner process should vote on the deposit request and
    //   submit the votes to each other.
    // - The coordinator should submit a sweep transaction. We check the
    //   mempool for its existence.
    // =========================================================================
    let chain_tip = faucet.generate_block().into();
    wait_for_tenure_completed(&signers, chain_tip).await;

    let (ctx, _, _, _) = signers.first().unwrap();
    let mut txids = ctx.bitcoin_client.inner_client().get_raw_mempool().unwrap();
    assert_eq!(txids.len(), 1);

    let block_hash = faucet.generate_block().into();
    wait_for_tenure_completed(&signers, block_hash).await;

    // Now lets check the bitcoin transaction, first we get it.
    let txid = txids.pop().unwrap();
    let tx_info = ctx
        .bitcoin_client
        .get_tx_info(&txid, &block_hash)
        .unwrap()
        .unwrap();
    // We check that the scriptPubKey of the first input is the signers'
    let actual_script_pub_key = tx_info.prevout(0).unwrap().script_pubkey.as_bytes();

    assert_eq!(actual_script_pub_key, script_pub_key1.as_bytes());
    assert_eq!(&tx_info.tx.output[0].script_pubkey, &script_pub_key1);

    // Now we check that each database has the sweep transaction and is
    // recognized as a signer script_pubkey.
    for (_, db, _, _) in signers.iter() {
        let script_pubkey = sqlx::query_scalar::<_, model::ScriptPubKey>(
            r#"
            SELECT script_pubkey
            FROM sbtc_signer.bitcoin_tx_outputs
            WHERE txid = $1
              AND output_type = 'signers_output'
            "#,
        )
        .bind(txid.to_byte_array())
        .fetch_one(db.pool())
        .await
        .unwrap();

        assert!(db.is_signer_script_pub_key(&script_pubkey).await.unwrap());
    }

    // =========================================================================
    // Step 9 - Rotate keys again
    // -------------------------------------------------------------------------
    // - Submit another deposit request. This should not be swept because
    //   it should happen after the signers have submitted a rotate-keys
    //   contract call.
    // - Restart the signers with a new threshold. They should rotate keys
    //   after they see the next bitcoin block.
    // - Create and confirm the deposit request. This will trigger the
    //   block observer to reach out to Emily about deposits. It will have
    //   two so the signers should do basic validations and store the
    //   deposit request.
    // - Each TxSigner process should vote on the deposit request and
    //   submit the votes to each other.
    // - The coordinator should not submit a sweep transaction because it
    //   has submitted a rotate-keys contract call.
    // =========================================================================
    let signers = restart_with_threshold(
        signers,
        3,
        &chain_tip_info,
        &network,
        &poller,
        &broadcast_stacks_tx,
    )
    .await;

    let (ctx, _, _, _) = signers.first().unwrap();
    let key_set2 = ctx.config().signer.v2_signer_key_set().unwrap();

    let utxo = depositor2.get_utxos(rpc, None).pop().unwrap();

    let amount = 3_500_000;
    let max_fee = amount / 2;
    let (deposit_tx, _, deposit_info) =
        make_v2_deposit_request(&depositor2, amount, utxo, max_fee, &key_set1);
    rpc.send_raw_transaction(&deposit_tx).unwrap();

    let body = build_emily_request(&deposit_info, &deposit_tx);
    deposit_api::create_deposit(emily_client.config(), body)
        .await
        .unwrap();

    // After the next bitcoin block, each of the signers will think that a
    // key rotation is needed. They also have a deposit request to process,
    // but they should skip it because they would have submitted a
    // rotate-keys contract call.
    let chain_tip = faucet.generate_block().into();
    wait_for_tenure_completed(&signers, chain_tip).await;

    // We should not have any transactions in the mempool, because the
    // coordinator should bail after submitting a rotate-keys contract
    // call.
    let (ctx, _, _, _) = signers.first().unwrap();
    let txids = ctx.bitcoin_client.inner_client().get_raw_mempool().unwrap();
    assert_eq!(txids.len(), 0);

    // =========================================================================
    // Step 10 - Confirm the deposit and wait for the signers to do their
    //           job.
    // -------------------------------------------------------------------------
    // - The coordinator should submit a sweep transaction. We check the
    //   mempool for its existence.
    // =========================================================================
    let chain_tip = faucet.generate_block().into();
    wait_for_tenure_completed(&signers, chain_tip).await;

    let (ctx, _, _, _) = signers.first().unwrap();
    let mut txids = ctx.bitcoin_client.inner_client().get_raw_mempool().unwrap();

    assert_eq!(txids.len(), 1);

    let block_hash = faucet.generate_block().into();
    wait_for_tenure_completed(&signers, block_hash).await;

    // =========================================================================
    // Step 11 - Assertions
    // -------------------------------------------------------------------------
    // - After each sweep transaction is confirmed, the coordinator should
    //   broadcast a complete-deposit contract call. There should be
    //   duplicates here as well since the signers do not receive events
    //   about the success of the contract call.
    // - They should have sweep transactions in their database.
    // - Check that the sweep transaction spend to the signers'
    //   scriptPubKey.
    // =========================================================================
    let sleep_fut = tokio::time::sleep(Duration::from_secs(5));
    let broadcast_stacks_txs: Vec<StacksTransaction> = stacks_tx_stream
        .take_until(sleep_fut)
        .collect::<Vec<_>>()
        .await
        .into_iter()
        .collect::<Result<Vec<_>, _>>()
        .unwrap();

    let mut complete_deposit_txs: Vec<StacksTransaction> = broadcast_stacks_txs
        .iter()
        .filter(|tx| match &tx.payload {
            TransactionPayload::ContractCall(cc) => {
                cc.function_name.as_str() == CompleteDepositV1::FUNCTION_NAME
            }
            _ => false,
        })
        .cloned()
        .collect();

    // We should try to mint for each of the two deposits. But since the
    // signers continually submit Stacks transaction for each swept
    // deposit, we need to deduplicate the contract calls before checking.
    complete_deposit_txs.sort_by_key(|tx| match &tx.payload {
        // The first argument in the contract call is the transaction ID
        // of the deposit
        TransactionPayload::ContractCall(cc) => match cc.function_args.first() {
            Some(ClarityValue::Sequence(SequenceData::Buffer(buff))) => buff.data.clone(),
            _ => Vec::new(),
        },
        _ => Vec::new(),
    });
    complete_deposit_txs.dedup_by_key(|tx| match &tx.payload {
        TransactionPayload::ContractCall(cc) => cc.function_args.first().cloned(),
        _ => None,
    });

    let rotate_keys_txs: Vec<StacksTransaction> = broadcast_stacks_txs
        .iter()
        .filter(|tx| match &tx.payload {
            TransactionPayload::ContractCall(cc) => {
                cc.function_name.as_str() == RotateKeysV1::FUNCTION_NAME
            }
            _ => false,
        })
        .cloned()
        .collect();

    // These should all be rotate-keys contract calls.
    for tx in rotate_keys_txs.iter() {
        assert_stacks_transaction_kind::<RotateKeysV1>(tx);
    }
    // The threshold changed once, so two rotate-keys contract calls.
    assert_eq!(rotate_keys_txs.len(), 2);

    // Check that these are all complete-deposit contract calls.
    for tx in complete_deposit_txs.iter() {
        assert_stacks_transaction_kind::<CompleteDepositV1>(tx);
    }
    // There were two deposits, so two distinct complete-deposit contract
    // calls.
    assert_eq!(complete_deposit_txs.len(), 2);

    // Now lets check the bitcoin transaction, first we get it.
    let txid = txids.pop().unwrap();
    let tx_info = ctx
        .bitcoin_client
        .get_tx_info(&txid, &block_hash)
        .unwrap()
        .unwrap();
    // We check that the scriptPubKey of the first input is the signers'
    // old ScriptPubkey
    let actual_script_pub_key = tx_info.prevout(0).unwrap().script_pubkey.as_bytes();
    assert_eq!(actual_script_pub_key, script_pub_key1.as_bytes());

    // The scriptPubkey of the new signer UTXO should be from the new
    // key set.
    let script_pub_key2 = key_set2.script_pubkey();
    assert_eq!(&tx_info.tx.output[0].script_pubkey, &script_pub_key2);
    // The transaction should sweep two deposits, so 2 inputs total because
    // of the signers' UTXO.
    assert_eq!(tx_info.inputs().len(), 2);
    // No withdrawals, so 2 outputs
    assert_eq!(tx_info.outputs().len(), 2);

    for (_, db, _, _) in signers {
        // Lastly we check that our database has the sweep transaction
        let script_pubkey = sqlx::query_scalar::<_, model::ScriptPubKey>(
            r#"
            SELECT script_pubkey
            FROM sbtc_signer.bitcoin_tx_outputs
            WHERE txid = $1
              AND output_type = 'signers_output'
            "#,
        )
        .bind(txid.to_byte_array())
        .fetch_one(db.pool())
        .await
        .unwrap();

        assert!(db.is_signer_script_pub_key(&script_pubkey).await.unwrap());
        testing::storage::drop_db(db).await;
    }
    clean_emily_setup(emily_tables).await;
}

/// Check that we do not try to deploy the smart contracts or rotate keys
/// if we think things are up-to-date.
#[tokio::test]
async fn skip_smart_contract_deployment_and_key_rotation_if_up_to_date() {
    let (_, signer_key_pairs): (_, [Keypair; 3]) = testing::wallet::regtest_bootstrap_wallet();

    let stack = TestContainersBuilder::start_bitcoin().await;
    let bitcoin = stack.bitcoin().await;
    let rpc = bitcoin.rpc();
    let faucet = &bitcoin.get_faucet();

    let (emily_client, emily_tables) = new_emily_setup().await;

    let network = WanNetwork::default();

    let chain_tip_info = get_canonical_chain_tip(rpc);

    // =========================================================================
    // Step 1 - Create a database, an associated context, and a Keypair for
    //          each of the signers in the signing set.
    // -------------------------------------------------------------------------
    // - We load the database with a bitcoin blocks going back to some
    //   genesis block.
    // =========================================================================
    let mut signers = Vec::new();
    for kp in signer_key_pairs.iter() {
        let db = testing::storage::new_test_database().await;
        let ctx = TestContext::builder()
            .with_storage(db.clone())
            .with_bitcoin_client(bitcoin.get_client())
            .with_emily_client(emily_client.clone())
            .with_mocked_stacks_client()
            .modify_settings(|settings| {
                settings.signer.private_key = kp.secret_key().into();
                settings.signer.bitcoin_processing_delay = Duration::from_millis(200);
            })
            .build();

        backfill_bitcoin_blocks(&db, rpc, &chain_tip_info.hash).await;

        let network = network.connect(&ctx);

        signers.push((ctx, db, kp, network));
    }

    // =========================================================================
    // Step 2 - Setup the stacks client mocks.
    // -------------------------------------------------------------------------
    // - Set up the mocks to that the block observer fetches at least one
    //   Stacks block. This is necessary because we need the stacks chain
    //   tip in the transaction coordinator.
    // - Set up the signer set info to be `Some(_)` where the details match
    //   the bootstrap signer set info. This means that each coordinator
    //   will not broadcast a rotate keys transaction.
    // =========================================================================
    let (ctx, _, _, _) = signers.first().unwrap();
    let signer_config = &ctx.config().signer;
    let bootstrap_info = SignerSetInfo {
        aggregate_key: model::BitcoinBlockHash::from(chain_tip_info.hash).into(),
        signer_set: signer_config.bootstrap_signing_set.clone(),
        signatures_required: signer_config.bootstrap_signatures_required,
    };
    for (ctx, _, _, _) in signers.iter_mut() {
        let signer_set_info = bootstrap_info.clone();
        ctx.with_stacks_client(|client| {
            client
                .expect_get_tenure_info()
                .returning(move || Box::pin(std::future::ready(Ok(DUMMY_TENURE_INFO.clone()))));

            client.expect_get_block().returning(|_| {
                let response = Ok(NakamotoBlock {
                    header: NakamotoBlockHeader::empty(),
                    txs: vec![],
                });
                Box::pin(std::future::ready(response))
            });

            let chain_tip = model::BitcoinBlockHash::from(chain_tip_info.hash);
            client.expect_get_tenure_headers().returning(move |_| {
                let mut tenure = TenureBlockHeaders::nearly_empty().unwrap();
                tenure.anchor_block_hash = chain_tip;
                Box::pin(std::future::ready(Ok(tenure)))
            });

            client.expect_get_epoch_status().returning(|| {
                Box::pin(std::future::ready(Ok(StacksEpochStatus::PostNakamoto {
                    nakamoto_start_height: BitcoinBlockHeight::from(232_u32),
                })))
            });

            client
                .expect_estimate_fees()
                .returning(|_, _, _| Box::pin(std::future::ready(Ok(25))));

            // The coordinator will try to further process the deposit to submit
            // the stacks tx, but we are not interested (for the current test iteration).
            client.expect_get_account().returning(|_| {
                let response = Ok(AccountInfo {
                    balance: 0,
                    locked: 0,
                    unlock_height: 0u64.into(),
                    // this is the only part used to create the stacks transaction.
                    nonce: 12,
                });
                Box::pin(std::future::ready(response))
            });
            client.expect_get_sortition_info().returning(move |_| {
                let response = Ok(SortitionInfo {
                    burn_block_hash: BurnchainHeaderHash::from(chain_tip),
                    burn_block_height: chain_tip_info.height,
                    burn_header_timestamp: 0,
                    sortition_id: SortitionId([0; 32]),
                    parent_sortition_id: SortitionId([0; 32]),
                    consensus_hash: ConsensusHash([0; 20]),
                    was_sortition: true,
                    miner_pk_hash160: None,
                    stacks_parent_ch: None,
                    last_sortition_ch: None,
                    committed_block_hash: None,
                    vrf_seed: None,
                });
                Box::pin(std::future::ready(response))
            });

            // The coordinator broadcasts a rotate keys transaction if it
            // is not up-to-date with their view of the current aggregate
            // key. The response of here means that the stacks node has a
            // record of a rotate keys contract call being executed, so the
            // coordinator should not broadcast one.
            client
                .expect_get_current_signer_set_info()
                .returning(move |_| {
                    Box::pin(std::future::ready(Ok(Some(signer_set_info.clone()))))
                });

            // No transactions should be submitted.
            client.expect_submit_tx().never();
        })
        .await;
    }

    // =========================================================================
    // Step 3 - Start the TxCoordinatorEventLoop, TxSignerEventLoop and
    //          BlockObserver processes for each signer.
    // -------------------------------------------------------------------------
    // - We only proceed with the test after all processes have started.
    // =========================================================================
    let poller = bitcoin.start_chain_tip_poller().await;
    let timeout = Duration::from_secs(10);

    for (ctx, _, kp, network) in signers.iter() {
        ctx.state().set_sbtc_contracts_deployed();
        start_event_loops(ctx, kp, network, &poller, timeout).await;
    }

    // =========================================================================
    // Step 4 - Wait for the signers to process a block
    // -------------------------------------------------------------------------
    // - Once they are all running, generate a bitcoin block to kick off
    //   the database updating process.
    // =========================================================================
    let chain_tip = faucet.generate_block().into();
    wait_for_tenure_completed(&signers, chain_tip).await;

    // =========================================================================
    // Step 5 - Wait some more, maybe the signers will do something
    // -------------------------------------------------------------------------
    // - They think the smart contracts and the registry are up-to-date, so
    //   they shouldn't do anything
    // =========================================================================
    let chain_tip = faucet.generate_block().into();
    wait_for_tenure_completed(&signers, chain_tip).await;

    // =========================================================================
    // Step 6 - Assertions
    // -------------------------------------------------------------------------
    // - Make sure that no stacks contract transactions have been
    //   submitted.
    // =========================================================================
    for (ctx, db, _, _) in signers {
        ctx.with_stacks_client(|client| client.checkpoint()).await;
        testing::storage::drop_db(db).await;
    }
    clean_emily_setup(emily_tables).await;
}

/// This test asserts that the `get_btc_state` function returns the correct
/// `SignerBtcState` when there are no sweep transactions available, i.e.
/// the `last_fees` field should be `None`.
#[test(tokio::test)]
async fn test_get_btc_state_with_no_available_sweep_transactions() {
    let mut rng = get_rng();

    let db = testing::storage::new_test_database().await;

    let context = TestContext::builder()
        .modify_settings(|settings| {
            settings.signer.even_fees_block_height = Some(2_u64.into());
        })
        .with_storage(db.clone())
        .with_mocked_clients()
        .build();
    let network = SignerNetwork::single(&context);

    context
        .with_bitcoin_client(|client| {
            client
                .expect_estimate_fee_rate()
                .times(1)
                .returning(|_| Box::pin(async { Ok(1.3) }));

            client
                .expect_estimate_fee_rate()
                .times(1)
                .returning(|_| Box::pin(async { Ok(MAX_BITCOIN_FEE_RATE + 1.0) }));

            client
                .expect_estimate_fee_rate()
                .times(1)
                .returning(|_| Box::pin(async { Ok(-6.125) }));
        })
        .await;

    let coord = TxCoordinatorEventLoop {
        context,
        private_key: PrivateKey::new(&mut rng),
        network: network.spawn(),
        context_window: 5,
        signing_round_max_duration: std::time::Duration::from_secs(5),
        bitcoin_presign_request_max_duration: Duration::from_secs(5),
        is_epoch3: true,
    };

    let signer_keys = testing::signers::generate_signer_set_public_keys(&mut rng, 3);
    let key_set = testing::signers::v2_key_set(&signer_keys, 2);
    db.write_signer_key_set(&key_set.clone().into())
        .await
        .unwrap();
    let output_key_set = key_set.clone();

    // We create a single Bitcoin block which will be the chain tip and hold
    // our signer UTXO.
    let bitcoin_block = model::BitcoinBlock {
        block_height: 1u64.into(),
        block_hash: Faker.fake_with_rng(&mut rng),
        parent_hash: Faker.fake_with_rng(&mut rng),
    };

    // Create a Bitcoin transaction simulating holding a simulated signer
    // UTXO.
    let mut signer_utxo_tx = testing::dummy::tx(&Faker, &mut rng);
    signer_utxo_tx.output.insert(
        0,
        bitcoin::TxOut {
            value: bitcoin::Amount::from_btc(5.0).unwrap(),
            script_pubkey: key_set.script_pubkey(),
        },
    );
    let signer_utxo_txid = signer_utxo_tx.compute_txid();

    let utxo_input = model::TxPrevout {
        txid: signer_utxo_txid.into(),
        prevout_type: model::TxPrevoutType::SignersInput,
        ..Faker.fake_with_rng(&mut rng)
    };

    let utxo_output = model::TxOutput {
        txid: signer_utxo_txid.into(),
        output_type: model::TxOutputType::Donation,
        script_pubkey: key_set.script_pubkey().into(),
        ..Faker.fake_with_rng(&mut rng)
    };

    // Write the Bitcoin block and transaction to the database.
    db.write_bitcoin_block(&bitcoin_block).await.unwrap();
    db.write_bitcoin_transaction(&model::BitcoinTxRef {
        block_hash: bitcoin_block.block_hash,
        txid: signer_utxo_txid.into(),
    })
    .await
    .unwrap();
    db.write_tx_prevout(&utxo_input).await.unwrap();
    db.write_tx_output(&utxo_output).await.unwrap();

    // Get the chain tip and assert that it is the block we just wrote.
    let chain_tip_hash = db
        .get_bitcoin_canonical_chain_tip()
        .await
        .unwrap()
        .expect("no chain tip");
    assert_eq!(chain_tip_hash, bitcoin_block.block_hash);
    let chain_tip = model::BitcoinBlockRef {
        block_hash: chain_tip_hash,
        block_height: bitcoin_block.block_height,
    };

    // Get the signer UTXO and assert that it is the one we just wrote.
    let utxo = db
        .get_signer_utxo(&chain_tip.block_hash)
        .await
        .unwrap()
        .expect("no signer utxo");
    assert_eq!(utxo.outpoint.txid, signer_utxo_txid);

    // Grab the BTC state.
    let btc_state = coord
        .get_btc_state(&chain_tip, &output_key_set)
        .await
        .unwrap();

    // Assert that the BTC state is correct.
    assert_eq!(btc_state.utxo.outpoint.txid, signer_utxo_txid);
    assert_eq!(btc_state.utxo.key_set, output_key_set);
    assert_eq!(btc_state.output_key_set, output_key_set);
    assert_eq!(btc_state.fee_rate, 1.3);
    assert_eq!(btc_state.last_fees, None);
    assert_eq!(btc_state.op_return_version, OpReturnVersion::V1);
    assert_eq!(btc_state.magic_bytes, [b'T', b'3']);

    // Let's grab the state again, this time we expect fees from
    // "bitcoin-core" that are too high.
    let chain_tip_at_activation = model::BitcoinBlockRef {
        block_height: 2_u64.into(),
        ..chain_tip
    };
    let btc_state = coord
        .get_btc_state(&chain_tip_at_activation, &output_key_set)
        .await
        .unwrap();

    assert_eq!(btc_state.fee_rate, MAX_BITCOIN_FEE_RATE);
    assert_eq!(btc_state.op_return_version, OpReturnVersion::V2);

    // Let's grab the state one last time, where this time we expect fees
    // from "bitcoin-core" that are too low.
    let btc_state = coord
        .get_btc_state(&chain_tip_at_activation, &output_key_set)
        .await
        .unwrap();

    assert_eq!(btc_state.fee_rate, MIN_BITCOIN_FEE_RATE);

    testing::storage::drop_db(db).await;
}

mod serial {
    use super::*;

    use test_log::test;

    /// This test asserts that the `get_btc_state` function returns the correct
    /// `SignerBtcState` when there are multiple outstanding sweep transaction
    /// packages available, simulating the case where there has been an RBF.
    #[test(tokio::test)]
    async fn test_get_btc_state_with_available_sweep_transactions_and_rbf() {
        let mut rng = get_rng();

        let db = testing::storage::new_test_database().await;

        let client = BitcoinCoreClient::new(
            regtest::BITCOIN_CORE_RPC_ENDPOINT,
            regtest::BITCOIN_CORE_RPC_USERNAME.to_string(),
            regtest::BITCOIN_CORE_RPC_PASSWORD.to_string(),
            Duration::from_secs(10),
        )
        .unwrap();

        let context = TestContext::builder()
            .with_storage(db.clone())
            .with_bitcoin_client(client.clone())
            .with_mocked_emily_client()
            .with_mocked_stacks_client()
            .build();
        let network = SignerNetwork::single(&context);

        let coord = TxCoordinatorEventLoop {
            context,
            private_key: PrivateKey::new(&mut rng),
            network: network.spawn(),
            context_window: 5,
            signing_round_max_duration: std::time::Duration::from_secs(5),
            bitcoin_presign_request_max_duration: Duration::from_secs(5),
            is_epoch3: true,
        };

        let signer_keys = testing::signers::generate_signer_set_public_keys(&mut rng, 3);
        let key_set = testing::signers::v2_key_set(&signer_keys, 2);
        db.write_signer_key_set(&key_set.clone().into())
            .await
            .unwrap();
        let output_key_set = key_set.clone();

        let (rpc, faucet) = regtest::initialize_blockchain();
        let addr = Recipient::new(AddressType::P2wpkh);

        // Get some coins to spend (and our "utxo" outpoint).
        let outpoint = faucet.send_to(10_000, &addr.address);
        let signer_utxo_block_hash = faucet.generate_block();

        let signer_utxo_tx = client.get_tx(&outpoint.txid).unwrap().unwrap();
        let signer_utxo_txid = signer_utxo_tx.tx.compute_txid();

        let utxo_input = model::TxPrevout {
            txid: signer_utxo_txid.into(),
            prevout_type: model::TxPrevoutType::SignersInput,
            ..Faker.fake_with_rng(&mut rng)
        };

        let utxo_output = model::TxOutput {
            txid: signer_utxo_txid.into(),
            output_index: 0,
            output_type: model::TxOutputType::Donation,
            script_pubkey: key_set.script_pubkey().into(),
            ..Faker.fake_with_rng(&mut rng)
        };

        db.write_bitcoin_block(&model::BitcoinBlock {
            block_height: 1u64.into(),
            block_hash: signer_utxo_block_hash.into(),
            parent_hash: BlockHash::all_zeros().into(),
        })
        .await
        .unwrap();

        db.write_tx_prevout(&utxo_input).await.unwrap();
        db.write_tx_output(&utxo_output).await.unwrap();

        db.write_bitcoin_transaction(&model::BitcoinTxRef {
            block_hash: signer_utxo_block_hash.into(),
            txid: signer_utxo_txid.into(),
        })
        .await
        .unwrap();

        let chain_tip = model::BitcoinBlockRef {
            block_hash: db.get_bitcoin_canonical_chain_tip().await.unwrap().unwrap(),
            block_height: 1_u64.into(),
        };

        // Get the signer UTXO and assert that it is the one we just wrote.
        let utxo = db
            .get_signer_utxo(&chain_tip.block_hash)
            .await
            .unwrap()
            .expect("no signer utxo");
        assert_eq!(utxo.outpoint.txid, signer_utxo_txid);

        // Get a utxo to spend.
        let utxo = addr.get_utxos(rpc, Some(10_000)).pop().unwrap();
        assert_eq!(utxo.txid, outpoint.txid);

        // Create a transaction that spends the utxo.
        let mut tx1 = bitcoin::Transaction {
            version: bitcoin::transaction::Version::ONE,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: vec![bitcoin::TxIn {
                previous_output: utxo.outpoint(),
                script_sig: bitcoin::ScriptBuf::new(),
                sequence: bitcoin::Sequence::ZERO,
                witness: bitcoin::Witness::new(),
            }],
            output: vec![bitcoin::TxOut {
                value: bitcoin::Amount::from_sat(9_000),
                script_pubkey: addr.address.script_pubkey(),
            }],
        };

        // Sign and broadcast the transaction
        p2wpkh_sign_transaction(&mut tx1, 0, &utxo, &addr.keypair);
        client.broadcast_transaction(&tx1).await.unwrap();

        // Grab the BTC state.
        let btc_state = coord
            .get_btc_state(&chain_tip, &output_key_set)
            .await
            .unwrap();

        let expected_fees = Fees::new_unchecked(1_000, tx1.vsize() as u64);

        // Assert that everything's as expected.
        assert_eq!(btc_state.utxo.outpoint.txid, signer_utxo_txid);
        assert_eq!(btc_state.utxo.key_set, output_key_set);
        assert_eq!(btc_state.output_key_set, output_key_set);
        assert_eq!(btc_state.last_fees, Some(expected_fees));
        assert_eq!(btc_state.magic_bytes, [b'T', b'3']);

        // Create a 2nd transaction that spends the utxo (simulate RBF).
        let mut tx2 = bitcoin::Transaction {
            version: bitcoin::transaction::Version::ONE,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: vec![bitcoin::TxIn {
                previous_output: utxo.outpoint(),
                script_sig: bitcoin::ScriptBuf::new(),
                sequence: bitcoin::Sequence::ZERO,
                witness: bitcoin::Witness::new(),
            }],
            output: vec![bitcoin::TxOut {
                value: bitcoin::Amount::from_sat(8_000),
                script_pubkey: addr.address.script_pubkey(),
            }],
        };

        // Sign and broadcast the transaction
        p2wpkh_sign_transaction(&mut tx2, 0, &utxo, &addr.keypair);
        client.broadcast_transaction(&tx2).await.unwrap();

        // Grab the BTC state.
        let btc_state = coord
            .get_btc_state(&chain_tip, &output_key_set)
            .await
            .unwrap();

        let expected_fees = Fees::new_unchecked(2_000, tx2.vsize() as u64);

        // Assert that everything's as expected.
        assert_eq!(btc_state.utxo.outpoint.txid, signer_utxo_txid);
        assert_eq!(btc_state.last_fees, Some(expected_fees));

        testing::storage::drop_db(db).await;
    }
}

fn create_test_setup(
    signers: TestSignerSet,
    faucet: &regtest::Faucet,
    rpc: &bitcoincore_rpc::Client,
    bitcoin_client: &BitcoinCoreClient,
) -> TestSweepSetup2 {
    let depositor = Recipient::new(AddressType::P2tr);
    faucet.send_to(50_000_000, &depositor.address);
    faucet.generate_block();

    let donation = faucet.send_to(100_000, &signers.address_v2());
    let donation_block_hash = faucet.generate_block();

    let utxo = depositor.get_utxos(rpc, None).pop().unwrap();
    let (deposit_tx, deposit_request, deposit_info) =
        make_v2_deposit_request(&depositor, 5_000_000, utxo, 100_000, &signers.v2_key_set());
    rpc.send_raw_transaction(&deposit_tx).unwrap();

    let deposit_block_hash = faucet.generate_block();
    let block_header = rpc.get_block_header_info(&deposit_block_hash).unwrap();
    let tx_info = bitcoin_client
        .get_tx_info(&deposit_tx.compute_txid(), &deposit_block_hash)
        .unwrap()
        .unwrap();
    let (request, recipient) = generate_withdrawal();
    let stacks_block = model::StacksBlock {
        block_hash: Faker.fake_with_rng(&mut OsRng),
        block_height: 0u64.into(),
        parent_hash: StacksBlockId::first_mined().into(),
        bitcoin_anchor: deposit_block_hash.into(),
    };
    TestSweepSetup2 {
        deposit_block_hash,
        deposits: vec![(deposit_info, deposit_request, tx_info)],
        sweep_tx_info: None,
        broadcast_info: None,
        donation,
        donation_block_hash,
        stacks_blocks: vec![stacks_block],
        signatures_required: signers.signatures_required,
        signers,
        withdrawals: vec![WithdrawalTriple {
            request,
            recipient,
            block_ref: block_header.as_block_ref(),
        }],
        withdrawal_sender: PrincipalData::from(StacksAddress::burn_address(false)),
        client: bitcoin_client.clone(),
        op_return_version: OpReturnVersion::V1,
    }
}

/// Test that we use conservative initial limits so that we don't process
/// requests until we can fetch limits from Emily.
///
/// Since the block observer doesn't signal the request decider (and tx coordinator)
/// if it fails to get the limits, the scenario required to check this issue is:
///  - The signers fetch a deposit from Emily, and it is validated and inserted
///    into the db
///  - Emily goes offline for some of the signers (at least one can still reach it)
///  - Those same signers are restarted, thus reloading the default sBTC limits
///  - The signer that didn't restart act as coordinator (since it can reach Emily
///    the block observer does signal the tx coordinator); as coordinator, it tries
///    to sweep the deposit above.
///  - The other signers cannot act as coordinator, but they can respond as tx
///    signers, and they do so using the default limits.
/// If the default limits are permissive (ie, default all `None`), they will
/// happily mint anything. If the limits are conservative, they will refuse to
/// mint (eg, `would exceed sBTC supply cap`).
#[tokio::test]
async fn test_conservative_initial_sbtc_limits() {
    let stack = TestContainersBuilder::start_bitcoin().await;
    let bitcoin = stack.bitcoin().await;
    let rpc = bitcoin.rpc();
    let faucet = &bitcoin.get_faucet();
    let mut rng = get_rng();

    let (_, signer_key_pairs): (_, [Keypair; 3]) = testing::wallet::regtest_bootstrap_wallet();
    let signatures_required: u16 = 2;

    let network = WanNetwork::default();

    // Ensure we can estimate fees
    faucet.generate_fee_data();

    let chain_tip_info = get_canonical_chain_tip(rpc);

    // =========================================================================
    // Create a database, an associated context, and a Keypair for each of the
    // signers in the signing set.
    // -------------------------------------------------------------------------
    // - We load the database with a bitcoin blocks going back to some
    //   genesis block.
    // =========================================================================
    let test_signers = TestSignerSet {
        // We don't use `signer`
        signer: Recipient::new(AddressType::P2tr),
        keys: signer_key_pairs
            .iter()
            .map(|kp| kp.public_key().into())
            .collect(),
        keypairs: signer_key_pairs.to_vec(),
        signatures_required,
    };
    let signer_set_info = test_signers.signer_set_info();
    let mut signers = Vec::new();
    for kp in signer_key_pairs.iter() {
        let db = testing::storage::new_test_database().await;
        backfill_bitcoin_blocks(&db, rpc, &chain_tip_info.hash).await;

        // Ensure a stacks tip exists
        let mut stacks_block: model::StacksBlock = Faker.fake_with_rng(&mut rng);
        stacks_block.bitcoin_anchor = chain_tip_info.hash.into();
        db.write_stacks_block(&stacks_block).await.unwrap();

        let ctx = TestContext::builder()
            .with_storage(db.clone())
            .with_bitcoin_client(bitcoin.get_client())
            .with_mocked_stacks_client()
            .with_mocked_emily_client()
            .modify_settings(|settings| {
                settings.signer.private_key = kp.secret_key().into();
                settings.signer.bootstrap_signing_set = signer_set_info.signer_set.clone();
                settings.signer.bootstrap_signatures_required = signatures_required;
            })
            .build();

        // We do not want to rotate keys, so the registry has the signer
        // set in the config.
        ctx.state()
            .update_registry_signer_set_info(signer_set_info.clone());

        let network = network.connect(&ctx);
        signers.push((ctx, db, kp, network));
    }

    // =========================================================================
    // Setup the emily client mocks.
    // =========================================================================
    let enable_emily_limits = Arc::new(AtomicBool::new(false));
    for (i, (ctx, _, _, _)) in signers.iter_mut().enumerate() {
        ctx.with_emily_client(|client| {
            // We already stored the deposit, we don't need it from Emily
            client
                .expect_get_deposits()
                .returning(|| Box::pin(std::future::ready(Ok(vec![]))));

            // We don't care about this
            client.expect_accept_deposits().returning(|_| {
                Box::pin(std::future::ready(Err(Error::InvalidStacksResponse(
                    "dummy",
                ))))
            });

            // We don't care about this
            client.expect_accept_withdrawals().returning(|_| {
                Box::pin(std::future::ready(Err(Error::InvalidStacksResponse(
                    "dummy",
                ))))
            });

            let enable_emily_limits = enable_emily_limits.clone();
            client.expect_get_limits().times(1..).returning(move || {
                // Since we don't signal the coordinator if we fail to fetch the limits
                // we need the coordinator to be able to fetch them.
                // But we want the other signers to fail fetching limits.
                let limits = if i == 0 || enable_emily_limits.load(Ordering::SeqCst) {
                    Ok(SbtcLimits::unlimited())
                } else {
                    // Just a random error, we don't care about it
                    Err(Error::InvalidStacksResponse("dummy"))
                };
                Box::pin(std::future::ready(limits))
            });
        })
        .await;
    }

    // =========================================================================
    // Setup the stacks client mocks.
    // -------------------------------------------------------------------------
    // - Set up the mocks to that the block observer fetches at least one
    //   Stacks block. This is necessary because we need the stacks chain
    //   tip in the transaction coordinator.
    // =========================================================================
    for (ctx, _, _, _) in signers.iter_mut() {
        let registry_info = signer_set_info.clone();
        ctx.with_stacks_client(|client| {
            client
                .expect_get_tenure_info()
                .returning(move || Box::pin(std::future::ready(Ok(DUMMY_TENURE_INFO.clone()))));

            client.expect_get_block().returning(|_| {
                let response = Ok(NakamotoBlock {
                    header: NakamotoBlockHeader::empty(),
                    txs: vec![],
                });
                Box::pin(std::future::ready(response))
            });

            let chain_tip = model::BitcoinBlockHash::from(chain_tip_info.hash);
            client.expect_get_tenure_headers().returning(move |_| {
                let mut tenure = TenureBlockHeaders::nearly_empty().unwrap();
                tenure.anchor_block_hash = chain_tip;
                Box::pin(std::future::ready(Ok(tenure)))
            });

            client.expect_get_epoch_status().returning(|| {
                Box::pin(std::future::ready(Ok(StacksEpochStatus::PostNakamoto {
                    nakamoto_start_height: BitcoinBlockHeight::from(232_u32),
                })))
            });

            client
                .expect_estimate_fees()
                .returning(|_, _, _| Box::pin(std::future::ready(Ok(25))));

            // The coordinator will try to further process the deposit to submit
            // the stacks tx, but we are not interested (for the current test iteration).
            client.expect_get_account().returning(|_| {
                let response = Ok(AccountInfo {
                    balance: 0,
                    locked: 0,
                    unlock_height: 0u64.into(),
                    // this is the only part used to create the stacks transaction.
                    nonce: 12,
                });
                Box::pin(std::future::ready(response))
            });

            client
                .expect_get_sortition_info()
                .returning(move |_| Box::pin(std::future::ready(Ok(DUMMY_SORTITION_INFO))));

            // The coordinator does not broadcast a rotate keys transaction,
            // since the registry has the signer set in the config.
            client
                .expect_get_current_signer_set_info()
                .returning(move |_| Box::pin(std::future::ready(Ok(Some(registry_info.clone())))));

            // The coordinator will get the total supply of sBTC to
            // determine the amount of mintable sBTC.
            client
                .expect_get_sbtc_total_supply()
                .returning(move |_| Box::pin(async move { Ok(Amount::ZERO) }));
        })
        .await;
    }

    // =========================================================================
    // Setup a deposit
    // -------------------------------------------------------------------------
    // - Write the deposit (and anything required for it to be swept)
    // =========================================================================
    let bitcoin_client = signers[0].0.clone().bitcoin_client;
    let setup = create_test_setup(test_signers, faucet, rpc, &bitcoin_client);
    for (_, db, _, _) in signers.iter_mut() {
        backfill_bitcoin_blocks(db, rpc, &setup.deposit_block_hash).await;
        setup.store_stacks_genesis_block(db).await;
        setup.store_key_set(db).await;
        setup.store_donation(db).await;
        setup.store_deposit_txs(db).await;
        setup.store_deposit_request(db).await;
        setup.store_deposit_decisions(db).await;
    }

    // =========================================================================
    // Start the TxCoordinatorEventLoop, TxSignerEventLoop and BlockObserver
    // processes for each signer.
    // -------------------------------------------------------------------------
    // - We only proceed with the test after all processes have started.
    // =========================================================================
    let poller = bitcoin.start_chain_tip_poller().await;
    let timeout = Duration::from_secs(2);

    for (ctx, _, kp, network) in signers.iter() {
        ctx.state().set_sbtc_contracts_deployed();
        start_event_loops(ctx, kp, network, &poller, timeout).await;
    }

    // =========================================================================
    // Wait for the first signer to be the coordinator
    // -------------------------------------------------------------------------
    // - Two of three signers will not be able to coordinate, because of failing
    //   in getting deposits (so no signal is sent to request decider and tx
    //   coordinator)
    // =========================================================================
    let signers_key = setup.signers.signer_keys().iter().cloned().collect();
    loop {
        let chain_tip: BitcoinBlockHash = faucet.generate_blocks(1).pop().unwrap().into();
        if given_key_is_coordinator(signers[0].2.public_key().into(), &chain_tip, &signers_key) {
            break;
        }
    }
    // Giving enough time to process the transaction
    Sleep::for_secs(3).await;

    // =========================================================================
    // Check we did NOT process the deposit
    // =========================================================================
    let (ctx, _, _, _) = signers.first().unwrap();
    let txids = ctx.bitcoin_client.inner_client().get_raw_mempool().unwrap();

    assert!(txids.is_empty());

    // =========================================================================
    // Re-enable limits fetching
    // =========================================================================
    enable_emily_limits.store(true, Ordering::SeqCst);

    faucet.generate_block();
    Sleep::for_secs(3).await;
    // =========================================================================
    // Check we did process the deposit now
    // =========================================================================
    let (ctx, _, _, _) = signers.first().unwrap();
    let txids = ctx.bitcoin_client.inner_client().get_raw_mempool().unwrap();

    assert_eq!(txids.len(), 1);
    let tx_info = bitcoin_client.get_tx(&txids[0]).unwrap().unwrap();

    assert_eq!(
        tx_info.tx.input[1].previous_output,
        setup.deposit_outpoints()[0]
    );

    for (_, db, _, _) in signers {
        testing::storage::drop_db(db).await;
    }
}

/// Test that three signers can successfully sign and broadcast a bitcoin
/// transaction sweeping out funds given a withdrawal request.
///
/// The test setup is as follows:
/// 1. There are three "signers" contexts. Each context points to its own
///    real postgres database, and they have their own private key. Each
///    database is populated with the same blockchain data.
/// 2. Each context is given to a block observer, a tx signer, and a tx
///    coordinator, where these event loops are spawned as separate tasks.
/// 3. The signers communicate with our in-memory network struct.
/// 4. A real Emily server is running in the background.
/// 5. A real bitcoin-core node is running in the background.
/// 6. Stacks-core is mocked.
///
/// After the setup, the signers observe a bitcoin block and update their
/// databases. The coordinator then constructs a bitcoin transaction and
/// gets it signed. After it is signed the coordinator broadcasts it to
/// bitcoin-core. We also check for the accept-withdrawal-request contract
/// call.
///
/// To start the test environment do:
/// ```bash
/// make integration-env-up-ci
/// ```
///
/// then, once everything is up and running, run the test.
#[tokio::test]
async fn sign_bitcoin_transaction_withdrawals() {
    let (_, signer_key_pairs): (_, [Keypair; 3]) = testing::wallet::regtest_bootstrap_wallet();

    let stack = TestContainersBuilder::start_bitcoin().await;
    let bitcoin = stack.bitcoin().await;
    let rpc = bitcoin.rpc();
    let faucet = &bitcoin.get_faucet();

    let mut rng = get_rng();

    let (emily_client, emily_tables) = new_emily_setup().await;
    let emily_config = emily_client.config().as_testing();

    let network = WanNetwork::default();

    // Ensure we can estimate fees
    faucet.generate_fee_data();

    let chain_tip_info = get_canonical_chain_tip(rpc);

    // =========================================================================
    // Step 1 - Create a database, an associated context, and a Keypair for
    //          each of the signers in the signing set.
    // -------------------------------------------------------------------------
    // - We load the database with a bitcoin blocks going back to some
    //   genesis block.
    // =========================================================================
    let mut signers = Vec::new();
    for kp in signer_key_pairs.iter() {
        let db = testing::storage::new_test_database().await;
        let ctx = TestContext::builder()
            .with_storage(db.clone())
            .with_bitcoin_client(bitcoin.get_client())
            .with_emily_client(emily_client.clone())
            .with_mocked_stacks_client()
            .modify_settings(|settings| {
                settings.signer.private_key = kp.secret_key().into();
                settings.signer.bitcoin_processing_delay = Duration::from_millis(200);
            })
            .build();

        backfill_bitcoin_blocks(&db, rpc, &chain_tip_info.hash).await;

        let network = network.connect(&ctx);

        signers.push((ctx, db, kp, network));
    }

    // =========================================================================
    // Step 2 - Setup the stacks client mocks.
    // -------------------------------------------------------------------------
    // - Set up the mocks to that the block observer fetches at least one
    //   Stacks block. This is necessary because we need the stacks chain
    //   tip in the transaction coordinator.
    // - Set up the current-aggregate-key response to be `None`. This means
    //   that each coordinator will broadcast a rotate keys transaction.
    // =========================================================================
    let (broadcast_stacks_tx, rx) = tokio::sync::broadcast::channel(10);
    let stacks_tx_stream = BroadcastStream::new(rx);

    for (ctx, db, _, _) in signers.iter_mut() {
        let broadcast_stacks_tx = broadcast_stacks_tx.clone();
        let db = db.clone();

        mock_stacks_core(ctx, chain_tip_info.clone(), db, broadcast_stacks_tx).await;
    }

    // =========================================================================
    // Step 3 - Start the TxCoordinatorEventLoop, TxSignerEventLoop and
    //          BlockObserver processes for each signer.
    // -------------------------------------------------------------------------
    // - We only proceed with the test after all processes have started.
    // =========================================================================
    let poller = bitcoin.start_chain_tip_poller().await;
    let timeout = Duration::from_secs(10);

    for (ctx, _, kp, network) in signers.iter() {
        ctx.state().set_sbtc_contracts_deployed();
        start_event_loops(ctx, kp, network, &poller, timeout).await;
    }

    // =========================================================================
    // Step 4 - Wait for the key rotation
    // -------------------------------------------------------------------------
    // - Once they are all running, generate a bitcoin block to kick off
    //   the database updating process.
    // - The registry has no signer set, so the coordinator should submit
    //   a rotate keys transaction for the signer set in its config.
    // =========================================================================
    let chain_tip = faucet.generate_block().into();

    // We first need to wait for bitcoin-core to send us all the
    // notifications so that we are up-to-date with the chain tip.
    wait_for_tenure_completed(&signers, chain_tip).await;

    // We assume, for now, that the key rotation contract call was
    // submitted. This assumption gets validated later, but we make the
    // assumption now and populate the database with a key rotation event.
    let (ctx, db, _, _) = signers.first().unwrap();
    let signer_config = &ctx.config().signer;
    let key_set = signer_config.v2_signer_key_set().unwrap();
    let stacks_chain_tip = db.get_stacks_chain_tip(&chain_tip).await.unwrap().unwrap();
    let event = KeyRotationEvent {
        txid: fake::Faker.fake_with_rng(&mut rng),
        block_hash: stacks_chain_tip.block_hash,
        aggregate_key: RegistryKey::from(chain_tip).into(),
        signer_set: signer_config
            .bootstrap_signing_set
            .iter()
            .copied()
            .collect(),
        signatures_required: signer_config.bootstrap_signatures_required,
        address: PrincipalData::from(signer_config.deployer.clone()).into(),
    };
    for (_, db, _, _) in signers.iter() {
        db.write_rotate_keys_transaction(&event).await.unwrap();
    }

    // =========================================================================
    // Step 5 - Prepare for the withdrawal
    // -------------------------------------------------------------------------
    // - Before the signers can process anything, they need a UTXO to call
    //   their own. For that we make a donation, and confirm it. The
    //   signers should pick it up.
    // =========================================================================
    let script_pub_key = key_set.script_pubkey();
    let network = bitcoin::Network::Regtest;
    let address = Address::from_script(&script_pub_key, network).unwrap();

    faucet.send_to(100_000_000, &address);

    // =========================================================================
    // Step 6 - Receive the withdrawal request
    // -------------------------------------------------------------------------
    // - Withdrawal requests are received from our stacks node, where we
    //   are an event observer of our node. So creating a withdrawal
    //   request is basically writing a row to our database.
    // =========================================================================
    let withdrawal_recipient = Recipient::new(AddressType::P2tr);

    // Let's initiate a withdrawal. This is easy, we just create a row in
    // the databases.
    let (bitcoin_chain_tip, stacks_chain_tip) = db.get_chain_tips().await;

    let withdrawal_request = WithdrawalRequest {
        request_id: 23,
        bitcoin_block_height: bitcoin_chain_tip.block_height,
        amount: 10_000_000,
        block_hash: stacks_chain_tip,
        recipient: withdrawal_recipient.script_pubkey.clone().into(),
        max_fee: 100_000,
        txid: StacksTxId::from([123; 32]),
        sender_address: PrincipalData::from(StandardPrincipalData::transient()).into(),
    };
    // Now we should manually put withdrawal request to Emily, pretending that
    // sidecar did it.
    let stacks_tip_height = db
        .get_stacks_block(&stacks_chain_tip)
        .await
        .unwrap()
        .unwrap()
        .block_height;

    // Set the chainstate to Emily before we create the withdrawal request
    chainstate_api::set_chainstate(
        &emily_config,
        Chainstate {
            stacks_block_hash: stacks_chain_tip.to_string(),
            stacks_block_height: *stacks_tip_height,
            bitcoin_block_height: Some(Some(0)), // TODO: maybe we will want to have here some sensible data.
        },
    )
    .await
    .expect("Failed to set chainstate");

    let request_body = testing_emily_client::models::CreateWithdrawalRequestBody {
        amount: withdrawal_request.amount,
        parameters: Box::new(testing_emily_client::models::WithdrawalParameters {
            max_fee: withdrawal_request.max_fee,
        }),
        recipient: withdrawal_request.recipient.to_string(),
        request_id: withdrawal_request.request_id,
        sender: withdrawal_request.sender_address.to_string(),
        stacks_block_hash: withdrawal_request.block_hash.to_string(),
        stacks_block_height: *stacks_tip_height,
        txid: withdrawal_request.txid.to_string(),
    };
    let response = withdrawal_api::create_withdrawal(&emily_config, request_body).await;
    assert!(response.is_ok());
    // Check that there is no Accepted requests on emily before we broadcast them
    let withdrawals_on_emily = withdrawal_api::get_withdrawals(
        &emily_config,
        TestingEmilyWithdrawalStatus::Accepted,
        None,
        None,
    )
    .await
    .unwrap()
    .withdrawals;
    assert!(withdrawals_on_emily.is_empty());

    // Check that there is no Accepted requests on emily before we broadcast them
    let withdrawals_on_emily = withdrawal_api::get_withdrawals(
        &emily_config,
        TestingEmilyWithdrawalStatus::Pending,
        None,
        None,
    )
    .await
    .unwrap()
    .withdrawals;
    assert_eq!(withdrawals_on_emily.len(), 1);

    for (_, db, _, _) in signers.iter() {
        db.write_withdrawal_request(&withdrawal_request)
            .await
            .unwrap();
    }

    // =========================================================================
    // Step 7 - Checkpoint the withdrawal and confirm the checkpoint so
    //          that the signers process the withdrawal request.
    // -------------------------------------------------------------------------
    // - Generate bitcoin blocks on top of the withdrawal request. This
    //   will trigger the block observer to update the database.
    // - Start two successor Stacks tenures. The block-commit electing the
    //   second tenure checkpoints the withdrawal's Stacks ancestry.
    // - Build the required number of Bitcoin blocks on that checkpoint.
    // - Each RequestDecider process should vote on the withdrawal request
    //   and submit the votes to each other.
    // - The coordinator should submit a sweep transaction with an output
    //   fulfilling the withdrawal request once there are
    //   WITHDRAWAL_FINALITY_MIN_BITCOIN_BLOCKS Bitcoin blocks on top of the
    //   checkpoint.
    // =========================================================================
    let (ctx, _, _, _) = signers.first().unwrap();
    let mut stacks_block = db
        .get_stacks_block(&stacks_chain_tip)
        .await
        .unwrap()
        .unwrap();
    for _ in 0..2 {
        let chain_tip = faucet.generate_block().into();
        wait_for_tenure_completed(&signers, chain_tip).await;
        // The mempool should be empty, since the signers do not act on the
        // withdrawal before its Bitcoin checkpoint is confirmed.
        let txids = ctx.bitcoin_client.inner_client().get_raw_mempool().unwrap();
        assert!(txids.is_empty());

        stacks_block = model::StacksBlock {
            block_hash: Faker.fake_with_rng(&mut OsRng),
            block_height: stacks_block.block_height + 1,
            parent_hash: stacks_block.block_hash,
            bitcoin_anchor: chain_tip,
        };
        for (_, db, _, _) in signers.iter() {
            db.write_stacks_block(&stacks_block).await.unwrap();
        }
    }

    // The second successor tenure is the checkpoint tenure. Extend it so
    // that it cannot be skipped under the Stacks signer reorg rules.
    for _ in 1..WITHDRAWAL_FINALITY_MIN_STACKS_BLOCKS {
        stacks_block = model::StacksBlock {
            block_hash: Faker.fake_with_rng(&mut OsRng),
            block_height: stacks_block.block_height + 1,
            parent_hash: stacks_block.block_hash,
            bitcoin_anchor: stacks_block.bitcoin_anchor,
        };
        for (_, db, _, _) in signers.iter() {
            db.write_stacks_block(&stacks_block).await.unwrap();
        }
    }

    for confirmation in 1..=WITHDRAWAL_FINALITY_MIN_BITCOIN_BLOCKS {
        let chain_tip = faucet.generate_block().into();
        wait_for_tenure_completed(&signers, chain_tip).await;

        if confirmation < WITHDRAWAL_FINALITY_MIN_BITCOIN_BLOCKS {
            let txids = ctx.bitcoin_client.inner_client().get_raw_mempool().unwrap();
            assert!(txids.is_empty());
        }
    }

    let mut txids = ctx.bitcoin_client.inner_client().get_raw_mempool().unwrap();
    assert_eq!(txids.len(), 1);

    let block_hash = faucet.generate_block().into();
    wait_for_tenure_completed(&signers, block_hash).await;

    // =========================================================================
    // Step 8 - Assertions
    // -------------------------------------------------------------------------
    // - The first transactions should be a rotate keys contract call. And
    //   because of how we set up our mocked stacks client, each
    //   coordinator submits a rotate keys transaction before they do
    //   anything else.
    // - The last transaction should be us accepting the withdrawal request
    //   and burning sBTC.
    // - Is the sweep transaction in our database.
    // - Does the sweep outputs to the right scriptPubKey with the right
    //   amount.
    // =========================================================================

    let withdrawals_on_emily = withdrawal_api::get_withdrawals(
        &emily_config,
        TestingEmilyWithdrawalStatus::Accepted,
        None,
        None,
    )
    .await
    .unwrap()
    .withdrawals;

    assert_eq!(withdrawals_on_emily.len(), 1);

    let withdrawal_on_emily = withdrawals_on_emily[0].clone();
    assert_eq!(
        withdrawal_on_emily.request_id,
        withdrawal_request.request_id
    );
    assert_eq!(
        withdrawal_on_emily.stacks_block_hash,
        withdrawal_request.block_hash.to_string()
    );
    assert_eq!(
        withdrawal_on_emily.recipient,
        withdrawal_request.recipient.to_string()
    );
    assert_eq!(
        withdrawal_on_emily.sender,
        withdrawal_request.sender_address.to_string()
    );
    assert_eq!(withdrawal_on_emily.amount, withdrawal_request.amount);

    let sleep_fut = Sleep::for_secs(5);
    let broadcast_stacks_txs: Vec<StacksTransaction> = stacks_tx_stream
        .take_until(sleep_fut)
        .collect::<Vec<_>>()
        .await
        .into_iter()
        .collect::<Result<Vec<_>, _>>()
        .unwrap();

    more_asserts::assert_ge!(broadcast_stacks_txs.len(), 2);
    // Check that the first N - 1 are all rotate keys contract calls.
    let rotate_keys_count = broadcast_stacks_txs.len() - 1;
    for tx in broadcast_stacks_txs.iter().take(rotate_keys_count) {
        assert_stacks_transaction_kind::<RotateKeysV1>(tx);
    }
    // Check that the Nth transaction is the accept-withdrawal-request
    // contract call.
    let tx = broadcast_stacks_txs.last().unwrap();
    assert_stacks_transaction_kind::<AcceptWithdrawalV1>(tx);

    // Now lets check the bitcoin transaction, first we get it.
    let txid = txids.pop().unwrap();
    let tx_info = ctx
        .bitcoin_client
        .get_tx_info(&txid, &block_hash)
        .unwrap()
        .unwrap();
    // We check that the scriptPubKey of the first input is the signers'
    let actual_script_pub_key = tx_info.prevout(0).unwrap().script_pubkey.as_bytes();

    assert_eq!(actual_script_pub_key, script_pub_key.as_bytes());
    assert_eq!(&tx_info.tx.output[0].script_pubkey, &script_pub_key);

    let recipient = &*withdrawal_request.recipient;
    assert_eq!(&tx_info.tx.output[2].script_pubkey, recipient);

    let withdrawal_amount = withdrawal_request.amount;
    assert_eq!(tx_info.tx.output[2].value.to_sat(), withdrawal_amount);

    // We check that our database has the sweep transaction
    let script_pubkey = sqlx::query_scalar::<_, model::ScriptPubKey>(
        r#"
        SELECT script_pubkey
        FROM sbtc_signer.bitcoin_tx_outputs
        WHERE txid = $1
          AND output_type = 'signers_output'
        "#,
    )
    .bind(txid.to_byte_array())
    .fetch_one(ctx.storage.pool())
    .await
    .unwrap();

    // We check that that our database has the withdrawal tx output
    let withdrawal_output = sqlx::query_as::<_, WithdrawalTxOutput>(
        r#"
        SELECT txid, output_index, request_id
        FROM sbtc_signer.bitcoin_withdrawal_tx_outputs
        WHERE txid = $1
        "#,
    )
    .bind(txid.to_byte_array())
    .fetch_one(ctx.storage.pool())
    .await
    .unwrap();

    assert_eq!(withdrawal_output.output_index, 2);
    assert_eq!(withdrawal_output.request_id, withdrawal_request.request_id);

    for (_, db, _, _) in signers {
        assert!(db.is_signer_script_pub_key(&script_pubkey).await.unwrap());
        testing::storage::drop_db(db).await;
    }
    clean_emily_setup(emily_tables).await;
}

#[test_case(false, false; "rejectable")]
#[test_case(true, false; "completed")]
#[test_case(false, true; "in mempool")]
#[tokio::test]
async fn process_rejected_withdrawal(is_completed: bool, is_in_mempool: bool) {
    let db = testing::storage::new_test_database().await;
    let mut rng = get_rng();

    let stack = TestContainersBuilder::start_bitcoin().await;
    let bitcoin = stack.bitcoin().await;
    let rpc = bitcoin.rpc();
    let faucet = &bitcoin.get_faucet();

    let mut context = TestContext::builder()
        .with_storage(db.clone())
        .with_bitcoin_client(bitcoin.get_client())
        .with_mocked_stacks_client()
        .with_mocked_emily_client()
        .build();

    let expect_tx = !is_completed && !is_in_mempool;

    let nonce = 12;
    // Mock required stacks client functions
    context
        .with_stacks_client(|client| {
            client.expect_get_account().once().returning(move |_| {
                Box::pin(async move {
                    Ok(AccountInfo {
                        balance: 0,
                        locked: 0,
                        unlock_height: 0u64.into(),
                        // The nonce is used to create the stacks tx
                        nonce,
                    })
                })
            });

            // Dummy value
            client
                .expect_estimate_fees()
                .returning(move |_, _, _| Box::pin(async move { Ok(25505) }));

            client
                .expect_is_withdrawal_completed()
                .returning(move |_, _| Box::pin(async move { Ok(is_completed) }));
        })
        .await;

    let num_signers = 7;
    let signing_threshold: u16 = 5;
    let context_window = 100;

    let network = network::in_memory::InMemoryNetwork::new();
    let signer_info = testing::signers::generate_signer_info(&mut rng, num_signers);

    let bitcoin_chain_tip = rpc.get_blockchain_info().unwrap().best_block_hash;
    backfill_bitcoin_blocks(&db, rpc, &bitcoin_chain_tip).await;

    // Ensure we have a stacks chain tip
    let genesis_block = model::StacksBlock {
        block_hash: Faker.fake_with_rng(&mut OsRng),
        block_height: 0u64.into(),
        parent_hash: StacksBlockId::first_mined().into(),
        bitcoin_anchor: bitcoin_chain_tip.into(),
    };
    db.write_stacks_blocks([&genesis_block]).await;

    context
        .state()
        .set_stacks_chain_tip(genesis_block.clone().into());

    let (key_set, signer_set_info) = store_signer_set(&db, &signer_info, signing_threshold).await;

    // We need to set the signer's UTXO since that is necessary to know if
    // there is a transaction sweeping out any withdrawals.
    let script_pub_key = key_set.script_pubkey();
    let bitcoin_network = bitcoin::Network::Regtest;
    let address = Address::from_script(&script_pub_key, bitcoin_network).unwrap();
    let donation = faucet.send_to(100_000, &address);

    // Okay, the donation exists, but it's in the mempool. In order to get
    // it into our database it needs to be confirmed. We also feed it
    // through the block observer will consider since it handles all the
    // logic for writing it to the database.
    let bitcoin_chain_tip = faucet.generate_block();
    backfill_bitcoin_blocks(&db, rpc, &bitcoin_chain_tip).await;

    let tx = context
        .bitcoin_client
        .get_tx_info(&donation.txid, &bitcoin_chain_tip)
        .unwrap()
        .unwrap();
    let bootstrap_script_pubkey = context.config().signer.bootstrap_aggregate_key;
    block_observer::extract_sbtc_transactions(
        &db,
        bootstrap_script_pubkey,
        bitcoin_chain_tip,
        &[tx],
    )
    .await
    .unwrap();

    let (bitcoin_chain_tip, stacks_chain_tip) = db.get_chain_tips().await;
    assert_eq!(stacks_chain_tip, genesis_block.block_hash);

    // Now we create a withdrawal request (without voting for it)
    let request = WithdrawalRequest {
        block_hash: genesis_block.block_hash,
        bitcoin_block_height: bitcoin_chain_tip.block_height,
        ..fake::Faker.fake_with_rng(&mut rng)
    };
    db.write_withdrawal_request(&request).await.unwrap();

    // The request should not be pending yet (missing enough confirmation)
    assert!(
        context
            .get_storage()
            .get_pending_rejected_withdrawal_requests(
                &bitcoin_chain_tip,
                &stacks_chain_tip,
                context_window
            )
            .await
            .unwrap()
            .is_empty()
    );

    let new_tip = faucet
        .generate_blocks(WITHDRAWAL_BLOCKS_EXPIRY + 1)
        .pop()
        .unwrap();
    backfill_bitcoin_blocks(&db, rpc, &new_tip).await;
    let (bitcoin_chain_tip, _) = db.get_chain_tips().await;

    // We've just updated the database with a new chain tip, so we need to
    // update the signer's state just like the block observer would.
    context.state().set_bitcoin_chain_tip(bitcoin_chain_tip);
    // Now it should be pending rejected
    assert_eq!(
        context
            .get_storage()
            .get_pending_rejected_withdrawal_requests(
                &bitcoin_chain_tip,
                &stacks_chain_tip,
                context_window
            )
            .await
            .unwrap()
            .single(),
        request
    );

    if is_in_mempool {
        // If we are testing the mempool/submitted scenario, we need to fake it
        let outpoint = faucet.send_to(1000, &faucet.address);
        let bitcoin_txid = outpoint.txid.into();
        let withdrawal_output = model::BitcoinWithdrawalOutput {
            bitcoin_txid,
            bitcoin_chain_tip: bitcoin_chain_tip.block_hash,
            output_index: outpoint.vout,
            request_id: request.request_id,
            stacks_txid: request.txid,
            stacks_block_hash: request.block_hash,
            // We don't care about validation, as the majority of signers may
            // have validated it, so we err towards checking more rather than
            // less txids.
            validation_result: WithdrawalValidationResult::NoVote,
            is_valid_tx: false,
        };
        db.write_bitcoin_withdrawals_outputs(&[withdrawal_output])
            .await
            .unwrap();

        let sighash = BitcoinTxSigHash {
            txid: bitcoin_txid,
            prevout_type: model::TxPrevoutType::SignersInput,
            prevout_txid: donation.txid.into(),
            prevout_output_index: donation.vout,
            validation_result: signer::bitcoin::validation::InputValidationResult::Ok,
            key_set_id: key_set.id().into(),
            is_valid_tx: false,
            will_sign: false,
            chain_tip: bitcoin_chain_tip.block_hash,
            sighash: bitcoin::TapSighash::from_byte_array([1; 32]).into(),
        };
        db.write_bitcoin_txs_sighashes(&[sighash]).await.unwrap();
    }

    let (broadcasted_transaction_tx, _broadcasted_transaction_rx) =
        tokio::sync::broadcast::channel(1);

    // This task gets all transactions broadcasted by the coordinator.
    let mut wait_for_transaction_rx = broadcasted_transaction_tx.subscribe();
    let wait_for_transaction_task =
        tokio::spawn(async move { wait_for_transaction_rx.recv().await });

    let registry_info = signer_set_info.clone();
    // Setup the stacks client mock to broadcast the transaction to our channel.
    context
        .with_stacks_client(|client| {
            client
                .expect_submit_tx()
                .times(if expect_tx { 1 } else { 0 })
                .returning(move |tx| {
                    let tx = tx.clone();
                    let txid = tx.txid().into();
                    let broadcasted_transaction_tx = broadcasted_transaction_tx.clone();
                    Box::pin(async move {
                        broadcasted_transaction_tx
                            .send(tx)
                            .expect("Failed to send result");
                        Ok(SubmitTxResponse::Acceptance(txid))
                    })
                });

            client
                .expect_get_current_signer_set_info()
                .returning(move |_| Box::pin(std::future::ready(Ok(Some(registry_info.clone())))));
        })
        .await;

    // Get the private key of the coordinator of the signer set.
    let private_key = select_coordinator(&bitcoin_chain_tip.block_hash, &signer_info);

    let config = context.config_mut();
    config.signer.private_key = private_key;
    config.signer.bootstrap_signatures_required = signing_threshold;
    config.signer.bootstrap_signing_set = signer_info.first().unwrap().signer_public_keys.clone();

    context
        .state()
        .update_registry_signer_set_info(signer_set_info);

    // Bootstrap the tx coordinator event loop
    context.state().set_sbtc_contracts_deployed();
    let tx_coordinator = transaction_coordinator::TxCoordinatorEventLoop {
        context: context.clone(),
        network: network.connect(),
        private_key,
        context_window,
        signing_round_max_duration: Duration::from_secs(5),
        bitcoin_presign_request_max_duration: Duration::from_secs(5),
        is_epoch3: true,
    };
    let tx_coordinator_handle = tokio::spawn(async move { tx_coordinator.run().await });

    // Here signers use all the same storage, but we don't care in this test
    let _event_loop_handles: Vec<_> = signer_info
        .clone()
        .into_iter()
        .map(|signer_info| {
            let event_loop_harness = TxSignerEventLoopHarness::create(
                context.clone(),
                network.connect(),
                context_window,
                signer_info.signer_private_key,
            );

            event_loop_harness.start()
        })
        .collect();

    // Yield to get signers ready
    Sleep::for_millis(100).await;

    // Wake coordinator up
    context
        .signal(RequestDeciderEvent::NewRequestsHandled(bitcoin_chain_tip).into())
        .expect("failed to signal");

    // Await for tenure completion
    let tenure_completed_signal = TxCoordinatorEvent::TenureCompleted(bitcoin_chain_tip).into();
    context
        .wait_for_signal(Duration::from_secs(5), |signal| {
            signal == &tenure_completed_signal
        })
        .await
        .unwrap();

    // Await the `wait_for_tx_task` to receive the first transaction broadcasted.
    let broadcasted_tx = wait_for_transaction_task
        .with_timeout(Duration::from_secs(1))
        .await;

    // Stop event loops
    tx_coordinator_handle.abort();

    if !expect_tx {
        assert!(broadcasted_tx.is_err());
        testing::storage::drop_db(db).await;
        return;
    }

    let broadcasted_tx = broadcasted_tx
        .unwrap()
        .expect("failed to receive message")
        .expect("no message received");

    broadcasted_tx.verify().unwrap();

    assert_eq!(broadcasted_tx.get_origin_nonce(), nonce);

    let TransactionPayload::ContractCall(contract_call) = broadcasted_tx.payload else {
        panic!("unexpected tx payload")
    };
    assert_eq!(
        contract_call.contract_name.to_string(),
        RejectWithdrawalV1::CONTRACT_NAME
    );
    assert_eq!(
        contract_call.function_name.to_string(),
        RejectWithdrawalV1::FUNCTION_NAME
    );
    assert_eq!(
        contract_call.function_args[0],
        ClarityValue::UInt(request.request_id as u128)
    );

    testing::storage::drop_db(db).await;
}

/// Test that the coordinator doesn't try to sign a complete deposit stacks tx
/// for a swept deposit if the smart contract consider the deposit confirmed,
/// or if the recipient's contract name is too long for Stacks 4.1.
#[test_case(true, false; "deposit completed")]
#[test_case(false, false; "deposit not completed")]
#[test_case(false, true; "recipient contract name too long")]
#[tokio::test]
async fn coordinator_skip_onchain_completed_deposits(
    deposit_completed: bool,
    long_contract_name: bool,
) {
    let stack = TestContainersBuilder::start_bitcoin().await;
    let bitcoin = stack.bitcoin().await;
    let rpc = bitcoin.rpc();
    let faucet = &bitcoin.get_faucet();

    let db = testing::storage::new_test_database().await;

    let signer = Recipient::new(AddressType::P2tr);
    let mut ctx = TestContext::builder()
        .with_storage(db.clone())
        .with_mocked_clients()
        .modify_settings(|settings| {
            let public_key = signer.keypair.public_key().into();
            settings.signer.bootstrap_signing_set = [public_key].into_iter().collect();
            settings.signer.bootstrap_signatures_required = 1;
        })
        .build();
    let network = WanNetwork::default();
    let signer_network = network.connect(&ctx);

    let signer_kp = signer.keypair;
    let signers = TestSignerSet {
        signer,
        keys: vec![signer_kp.public_key().into()],
        keypairs: vec![signer_kp],
        signatures_required: 1,
    };
    let signer_set_info = signers.signer_set_info();

    ctx.state().set_sbtc_contracts_deployed();

    let registry_info = signer_set_info.clone();
    ctx.with_stacks_client(|client| {
        client
            .expect_estimate_fees()
            .returning(|_, _, _| Box::pin(std::future::ready(Ok(25))));

        client.expect_get_account().returning(|_| {
            let response = Ok(AccountInfo {
                balance: 0,
                locked: 0,
                unlock_height: 0u64.into(),
                // this is the only part used to create the stacks transaction.
                nonce: 12,
            });
            Box::pin(std::future::ready(response))
        });

        client
            .expect_get_current_signer_set_info()
            .returning(move |_| Box::pin(std::future::ready(Ok(Some(registry_info.clone())))));
    })
    .await;

    // Setup the scenario: we want a swept deposit
    let amounts = [SweepAmounts {
        amount: 700_000,
        max_fee: 500_000,
        kind: SweepRequestKind::DepositV2,
    }];
    let mut setup =
        TestSweepSetup2::new_setup(signers.clone(), bitcoin.get_client(), faucet, &amounts);

    // Store everything we need for the deposit to be considered swept
    setup.submit_sweep_tx(faucet);
    fetch_canonical_bitcoin_blockchain(&db, rpc).await;

    setup.store_stacks_genesis_block(&db).await;
    setup.store_key_set(&db).await;
    setup.store_donation(&db).await;
    setup.store_deposit_txs(&db).await;
    if long_contract_name {
        let issuer = StacksAddress::burn_address(false);
        let recipient = format!("{issuer}.{}", "a".repeat(41));
        setup.deposits[0].0.recipient = PrincipalData::parse(&recipient).unwrap();
    }
    setup.store_deposit_request(&db).await;
    setup.store_deposit_decisions(&db).await;
    setup.store_sweep_tx(&db).await;

    ctx.state().update_registry_signer_set_info(signer_set_info);

    let (bitcoin_chain_tip, stacks_chain_tip) = db.get_chain_tips().await;
    let stacks_block = db
        .get_stacks_block(&stacks_chain_tip)
        .await
        .unwrap()
        .unwrap();
    ctx.state().set_bitcoin_chain_tip(bitcoin_chain_tip);
    ctx.state().set_stacks_chain_tip(stacks_block.into());
    // If we try to sign a complete deposit, we will ask the bitcoin node to
    // asses the fees, so we need to mock this.
    let sweep_tx_info = setup.sweep_tx_info.unwrap().tx_info;
    ctx.with_bitcoin_client(|client| {
        client.expect_get_tx_info().returning(move |_, _| {
            let sweep_tx_info = sweep_tx_info.clone();
            Box::pin(async { Ok(Some(sweep_tx_info)) })
        });
    })
    .await;

    // Start the coordinator event loop and wait for it to be ready
    let start_flag = Arc::new(AtomicBool::new(false));
    let flag = start_flag.clone();

    let signing_round_max_duration = Duration::from_secs(2);
    let ev = TxCoordinatorEventLoop {
        network: signer_network.spawn(),
        context: ctx.clone(),
        context_window: 10000,
        private_key: signers.private_key(),
        signing_round_max_duration,
        bitcoin_presign_request_max_duration: Duration::from_secs(1),
        is_epoch3: true,
    };
    tokio::spawn(async move {
        flag.store(true, Ordering::Relaxed);
        ev.run().await
    });

    while !start_flag.load(Ordering::SeqCst) {
        Sleep::for_millis(10).await;
    }

    // We will use network messages to detect the coordinator attempt, so we
    // need to connect to the network
    let fake_ctx = ctx.clone();
    let mut fake_signer = network.connect(&fake_ctx).spawn();

    // Finally, set the deposit status according in the smart contract
    if deposit_completed {
        set_deposit_completed(&mut ctx).await;
    } else {
        set_deposit_incomplete(&mut ctx).await;
    }

    // Wake up the coordinator
    ctx.signal(RequestDeciderEvent::NewRequestsHandled(bitcoin_chain_tip).into())
        .expect("failed to signal");

    let network_msg = tokio::time::timeout(signing_round_max_duration, fake_signer.receive()).await;

    if deposit_completed || long_contract_name {
        network_msg.expect_err("expected timeout, got something instead");
    } else {
        let network_msg = network_msg.expect("failed to get a msg").unwrap();
        assert_matches!(
            network_msg.payload,
            Payload::StacksTransactionSignRequest(_)
        );
    }

    testing::storage::drop_db(db).await;
}

/// Module containing a test suite and helpers specific to
/// [`TxCoordinatorEventLoop::get_eligible_pending_withdrawal_requests`].
mod get_eligible_pending_withdrawal_requests {
    use std::sync::atomic::AtomicU64;
    use test_case::test_case;

    use signer::{
        WITHDRAWAL_DUST_LIMIT,
        bitcoin::MockBitcoinInteract,
        emily_client::MockEmilyInteract,
        network::in_memory2::SignerNetworkInstance,
        storage::model::{
            BitcoinBlock, BitcoinBlockHeight, StacksBlock, WithdrawalRequest, WithdrawalSigner,
        },
        testing::blocks::{BitcoinChain, StacksChain},
        transaction_coordinator::{GetPendingRequestsParams, TxCoordinatorEventLoop},
    };

    use super::*;

    // A type alias for [`TxCoordinatorEventLoop`], typed with [`PgStore`] and
    // mocked clients, which are what's used in this mod.
    type MockedCoordinator = TxCoordinatorEventLoop<
        TestContext<
            PgStore,
            WrappedMock<MockBitcoinInteract>,
            WrappedMock<MockStacksInteract>,
            WrappedMock<MockEmilyInteract>,
        >,
        SignerNetworkInstance,
    >;

    fn withdrawal_finality_height(height: u64) -> Option<BitcoinBlockHeight> {
        Some(height.into())
    }

    /// Creates [`WithdrawalSigner`]s for each vote in the provided slice,
    /// zipped together with the signer keys from the provided
    /// [`TestSignerSet`], and stores them in the database.
    async fn store_votes(
        db: &PgStore,
        request: &WithdrawalRequest,
        signer_set: &TestSignerSet,
        votes: &[bool],
    ) {
        // Create an iterator of signer keys and their corresponding votes.
        let signer_votes = signer_set
            .signer_keys()
            .iter()
            .cloned()
            .zip(votes.iter().cloned());

        for (signer_pub_key, is_accepted) in signer_votes {
            let signer = WithdrawalSigner {
                request_id: request.request_id,
                block_hash: request.block_hash,
                txid: request.txid,
                signer_pub_key,
                is_accepted,
            };

            // Write the decision to the database.
            db.write_withdrawal_signer_decision(&signer)
                .await
                .expect("failed to write signer decision");
        }
    }

    /// Creates and stores a withdrawal request, confirmed in the specified
    /// bitcoin & stacks blocks.
    async fn store_withdrawal_request(
        db: &PgStore,
        bitcoin_block: &BitcoinBlock,
        stacks_block: &StacksBlock,
        amount: u64,
        max_fee: u64,
    ) -> WithdrawalRequest {
        let withdrawal_request = WithdrawalRequest {
            request_id: next_request_id(),
            block_hash: stacks_block.block_hash,
            bitcoin_block_height: bitcoin_block.block_height,
            amount,
            max_fee,
            ..Faker.fake()
        };

        db.write_withdrawal_request(&withdrawal_request)
            .await
            .expect("failed to write withdrawal request");

        withdrawal_request
    }

    /// Gets the next withdrawal request ID to use for testing.
    fn next_request_id() -> u64 {
        static NEXT_REQUEST_ID: AtomicU64 = AtomicU64::new(0);
        NEXT_REQUEST_ID.fetch_add(1, Ordering::Relaxed)
    }

    /// Helper function to set up the database with bitcoin and stacks chains,
    /// a set of signers and their DKG shares.
    async fn test_setup(
        db: &PgStore,
        chains_length: u64,
    ) -> (
        BitcoinChain,
        StacksChain,
        TestSignerSet,
        BTreeSet<PublicKey>,
    ) {
        let signer_set = TestSignerSet::new(&mut OsRng);
        let signer_keys = signer_set.keys.iter().copied().collect();

        // Create a new bitcoin chain with 31 blocks and a sibling stacks chain
        // anchored starting at block 0.
        let bitcoin_chain = BitcoinChain::new_with_length(chains_length as usize);
        let stacks_chain = StacksChain::new_anchored(&bitcoin_chain);

        // Write the blocks to the database.
        db.write_blocks(&bitcoin_chain, &stacks_chain).await;

        // Get the chain tips and assert that they're what we expect.
        let (bitcoin_chain_tip, stacks_chain_tip) = db.get_chain_tips().await;
        assert_eq!(
            bitcoin_chain_tip.block_hash,
            bitcoin_chain.chain_tip().block_hash
        );
        assert_eq!(stacks_chain_tip, stacks_chain.chain_tip().block_hash);

        // Write the signers' key set to the database.
        let key_set = model::SignerKeySet::from(signer_set.v2_key_set());
        db.write_signer_key_set(&key_set).await.unwrap();

        (bitcoin_chain, stacks_chain, signer_set, signer_keys)
    }

    struct TestParams {
        chain_length: u64,
        signature_threshold: u16,
        sbtc_limits: SbtcLimits,
        amount: u64,
        num_approves: usize,
        num_expected_results: usize,
        expiry_window: u64,
        expiry_buffer: u64,
        withdrawal_finality_height: Option<BitcoinBlockHeight>,
        at_block_height: BitcoinBlockHeight,
    }

    impl Default for TestParams {
        fn default() -> Self {
            Self {
                chain_length: 8,
                signature_threshold: 2,
                sbtc_limits: SbtcLimits::unlimited(),
                amount: 1_000,
                num_approves: 3,
                num_expected_results: 1,
                expiry_window: 24,
                expiry_buffer: 0,
                withdrawal_finality_height: withdrawal_finality_height(u64::MAX),
                at_block_height: 0u64.into(),
            }
        }
    }

    /// Asserts that
    /// [`TxCoordinatorEventLoop::get_eligible_pending_withdrawal_requests`]
    /// correctly filters requests based on its parameters.
    #[test_case(TestParams::default(); "should_pass_all_validations")]
    #[test_case(TestParams {
        amount: WITHDRAWAL_DUST_LIMIT - 1,
        num_expected_results: 0,
        ..Default::default()
    }; "amount_below_dust_limit_skipped")]
    #[test_case(TestParams {
        amount: WITHDRAWAL_DUST_LIMIT,
        num_expected_results: 1,
        ..Default::default()
    }; "amount_at_dust_limit_allowed")]
    #[test_case(TestParams {
        amount: 1_000,
        sbtc_limits: SbtcLimits::zero(),
        num_expected_results: 0,
        ..Default::default()
    }; "amount_over_per_withdrawal_limit")]
    #[test_case(TestParams {
        // The finality height is an exclusive boundary, so a request at
        // exactly that height is not final.
        chain_length: 10,
        at_block_height: 3u64.into(),
        withdrawal_finality_height: withdrawal_finality_height(3),
        num_expected_results: 0,
        ..Default::default()
    }; "request_at_finality_height_is_not_final")]
    #[test_case(TestParams {
        // A request immediately below the exclusive boundary is final.
        chain_length: 10,
        at_block_height: 2u64.into(),
        withdrawal_finality_height: withdrawal_finality_height(3),
        num_expected_results: 1,
        ..Default::default()
    }; "request_below_finality_height_is_final")]
    #[test_case(TestParams {
        withdrawal_finality_height: None,
        num_expected_results: 0,
        ..Default::default()
    }; "missing_finality_height_fails_closed")]
    #[test_case(TestParams {
        signature_threshold: 2,
        num_approves: 1,
        num_expected_results: 0,
        ..Default::default()
    }; "insufficient_votes")]
    #[test_case(TestParams {
        // This case will calculate the soft expiry as:
        // chain_length - expiry_window + expiry_buffer = 4 and 3 < 4.
        chain_length: 10,
        expiry_window: 10,
        expiry_buffer: 4,
        at_block_height: 3u64.into(),
        num_expected_results: 0,
        ..Default::default()
    }; "soft_expiry_one_block_too_old")]
    #[test_case(TestParams {
        // This case will calculate the soft expiry as:
        // chain_length (10) - expiry_window (10) + expiry_buffer (4) = 4,
        // and at_block_height (4) == 4.
        chain_length: 10,
        expiry_window: 10,
        expiry_buffer: 4,
        at_block_height: 4u64.into(),
        num_expected_results: 1,
        ..Default::default()
    }; "soft_expiry_exact_block_allowed")]
    #[test_case(TestParams {
        // This case will calculate the hard expiry as:
        // chain_length (10) - expiry_window (5) = 5,
        // and at_block_height (5) == 5
        chain_length: 10,
        expiry_window: 5,
        expiry_buffer: 0,
        at_block_height: 5u64.into(),
        num_expected_results: 1,
        ..Default::default()
    }; "hard_expiry_exact_block_allowed")]
    #[test_case(TestParams {
        // This case will calculate the hard expiry as:
        // chain_length (10) - expiry_window (5) = 5,
        // and at_block_height (4) < 5
        chain_length: 10,
        expiry_window: 5,
        expiry_buffer: 0,
        at_block_height: 4u64.into(),
        num_expected_results: 0,
        ..Default::default()
    }; "hard_expiry_one_block_too_old")]
    #[test_log::test(tokio::test)]
    async fn test_validations(params: TestParams) {
        let db = testing::storage::new_test_database().await;

        // Note: we create the chains with a length of `chain_length + 1` to
        // allow for 1-based indexing in the parameters above (the blockchain
        // starts at block height 0, so the chain tip of a chain with 10 blocks
        // has a height of 9).
        let (bitcoin_chain, stacks_chain, signer_set, _) =
            test_setup(&db, params.chain_length + 1).await;

        let (bitcoin_chain_tip, stacks_chain_tip) = db.get_chain_tips().await;
        let active_signer_set = BitcoinSignerSet {
            signer_public_keys: signer_set.signer_keys().iter().copied().collect(),
            key_set: testing::signers::v2_key_set(
                signer_set.signer_keys(),
                params.signature_threshold,
            ),
        };

        // Define the parameters for the pending requests call.
        let get_requests_params = GetPendingRequestsParams {
            signer_set: &active_signer_set,
            bitcoin_chain_tip: &bitcoin_chain_tip,
            stacks_chain_tip: &stacks_chain_tip,
            sbtc_limits: &params.sbtc_limits,
            withdrawal_finality_height: params.withdrawal_finality_height,
        };

        // Create a request below the dust limit.
        let request = store_withdrawal_request(
            &db,
            bitcoin_chain.nth_block(params.at_block_height),
            stacks_chain.nth_block((*params.at_block_height).into()), // Here we can cast one height to another because in this test chains are 1 to 1.
            params.amount,
            1_000, // Max fee isn't validated here.
        )
        .await;

        // Create and store votes for the request.
        let votes = vec![true; params.num_approves];
        store_votes(&db, &request, &signer_set, &votes).await;

        //Get pending withdrawals from coordinator
        let pending_withdrawals = MockedCoordinator::get_eligible_pending_withdrawal_requests(
            &db,
            params.expiry_window,
            params.expiry_buffer,
            &get_requests_params,
        )
        .await
        .expect("failed to fetch eligible pending withdrawal requests");

        assert_eq!(pending_withdrawals.len(), params.num_expected_results);

        testing::storage::drop_db(db).await;
    }
}

/// Similar to `create_signers_keys` in `wallet.rs`, but returning also the keypairs
fn generate_random_signers<R>(
    rng: &mut R,
    num_signers: usize,
    signatures_required: u16,
) -> (regtest::Recipient, SignerWallet, Vec<Keypair>)
where
    R: rand::Rng,
{
    let aggregated_signer = regtest::Recipient::new(bitcoin::AddressType::P2tr);

    // We only take an odd number of signers so that the math works out.
    assert_eq!(num_signers % 2, 1);

    // The private keys of half of the other signers
    let pks: Vec<secp256k1::SecretKey> = std::iter::repeat_with(|| secp256k1::SecretKey::new(rng))
        .take(num_signers / 2)
        .collect();

    let mut keypairs: Vec<Keypair> = pks
        .clone()
        .into_iter()
        .chain(pks.into_iter().map(secp256k1::SecretKey::negate))
        .map(|sk| Keypair::from_secret_key(SECP256K1, &sk))
        .chain([aggregated_signer.keypair])
        .collect();
    keypairs.reverse();

    let mut signer_keys: Vec<PublicKey> =
        keypairs.iter().map(|kp| kp.public_key().into()).collect();
    signer_keys.sort();

    let wallet = SignerWallet::new(
        &signer_keys,
        signatures_required,
        signer::config::NetworkKind::Regtest,
        0,
    )
    .unwrap();

    (aggregated_signer, wallet, keypairs)
}

/// Wait for the next stacks block, assuming someone else keeps producing blocks
async fn wait_next_stacks_block(stacks_client: &StacksClient) {
    let initial_height = stacks_client
        .get_node_info()
        .await
        .unwrap()
        .stacks_tip_height;
    tokio::time::timeout(Duration::from_secs(15), async {
        loop {
            let height = stacks_client
                .get_node_info()
                .await
                .unwrap()
                .stacks_tip_height;
            if height > initial_height {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await
        }
    })
    .await
    .unwrap()
}

fn make_deposit_requests<U>(
    depositor: &Recipient,
    amounts: &[u64],
    utxo: U,
    max_fee: u64,
    key_set: &sbtc::SignerKeySet,
) -> (Transaction, Vec<DepositRequest>, Vec<DepositInfo>)
where
    U: regtest::AsUtxo,
{
    let recipient = PrincipalData::from(StacksAddress::burn_address(false));
    let deposit_inputs = DepositScriptInputsV2::new(
        key_set.public_keys().clone(),
        key_set.signatures_required(),
        recipient.clone(),
        max_fee,
    )
    .unwrap();
    let reclaim_inputs = ReclaimScriptInputs::try_new(50, bitcoin::ScriptBuf::new()).unwrap();

    let deposit_script = deposit_inputs.deposit_script();
    let reclaim_script = reclaim_inputs.reclaim_script();

    let mut outputs = vec![];
    for amount in amounts {
        outputs.push(bitcoin::TxOut {
            value: Amount::from_sat(*amount),
            script_pubkey: sbtc::deposits::to_v2_script_pubkey(
                deposit_script.clone(),
                reclaim_script.clone(),
            ),
        })
    }

    let fee = regtest::BITCOIN_CORE_FALLBACK_FEE.to_sat();
    outputs.push(bitcoin::TxOut {
        value: utxo.amount() - Amount::from_sat(amounts.iter().sum::<u64>() + fee),
        script_pubkey: depositor.address.script_pubkey(),
    });

    let mut deposit_tx = Transaction {
        version: bitcoin::transaction::Version::ONE,
        lock_time: bitcoin::absolute::LockTime::ZERO,
        input: vec![bitcoin::TxIn {
            previous_output: bitcoin::OutPoint::new(utxo.txid(), utxo.vout()),
            sequence: bitcoin::Sequence::ZERO,
            script_sig: bitcoin::ScriptBuf::new(),
            witness: bitcoin::Witness::new(),
        }],
        output: outputs,
    };

    regtest::p2tr_sign_transaction(&mut deposit_tx, 0, &[utxo], &depositor.keypair);

    let mut requests = vec![];
    let mut infos = vec![];
    for (index, amount) in amounts.iter().enumerate() {
        let req = CreateDepositRequest {
            outpoint: bitcoin::OutPoint::new(deposit_tx.compute_txid(), index as u32),
            deposit_script: deposit_script.clone(),
            reclaim_script: reclaim_script.clone(),
            recipient: Some(recipient.clone()),
            max_fee: Some(max_fee),
        };

        infos.push(DepositInfo {
            outpoint: req.outpoint,
            max_fee,
            deposit_script: req.deposit_script,
            amount: *amount,
            reclaim_script: req.reclaim_script,
            signing_info: DepositSigningInfo::V2 { key_set: key_set.clone() },
            recipient: recipient.clone(),
            lock_time: bitcoin::relative::LockTime::Blocks(Height::from_height(50)),
        });

        requests.push(DepositRequest {
            outpoint: req.outpoint,
            max_fee,
            signer_bitmap: BitArray::ZERO,
            input_signers: InputSigners::unconstrained(),
            amount: *amount,
            deposit_script: deposit_script.clone(),
            reclaim_script_hash: model::TaprootScriptHash::from(&reclaim_script),
            key_set: key_set.clone(),
            recipient: recipient.clone().into(),
        });
    }

    (deposit_tx, requests, infos)
}

/// This test requires a running stacks node.
/// To run this test first run devenv:
/// ```bash
/// make devenv-up
/// ```
/// And wait for nakamoto to kick in; finally, stop the bitcoin miner.
///
/// You also need to fund the faucet (after a while it will unlock coinbase):
/// ```bash
/// cargo run -p signer --bin demo-cli fund-btc --recipient BCRT1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KYGT080 --amount 1000000000
/// cargo run -p signer --bin demo-cli generate-block
/// ```
#[ignore = "This is an integration test that requires devenv running"]
#[test_log::test(tokio::test)]
async fn reuse_nonce_attack() {
    let stacks = StacksClient::new(Url::parse("http://127.0.0.1:20443").unwrap()).unwrap();
    let (rpc, faucet) = regtest::initialize_blockchain_devenv();
    let (emily_client, emily_tables) = new_emily_setup().await;

    let mut rng = get_rng();

    let signatures_required = 2;
    let (_, signer_wallet, signer_key_pairs) =
        generate_random_signers(&mut rng, 3, signatures_required);
    let deployer = signer_wallet.address().clone();

    testing_api::wipe_databases(&emily_client.config().as_testing())
        .await
        .unwrap();

    let network = WanNetwork::default();

    // =========================================================================
    // Funds the (randomized) signer set multisig
    // =========================================================================
    let (regtest_signer_wallet, regtest_signer_key_pairs): (_, [Keypair; 3]) =
        testing::wallet::regtest_bootstrap_wallet();
    let regtest_signer_wallet_account = stacks
        .get_account(regtest_signer_wallet.address())
        .await
        .unwrap();
    regtest_signer_wallet.set_nonce(regtest_signer_wallet_account.nonce);
    let signer_stx_state = SignerStxState {
        wallet: regtest_signer_wallet,
        keys: regtest_signer_key_pairs,
        stacks_client: stacks.clone(),
    };
    let stx_funding = TransactionPayload::TokenTransfer(
        signer_wallet.address().to_account_principal(),
        100_000_000,
        TokenTransferMemo([0u8; 34]),
    );
    signer_stx_state.sign_and_submit(&stx_funding).await;
    // To ensure the tx is mined and anchored before we attempt to deploy the
    // contracts we generate a some blocks
    for _ in 0..2 {
        Sleep::for_secs(3).await;
        faucet.generate_block();
    }

    // =========================================================================
    // Create a database, an associated context, and a Keypair for each of the
    // signers in the signing set.
    // =========================================================================
    let signer_set_public_keys: BTreeSet<PublicKey> = signer_key_pairs
        .iter()
        .map(|kp| kp.public_key().into())
        .collect();

    let mut signers = Vec::new();
    for kp in signer_key_pairs.iter() {
        let db = testing::storage::new_test_database().await;
        let ctx = TestContext::builder()
            .with_storage(db.clone())
            .with_first_bitcoin_core_client()
            .with_emily_client(emily_client.clone())
            .with_stacks_client(stacks.clone())
            .modify_settings(|settings| {
                settings.signer.private_key = kp.secret_key().into();
                settings.signer.bootstrap_signatures_required = signatures_required;
                settings.signer.bootstrap_signing_set = signer_set_public_keys.clone();
                settings.signer.deployer = deployer.clone();
                settings.signer.requests_processing_delay = Duration::from_secs(1);
                settings.signer.bitcoin_processing_delay = Duration::from_secs(1);
            })
            .build();

        fetch_canonical_bitcoin_blockchain(&db, rpc).await;

        for signer in &signer_set_public_keys {
            ctx.state().current_signer_set().add_signer(*signer);
        }
        let network = network.connect(&ctx);

        signers.push((ctx, db, kp, network));
    }

    // We need to inspect the signer status, so we pick the first one for it
    let (ctx, _, _, _) = signers.first().unwrap();

    // =========================================================================
    // Start the TxCoordinatorEventLoop, TxSignerEventLoop and BlockObserver
    // processes for each signer.
    // -------------------------------------------------------------------------
    // - We only proceed with the test after all processes have started.
    // =========================================================================
    let poller = BitcoinChainTipPoller::start_for_regtest().await;
    let timeout = Duration::from_secs(10);

    for (ctx, _, kp, network) in signers.iter() {
        start_event_loops(ctx, kp, network, &poller, timeout).await;
    }

    // =========================================================================
    // Wait for contract deployment
    // =========================================================================
    let chain_tip = faucet.generate_block().into();
    wait_for_tenure_completed(&signers, chain_tip).await;

    // =========================================================================
    // Wait for the key rotation
    // =========================================================================
    let chain_tip = faucet.generate_block().into();
    wait_for_tenure_completed(&signers, chain_tip).await;

    wait_next_stacks_block(&stacks).await;
    assert!(
        stacks
            .get_current_signers_aggregate_key(&deployer)
            .await
            .unwrap()
            .is_some()
    );

    // =========================================================================
    // Create signers UTXO
    // =========================================================================
    let key_set = ctx.config().signer.v2_signer_key_set().unwrap();
    let script_pub_key = key_set.script_pubkey();
    let address = Address::from_script(&script_pub_key, bitcoin::Network::Regtest).unwrap();
    faucet.send_to(100_000, &address);

    // =========================================================================
    // Fund depositor
    // =========================================================================
    let depositor = Recipient::new(AddressType::P2tr);
    faucet.send_to(50_000_000, &depositor.address);

    let chain_tip = faucet.generate_block().into();
    wait_for_tenure_completed(&signers, chain_tip).await;

    // =========================================================================
    // Create deposits
    // =========================================================================
    let utxo = depositor.get_utxos(rpc, None).pop().unwrap();

    let num_deposits = 5;
    let amounts = vec![100_000; num_deposits];
    let max_fee = 50_000;

    let (deposit_tx, deposit_requests, deposit_infos) =
        make_deposit_requests(&depositor, &amounts, utxo, max_fee, &key_set);

    rpc.send_raw_transaction(&deposit_tx).unwrap();

    for (request, info) in deposit_requests.iter().zip(deposit_infos.iter()) {
        assert_eq!(deposit_tx.compute_txid(), request.outpoint.txid);

        let body = build_emily_request(info, &deposit_tx);
        let _ = deposit_api::create_deposit(emily_client.config(), body)
            .await
            .unwrap();
    }

    // Confirming the deposits, the signers should fulfill them
    let chain_tip = faucet.generate_block().into();
    wait_for_tenure_completed(&signers, chain_tip).await;

    // Check that we have the sweep tx in the mempool servicing all deposits
    let txids = ctx.bitcoin_client.inner_client().get_raw_mempool().unwrap();
    // The sweep plus the stacks commitment
    assert_eq!(txids.len(), 2);

    let sweep_tx = txids
        .iter()
        .filter_map(|txid| {
            let tx = ctx.bitcoin_client.get_tx(txid).unwrap().unwrap();
            // Stacks commitment txs first output is a op return
            if tx.tx.output[0].value == Amount::ZERO {
                None
            } else {
                Some(tx)
            }
        })
        .next()
        .unwrap();
    assert_eq!(sweep_tx.tx.input.len(), num_deposits + 1);

    // =========================================================================
    // Preparare concurrent tx
    // =========================================================================
    let signer_wallet_account = stacks.get_account(&deployer).await.unwrap();
    // We want to mess with the third complete-deposit, for no specific reason
    signer_wallet.set_nonce(signer_wallet_account.nonce + 2);

    let signer_stx_state = SignerStxState {
        wallet: signer_wallet,
        keys: signer_key_pairs.clone().try_into().unwrap(),
        stacks_client: stacks.clone(),
    };
    let stx_funding = TransactionPayload::TokenTransfer(
        PrincipalData::from(StacksAddress::burn_address(false)),
        50_000_000,
        TokenTransferMemo([0u8; 34]),
    );
    // The tx will be submitted correctly and just wait in the mempool until txs
    // filling the previous nonces will be mined
    signer_stx_state.sign_and_submit(&stx_funding).await;
    // Ensure the signers/miner pick the tx up
    Sleep::for_secs(1).await;

    // =========================================================================
    // Actual test: process the pending completion deposits with a concurrent tx
    // already in the mempool
    // =========================================================================
    let chain_tip = faucet.generate_block().into();
    wait_for_tenure_completed(&signers, chain_tip).await;

    wait_next_stacks_block(&stacks).await;

    // =========================================================================
    // Test assertions
    // =========================================================================
    // Ensure the concurrent tx (burning some funds) was mined
    let dpeloyer_balance = stacks.get_account(&deployer).await.unwrap().balance;
    assert_lt!(dpeloyer_balance, 50_000_000);

    // Check how many deposits we have completed
    let mut completed_deposits = 0;
    for request in deposit_requests {
        completed_deposits += stacks
            .is_deposit_completed(&deployer, &request.outpoint)
            .await
            .unwrap() as usize;
    }
    assert_eq!(completed_deposits, num_deposits - 1);

    for (_, db, _, _) in signers {
        testing::storage::drop_db(db).await;
    }
    clean_emily_setup(emily_tables).await;
}

#[tokio::test]
async fn generate_fee_data_works() {
    let stack = TestContainersBuilder::start_bitcoin().await;
    let bitcoin = stack.bitcoin().await;
    let faucet = &bitcoin.get_faucet();
    let client = bitcoin.get_client();

    let fee_rate = BitcoinInteract::estimate_fee_rate(&client, 1).await;
    assert!(fee_rate.is_err());

    faucet.generate_fee_data();

    let fee_rate = BitcoinInteract::estimate_fee_rate(&client, 1).await;
    assert!(fee_rate.is_ok());
}

struct ConstructBitcoinTxsTest {
    pub deposit_fee_rates: Vec<(f64, bool)>,
    pub withdrawal_fee_rates: Vec<(f64, bool)>,
}

/// Tests the construct_and_sign_bitcoin_sbtc_transactions fee rate logic.
/// Each deposit/withdrawal is the max fee rate and a bool indicating if it
/// should end up in the computed package or not.
/// In this test the 1-block fee is 10.0, the 3-blocks one is 5.0.
#[test_case(ConstructBitcoinTxsTest {
    deposit_fee_rates: vec![(11.0, true), (6.0, false), (2.0, false)],
    withdrawal_fee_rates: vec![(12.0, true), (7.0, false), (3.0, false)],
}, None; "ok 1-block fees, no fallback")]
#[test_case(ConstructBitcoinTxsTest {
    deposit_fee_rates: vec![(11.0, true), (6.0, false), (2.0, false)],
    withdrawal_fee_rates: vec![(12.0, true), (7.0, false), (3.0, false)],
}, Some(1.0); "ok 1-block fees, fallback 1")]
#[test_case(ConstructBitcoinTxsTest {
    deposit_fee_rates: vec![(11.0, true), (6.0, false), (2.0, false)],
    withdrawal_fee_rates: vec![(12.0, true), (7.0, false), (3.0, false)],
}, Some(100.0); "ok 1-block fees, fallback 100")]
#[test_case(ConstructBitcoinTxsTest {
    deposit_fee_rates: vec![(6.0, true), (2.0, false)],
    withdrawal_fee_rates: vec![(7.0, true), (3.0, false)],
}, None; "ok 3-block fees, no fallback")]
#[test_case(ConstructBitcoinTxsTest {
    deposit_fee_rates: vec![(6.0, true), (2.0, true)],
    withdrawal_fee_rates: vec![(7.0, true), (3.0, true)],
}, Some(1.0); "ok 3-block fees, fallback 1")]
#[test_case(ConstructBitcoinTxsTest {
    deposit_fee_rates: vec![(6.0, false), (2.0, false)],
    withdrawal_fee_rates: vec![(7.0, false), (3.0, false)],
}, Some(100.0); "ok 3-block fees, fallback 100")]
#[test_case(ConstructBitcoinTxsTest {
    deposit_fee_rates: vec![(2.0, false)],
    withdrawal_fee_rates: vec![(3.0, false)],
}, None; "no ok fees, no fallback")]
#[test_case(ConstructBitcoinTxsTest {
    deposit_fee_rates: vec![(2.0, true)],
    withdrawal_fee_rates: vec![(3.0, true)],
}, Some(1.0); "no ok fees, fallback 1")]
#[test_case(ConstructBitcoinTxsTest {
    deposit_fee_rates: vec![(2.0, false)],
    withdrawal_fee_rates: vec![(3.0, false)],
}, Some(100.0); "no ok fees, fallback 100")]
#[test_log::test(tokio::test)]
async fn construct_and_sign_bitcoin_sbtc_transactions_fee_logic(
    scenario: ConstructBitcoinTxsTest,
    fallback_fee: Option<f64>,
) {
    let mut rng = get_rng();
    let db = testing::storage::new_test_database().await;
    let signer_info = testing::signers::generate_signer_info(&mut rng, 1);

    let context = TestContext::builder()
        .with_storage(db.clone())
        .with_mocked_clients()
        .modify_settings(|settings| {
            settings.signer.bootstrap_signatures_required = 1;
            settings.signer.private_key = signer_info[0].signer_private_key;
            settings.signer.bootstrap_signing_set = signer_info[0].signer_public_keys.clone();
            settings.bitcoin.fallback_fee = fallback_fee;
            // The chain tip below has a random height.
            settings.signer.even_fees_block_height = Some(u64::MAX.into());
        })
        .build();

    // Mock required stacks client functions
    context
        .with_stacks_client(|client| {
            client.expect_get_account().once().returning(move |_| {
                Box::pin(async move {
                    Ok(AccountInfo {
                        balance: 0,
                        locked: 0,
                        unlock_height: 0u64.into(),
                        nonce: 1,
                    })
                })
            });
        })
        .await;

    // In this test the 1-block fee is 10.0, the 3-blocks one is 5.0
    context
        .with_bitcoin_client(|client| {
            client.expect_estimate_fee_rate().returning(|blocks| {
                Box::pin(std::future::ready(match blocks {
                    1 => Ok(10.0),
                    3 => Ok(5.0),
                    _ => panic!("unexpected fee rate target block"),
                }))
            });
        })
        .await;

    let storage = context.get_storage_mut();

    // Create a bitcoin block to serve as chain tip
    let bitcoin_block: model::BitcoinBlock = Faker.fake_with_rng(&mut rng);
    storage.write_bitcoin_block(&bitcoin_block).await.unwrap();

    // Ensure a stacks tip exists
    let stacks_block = model::StacksBlock {
        block_hash: Faker.fake_with_rng(&mut rng),
        block_height: Faker.fake_with_rng(&mut rng),
        parent_hash: Faker.fake_with_rng(&mut rng),
        bitcoin_anchor: bitcoin_block.block_hash,
    };
    db.write_stacks_block(&stacks_block).await.unwrap();

    // Create the signer set, which has a single signer
    let (key_set, signer_set_info) = store_signer_set(&db, &signer_info, 1).await;

    // Ensure we have a signers UTXO
    fill_signers_utxo(
        &db,
        bitcoin_block.clone(),
        key_set.script_pubkey(),
        &mut rng,
    )
    .await;

    let state = context.state();
    state.update_registry_signer_set_info(signer_set_info.clone());
    state.update_current_signer_set(signer_set_info.signer_set.clone());
    state.set_stacks_chain_tip(stacks_block.clone().into());
    state.set_sbtc_contracts_deployed();
    state.update_current_limits(SbtcLimits::unlimited());

    let signer_public_key = signer_info[0].signer_public_keys.iter().next().unwrap();

    // The approximate sizes of a sweep of one deposit, and of a sweep of one
    // withdrawal without its output, when a 1-of-1 key set locks all inputs.
    let solo_deposit_vsize = 266.75;
    let base_withdrawal_vsize = 154.75;

    let mut expected_deposits = HashSet::new();
    for (max_fee_rate, expected) in &scenario.deposit_fee_rates {
        let max_fee = (solo_deposit_vsize * max_fee_rate) as u64;
        let recipient = PrincipalData::from(StacksAddress::burn_address(false));
        let deposit_request =
            make_v2_deposit_model(&mut rng, &key_set, recipient, 100_000_000, max_fee);
        storage
            .write_deposit_request(&deposit_request)
            .await
            .unwrap();

        storage
            .write_bitcoin_transaction(&model::BitcoinTxRef {
                block_hash: bitcoin_block.block_hash,
                txid: deposit_request.txid,
            })
            .await
            .unwrap();

        let decision = model::DepositSigner {
            txid: deposit_request.txid,
            output_index: deposit_request.output_index,
            signer_pub_key: *signer_public_key,
            can_accept: true,
            can_sign: true,
        };
        storage
            .write_deposit_signer_decision(&decision)
            .await
            .unwrap();

        if *expected {
            expected_deposits.insert(deposit_request.txid);
        }
    }

    let mut expected_withdrawals = HashSet::new();
    // Withdrawal size also need to account for amount + recipient (fake p2wpkh + varint len)
    let withdrawal_overhead = (8 + 22 + 1) as f64;
    for (i, (max_fee_rate, expected)) in scenario.withdrawal_fee_rates.iter().enumerate() {
        let withdrawal_request = WithdrawalRequest {
            request_id: i as u64 + 1,
            bitcoin_block_height: bitcoin_block.block_height,
            block_hash: stacks_block.block_hash,
            amount: 100_000_000,
            max_fee: ((base_withdrawal_vsize + withdrawal_overhead) * max_fee_rate) as u64,
            ..fake::Faker.fake_with_rng(&mut rng)
        };
        storage
            .write_withdrawal_request(&withdrawal_request)
            .await
            .unwrap();

        let decision = model::WithdrawalSigner {
            request_id: withdrawal_request.request_id,
            txid: withdrawal_request.txid,
            block_hash: withdrawal_request.block_hash,
            signer_pub_key: *signer_public_key,
            is_accepted: true,
        };
        storage
            .write_withdrawal_signer_decision(&decision)
            .await
            .unwrap();

        if *expected {
            expected_withdrawals.insert(withdrawal_request.request_id);
        }
    }

    // Create two successor tenures and then enough Bitcoin blocks to
    // confirm the checkpoint created by the second successor tenure.
    let mut bitcoin_chain_tip = bitcoin_block;
    let mut stacks_chain_tip = stacks_block;
    for _ in 0..2 {
        bitcoin_chain_tip = model::BitcoinBlock {
            block_height: bitcoin_chain_tip.block_height + 1,
            parent_hash: bitcoin_chain_tip.block_hash,
            ..Faker.fake_with_rng(&mut rng)
        };
        storage
            .write_bitcoin_block(&bitcoin_chain_tip)
            .await
            .unwrap();

        stacks_chain_tip = model::StacksBlock {
            block_hash: Faker.fake_with_rng(&mut rng),
            block_height: stacks_chain_tip.block_height + 1,
            parent_hash: stacks_chain_tip.block_hash,
            bitcoin_anchor: bitcoin_chain_tip.block_hash,
        };
        storage.write_stacks_block(&stacks_chain_tip).await.unwrap();
    }

    // The second successor tenure is the checkpoint tenure. Extend it so
    // that the withdrawal finality query can use it as a checkpoint.
    for _ in 1..WITHDRAWAL_FINALITY_MIN_STACKS_BLOCKS {
        stacks_chain_tip = model::StacksBlock {
            block_hash: Faker.fake_with_rng(&mut rng),
            block_height: stacks_chain_tip.block_height + 1,
            parent_hash: stacks_chain_tip.block_hash,
            bitcoin_anchor: stacks_chain_tip.bitcoin_anchor,
        };
        storage.write_stacks_block(&stacks_chain_tip).await.unwrap();
    }

    for _ in 0..WITHDRAWAL_FINALITY_MIN_BITCOIN_BLOCKS {
        bitcoin_chain_tip = model::BitcoinBlock {
            block_height: bitcoin_chain_tip.block_height + 1,
            parent_hash: bitcoin_chain_tip.block_hash,
            ..Faker.fake_with_rng(&mut rng)
        };
        storage
            .write_bitcoin_block(&bitcoin_chain_tip)
            .await
            .unwrap();
    }
    let bitcoin_chain_tip: model::BitcoinBlockRef = bitcoin_chain_tip.into();
    state.set_bitcoin_chain_tip(bitcoin_chain_tip);
    state.set_stacks_chain_tip(stacks_chain_tip.clone().into());
    storage
        .set_canonical_bitcoin_blockchain(&bitcoin_chain_tip.block_hash)
        .await
        .unwrap();
    let withdrawal_finality_height = storage
        .get_withdrawal_finality_height(
            &stacks_chain_tip.block_hash,
            WITHDRAWAL_FINALITY_MIN_BITCOIN_BLOCKS,
            bitcoin_chain_tip
                .block_height
                .saturating_sub(WITHDRAWAL_BLOCKS_EXPIRY),
        )
        .await
        .unwrap();
    state.set_withdrawal_finality_height(withdrawal_finality_height);

    // Create our coordinator
    let network = network::in_memory::InMemoryNetwork::new();
    let mut coordinator = TxCoordinatorEventLoop {
        context: context.clone(),
        network: network.connect(),
        private_key: context.config().signer.private_key,
        context_window: 100,
        signing_round_max_duration: Duration::from_millis(100),
        bitcoin_presign_request_max_duration: Duration::from_millis(100),
        is_epoch3: true,
    };

    // Coordinator should be the current signer, since the bootstrap
    // signing set has only the current signer in it.
    assert!(coordinator.is_coordinator(&bitcoin_chain_tip.block_hash));
    let active_signer_set = BitcoinSignerSet {
        signer_public_keys: context.config().signer.bootstrap_signing_set.clone(),
        key_set,
    };

    // Ensure all the created requests are pending and accepted
    let requests = coordinator
        .get_pending_requests(
            &bitcoin_chain_tip,
            &stacks_chain_tip.block_hash,
            &active_signer_set,
        )
        .await
        .unwrap()
        .unwrap();
    assert_eq!(requests.deposits.len(), scenario.deposit_fee_rates.len());
    assert_eq!(
        requests.withdrawals.len(),
        scenario.withdrawal_fee_rates.len()
    );

    let get_presign = |mut handle: network::in_memory::MpmcBroadcaster| async move {
        let signed_message = handle.receive().await.unwrap();
        let Payload::BitcoinPreSignRequest(response) = signed_message.inner.payload else {
            panic!("unexpected payload");
        };
        response
    };
    let handle = network.connect();

    coordinator
        .process_new_blocks(bitcoin_chain_tip)
        .await
        .expect("process_new_blocks should complete successfully");

    // The tenure should complete successfully (with a timeout after waiting for
    // presign acks, if we have a non empty package).
    let presign_result = tokio::time::timeout(Duration::from_secs(2), get_presign(handle)).await;

    if let Ok(presign) = presign_result {
        let presign_deposits: HashSet<_> = presign
            .request_package
            .iter()
            .flat_map(|p| p.deposits.iter().map(|outpoint| outpoint.txid.into()))
            .collect();
        assert_eq!(presign_deposits, expected_deposits);

        let presign_withdrawals: HashSet<_> = presign
            .request_package
            .iter()
            .flat_map(|p| p.withdrawals.iter().map(|request| request.request_id))
            .collect();
        assert_eq!(presign_withdrawals, expected_withdrawals);
    } else {
        assert_eq!(expected_deposits.len() + expected_withdrawals.len(), 0);
    }

    testing::storage::drop_db(db).await;
}

/// Check that the coordinator limits the votes against a transaction by
/// the key set locking the signers' UTXO, rather than by the current
/// signer set's threshold, when the two differ.
///
/// Both key sets have the same three signers. The deposits are locked by
/// a 2-of-3 key set, so one vote against leaves each deposit with enough
/// signers. Whether the deposit with a vote against gets swept depends on
/// whether the signers' UTXO can tolerate that vote.
#[test_case(3, false; "signers' UTXO needs every signer")]
#[test_case(2, true; "signers' UTXO tolerates one vote against")]
#[tokio::test]
async fn pending_requests_use_the_signer_utxo_key_set(
    utxo_signatures_required: u16,
    expect_rejected_deposit_swept: bool,
) {
    let mut rng = get_rng();
    let db = testing::storage::new_test_database().await;

    let context = TestContext::builder()
        .with_storage(db.clone())
        .with_mocked_clients()
        .build();
    context
        .with_bitcoin_client(|client| {
            client
                .expect_estimate_fee_rate()
                .returning(|_| Box::pin(std::future::ready(Ok(10.0))));
        })
        .await;
    context
        .state()
        .update_current_limits(SbtcLimits::unlimited());

    let signer_keys = testing::signers::generate_signer_set_public_keys(&mut rng, 3);
    let signer_set: BTreeSet<PublicKey> = signer_keys.iter().copied().collect();
    let current_key_set = testing::signers::v2_key_set(&signer_keys, 2);
    let current_signer_set = BitcoinSignerSet {
        signer_public_keys: signer_set.clone(),
        key_set: current_key_set.clone(),
    };

    // The signers' UTXO is locked by an older v2 key set of the same
    // signers, which only differs in its threshold.
    let utxo_key_set = testing::signers::v2_key_set(&signer_keys, utxo_signatures_required);
    let utxo_key_set = model::SignerKeySet::from(utxo_key_set);
    db.write_signer_key_set(&utxo_key_set).await.unwrap();
    // The deposits are locked by the current 2-of-3 key set.
    db.write_signer_key_set(&current_key_set.clone().into())
        .await
        .unwrap();

    let bitcoin_block: model::BitcoinBlock = Faker.fake_with_rng(&mut rng);
    db.write_bitcoin_block(&bitcoin_block).await.unwrap();

    let utxo_txid: model::BitcoinTxId = Faker.fake_with_rng(&mut rng);
    db.write_bitcoin_transaction(&model::BitcoinTxRef {
        block_hash: bitcoin_block.block_hash,
        txid: utxo_txid,
    })
    .await
    .unwrap();
    db.write_tx_output(&model::TxOutput {
        txid: utxo_txid,
        output_index: 0,
        script_pubkey: utxo_key_set.script_pubkey.clone(),
        amount: 500_000_000,
        output_type: model::TxOutputType::Donation,
    })
    .await
    .unwrap();

    // Every signer accepts the first deposit, while the first signer
    // votes against the second one.
    let mut deposit_outpoints = Vec::new();
    for num_votes_against in [0, 1] {
        let recipient = PrincipalData::from(StacksAddress::burn_address(false));
        let deposit_request =
            make_v2_deposit_model(&mut rng, &current_key_set, recipient, 1_000_000, 100_000);
        db.write_deposit_request(&deposit_request).await.unwrap();
        db.write_bitcoin_transaction(&model::BitcoinTxRef {
            block_hash: bitcoin_block.block_hash,
            txid: deposit_request.txid,
        })
        .await
        .unwrap();

        for (index, signer_public_key) in signer_set.iter().enumerate() {
            let decision = model::DepositSigner {
                txid: deposit_request.txid,
                output_index: deposit_request.output_index,
                signer_pub_key: *signer_public_key,
                can_accept: index >= num_votes_against,
                can_sign: true,
            };
            db.write_deposit_signer_decision(&decision).await.unwrap();
        }
        deposit_outpoints.push(deposit_request.outpoint());
    }

    let network = InMemoryNetwork::new();
    let coordinator = TxCoordinatorEventLoop {
        context: context.clone(),
        network: network.connect(),
        private_key: context.config().signer.private_key,
        context_window: 100,
        signing_round_max_duration: Duration::from_millis(100),
        bitcoin_presign_request_max_duration: Duration::from_millis(100),
        is_epoch3: true,
    };

    let bitcoin_chain_tip = model::BitcoinBlockRef::from(bitcoin_block);
    let stacks_chain_tip: model::StacksBlockHash = Faker.fake_with_rng(&mut rng);
    let requests = coordinator
        .get_pending_requests(&bitcoin_chain_tip, &stacks_chain_tip, &current_signer_set)
        .await
        .unwrap()
        .unwrap();

    // Both deposits pass the storage layer's filtering, so any difference
    // comes from packaging.
    assert_eq!(requests.deposits.len(), 2);

    // Bit `i` is set when the `i`-th signer in the sorted current signer
    // set can sign for the signers' UTXO. All three current signers are
    // in the UTXO's key set, so the low three bits are set.
    let expected_utxo_signers = InputSigners {
        signer_bitmap: BitArray::new(0b111u128.to_le_bytes()),
        signatures_required: utxo_signatures_required,
    };
    assert_eq!(requests.signer_utxo_signers, expected_utxo_signers);

    let transactions = requests.construct_transactions().unwrap();
    let swept_deposits: HashSet<_> = transactions
        .iter()
        .flat_map(|tx| tx.requests.iter().filter_map(RequestRef::as_deposit))
        .map(|deposit| deposit.outpoint)
        .collect();

    let expected_swept_deposits: HashSet<_> = deposit_outpoints
        .into_iter()
        .take(if expect_rejected_deposit_swept { 2 } else { 1 })
        .collect();
    assert_eq!(swept_deposits, expected_swept_deposits);

    testing::storage::drop_db(db).await;
}

/// Check that the coordinator skips stored deposits that we do not support.
/// These are deposits to contract names longer than 40 bytes and deposits
/// that are locked by a v1 key set.
#[tokio::test]
async fn pending_requests_skip_unsupported_deposits() {
    let mut rng = get_rng();
    let db = testing::storage::new_test_database().await;

    let context = TestContext::builder()
        .with_storage(db.clone())
        .with_mocked_clients()
        .build();
    context
        .with_bitcoin_client(|client| {
            client
                .expect_estimate_fee_rate()
                .returning(|_| Box::pin(std::future::ready(Ok(10.0))));
        })
        .await;
    context
        .state()
        .update_current_limits(SbtcLimits::unlimited());

    let signer_keys = testing::signers::generate_signer_set_public_keys(&mut rng, 3);
    let signer_set: BTreeSet<PublicKey> = signer_keys.iter().copied().collect();
    let key_set = testing::signers::v2_key_set(&signer_keys, 2);
    let model_key_set = model::SignerKeySet::from(key_set.clone());
    db.write_signer_key_set(&model_key_set).await.unwrap();
    // The same signers also have a v1 key set.
    let aggregate_key: PublicKey = Faker.fake_with_rng(&mut rng);
    let v1_key_set = testing::signers::v1_key_set(aggregate_key, &signer_keys, 2);
    db.write_signer_key_set(&v1_key_set).await.unwrap();
    let current_signer_set = BitcoinSignerSet {
        signer_public_keys: signer_set.clone(),
        key_set: key_set.clone(),
    };

    let bitcoin_block: model::BitcoinBlock = Faker.fake_with_rng(&mut rng);
    db.write_bitcoin_block(&bitcoin_block).await.unwrap();

    let utxo_txid: model::BitcoinTxId = Faker.fake_with_rng(&mut rng);
    db.write_bitcoin_transaction(&model::BitcoinTxRef {
        block_hash: bitcoin_block.block_hash,
        txid: utxo_txid,
    })
    .await
    .unwrap();
    db.write_tx_output(&model::TxOutput {
        txid: utxo_txid,
        output_index: 0,
        script_pubkey: model_key_set.script_pubkey.clone(),
        amount: 500_000_000,
        output_type: model::TxOutputType::Donation,
    })
    .await
    .unwrap();

    // Every signer accepts all three deposits. They only differ in the
    // length of their recipient's contract name and in the key set that
    // locks them, and we only support the first one.
    let issuer = StacksAddress::burn_address(false);
    let mut deposit_outpoints = Vec::new();
    for (name_length, key_set_id) in [
        (40, model_key_set.key_set_id),
        (41, model_key_set.key_set_id),
        (40, v1_key_set.key_set_id),
    ] {
        let name = "a".repeat(name_length);
        let recipient = PrincipalData::parse(&format!("{issuer}.{name}")).unwrap();
        let mut deposit_request =
            make_v2_deposit_model(&mut rng, &key_set, recipient, 1_000_000, 100_000);
        deposit_request.key_set_id = key_set_id;
        db.write_deposit_request(&deposit_request).await.unwrap();
        db.write_bitcoin_transaction(&model::BitcoinTxRef {
            block_hash: bitcoin_block.block_hash,
            txid: deposit_request.txid,
        })
        .await
        .unwrap();

        for signer_public_key in signer_set.iter() {
            let decision = model::DepositSigner {
                txid: deposit_request.txid,
                output_index: deposit_request.output_index,
                signer_pub_key: *signer_public_key,
                can_accept: true,
                can_sign: true,
            };
            db.write_deposit_signer_decision(&decision).await.unwrap();
        }
        deposit_outpoints.push(deposit_request.outpoint());
    }

    let network = InMemoryNetwork::new();
    let coordinator = TxCoordinatorEventLoop {
        context: context.clone(),
        network: network.connect(),
        private_key: context.config().signer.private_key,
        context_window: 100,
        signing_round_max_duration: Duration::from_millis(100),
        bitcoin_presign_request_max_duration: Duration::from_millis(100),
        is_epoch3: true,
    };

    let bitcoin_chain_tip = model::BitcoinBlockRef::from(bitcoin_block);
    // All three deposits are pending and accepted, so the coordinator is
    // the one that skips them.
    let pending_deposits = db
        .get_pending_accepted_deposit_requests(&bitcoin_chain_tip, 100, &signer_keys)
        .await
        .unwrap();
    assert_eq!(pending_deposits.len(), 3);

    let stacks_chain_tip: model::StacksBlockHash = Faker.fake_with_rng(&mut rng);
    let requests = coordinator
        .get_pending_requests(&bitcoin_chain_tip, &stacks_chain_tip, &current_signer_set)
        .await
        .unwrap()
        .unwrap();

    let outpoints: Vec<_> = requests.deposits.iter().map(|req| req.outpoint).collect();
    assert_eq!(outpoints, deposit_outpoints[..1]);

    testing::storage::drop_db(db).await;
}
