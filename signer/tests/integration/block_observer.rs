use std::collections::BTreeSet;
use std::collections::HashSet;
use std::ops::Deref as _;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::Ordering;
use std::time::Duration;

use bitcoin::Address;
use bitcoin::AddressType;
use bitcoin::Amount;
use bitcoin::OutPoint;
use bitcoin::consensus::encode::serialize_hex;
use bitcoincore_rpc::RpcApi as _;
use blockstack_lib::chainstate::nakamoto::NakamotoBlock;
use blockstack_lib::chainstate::nakamoto::NakamotoBlockHeader;
use clarity::types::chainstate::StacksAddress;
use clarity::vm::types::PrincipalData;
use emily_client::apis::deposit_api;
use emily_client::models::CreateDepositRequestBody;
use fake::Fake as _;
use fake::Faker;
use rand::seq::SliceRandom as _;
use sbtc::deposits::CreateDepositRequest;
use sbtc::deposits::DepositInfo;
use sbtc::deposits::DepositScriptInputs;
use sbtc::deposits::ReclaimScriptInputs;
use sbtc::testing::containers::TestContainersBuilder;
use sbtc::testing::regtest::Faucet;
use sbtc::testing::regtest::Recipient;
use signer::bitcoin::BitcoinInteract;
use signer::bitcoin::op_return::OpReturnVersion;
use signer::bitcoin::poller::BitcoinChainTipPoller;
use signer::bitcoin::utxo::DepositRequest;
use signer::bitcoin::utxo::InputSigners;
use signer::bitcoin::utxo::SbtcRequests;
use signer::bitcoin::utxo::SignerBtcState;
use signer::bitcoin::utxo::SignerUtxo;
use signer::bitcoin::utxo::SignerUtxoKeySet;
use signer::block_observer::get_signer_set_info;
use signer::context::SbtcLimits;
use signer::emily_client::EmilyInteract;
use signer::error::Error;
use signer::keys::PublicKey;
use signer::keys::SignerScriptPubKey as _;
use signer::stacks::api::SignerSetInfo;
use signer::stacks::api::StacksEpochStatus;
use signer::stacks::api::StacksInteract;
use signer::stacks::api::TenureBlockHeaders;
use signer::storage::DbWrite as _;
use signer::storage::model;
use signer::storage::model::BitcoinBlockHash;
use signer::storage::model::BitcoinBlockHeight;
use signer::storage::model::DkgSharesStatus;
use signer::storage::model::EncryptedDkgShares;
use signer::storage::model::TaprootScriptHash;
use signer::storage::model::TxOutput;
use signer::storage::model::TxOutputType;
use signer::storage::model::TxPrevout;
use signer::storage::model::TxPrevoutType;
use signer::storage::postgres::PgStore;
use signer::testing::btc::get_canonical_chain_tip;
use signer::testing::stacks::DUMMY_SORTITION_INFO;
use signer::testing::stacks::DUMMY_TENURE_INFO;

use signer::block_observer::BlockObserver;
use signer::context::Context as _;
use signer::context::SignerEvent;
use signer::context::SignerSignal;
use signer::stacks::api::StacksClient;
use signer::storage::DbRead as _;
use signer::testing;
use signer::testing::context::TestContext;
use signer::testing::context::*;
use signer::testing::get_rng;
use signer::testing::storage::model::TestData;
use signer::transaction_coordinator::should_run_dkg;
use signer::transaction_signer::assert_allow_dkg_begin;
use url::Url;

use crate::containers::BitcoinContainerExt as _;
use crate::setup::SweepAmounts;
use crate::setup::TestSignerSet;
use crate::setup::TestSweepSetup2;
use crate::setup::clean_emily_setup;
use crate::setup::fetch_canonical_bitcoin_blockchain;
use crate::setup::new_emily_setup;
use crate::transaction_coordinator::mock_reqwests_status_code_error;
use crate::utxo_construction::make_deposit_request;

/// Wait for the arrival of the BitcoinBlockObserved signal for the given
/// block hash, returning when the signal is received and panicking if not
/// received within 5 seconds.
async fn wait_for_block_observed<S, B, E>(
    ctx: &TestContext<PgStore, B, S, E>,
    block_hash: BitcoinBlockHash,
) where
    B: BitcoinInteract + Clone + Send + Sync + 'static,
    S: StacksInteract + Clone + Send + Sync + 'static,
    E: EmilyInteract + Clone + Send + Sync + 'static,
{
    let wait_duration = Duration::from_secs(5);

    let match_fn = |signal: &SignerSignal| {
        matches!(
            signal,
            SignerSignal::Event(SignerEvent::BitcoinBlockObserved(block_ref))
                if block_ref.block_hash == block_hash
        )
    };

    ctx.wait_for_signal(wait_duration, match_fn).await.unwrap();
}

/// The [`BlockObserver::load_latest_deposit_requests`] function is
/// supposed to fetch all deposit requests from Emily and persist the ones
/// that pass validation.
#[test_case::test_case(1; "one block ago")]
#[test_case::test_case(5; "five blocks ago")]
#[tokio::test]
async fn load_latest_deposit_requests_persists_requests_from_past(blocks_ago: u64) {
    // We start with the typical setup with a fresh database and context
    // with a real bitcoin core client and a real connection to our
    // database.
    let mut rng = get_rng();

    let stack = TestContainersBuilder::start_bitcoin().await;
    let bitcoin = stack.bitcoin().await;
    let rpc = bitcoin.rpc();
    let faucet = &bitcoin.get_faucet();

    let db = testing::storage::new_test_database().await;
    let ctx = TestContext::builder()
        .with_storage(db.clone())
        .with_bitcoin_client(bitcoin.get_client())
        .with_mocked_emily_client()
        .with_mocked_stacks_client()
        .build();
    ctx.state().update_current_limits(SbtcLimits::unlimited());

    // We're going to create two confirmed deposits. These deposit outputs
    // have not been spent, so the block observer should pick them up and
    // store them in the database.
    let signers = TestSignerSet::new(&mut rng);
    let amounts = [
        SweepAmounts {
            amount: 100_000,
            max_fee: 100_000,
            is_deposit: true,
        },
        SweepAmounts {
            amount: 200_000,
            max_fee: 200_000,
            is_deposit: true,
        },
    ];
    let setup = TestSweepSetup2::new_setup(signers, bitcoin.get_client(), faucet, &amounts);

    // Let's prep Emily with information about these deposits.
    ctx.with_emily_client(|client| {
        let emily_client_response = setup.emily_deposit_requests();
        client
            .expect_get_deposits()
            .times(1..)
            .returning(move || Box::pin(std::future::ready(Ok(emily_client_response.clone()))));

        client
            .expect_get_limits()
            .times(1..)
            .returning(|| Box::pin(async { Ok(SbtcLimits::unlimited()) }));
    })
    .await;

    // We need to set up the stacks client as well. We use it to fetch
    // information about the Stacks blockchain, so we need to prep it, even
    // though it isn't necessary for our test.

    let anchor = get_canonical_chain_tip(rpc);
    ctx.with_stacks_client(|client| {
        client
            .expect_get_tenure_info()
            .returning(move || Box::pin(std::future::ready(Ok(DUMMY_TENURE_INFO.clone()))));

        client.expect_get_block().returning(|_| {
            let response = Ok(NakamotoBlock {
                header: NakamotoBlockHeader::empty(),
                txs: Vec::new(),
            });
            Box::pin(std::future::ready(response))
        });

        let tenure_headers = TenureBlockHeaders::from_anchor(&anchor);

        client
            .expect_get_tenure_headers()
            .returning(move |_| Box::pin(std::future::ready(Ok(tenure_headers.clone()))));

        client.expect_get_epoch_status().returning(|| {
            Box::pin(std::future::ready(Ok(StacksEpochStatus::PostNakamoto {
                nakamoto_start_height: BitcoinBlockHeight::from(232_u32),
            })))
        });

        client.expect_get_contract_source().returning(|_, _| {
            Box::pin(async {
                Err(Error::StacksNodeResponse(
                    mock_reqwests_status_code_error(404).await,
                ))
            })
        });
    })
    .await;

    faucet.generate_blocks(blocks_ago);

    // We only proceed with the test after the BlockObserver "process" has
    // started, and we use this counter to notify us when that happens.
    let start_flag = Arc::new(AtomicBool::new(false));
    let flag = start_flag.clone();

    let bitcoin_block_source = bitcoin.start_chain_tip_poller().await;
    let block_observer = BlockObserver {
        context: ctx.clone(),
        bitcoin_block_source,
    };

    // We need at least one receiver
    let _signal = ctx.get_signal_receiver();

    // Our database shouldn't have any deposit requests. In fact, our
    // database doesn't have any blockchain data at all.
    let db2 = &ctx.storage;
    assert!(
        db2.get_bitcoin_canonical_chain_tip()
            .await
            .unwrap()
            .is_none()
    );

    tokio::spawn(async move {
        flag.store(true, Ordering::Relaxed);
        block_observer.run().await
    });

    // Wait for the task to start.
    while !start_flag.load(Ordering::SeqCst) {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    let chain_tip_info = get_canonical_chain_tip(rpc);
    let deposit_requests = db2
        .get_deposit_requests(&chain_tip_info.hash.into(), 100)
        .await
        .unwrap();

    assert!(deposit_requests.is_empty());

    // Let's generate a new block and wait for our block observer to send a
    // BitcoinBlockObserved signal.
    let chain_tip: BitcoinBlockHash = faucet.generate_blocks(1).pop().unwrap().into();

    // We need to wait for the bitcoin-core to send us all the
    // notifications so that we are up to date with the expected chain tip.
    // For that we just wait until we know that we're up-to-date
    wait_for_block_observed(&ctx, chain_tip).await;

    // Okay now lets check if we have these deposit requests in our
    // database. It should also have bitcoin blockchain data
    assert!(
        db2.get_bitcoin_canonical_chain_tip()
            .await
            .unwrap()
            .is_some()
    );
    let deposit_requests = db2.get_deposit_requests(&chain_tip, 100).await.unwrap();

    assert_eq!(deposit_requests.len(), 2);
    let req_outpoints: HashSet<OutPoint> =
        deposit_requests.iter().map(|req| req.outpoint()).collect();

    assert!(req_outpoints.contains(&setup.deposits[0].0.outpoint));
    assert!(req_outpoints.contains(&setup.deposits[1].0.outpoint));

    testing::storage::drop_db(db).await;
}

/// Integration test for bitcoin and stack blocks link.
///
/// To run this test first run:
///  - docker compose -f docker/docker-compose.yml up
/// and wait for nakamoto to kick in.
#[ignore = "This is an integration test that requires devenv running"]
#[tokio::test]
async fn link_blocks() {
    let db = testing::storage::new_test_database().await;

    let stacks_client = StacksClient::new(Url::parse("http://localhost:20443").unwrap()).unwrap();

    let ctx = TestContext::builder()
        .with_storage(db.clone())
        .with_first_bitcoin_core_client()
        .with_stacks_client(stacks_client.clone())
        .with_mocked_emily_client()
        .build();

    // No need for deposits here
    ctx.with_emily_client(|client| {
        client
            .expect_get_deposits()
            .returning(move || Box::pin(std::future::ready(Ok(vec![]))));
    })
    .await;

    let bitcoin_block_source = BitcoinChainTipPoller::start_for_regtest().await;
    let block_observer = BlockObserver {
        context: ctx.clone(),
        bitcoin_block_source,
    };

    let mut signal_rx = ctx.get_signal_receiver();
    let block_observer_handle = tokio::spawn(async move { block_observer.run().await });

    // Wait for new block; when running in devenv, it should take <30s
    loop {
        let signal = signal_rx.recv().await.expect("failed to get signal");
        if matches!(
            signal,
            SignerSignal::Event(SignerEvent::BitcoinBlockObserved(_))
        ) {
            break;
        }
    }
    block_observer_handle.abort();

    // Check blocks are linked
    let bitcoin_tip_hash = ctx
        .get_storage()
        .get_bitcoin_canonical_chain_tip()
        .await
        .expect("missing bitcoin tip")
        .expect("missing bitcoin tip");

    let stacks_tip = ctx
        .get_storage()
        .get_stacks_chain_tip(&bitcoin_tip_hash)
        .await
        .expect("error getting stacks tip")
        .expect("missing stacks tip");

    let bitcoin_tip_block = ctx
        .get_storage()
        .get_bitcoin_block(&bitcoin_tip_hash)
        .await
        .expect("missing parent block")
        .expect("missing parent block");

    assert_eq!(stacks_tip.bitcoin_anchor, bitcoin_tip_block.parent_hash);

    testing::storage::drop_db(db).await;
}

/// This test checks that the block observer writes the key set of the
/// signer set in the sbtc-registry before it processes bitcoin blocks.
///
/// A signer whose bootstrap signer set differs from the registry signer
/// set, like a new signer joining the signer set, does not know the
/// scriptPubKey locking the signers' UTXO. If the block observer wrote
/// this key set after processing blocks, then it would skip transactions
/// that pay to the registry signer set in the blocks that it backfills.
#[tokio::test]
async fn block_observer_writes_registry_key_set_before_processing_blocks() {
    let mut rng = get_rng();

    let stack = TestContainersBuilder::start_bitcoin().await;
    let bitcoin = stack.bitcoin().await;
    let rpc = bitcoin.rpc();
    let faucet = &bitcoin.get_faucet();

    let db = testing::storage::new_test_database().await;
    let ctx = TestContext::builder()
        .with_storage(db.clone())
        .with_bitcoin_client(bitcoin.get_client())
        .with_mocked_emily_client()
        .with_mocked_stacks_client()
        .build();

    // This makes the block observer read the signer set info from the
    // registry, rather than first checking whether the contracts have
    // been deployed.
    ctx.state().set_sbtc_contracts_deployed();

    // The registry signer set is a random 2-of-3 signer set, so it
    // differs from the bootstrap signer set in the config.
    let signer_set: BTreeSet<PublicKey> = std::iter::repeat_with(|| Faker.fake_with_rng(&mut rng))
        .take(3)
        .collect();
    let signer_set_info = SignerSetInfo {
        aggregate_key: model::RegistryKey::V2(Faker.fake_with_rng(&mut rng)),
        signer_set: signer_set.clone(),
        signatures_required: 2,
    };
    let key_set = sbtc::SignerKeySet::derive(signer_set.iter().map(Into::into), 2).unwrap();
    let script_pubkey = key_set.script_pubkey();
    assert_ne!(
        ctx.config().signer.bootstrap_signing_set,
        signer_set_info.signer_set
    );

    let chain_tip = get_canonical_chain_tip(rpc);
    ctx.with_stacks_client(|client| {
        client
            .expect_get_tenure_info()
            .returning(|| Box::pin(std::future::ready(Ok(DUMMY_TENURE_INFO.clone()))));
        client.expect_get_block().returning(|_| {
            let response = Ok(NakamotoBlock {
                header: NakamotoBlockHeader::empty(),
                txs: Vec::new(),
            });
            Box::pin(std::future::ready(response))
        });
        let tenure_headers = TenureBlockHeaders::from_anchor(&chain_tip);

        client
            .expect_get_tenure_headers()
            .returning(move |_| Box::pin(std::future::ready(Ok(tenure_headers.clone()))));

        client.expect_get_epoch_status().returning(|| {
            Box::pin(std::future::ready(Ok(StacksEpochStatus::PostNakamoto {
                nakamoto_start_height: BitcoinBlockHeight::from(232_u32),
            })))
        });

        client
            .expect_get_sbtc_total_supply()
            .returning(move |_| Box::pin(async move { Ok(Amount::ZERO) }));

        client
            .expect_get_current_signer_set_info()
            .returning(move |_| Box::pin(std::future::ready(Ok(Some(signer_set_info.clone())))));
    })
    .await;

    ctx.with_emily_client(|client| {
        client
            .expect_get_deposits()
            .returning(|| Box::pin(std::future::ready(Ok(vec![]))));

        client
            .expect_get_limits()
            .returning(|| Box::pin(std::future::ready(Ok(SbtcLimits::unlimited()))));
    })
    .await;

    // We make a donation to the registry signer set before the block
    // observer has processed any blocks, so the block observer will only
    // see it while backfilling.
    let donation_amount = 100_000;
    let donation_outpoint = faucet.send_to_script(donation_amount, script_pubkey.clone());
    faucet.generate_block();

    // The database is fresh, so it does not know about the key set or the
    // donation yet.
    let script_pubkey = model::ScriptPubKey::from(script_pubkey);
    assert!(!db.is_signer_script_pub_key(&script_pubkey).await.unwrap());
    assert!(fetch_output(&db, TxOutputType::Donation).await.is_empty());
    assert!(!ctx.state().registry_key_set_written());

    let start_flag = Arc::new(AtomicBool::new(false));
    let flag = start_flag.clone();

    let bitcoin_block_source = bitcoin.start_chain_tip_poller().await;
    let block_observer = BlockObserver {
        context: ctx.clone(),
        bitcoin_block_source,
    };

    let _signal_rx = ctx.get_signal_receiver();
    tokio::spawn(async move {
        flag.store(true, Ordering::Relaxed);
        block_observer.run().await
    });

    while !start_flag.load(Ordering::SeqCst) {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    let chain_tip = faucet.generate_block().into();
    wait_for_block_observed(&ctx, chain_tip).await;

    // The key set is now known, and the donation in the backfilled block
    // was recorded. The block observer will not try to write the registry
    // key set again.
    assert!(db.is_signer_script_pub_key(&script_pubkey).await.unwrap());
    assert!(ctx.state().registry_key_set_written());

    let donations = fetch_output(&db, TxOutputType::Donation).await;
    assert_eq!(donations.len(), 1);

    let TxOutput { txid, output_index, amount, .. } = donations[0];
    assert_eq!(amount, donation_amount);
    assert_eq!(output_index, donation_outpoint.vout);
    assert_eq!(txid.deref(), &donation_outpoint.txid);

    testing::storage::drop_db(db).await;
}

async fn fetch_output(db: &PgStore, output_type: TxOutputType) -> Vec<TxOutput> {
    sqlx::query_as::<_, TxOutput>(
        r#"
        SELECT
            txid
          , output_index
          , amount
          , script_pubkey
          , output_type
        FROM sbtc_signer.bitcoin_tx_outputs
        WHERE output_type = $1
        "#,
    )
    .bind(output_type)
    .fetch_all(db.pool())
    .await
    .unwrap()
}

async fn fetch_input(db: &PgStore, output_type: TxPrevoutType) -> Vec<TxPrevout> {
    sqlx::query_as::<_, TxPrevout>(
        r#"
        SELECT
            txid
          , prevout_txid
          , prevout_output_index
          , amount
          , script_pubkey
          , prevout_type
        FROM sbtc_signer.bitcoin_tx_inputs
        WHERE prevout_type = $1
        "#,
    )
    .bind(output_type)
    .fetch_all(db.pool())
    .await
    .unwrap()
}

/// The function tests that the block observer:
/// 1. picks up donations and inserts the expected rows into the
///    `bitcoin_tx_outputs` table,
/// 2. for sbtc transactions it picks out the signers' UTXO, deposits, and
///    sbtc related outputs and puts them in either the
///    `bitcoin_tx_inputs` or `bitcoin_tx_outputs` tables.
///
/// To run the test first do:
/// - make integration-env-up-ci
///
/// Then you should be good to go.
#[tokio::test]
async fn block_observer_stores_donation_and_sbtc_utxos() {
    let mut rng = get_rng();

    let stack = TestContainersBuilder::start_bitcoin().await;
    let bitcoin = stack.bitcoin().await;
    let rpc = bitcoin.rpc();
    let faucet = &bitcoin.get_faucet();

    let (emily_client, emily_tables) = new_emily_setup().await;

    let chain_tip_info = get_canonical_chain_tip(rpc);

    // 1. Create a database, an associated context for the block observer.

    let db = testing::storage::new_test_database().await;
    let ctx = TestContext::builder()
        .with_storage(db.clone())
        .with_bitcoin_client(bitcoin.get_client())
        .with_emily_client(emily_client.clone())
        .with_mocked_stacks_client()
        .build();

    ctx.state().set_sbtc_contracts_deployed();

    // The block observer reaches out to the stacks node to get the most
    // up-to-date information. We don't have stacks-core running so we mock
    // these calls.
    ctx.with_stacks_client(|client| {
        client
            .expect_get_tenure_info()
            .returning(move || Box::pin(std::future::ready(Ok(DUMMY_TENURE_INFO.clone()))));

        let chain_tip = BitcoinBlockHash::from(chain_tip_info.hash);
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

        // The signer set info is not necessary for this test.
        client
            .expect_get_current_signer_set_info()
            .returning(|_| Box::pin(std::future::ready(Ok(None))));
    })
    .await;

    // ** Step 2 **
    //
    // Start the BlockObserver
    //
    // We only proceed with the test after the process has started, and
    // we use this counter to notify us when that happens.
    let start_flag = Arc::new(AtomicBool::new(false));
    let flag = start_flag.clone();

    let bitcoin_block_source = bitcoin.start_chain_tip_poller().await;
    let block_observer = BlockObserver {
        context: ctx.clone(),
        bitcoin_block_source,
    };

    tokio::spawn(async move {
        flag.store(true, Ordering::Relaxed);
        block_observer.run().await
    });

    while !start_flag.load(Ordering::SeqCst) {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    // Let's do a sanity check that we do not have any rows in our output
    // tables.
    assert!(fetch_output(&db, TxOutputType::Donation).await.is_empty());
    assert!(
        fetch_output(&db, TxOutputType::SignersOpReturn)
            .await
            .is_empty()
    );
    assert!(
        fetch_output(&db, TxOutputType::SignersOutput)
            .await
            .is_empty()
    );
    assert!(fetch_input(&db, TxPrevoutType::Deposit).await.is_empty());
    assert!(
        fetch_input(&db, TxPrevoutType::SignersInput)
            .await
            .is_empty()
    );

    // ** Step 3 **
    //
    // Make a donation to the address controlled by signers. In this case
    // there is only one signer in the signer set.
    let signer = Recipient::new(AddressType::P2tr);

    // We need to have run DKG in order for the block observer to know
    // which addresses to filter on.
    let mut shares: EncryptedDkgShares = Faker.fake_with_rng(&mut rng);
    shares.aggregate_key = signer.keypair.public_key().into();
    shares.script_pubkey = shares.aggregate_key.signers_script_pubkey().into();
    shares.dkg_shares_status = model::DkgSharesStatus::Verified;
    db.write_encrypted_dkg_shares(&shares).await.unwrap();

    // Okay, now to make the actual donation. We send some funds to their
    // address.
    let script_pub_key = shares.script_pubkey.deref();
    let network = bitcoin::Network::Regtest;
    let address = Address::from_script(script_pub_key, network).unwrap();

    let donation_amount = 100_000;
    let donation_outpoint = faucet.send_to(donation_amount, &address);

    let chain_tip = faucet.generate_block().into();

    // Let's wait for the block observer to signal that it has finished
    // processing everything.
    wait_for_block_observed(&ctx, chain_tip).await;

    // Okay now we check whether the we have a donation. The details should
    // match what we expect. All other input and output types should not be
    // in the database.
    assert!(
        fetch_output(&db, TxOutputType::SignersOpReturn)
            .await
            .is_empty()
    );
    assert!(
        fetch_output(&db, TxOutputType::SignersOutput)
            .await
            .is_empty()
    );
    assert!(fetch_input(&db, TxPrevoutType::Deposit).await.is_empty());
    assert!(
        fetch_input(&db, TxPrevoutType::SignersInput)
            .await
            .is_empty()
    );

    let TxOutput { txid, output_index, amount, .. } =
        fetch_output(&db, TxOutputType::Donation).await[0];

    assert_eq!(amount, donation_amount);
    assert_eq!(output_index, donation_outpoint.vout);
    assert_eq!(txid.deref(), &donation_outpoint.txid);

    // ** Step 4 **
    //
    // Setup an actual deposit.
    //
    // For a real deposit we need to create a depositor and have them make
    // an actual deposit. For this step we create the sweep transaction
    // "manually".
    let depositor = Recipient::new(AddressType::P2tr);

    // Start off with some initial UTXOs to work with.
    faucet.send_to(50_000_000, &depositor.address);

    let chain_tip: BitcoinBlockHash = faucet.generate_block().into();
    wait_for_block_observed(&ctx, chain_tip).await;

    // Now lets make a deposit transaction and submit it. First we get some
    // sats.
    let depositor_utxo = depositor.get_utxos(rpc, None).pop().unwrap();

    let deposit_amount = 2_500_000;
    let max_fee = deposit_amount / 2;
    let signers_public_key = shares.aggregate_key.into();
    let (deposit_tx, deposit_request, deposit_info) = make_deposit_request(
        &depositor,
        deposit_amount,
        depositor_utxo,
        max_fee,
        signers_public_key,
    );
    rpc.send_raw_transaction(&deposit_tx).unwrap();

    // Now build the struct with the outstanding peg-in and peg-out requests.
    let requests = SbtcRequests {
        deposits: vec![deposit_request.clone()],
        withdrawals: Vec::new(),
        signer_state: SignerBtcState {
            output_key_set: SignerUtxoKeySet::V1(signers_public_key),
            utxo: db.get_signer_utxo(&chain_tip).await.unwrap().unwrap(),
            op_return_version: OpReturnVersion::V1,
            fee_rate: 10.0,
            last_fees: None,
            magic_bytes: *b"T3",
        },
        accept_threshold: 4,
        num_signers: 7,
        signer_utxo_signers: InputSigners::unconstrained(),
        sbtc_limits: SbtcLimits::unlimited(),
        max_deposits_per_bitcoin_tx: ctx.config().signer.max_deposits_per_bitcoin_tx.get(),
    };

    let mut transactions = requests.construct_transactions().unwrap();
    assert_eq!(transactions.len(), 1);
    let mut unsigned = transactions.pop().unwrap();

    // Add the signature and/or other required information to the witness data.
    signer::testing::set_witness_data(&mut unsigned, signer.keypair);

    // Does the network accept the transaction? It had better.
    rpc.send_raw_transaction(&unsigned.tx).unwrap();

    // ** Step 5 **
    //
    // Inform emily about the deposit
    let body = CreateDepositRequestBody {
        bitcoin_tx_output_index: deposit_request.outpoint.vout,
        bitcoin_txid: deposit_request.outpoint.txid.to_string(),
        deposit_script: deposit_request.deposit_script.to_hex_string(),
        reclaim_script: deposit_info.reclaim_script.to_hex_string(),
        transaction_hex: serialize_hex(&deposit_tx),
        recipient: None,
        max_fee: None,
    };
    deposit_api::create_deposit(emily_client.config(), body)
        .await
        .unwrap();

    // ** Step 6 **
    //
    // Check that the block observer populates the tables correctly
    let chain_tip: BitcoinBlockHash = faucet.generate_block().into();

    // Okay now there is a deposit, and it has been confirmed. We should
    // pick it up automatically.
    wait_for_block_observed(&ctx, chain_tip).await;

    // Okay now we should see the signers output with the expected values.
    let TxOutput { txid, output_index, amount, .. } =
        fetch_output(&db, TxOutputType::SignersOutput).await[0];

    assert_eq!(amount, unsigned.tx.output[0].value.to_sat());
    assert_eq!(output_index, 0);
    assert_eq!(txid.deref(), &unsigned.tx.compute_txid());

    // We should also pick up the OP_RETURN output.
    let TxOutput { txid, output_index, amount, .. } =
        fetch_output(&db, TxOutputType::SignersOpReturn).await[0];

    assert_eq!(amount, unsigned.tx.output[1].value.to_sat());
    assert_eq!(amount, 0);
    assert_eq!(output_index, 1);
    assert_eq!(txid.deref(), &unsigned.tx.compute_txid());

    // We should also have a row in the inputs table.
    let TxPrevout {
        txid,
        prevout_txid,
        prevout_output_index,
        amount,
        ..
    } = fetch_input(&db, TxPrevoutType::SignersInput).await[0];

    assert_eq!(amount, donation_amount);
    assert_eq!(prevout_txid.deref(), &donation_outpoint.txid);
    assert_eq!(prevout_output_index, donation_outpoint.vout);
    assert_eq!(txid.deref(), &unsigned.tx.compute_txid());

    let TxPrevout { txid, prevout_txid, amount, .. } =
        fetch_input(&db, TxPrevoutType::Deposit).await[0];

    assert_eq!(amount, deposit_amount);
    assert_eq!(prevout_txid.deref(), &deposit_tx.compute_txid());
    assert_eq!(txid.deref(), &unsigned.tx.compute_txid());

    testing::storage::drop_db(db).await;
    clean_emily_setup(emily_tables).await;
}

/// Generates a random deposit request transaction with the input amount
/// that is locked by the given aggregate key.
///
/// Note: The deposit transaction will be in the mempool when this function
/// returns.
fn generate_deposit_request<R: rand::Rng>(
    faucet: &Faucet,
    amount: u64,
    max_fee: Option<u64>,
    signers_public_key: bitcoin::XOnlyPublicKey,
    rng: &mut R,
) -> (bitcoin::Transaction, DepositRequest, DepositInfo) {
    let depositor = Recipient::new_with_rng(AddressType::P2tr, rng);
    faucet.send_to(amount + amount / 2, &depositor.address);
    faucet.generate_block();

    let utxo = depositor.get_utxos(faucet.rpc, None).pop().unwrap();
    let max_fee = max_fee.unwrap_or(amount / 2);

    let (deposit_tx, deposit_request, deposit_info) =
        make_deposit_request(&depositor, amount, utxo, max_fee, signers_public_key);

    faucet.rpc.send_raw_transaction(&deposit_tx).unwrap();
    (deposit_tx, deposit_request, deposit_info)
}

/// This tests that a new signer, when they are coming online, can
/// successfully pick up transactions given a bootstrap aggregate key when
/// there is a key rotation.
///
/// In this test we start off with a bootstrap aggregate key of the signers
/// where:
/// 1. The sweep transaction moves the signers UTXO to a new scriptPubKey,
/// 2. There are three sweep transactions confirmed within one bitcoin
///    block.
///
/// All three transactions should be picked up so long as we know the
/// scriptPubKey of the signers bootstrap UTXO. Note that we do not need to
/// worry about the signers scriptPubKey changing more than once because
/// that case is impossible.
#[tokio::test]
async fn block_observer_picks_up_chained_unordered_sweeps() {
    let stack = TestContainersBuilder::start_bitcoin().await;
    let bitcoin = stack.bitcoin().await;
    let rpc = bitcoin.rpc();
    let faucet = &bitcoin.get_faucet();

    let db = testing::storage::new_test_database().await;
    let mut rng = get_rng();

    let signer = Recipient::new_with_rng(AddressType::P2tr, &mut rng);
    let aggregate_key = signer.keypair.public_key().into();
    let signers_public_key1 = signer.keypair.x_only_public_key().0;

    // Start off with some initial UTXOs to work with.
    let signers_amount = 56_780_000;
    let signer_outpoint = faucet.send_to(signers_amount, &signer.address);
    faucet.generate_block();

    let new_signer = Recipient::new_with_rng(AddressType::P2tr, &mut rng);
    let signers_public_key2 = PublicKey::from(new_signer.keypair.public_key()).into();

    // Now lets make three deposit transactions, one for each sweep
    // transaction.
    let (_, mut deposit_request1, _) =
        generate_deposit_request(faucet, 950_000, None, signers_public_key1, &mut rng);
    let (_, mut deposit_request2, _) =
        generate_deposit_request(faucet, 875_000, None, signers_public_key2, &mut rng);
    let (_, mut deposit_request3, _) =
        generate_deposit_request(faucet, 725_000, None, signers_public_key2, &mut rng);

    // We want to construct three sweep transactions in order to
    // demonstrate that the transactions are picked up, even in the case
    // where the scriptPubKey has changed for the first one.
    deposit_request1.signer_bitmap.set(0, true);
    deposit_request2.signer_bitmap.set(1, true);
    deposit_request3.signer_bitmap.set(2, true);

    let requests = SbtcRequests {
        deposits: vec![deposit_request1, deposit_request2, deposit_request3],
        withdrawals: Vec::new(),
        signer_state: SignerBtcState {
            output_key_set: SignerUtxoKeySet::V1(signers_public_key2),
            utxo: SignerUtxo {
                outpoint: signer_outpoint,
                amount: signers_amount,
                key_set: SignerUtxoKeySet::V1(signers_public_key1),
            },
            op_return_version: OpReturnVersion::V1,
            fee_rate: 2.0,
            // This ensures that the new signer UTXO is locked by the new
            // aggregate key.
            last_fees: None,
            magic_bytes: *b"T3",
        },
        accept_threshold: 2,
        num_signers: 3,
        signer_utxo_signers: InputSigners::unconstrained(),
        sbtc_limits: SbtcLimits::unlimited(),
        max_deposits_per_bitcoin_tx: 25,
    };

    // By playing around with the votes above, we set things up so that we
    // get three transactions.
    let mut transactions = requests.construct_transactions().unwrap();
    assert_eq!(transactions.len(), 3);

    // We depend on the fact that `construct_transactions` does not sort
    // the items. In the first transaction, all inputs are locked by the
    // second key, while the other ones are locked by the new aggregate
    // key.
    //
    // TODO(1661): Technically the packager tries to sort things right now,
    // but all requests have the same number of votes against so the
    // current sorting implementation leaves the elements unchanged (we use
    // a stable sorting algorithm).
    testing::set_witness_data(&mut transactions[0], signer.keypair);
    testing::set_witness_data(&mut transactions[1], new_signer.keypair);
    testing::set_witness_data(&mut transactions[2], new_signer.keypair);

    rpc.send_raw_transaction(&transactions[0].tx).unwrap();
    rpc.send_raw_transaction(&transactions[1].tx).unwrap();
    rpc.send_raw_transaction(&transactions[2].tx).unwrap();

    let ctx = TestContext::builder()
        .with_storage(db.clone())
        .with_bitcoin_client(bitcoin.get_client())
        .with_mocked_emily_client()
        .with_mocked_stacks_client()
        .build();

    // Let's make sure the relevant tables are empty
    let sql = r#"
        SELECT COUNT(*)::INTEGER
        FROM bitcoin_tx_inputs
        WHERE prevout_type = 'signers_input'

        UNION ALL

        SELECT COUNT(*)::INTEGER
        FROM bitcoin_tx_inputs
        WHERE prevout_type = 'deposit'

        UNION ALL

        SELECT COUNT(*)::INTEGER
        FROM bitcoin_tx_outputs
        WHERE output_type = 'signers_output'"#;

    let num_rows = sqlx::query_scalar::<_, i32>(sql)
        .fetch_all(db.pool())
        .await
        .unwrap();

    assert_eq!(num_rows[0], 0);
    assert_eq!(num_rows[1], 0);
    assert_eq!(num_rows[2], 0);
    assert_eq!(num_rows.len(), 3);

    // Let's generate a new block with the sweep transactions and feed it
    // to the block observer
    let block_hash = faucet.generate_block();
    let block_info = ctx.bitcoin_client.get_block(&block_hash).unwrap().unwrap();

    // We need to make sure that we populate the `bitcoin_blocks` table.
    let db_block = model::BitcoinBlock::from(&block_info);
    db.write_bitcoin_block(&db_block).await.unwrap();

    let mut transactions = block_info.transactions;
    transactions.shuffle(&mut rng);

    signer::block_observer::extract_sbtc_transactions(
        &db,
        Some(aggregate_key),
        block_hash,
        &transactions,
    )
    .await
    .unwrap();

    // Okay, now the tables should be populated with all three
    // transactions.
    let num_rows = sqlx::query_scalar::<_, i32>(sql)
        .fetch_all(db.pool())
        .await
        .unwrap();

    assert_eq!(num_rows[0], 3);
    assert_eq!(num_rows[1], 3);
    assert_eq!(num_rows[2], 3);

    testing::storage::drop_db(db).await;
}

#[test_case::test_case(false, SbtcLimits::unlimited(); "no contracts, default limits")]
#[test_case::test_case(false, SbtcLimits::new(Some(bitcoin::Amount::from_sat(1_000)), None, None, None, None, None, None, None); "no contracts, total cap limit")]
#[test_case::test_case(true, SbtcLimits::unlimited(); "deployed contracts, default limits")]
#[test_case::test_case(true, SbtcLimits::new(Some(bitcoin::Amount::from_sat(1_000)), None, None, None, None, None, None, None); "deployed contracts, total cap limit")]
#[tokio::test]
async fn block_observer_handles_update_limits(deployed: bool, sbtc_limits: SbtcLimits) {
    // We start with the typical setup with a fresh database and context
    // with a real bitcoin core client and a real connection to our
    // database.
    let stack = TestContainersBuilder::start_bitcoin().await;
    let bitcoin = stack.bitcoin().await;
    let rpc = bitcoin.rpc();
    let faucet = &bitcoin.get_faucet();

    let db = testing::storage::new_test_database().await;
    let ctx = TestContext::builder()
        .with_storage(db.clone())
        .with_bitcoin_client(bitcoin.get_client())
        .with_mocked_emily_client()
        .with_mocked_stacks_client()
        .build();

    // We need to set up the stacks client as well. We use it to fetch
    // information about the Stacks blockchain, so we need to prep it, even
    // though it isn't necessary for our test.
    let chain_tip = get_canonical_chain_tip(rpc);
    let db2 = db.clone();
    ctx.with_stacks_client(|client| {
        client
            .expect_get_tenure_info()
            .returning(move || Box::pin(std::future::ready(Ok(DUMMY_TENURE_INFO.clone()))));
        client.expect_get_block().returning(|_| {
            let response = Ok(NakamotoBlock {
                header: NakamotoBlockHeader::empty(),
                txs: Vec::new(),
            });
            Box::pin(std::future::ready(response))
        });

        let tenure_headers = TenureBlockHeaders::from_anchor(&chain_tip);

        client
            .expect_get_tenure_headers()
            .returning(move |_| Box::pin(std::future::ready(Ok(tenure_headers.clone()))));

        client.expect_get_epoch_status().returning(|| {
            Box::pin(std::future::ready(Ok(StacksEpochStatus::PostNakamoto {
                nakamoto_start_height: BitcoinBlockHeight::from(232_u32),
            })))
        });

        // The coordinator broadcasts a rotate keys transaction if it is
        // not up-to-date with their view of the current aggregate key. The
        // response of here means that the stacks node has a record of a
        // rotate keys contract call being executed once we have verified
        // shares.
        client
            .expect_get_current_signer_set_info()
            .returning(move |_| {
                let db = db2.clone();
                Box::pin(async move {
                    let shares = db.get_latest_verified_dkg_shares().await?;
                    Ok(shares.map(SignerSetInfo::from))
                })
            });
    })
    .await;

    ctx.with_emily_client(|client| {
        client
            .expect_get_deposits()
            .returning(move || Box::pin(std::future::ready(Ok(vec![]))));
    })
    .await;

    // Now we do the actual test case setup.

    ctx.with_emily_client(|client| {
        client
            .expect_get_limits()
            .once()
            .returning(move || Box::pin(std::future::ready(Ok(sbtc_limits.clone()))));
    })
    .await;

    if deployed {
        ctx.with_stacks_client(move |client| {
            client
                .expect_get_sbtc_total_supply()
                .returning(|_| Box::pin(std::future::ready(Ok(Amount::from_sat(1)))));
        })
        .await;
        ctx.state().set_sbtc_contracts_deployed();
    } else {
        ctx.with_stacks_client(|client| {
            client.expect_get_sbtc_total_supply().returning(|_| {
                // The real error is `UnexpectedStacksResponse`: error decoding
                // response body: missing field `result` at line 1 column 108
                Box::pin(std::future::ready(Err(Error::InvalidStacksResponse(""))))
            });
            client.expect_get_contract_source().returning(|_, _| {
                Box::pin(async {
                    Err(Error::StacksNodeResponse(
                        mock_reqwests_status_code_error(404).await,
                    ))
                })
            });
        })
        .await;
    }

    // We only proceed with the test after the BlockObserver "process" has
    // started, and we use this counter to notify us when that happens.
    let start_flag = Arc::new(AtomicBool::new(false));
    let flag = start_flag.clone();

    let bitcoin_block_source = bitcoin.start_chain_tip_poller().await;
    let block_observer = BlockObserver {
        context: ctx.clone(),
        bitcoin_block_source,
    };

    let _signal = ctx.get_signal_receiver();

    tokio::spawn(async move {
        flag.store(true, Ordering::Relaxed);
        block_observer.run().await
    });

    // Wait for the task to start.
    while !start_flag.load(Ordering::SeqCst) {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    // Let's generate a new block and wait for our block observer to send a
    // BitcoinBlockObserved signal.
    let expected_tip = faucet.generate_block().into();

    wait_for_block_observed(&ctx, expected_tip).await;

    // If we pass the above without panicking it should be fine, this is just a
    // sanity check.
    let db_chain_tip = db
        .get_bitcoin_canonical_chain_tip()
        .await
        .expect("cannot get chain tip");
    assert_eq!(db_chain_tip, Some(expected_tip));

    testing::storage::drop_db(db).await;
}

#[tokio::test]
async fn next_headers_to_process_gets_all_headers() {
    // We start with the typical setup with a fresh database and context
    // with a real bitcoin core client and a real connection to our
    // database.
    const START_HEIGHT: u64 = 103;

    let stack = TestContainersBuilder::start_bitcoin().await;
    let bitcoin = stack.bitcoin().await;
    let faucet = &bitcoin.get_faucet();

    let db = testing::storage::new_test_database().await;

    let ctx = TestContext::builder()
        .with_storage(db.clone())
        .modify_settings(|settings| {
            settings.signer.sbtc_bitcoin_start_height = Some(START_HEIGHT.into())
        })
        .with_bitcoin_client(bitcoin.get_client())
        .with_mocked_emily_client()
        .with_mocked_stacks_client()
        .build();

    // We set the start height to 103 above but only starts with 101
    // blocks, so we need to create two more blocks.
    let chain_tip = faucet.generate_blocks(2)[1];

    let block_observer = BlockObserver {
        context: ctx.clone(),
        bitcoin_block_source: (),
    };

    let headers = block_observer
        .next_headers_to_process(chain_tip)
        .await
        .unwrap();
    assert!(!headers.is_empty());

    // The headers should be sorted by block height ascending, let's
    // check.
    let mut sorted_headers = headers.clone();
    sorted_headers.sort_by_key(|header| header.height);
    assert_eq!(headers, sorted_headers);

    let start_height = ctx.state().get_sbtc_bitcoin_start_height();
    assert_eq!(start_height, START_HEIGHT.into());
    assert_eq!(START_HEIGHT, *headers[0].height);
    assert_eq!(headers.last().map(|header| header.hash), Some(chain_tip));

    // Let's make sure that if we generate a new block, that we
    // `next_headers_to_process` picks up the new block headers all the way
    // back to the start height.
    let chain_tip = faucet.generate_blocks(1)[0];

    let headers2 = block_observer
        .next_headers_to_process(chain_tip)
        .await
        .unwrap();
    assert_eq!(START_HEIGHT, *headers[0].height);
    assert_eq!(headers2.len(), headers.len() + 1);
    assert_eq!(headers2.last().map(|header| header.hash), Some(chain_tip));

    testing::storage::drop_db(db).await;
}

#[tokio::test]
async fn next_headers_to_process_ignores_known_headers() {
    // We start with the typical setup with a fresh database and context
    // with a real bitcoin core client and a real connection to our
    // database.
    let stack = TestContainersBuilder::start_bitcoin().await;
    let bitcoin = stack.bitcoin().await;
    let rpc = bitcoin.rpc();

    let db = testing::storage::new_test_database().await;
    let context = TestContext::builder()
        .with_storage(db.clone())
        .with_bitcoin_client(bitcoin.get_client())
        .with_mocked_emily_client()
        .with_mocked_stacks_client()
        .build();

    let block_observer = BlockObserver {
        context,
        bitcoin_block_source: (),
    };

    let chain_tip_block_hash = rpc.get_best_block_hash().unwrap();
    let headers = block_observer
        .next_headers_to_process(chain_tip_block_hash)
        .await
        .unwrap();
    let last_header = headers.last().map(|header| header.hash);

    assert_eq!(last_header, Some(chain_tip_block_hash));

    // Okay let's make sure that we don't get blocks that are already
    // known.
    let chain_tip_header = headers.last().cloned().unwrap();
    let block = model::BitcoinBlock::from(chain_tip_header);
    db.write_bitcoin_block(&block).await.unwrap();

    // We know about the chain tip now, so we should return an empty vector
    // of next headers to processes.
    let headers = block_observer
        .next_headers_to_process(chain_tip_block_hash)
        .await
        .unwrap();
    assert!(headers.is_empty());

    testing::storage::drop_db(db).await;
}

/// The [`get_signer_set_info`] function is supposed to fetch the signing
/// set that is in the sbtc-registry by querying the stacks node if the
/// smart contracts have been deployed and returning None if they have not
/// or if the smart contract contains only null data.
#[tokio::test]
async fn get_signer_set_info_checks_for_contract_deployment() {
    let db = testing::storage::new_test_database().await;

    let mut rng = get_rng();

    let ctx = TestContext::builder()
        .with_storage(db.clone())
        .with_mocked_clients()
        .build();

    // We need stacks blocks for the rotate-keys transactions.
    let test_params = testing::storage::model::Params {
        num_bitcoin_blocks: 10,
        num_stacks_blocks_per_bitcoin_block: 1,
        num_deposit_requests_per_block: 0,
        num_withdraw_requests_per_block: 0,
        num_signers_per_request: 0,
        consecutive_blocks: false,
    };
    let test_data = TestData::generate(&mut rng, &[], &test_params);
    test_data.write_to(&db).await;

    let signer_set_info: SignerSetInfo = Faker.fake_with_rng(&mut rng);
    let signer_set_info2 = signer_set_info.clone();
    ctx.with_stacks_client(|client| {
        client
            .expect_get_current_signer_set_info()
            .returning(move |_| Box::pin(std::future::ready(Ok(Some(signer_set_info2.clone())))));

        client.expect_get_contract_source().returning(|_, _| {
            Box::pin(async {
                Err(Error::StacksNodeResponse(
                    mock_reqwests_status_code_error(404).await,
                ))
            })
        });
    })
    .await;

    let info = get_signer_set_info(&ctx).await.unwrap();
    assert!(info.is_none());

    // Alright, now we set that the contracts have been deployed, so we no
    // longer ask the stacks node about whether the they have been deployed
    // or not and just query the smart contract.
    ctx.state().set_sbtc_contracts_deployed();
    let info = get_signer_set_info(&ctx).await.unwrap().unwrap();

    assert_eq!(signer_set_info, info);

    testing::storage::drop_db(db).await;
}

/// This test checks that the signer state is updated with the latest the
/// sbtc limits, current signer set, and current aggregate key after the
/// block observer processes a bitcoin block.
#[tokio::test]
async fn block_observer_updates_state_after_observing_bitcoin_block() {
    let mut rng = get_rng();
    // We start with the typical setup with a fresh database and context
    // with a real bitcoin core client and a real connection to our
    // database.
    let stack = TestContainersBuilder::start_bitcoin().await;
    let bitcoin = stack.bitcoin().await;
    let rpc = bitcoin.rpc();
    let faucet = &bitcoin.get_faucet();

    let db = testing::storage::new_test_database().await;
    let ctx = TestContext::builder()
        .with_storage(db.clone())
        .with_bitcoin_client(bitcoin.get_client())
        .with_mocked_emily_client()
        .with_mocked_stacks_client()
        .build();

    // We need to set up the stacks client as well. We use it to fetch
    // information about the Stacks blockchain, so we need to prep it, even
    // though it isn't necessary for our test.
    let db2 = db.clone();
    let chain_tip = get_canonical_chain_tip(rpc);
    ctx.with_stacks_client(|client| {
        client
            .expect_get_tenure_info()
            .returning(|| Box::pin(std::future::ready(Ok(DUMMY_TENURE_INFO.clone()))));
        client.expect_get_block().returning(|_| {
            let response = Ok(NakamotoBlock {
                header: NakamotoBlockHeader::empty(),
                txs: Vec::new(),
            });
            Box::pin(std::future::ready(response))
        });
        let tenure_headers = TenureBlockHeaders::from_anchor(&chain_tip);

        client
            .expect_get_tenure_headers()
            .returning(move |_| Box::pin(std::future::ready(Ok(tenure_headers.clone()))));

        client.expect_get_epoch_status().returning(|| {
            Box::pin(std::future::ready(Ok(StacksEpochStatus::PostNakamoto {
                nakamoto_start_height: BitcoinBlockHeight::from(232_u32),
            })))
        });

        client
            .expect_get_sbtc_total_supply()
            .returning(move |_| Box::pin(async move { Ok(Amount::ZERO) }));

        client
            .expect_get_current_signer_set_info()
            .returning(move |_| {
                let db2 = db2.clone();

                Box::pin(async move {
                    let info = db2.get_latest_verified_dkg_shares().await?;
                    Ok(info.map(Into::into))
                })
            });

        client.expect_get_contract_source().returning(|_, _| {
            Box::pin(async {
                Err(Error::StacksNodeResponse(
                    mock_reqwests_status_code_error(404).await,
                ))
            })
        });
    })
    .await;

    ctx.with_emily_client(|client| {
        client
            .expect_get_deposits()
            .returning(|| Box::pin(std::future::ready(Ok(vec![]))));

        client
            .expect_get_limits()
            .returning(|| Box::pin(std::future::ready(Ok(SbtcLimits::unlimited()))));
    })
    .await;

    // We only proceed with the test after the BlockObserver "process" has
    // started, and we use this counter to notify us when that happens.
    let start_flag = Arc::new(AtomicBool::new(false));
    let flag = start_flag.clone();

    let bitcoin_block_source = bitcoin.start_chain_tip_poller().await;
    let block_observer = BlockObserver {
        context: ctx.clone(),
        bitcoin_block_source,
    };

    // In this test the signer set public keys start empty. When running
    // the signer binary the signer starts as the bootstrap signing set.
    // Also, the sbtc limits start off as "zero" and then get updated by
    // the block observer.
    let state = ctx.state();
    assert_eq!(state.get_current_limits(), SbtcLimits::zero());
    assert!(state.registry_signer_set_info().is_none());

    tokio::spawn(async move {
        flag.store(true, Ordering::Relaxed);
        block_observer.run().await
    });

    // Wait for the task to start.
    while !start_flag.load(Ordering::SeqCst) {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    // Let's generate a new block and wait for our block observer to send a
    // BitcoinBlockObserved signal.
    let chain_tip = faucet.generate_block().into();

    wait_for_block_observed(&ctx, chain_tip).await;

    // If we pass the above without panicking it should be fine, this is just a
    // sanity check.
    let db_chain_tip = db
        .get_bitcoin_canonical_chain_tip()
        .await
        .expect("cannot get chain tip");
    assert_eq!(db_chain_tip, Some(chain_tip));

    // There is no aggregate key since there aren't any key rotation
    // contract calls and no DKG shares. But the current signer set should
    // be the bootstrap signing set now.
    assert_eq!(state.get_current_limits(), SbtcLimits::unlimited());
    assert!(state.registry_signer_set_info().is_none());

    // Okay now we're going to show what happens if we the stacks node has
    // received a key-rotation contract call. However, we are mocking
    // stacks and using entries in the DKG shares table as a proxy for the
    // key rotation contract call.
    let mut dkg_shares: EncryptedDkgShares = Faker.fake_with_rng(&mut rng);
    dkg_shares.dkg_shares_status = model::DkgSharesStatus::Verified;

    db.write_encrypted_dkg_shares(&dkg_shares).await.unwrap();
    // We need to set this to true so that the block observer updates the
    // signer state with the correct signer set info.
    ctx.state().set_sbtc_contracts_deployed();

    // Let's generate a new block and wait for our block observer to send a
    // BitcoinBlockObserved signal.
    let chain_tip = faucet.generate_block().into();

    wait_for_block_observed(&ctx, chain_tip).await;

    let db_chain_tip = db
        .get_bitcoin_canonical_chain_tip()
        .await
        .expect("cannot get chain tip");
    assert_eq!(db_chain_tip, Some(chain_tip));

    // We expect the signer state to be the same as what is in the rotate
    // keys event in the database.
    let signer_set = dkg_shares.signer_set_public_keys();
    let signer_set_info = state.registry_signer_set_info().unwrap();
    assert_eq!(state.get_current_limits(), SbtcLimits::unlimited());
    assert_eq!(
        signer_set_info.aggregate_key,
        dkg_shares.aggregate_key.into()
    );
    assert_eq!(
        signer_set_info.signatures_required,
        dkg_shares.signature_share_threshold
    );
    assert_eq!(signer_set_info.signer_set, signer_set);

    testing::storage::drop_db(db).await;
}

/// This test checks that the block observer correctly update the state of
/// pending DKG shares once they exit the verification window
#[tokio::test]
async fn block_observer_updates_dkg_shares_after_observing_bitcoin_block() {
    let mut rng = get_rng();
    // We start with the typical setup with a fresh database and context
    // with a real bitcoin core client and a real connection to our
    // database.
    let stack = TestContainersBuilder::start_bitcoin().await;
    let bitcoin = stack.bitcoin().await;
    let rpc = bitcoin.rpc();
    let faucet = &bitcoin.get_faucet();

    let db = testing::storage::new_test_database().await;
    let verification_window = 5;
    let ctx = TestContext::builder()
        .modify_settings(|config| config.signer.dkg_verification_window = verification_window)
        .with_storage(db.clone())
        .with_bitcoin_client(bitcoin.get_client())
        .with_mocked_emily_client()
        .with_mocked_stacks_client()
        .build();

    // We backfill the blockchain data in the database so that the block
    // observer doesn't need do it, speeding up the test.
    fetch_canonical_bitcoin_blockchain(&db, rpc).await;

    // We need to set up the stacks client as well. We use it to fetch
    // information about the Stacks blockchain, so we need to prep it, even
    // though it isn't necessary for our test.
    let chain_tip = get_canonical_chain_tip(rpc);

    ctx.with_stacks_client(|client| {
        client
            .expect_get_tenure_info()
            .returning(|| Box::pin(std::future::ready(Ok(DUMMY_TENURE_INFO.clone()))));
        client.expect_get_block().returning(|_| {
            let response = Ok(NakamotoBlock {
                header: NakamotoBlockHeader::empty(),
                txs: Vec::new(),
            });
            Box::pin(std::future::ready(response))
        });
        let tenure_headers = TenureBlockHeaders::from_anchor(&chain_tip);

        client
            .expect_get_tenure_headers()
            .returning(move |_| Box::pin(std::future::ready(Ok(tenure_headers.clone()))));

        client.expect_get_epoch_status().returning(|| {
            Box::pin(std::future::ready(Ok(StacksEpochStatus::PostNakamoto {
                nakamoto_start_height: BitcoinBlockHeight::from(232_u32),
            })))
        });

        client.expect_get_contract_source().returning(|_, _| {
            Box::pin(async {
                Err(Error::StacksNodeResponse(
                    mock_reqwests_status_code_error(404).await,
                ))
            })
        });
    })
    .await;

    ctx.with_emily_client(|client| {
        client
            .expect_get_deposits()
            .returning(|| Box::pin(std::future::ready(Ok(vec![]))));

        client
            .expect_get_limits()
            .returning(|| Box::pin(std::future::ready(Ok(SbtcLimits::unlimited()))));
    })
    .await;

    // We only proceed with the test after the BlockObserver "process" has
    // started, and we use this counter to notify us when that happens.
    let start_flag = Arc::new(AtomicBool::new(false));
    let flag = start_flag.clone();

    let bitcoin_block_source = bitcoin.start_chain_tip_poller().await;
    let block_observer = BlockObserver {
        context: ctx.clone(),
        bitcoin_block_source,
    };

    // In this test the signer set public keys start empty. When running
    // the signer binary the signer starts as the bootstrap signing set.
    // Also, the sbtc limits start off as "zero" and then get updated by
    // the block observer.
    let state = ctx.state();
    assert_eq!(state.get_current_limits(), SbtcLimits::zero());
    assert!(state.registry_signer_set_info().is_none());

    let storage = ctx.get_storage();

    // Initially, we have no dkg shares
    let shares = storage.get_latest_encrypted_dkg_shares().await;
    assert!(shares.unwrap().is_none());

    tokio::spawn(async move {
        flag.store(true, Ordering::Relaxed);
        block_observer.run().await
    });

    // Wait for the task to start.
    while !start_flag.load(Ordering::SeqCst) {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    // Let's generate a new block and wait for our block observer to send a
    // BitcoinBlockObserved signal.
    let chain_tip = faucet.generate_block().into();

    wait_for_block_observed(&ctx, chain_tip).await;

    // If we pass the above without panicking it should be fine, this is just a
    // sanity check.
    let db_chain_tip = db
        .get_bitcoin_canonical_chain_tip_ref()
        .await
        .expect("cannot get chain tip")
        .expect("missing chain tip");
    assert_eq!(db_chain_tip.block_hash, chain_tip);

    // Still no dkg shares
    assert!(
        storage
            .get_latest_encrypted_dkg_shares()
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(storage.get_encrypted_dkg_shares_count().await.unwrap(), 0);

    // Signers and coordinator should allow DKG
    assert!(should_run_dkg(&ctx, &db_chain_tip).await.unwrap());
    assert!(assert_allow_dkg_begin(&ctx, &db_chain_tip).await.is_ok());

    // Okay now let's add in some DKG shares into the database.
    let mut dkg_shares: EncryptedDkgShares = Faker.fake_with_rng(&mut rng);
    dkg_shares.started_at_bitcoin_block_height = db_chain_tip.block_height;
    dkg_shares.dkg_shares_status = DkgSharesStatus::Unverified;

    db.write_encrypted_dkg_shares(&dkg_shares).await.unwrap();

    // Now we have a DKG shares entry
    assert_eq!(storage.get_encrypted_dkg_shares_count().await.unwrap(), 1);
    // We want to make sure that we don't allow DKG because of the signer
    // set info being unset, so we set it now.
    prevent_dkg_on_changed_signer_set_info(&ctx, dkg_shares.aggregate_key);

    // Signers and coordinator should NOT allow DKG
    assert!(!should_run_dkg(&ctx, &db_chain_tip).await.unwrap());
    assert!(assert_allow_dkg_begin(&ctx, &db_chain_tip).await.is_err());

    // While in the verification window, we expect the share to stay in pending
    for _ in 0..verification_window {
        let chain_tip = faucet.generate_block().into();

        wait_for_block_observed(&ctx, chain_tip).await;

        // Check that the chain tip has been updated (sanity check)
        let db_chain_tip = db
            .get_bitcoin_canonical_chain_tip_ref()
            .await
            .expect("cannot get chain tip")
            .expect("missing chain tip");
        assert_eq!(db_chain_tip.block_hash, chain_tip);

        let latest_dkg = storage
            .get_latest_encrypted_dkg_shares()
            .await
            .expect("cannot get latest dkg shares")
            .expect("missing latest dkg shares");
        assert_eq!(latest_dkg, dkg_shares);
        assert_eq!(storage.get_encrypted_dkg_shares_count().await.unwrap(), 1);

        // Signers and coordinator should NOT allow DKG
        assert!(!should_run_dkg(&ctx, &db_chain_tip).await.unwrap());
        assert!(assert_allow_dkg_begin(&ctx, &db_chain_tip).await.is_err());
    }

    // With this block we exit the verification window
    let chain_tip = faucet.generate_block().into();

    wait_for_block_observed(&ctx, chain_tip).await;

    // Check that the chain tip has been updated (sanity check)
    let db_chain_tip = db
        .get_bitcoin_canonical_chain_tip_ref()
        .await
        .expect("cannot get chain tip")
        .expect("missing chain tip");
    assert_eq!(db_chain_tip.block_hash, chain_tip);

    let latest_dkg = storage
        .get_latest_encrypted_dkg_shares()
        .await
        .expect("cannot get latest dkg shares")
        .expect("missing latest dkg shares");

    // And now the DKG shares should be marked as failed
    assert_eq!(latest_dkg.dkg_shares_status, DkgSharesStatus::Failed);
    assert_eq!(storage.get_encrypted_dkg_shares_count().await.unwrap(), 0);

    // Signers and coordinator should allow again DKG
    assert!(should_run_dkg(&ctx, &db_chain_tip).await.unwrap());
    assert!(assert_allow_dkg_begin(&ctx, &db_chain_tip).await.is_ok());

    testing::storage::drop_db(db).await;
}

#[test_log::test(tokio::test)]
async fn block_observer_ignores_coinbase() {
    let mut rng = get_rng();

    let stack = TestContainersBuilder::start_bitcoin().await;
    let bitcoin = stack.bitcoin().await;
    let rpc = bitcoin.rpc();
    let faucet = &bitcoin.get_faucet();

    let (emily_client, emily_tables) = new_emily_setup().await;

    // Generate a block to ensure we start with an empty mempool
    faucet.generate_block();

    let chain_tip_info = get_canonical_chain_tip(rpc);

    // 1. Create a database, an associated context for the block observer.

    let db = testing::storage::new_test_database().await;
    let ctx = TestContext::builder()
        .with_storage(db.clone())
        .with_bitcoin_client(bitcoin.get_client())
        .with_emily_client(emily_client.clone())
        .with_mocked_stacks_client()
        .build();

    let _signal = ctx.get_signal_receiver();
    // The block observer reaches out to the stacks node to get the most
    // up-to-date information. We don't have stacks-core running so we mock
    // these calls.
    ctx.with_stacks_client(|client| {
        client
            .expect_get_tenure_info()
            .returning(move || Box::pin(std::future::ready(Ok(DUMMY_TENURE_INFO.clone()))));

        let chain_tip = BitcoinBlockHash::from(chain_tip_info.hash);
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

        client.expect_get_contract_source().returning(|_, _| {
            Box::pin(async {
                Err(Error::StacksNodeResponse(
                    mock_reqwests_status_code_error(404).await,
                ))
            })
        });
    })
    .await;

    // ** Step 2 **
    //
    // Start the BlockObserver
    //
    // We only proceed with the test after the process has started, and
    // we use this counter to notify us when that happens.
    let start_flag = Arc::new(AtomicBool::new(false));
    let flag = start_flag.clone();

    let bitcoin_block_source = bitcoin.start_chain_tip_poller().await;
    let block_observer = BlockObserver {
        context: ctx.clone(),
        bitcoin_block_source,
    };

    tokio::spawn(async move {
        flag.store(true, Ordering::Relaxed);
        block_observer.run().await
    });

    while !start_flag.load(Ordering::SeqCst) {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    // Let's do a sanity check that we do not have any donation or deposit.
    assert!(fetch_output(&db, TxOutputType::Donation).await.is_empty());
    assert!(fetch_input(&db, TxPrevoutType::Deposit).await.is_empty());

    // ** Step 3 **
    //
    // Create a coinbase tx sending funds to the signers. In this case there is
    // only one signer in the signer set.
    let signer = Recipient::new(AddressType::P2tr);

    // We need to have run DKG in order for the block observer to know
    // which addresses to filter on.
    let mut shares: EncryptedDkgShares = Faker.fake_with_rng(&mut rng);
    shares.aggregate_key = signer.keypair.public_key().into();
    shares.script_pubkey = shares.aggregate_key.signers_script_pubkey().into();
    shares.dkg_shares_status = model::DkgSharesStatus::Verified;
    db.write_encrypted_dkg_shares(&shares).await.unwrap();

    // Okay, now to make the actual coinbase donation. We send some funds to
    // their address.
    let script_pub_key = shares.script_pubkey.deref();
    let address = Address::from_script(script_pub_key, bitcoin::Network::Regtest).unwrap();

    // We include also another donation to ensure we correctly process the block
    let donation_amount = 123_456;
    let donation_outpoint = faucet.send_to(donation_amount, &address);

    let chain_tip = rpc.generate_to_address(1, &address).unwrap().pop().unwrap();

    // Let's wait for the block observer to signal that it has finished
    // processing everything.
    wait_for_block_observed(&ctx, chain_tip.into()).await;

    // Okay now we check we ignored the coinbase donation but processed the
    // block as expected and have the second donation.
    let donations = fetch_output(&db, TxOutputType::Donation).await;
    assert_eq!(donations.len(), 1);
    let TxOutput { txid, output_index, amount, .. } = donations[0];

    assert_eq!(amount, donation_amount);
    assert_eq!(output_index, donation_outpoint.vout);
    assert_eq!(txid.deref(), &donation_outpoint.txid);

    // ** Step 4 **
    //
    // Create a deposit from coinbase.

    // First, we also send a donation (that will end up in the same block as the
    // deposit) to ensure we process the block just fine.
    let donation_amount_2 = 123_456 + 1;
    let donation_outpoint_2 = faucet.send_to(donation_amount_2, &address);

    let max_fee = 100_042;
    let signers_public_key = shares.aggregate_key.into();
    let (deposit_tx, deposit_request, deposit_info) =
        make_coinbase_deposit_request(rpc, max_fee, signers_public_key);

    let chain_tip = get_canonical_chain_tip(rpc).hash;
    // `make_coinbase_deposit_request` will generate a block, ensure we process
    // it just fine.
    wait_for_block_observed(&ctx, chain_tip.into()).await;

    // ** Step 5 **
    //
    // Inform emily about the deposit
    let body = CreateDepositRequestBody {
        bitcoin_tx_output_index: deposit_request.outpoint.vout,
        bitcoin_txid: deposit_request.outpoint.txid.to_string(),
        deposit_script: deposit_request.deposit_script.to_hex_string(),
        reclaim_script: deposit_info.reclaim_script.to_hex_string(),
        transaction_hex: serialize_hex(&deposit_tx),
        recipient: None,
        max_fee: None,
    };
    deposit_api::create_deposit(emily_client.config(), body)
        .await
        .unwrap();

    // ** Step 6 **
    //
    // Check that the block observer populates the tables correctly
    let chain_tip = faucet.generate_block().into();

    // Okay now there is a deposit, and it has been confirmed. We should
    // pick it up automatically.
    wait_for_block_observed(&ctx, chain_tip).await;

    // We should have two donations if we processed both blocks correctly
    let donations = fetch_output(&db, TxOutputType::Donation).await;
    assert_eq!(donations.len(), 2);

    let TxOutput { txid, output_index, amount, .. } = donations[0];
    assert_eq!(amount, donation_amount);
    assert_eq!(output_index, donation_outpoint.vout);
    assert_eq!(txid.deref(), &donation_outpoint.txid);

    let TxOutput { txid, output_index, amount, .. } = donations[1];
    assert_eq!(amount, donation_amount_2);
    assert_eq!(output_index, donation_outpoint_2.vout);
    assert_eq!(txid.deref(), &donation_outpoint_2.txid);

    // But we should have no deposits
    assert!(fetch_input(&db, TxPrevoutType::Deposit).await.is_empty());

    // Since the deposit check is buried in the logs, we also manually check
    // that the deposit request validation in the block observer failed as
    // expected.
    let request = CreateDepositRequest {
        outpoint: deposit_request.outpoint,
        reclaim_script: deposit_info.reclaim_script,
        deposit_script: deposit_request.deposit_script.clone(),
        recipient: None,
        max_fee: None,
    };
    let bitcoin_client = ctx.get_bitcoin_client();
    let validate_result =
        signer::block_observer::DepositRequestValidator::validate(&request, &bitcoin_client, false);
    match validate_result.await {
        Err(Error::BitcoinTxCoinbase(tx)) if tx == deposit_request.outpoint.txid => {}
        _ => panic!("Expected a err, got something else"),
    }

    testing::storage::drop_db(db).await;
    clean_emily_setup(emily_tables).await;
}

fn make_coinbase_deposit_request(
    rpc: &bitcoincore_rpc::Client,
    max_fee: u64,
    signers_public_key: bitcoin::XOnlyPublicKey,
) -> (
    bitcoin::Transaction,
    signer::bitcoin::utxo::DepositRequest,
    sbtc::deposits::DepositInfo,
) {
    let deposit_inputs = DepositScriptInputs {
        signers_public_key,
        max_fee,
        recipient: PrincipalData::from(StacksAddress::burn_address(false)),
    };
    let reclaim_inputs = ReclaimScriptInputs::try_new(50, bitcoin::ScriptBuf::new()).unwrap();

    let deposit_script = deposit_inputs.deposit_script();
    let reclaim_script = reclaim_inputs.reclaim_script();
    let reclaim_script_hash = TaprootScriptHash::from(&reclaim_script);

    let script_pub_key =
        sbtc::deposits::to_script_pubkey(deposit_script.clone(), reclaim_script.clone());
    let address = Address::from_script(&script_pub_key, bitcoin::Network::Regtest).unwrap();

    let block_hash = rpc.generate_to_address(1, &address).unwrap()[0];
    let transactions = rpc.get_block(&block_hash).unwrap();

    let deposit_tx = transactions
        .txdata
        .iter()
        .find(|tx| tx.is_coinbase())
        .expect("missing coinbase")
        .clone();

    let req = signer::bitcoin::utxo::DepositRequest {
        outpoint: OutPoint::new(deposit_tx.compute_txid(), 0),
        max_fee,
        signer_bitmap: bitvec::array::BitArray::ZERO,
        input_signers: InputSigners::unconstrained(),
        amount: deposit_tx.output[0].value.to_sat(),
        deposit_script: deposit_script.clone(),
        reclaim_script_hash,
        signers_public_key: signer::bitcoin::utxo::DepositSigningKey::V1(signers_public_key),
    };
    let info = sbtc::deposits::DepositInfo {
        outpoint: req.outpoint,
        max_fee,
        amount: req.amount,
        deposit_script,
        reclaim_script,
        signing_info: sbtc::deposits::DepositSigningInfo::V1 { public_key: signers_public_key },
        recipient: deposit_inputs.recipient,
        lock_time: bitcoin::relative::LockTime::Blocks((reclaim_inputs.lock_time() as u16).into()),
    };
    (deposit_tx, req, info)
}

/// This test checks that the block observer writes deposits with a a high
/// max–fee to the database.
#[test_log::test(tokio::test)]
async fn block_observer_handles_deposits_with_high_max_fee() {
    let mut rng = get_rng();

    let stack = TestContainersBuilder::start_bitcoin().await;
    let bitcoin = stack.bitcoin().await;
    let faucet = &bitcoin.get_faucet();

    // Generate a block to ensure we start with an empty mempool
    let chain_tip = faucet.generate_block().into();

    // 1. Create a database, an associated context for the block observer.

    let db = testing::storage::new_test_database().await;
    let ctx = TestContext::builder()
        .with_storage(db.clone())
        .with_bitcoin_client(bitcoin.get_client())
        .with_mocked_emily_client()
        .with_mocked_stacks_client()
        .build();

    // The block observer reaches out to the stacks node to get the most
    // up-to-date information. We don't have stacks-core running so we mock
    // these calls.
    ctx.with_stacks_client(|client| {
        client
            .expect_get_tenure_info()
            .returning(move || Box::pin(std::future::ready(Ok(DUMMY_TENURE_INFO.clone()))));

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

        client.expect_get_contract_source().returning(|_, _| {
            Box::pin(async {
                Err(Error::StacksNodeResponse(
                    mock_reqwests_status_code_error(404).await,
                ))
            })
        });
    })
    .await;

    // ** Step 2 **
    //
    // Create two deposit requests, one with a max fee at the cutoff and
    // one above it.

    // We do not care about the signers public key for deposits in the
    // block observer.
    let signers_public_key = Faker.fake_with_rng::<PublicKey, _>(&mut rng).into();
    let depositor_1 = Recipient::new(AddressType::P2tr);
    let amount_1 = 123_456;
    faucet.send_to(amount_1, &depositor_1.address);

    let max_fee_1 = i64::MAX as u64;
    // This broadcasts a deposit request transaction into the mempool.
    let deposit_triplet_1 = generate_deposit_request(
        faucet,
        amount_1,
        Some(max_fee_1),
        signers_public_key,
        &mut rng,
    );

    let depositor_2 = Recipient::new(AddressType::P2tr);
    let amount_2 = 654_321;
    faucet.send_to(amount_2, &depositor_2.address);

    let max_fee_2 = u64::MAX;
    let deposit_triplet_2 = generate_deposit_request(
        faucet,
        amount_2,
        Some(max_fee_2),
        signers_public_key,
        &mut rng,
    );

    let deposit_requests = [&deposit_triplet_1, &deposit_triplet_2]
        .iter()
        .map(|(_, request, info)| sbtc::deposits::CreateDepositRequest {
            outpoint: request.outpoint,
            reclaim_script: info.reclaim_script.clone(),
            deposit_script: info.deposit_script.clone(),
            recipient: None,
            max_fee: None,
        })
        .collect::<Vec<_>>();

    ctx.with_emily_client(move |client| {
        client
            .expect_get_deposits()
            .returning(move || Box::pin(std::future::ready(Ok(deposit_requests.clone()))));

        client
            .expect_get_limits()
            .once()
            .returning(move || Box::pin(std::future::ready(Ok(SbtcLimits::unlimited()))));
    })
    .await;

    let deposits = db.get_deposit_requests(&chain_tip, 100).await.unwrap();
    assert!(deposits.is_empty());

    // ** Step 3 **
    //
    // Start the BlockObserver
    //
    // We only proceed with the test after the process has started, and
    // we use this counter to notify us when that happens.
    let start_flag = Arc::new(AtomicBool::new(false));
    let flag = start_flag.clone();

    let bitcoin_block_source = bitcoin.start_chain_tip_poller().await;
    let block_observer = BlockObserver {
        context: ctx.clone(),
        bitcoin_block_source,
    };

    tokio::spawn(async move {
        flag.store(true, Ordering::Relaxed);
        block_observer.run().await
    });

    while !start_flag.load(Ordering::SeqCst) {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    // ** Step 4 **
    //
    // Check that the block observer populates the tables correctly
    let chain_tip = faucet.generate_block().into();

    // Okay now there is a deposit, and it has been confirmed. We should
    // pick it up automatically.
    wait_for_block_observed(&ctx, chain_tip).await;

    // We should have two deposits if we wrote both deposits to the
    // database
    let mut deposits = db.get_deposit_requests(&chain_tip, 100).await.unwrap();
    assert_eq!(deposits.len(), 2);

    deposits.sort_by_key(|deposit| deposit.max_fee);

    let deposit = &deposits[0];
    assert_eq!(deposit.amount, amount_1);
    assert_eq!(deposit.max_fee, max_fee_1);
    assert_eq!(
        deposit.key_set_id,
        model::KeySetId::V1(signers_public_key.into())
    );

    let deposit = &deposits[1];
    assert_eq!(deposit.amount, amount_2);
    assert_eq!(deposit.max_fee, max_fee_2);

    // Since the deposit check is buried in the logs, we also manually check
    // that the deposit request validation in the block observer failed as
    // expected.
    let (_, deposit_request, deposit_info) = deposit_triplet_2;
    let request = CreateDepositRequest {
        outpoint: deposit_request.outpoint,
        reclaim_script: deposit_info.reclaim_script.clone(),
        deposit_script: deposit_info.deposit_script.clone(),
        recipient: None,
        max_fee: None,
    };
    let bitcoin_client = ctx.get_bitcoin_client();
    signer::block_observer::DepositRequestValidator::validate(&request, &bitcoin_client, false)
        .await
        .unwrap();

    testing::storage::drop_db(db).await;
}

/// This test checks that the block observer marks the canonical status of
/// bitcoin blocks in the database whenever a new block is observed.
#[test_case::test_case(3; "fork generating three blocks")]
#[test_case::test_case(2; "fork generating two blocks")]
#[test_case::test_case(1; "fork generating one block")]
#[tokio::test]
async fn block_observer_marks_bitcoin_blocks_as_canonical(fork_generating_blocks: u64) {
    let stack = TestContainersBuilder::start_bitcoin().await;
    let bitcoin = stack.bitcoin().await;
    let rpc = bitcoin.rpc();
    let faucet = &bitcoin.get_faucet();
    let (emily_client, emily_tables) = new_emily_setup().await;

    let db = testing::storage::new_test_database().await;

    let ctx = TestContext::builder()
        .with_storage(db.clone())
        .with_bitcoin_client(bitcoin.get_client())
        .with_emily_client(emily_client)
        .with_mocked_stacks_client()
        .build();

    // Set up the stacks client
    let anchor = get_canonical_chain_tip(rpc);
    ctx.with_stacks_client(|client| {
        client
            .expect_get_tenure_info()
            .returning(move || Box::pin(std::future::ready(Ok(DUMMY_TENURE_INFO.clone()))));

        let tenure_headers = TenureBlockHeaders::from_anchor(&anchor);

        client
            .expect_get_tenure_headers()
            .returning(move |_| Box::pin(std::future::ready(Ok(tenure_headers.clone()))));
        client.expect_get_epoch_status().returning(|| {
            Box::pin(std::future::ready(Ok(StacksEpochStatus::PostNakamoto {
                nakamoto_start_height: BitcoinBlockHeight::from(232_u32),
            })))
        });
        client
            .expect_get_sortition_info()
            .returning(move |_| Box::pin(std::future::ready(Ok(DUMMY_SORTITION_INFO.clone()))));
        client.expect_get_contract_source().returning(|_, _| {
            Box::pin(async {
                Err(Error::StacksNodeResponse(
                    mock_reqwests_status_code_error(404).await,
                ))
            })
        });
    })
    .await;

    // Helper function to get all blocks in the chain from a given block hash
    async fn get_chain_blocks(
        db: &PgStore,
        chain_tip: &BitcoinBlockHash,
    ) -> Vec<(BitcoinBlockHash, Option<bool>)> {
        sqlx::query_as::<_, (BitcoinBlockHash, Option<bool>)>(
            r#"
            WITH RECURSIVE chain_blocks AS (
                SELECT
                    block_hash,
                    is_canonical,
                    parent_hash
                FROM sbtc_signer.bitcoin_blocks
                WHERE block_hash = $1

                UNION ALL

                SELECT
                    parent.block_hash,
                    parent.is_canonical,
                    parent.parent_hash
                FROM sbtc_signer.bitcoin_blocks AS parent
                JOIN chain_blocks AS child
                  ON parent.block_hash = child.parent_hash
            )
            SELECT block_hash, is_canonical
            FROM chain_blocks
            "#,
        )
        .bind(chain_tip)
        .fetch_all(db.pool())
        .await
        .unwrap()
    }

    // Start the block observer
    let start_flag = Arc::new(AtomicBool::new(false));
    let flag = start_flag.clone();

    let block_observer = BlockObserver {
        context: ctx.clone(),
        bitcoin_block_source: bitcoin.start_chain_tip_poller().await,
    };

    // We need at least one receiver
    let _signal = ctx.get_signal_receiver();

    tokio::spawn(async move {
        flag.store(true, Ordering::Relaxed);
        block_observer.run().await
    });

    // Wait for the task to start
    while !start_flag.load(Ordering::SeqCst) {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    // Generate a new block and wait for the block observer to process it
    let chain_tip_before_invalidation: BitcoinBlockHash = faucet.generate_block().into();

    wait_for_block_observed(&ctx, chain_tip_before_invalidation).await;

    // Verify the block is in the database
    let db_block = db
        .get_bitcoin_block(&chain_tip_before_invalidation)
        .await
        .unwrap();
    assert!(db_block.is_some());

    // Check that all blocks on the chain have is_canonical = true
    let chain_blocks = get_chain_blocks(&db, &chain_tip_before_invalidation).await;
    for (_, is_canonical) in chain_blocks {
        assert_eq!(is_canonical, Some(true));
    }
    let chain_tip_before_invalidation_status = db
        .is_block_canonical(&chain_tip_before_invalidation)
        .await
        .unwrap();
    assert_eq!(chain_tip_before_invalidation_status, Some(true));

    // Now invalidate the chain tip
    rpc.invalidate_block(&chain_tip_before_invalidation)
        .unwrap();

    // Sometimes bitcoin-core will generate an invalid block (maybe the
    // same block?), after invalidating the chain tip. One way to combat
    // this is to create a new transaction to ensure that the new block is
    // distinct from the previous ones.
    faucet.send_to(1001, &faucet.address);
    let new_blocks = faucet
        .generate_blocks(fork_generating_blocks)
        .into_iter()
        .map(BitcoinBlockHash::from)
        .collect::<Vec<_>>();
    let last_new_block = new_blocks.last().cloned().unwrap();

    wait_for_block_observed(&ctx, last_new_block).await;

    // Verify the new blocks are in the database and are canonical
    for new_block in new_blocks {
        let db_new_block = db.get_bitcoin_block(&new_block).await.unwrap();
        assert!(db_new_block.is_some());
        assert_eq!(db.is_block_canonical(&new_block).await.unwrap(), Some(true));
    }

    // Check that the old chain tip has is_canonical = false
    let invalidated_chain_tip_status = db
        .is_block_canonical(&chain_tip_before_invalidation)
        .await
        .unwrap();
    assert_eq!(invalidated_chain_tip_status, Some(false));

    // Verify all blocks on the new chain are canonical
    let new_chain_blocks = get_chain_blocks(&db, &last_new_block).await;
    for (block_hash, is_canonical) in new_chain_blocks {
        // The old chain tip should not be in the new chain
        if block_hash == chain_tip_before_invalidation {
            panic!("The old chain tip was invalidated, and should not be on the new chain");
        }
        assert_eq!(is_canonical, Some(true));
    }

    testing::storage::drop_db(db).await;
    clean_emily_setup(emily_tables).await;
}
