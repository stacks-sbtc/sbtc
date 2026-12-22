use blockstack_lib::types::chainstate::StacksAddress;
use rand::rngs::OsRng;

use sbtc::deposits::DepositSigningInfo;
use sbtc::testing::regtest;
use signer::bitcoin::rpc::BitcoinCoreClient;
use signer::error::Error;
use signer::stacks::contracts::AsContractCall as _;
use signer::stacks::contracts::CompleteDepositV1;
use signer::stacks::contracts::DepositErrorMsg;
use signer::stacks::contracts::ReqContext;
use signer::storage::model::BitcoinBlockRef;
use signer::storage::model::BitcoinTxId;
use signer::storage::model::KeySetVersion;
use signer::storage::model::StacksPrincipal;
use signer::testing;
use signer::testing::context::*;
use signer::testing::get_rng;

use fake::Fake as _;
use signer::DEPOSIT_DUST_LIMIT;

use crate::setup::SignerUtxoVersions;
use crate::setup::SweepAmounts;
use crate::setup::SweepRequestKind;
use crate::setup::TestSignerSet;
use crate::setup::TestSweepSetup2;
use crate::setup::backfill_bitcoin_blocks;
use crate::setup::set_deposit_completed;
use crate::setup::set_deposit_incomplete;

/// Create a "proper" [`CompleteDepositV1`] object and context for the
/// first deposit in the given setup. If the information here is correct
/// then the returned [`CompleteDepositV1`] object will pass validation
/// with the given context.
pub fn make_complete_deposit(data: &TestSweepSetup2) -> (CompleteDepositV1, ReqContext) {
    make_complete_deposit_for(data, 0)
}

/// Create a "proper" [`CompleteDepositV1`] object and context for the
/// deposit at `index` in the given setup. If the information here is
/// correct then the returned [`CompleteDepositV1`] object will pass
/// validation with the given context.
pub fn make_complete_deposit_for(
    data: &TestSweepSetup2,
    index: usize,
) -> (CompleteDepositV1, ReqContext) {
    let deposit = &data.deposits[index];
    let sweep_tx_info = data.sweep_tx_info.clone().unwrap();
    // The fee assessed for a deposit is subtracted from the minted amount.
    let fee = sweep_tx_info
        .tx_info
        .assess_input_fee(&deposit.1.outpoint)
        .unwrap()
        .to_sat();
    let complete_deposit_tx = CompleteDepositV1 {
        // This OutPoint points to the deposit UTXO.
        outpoint: deposit.1.outpoint,
        // This amount must not exceed the amount in the deposit request.
        amount: deposit.1.amount - fee,
        // The recipient must match what was indicated in the deposit
        // request.
        recipient: deposit.0.recipient.clone(),
        // The deployer must match what is in the signers' context.
        deployer: StacksAddress::burn_address(false),
        // The sweep transaction ID must point to a transaction on
        // the canonical bitcoin blockchain.
        sweep_txid: sweep_tx_info.tx_info.compute_txid().into(),
        // The block hash of the block that includes the above sweep
        // transaction. It must be on the canonical bitcoin blockchain.
        sweep_block_hash: sweep_tx_info.block_hash,
        // This must be the height of the above block.
        sweep_block_height: sweep_tx_info.block_height,
    };

    // This is what the current signer thinks is the state of things.
    let req_ctx = ReqContext {
        chain_tip: BitcoinBlockRef {
            block_hash: sweep_tx_info.block_hash,
            block_height: sweep_tx_info.block_height,
        },
        // This is not used for deposit tests.
        stacks_chain_tip: signer::storage::model::StacksBlockHash::from([0; 32]),
        // This value means that the signer will go back 10 blocks when
        // looking for pending and accepted deposit requests.
        context_window: 10,
        // The value here doesn't matter.
        origin: fake::Faker.fake_with_rng(&mut OsRng),
        // This value affects how many deposit transactions are consider
        // accepted. During validation, a signer won't sign a transaction
        // if it is not considered accepted by enough signers.
        signatures_required: data.signatures_required,
        // This is who the current signer thinks deployed the sBTC
        // contracts.
        deployer: StacksAddress::burn_address(false),
    };

    (complete_deposit_tx, req_ctx)
}

#[tokio::test]
async fn complete_deposit_validation_happy_path() {
    // Normal: this generates the blockchain as well as deposit request
    // transactions and a transaction sweeping in the deposited funds.
    // This is just setup and should be essentially the same between tests.
    let db = testing::storage::new_test_database().await;
    let mut rng = get_rng();
    let (rpc, faucet) = regtest::initialize_blockchain();
    let signers = TestSignerSet::new(&mut rng);
    let amounts = SweepAmounts {
        amount: 1_000_000,
        max_fee: 500_000,
        kind: SweepRequestKind::DepositV1,
    };
    let mut setup = TestSweepSetup2::new_setup(
        signers,
        BitcoinCoreClient::new_regtest(),
        faucet,
        &[amounts],
    );
    setup.submit_sweep_tx(faucet);

    // Normal: the signers' block observer should be getting new block
    // events from bitcoin-core. We haven't hooked up our block observer,
    // so we need to manually update the database with new bitcoin block
    // headers and at least one stacks block.
    backfill_bitcoin_blocks(&db, rpc, &setup.sweep_block_hash().unwrap()).await;
    // Normal: This stores a genesis stacks block anchored to the bitcoin
    // blockchain identified by setup.sweep_block_hash.
    setup.store_stacks_genesis_block(&db).await;

    // Normal: we take the deposit transaction as is from the test setup
    // and store it in the database. This is necessary for when we fetch
    // outstanding unfulfilled deposit requests.
    setup.store_deposit_txs(&db).await;

    // Normal: we take the sweep transaction as is from the test setup and
    // store it in the database.
    setup.store_sweep_tx(&db).await;

    // Normal: we need to store a row in the dkg_shares table so that we
    // have a record of the scriptPubKey that the signers control.
    setup.store_dkg_shares(&db).await;

    // Normal: the request and how the signers voted needs to be added to
    // the database. Here the bitmap in the deposit request object
    // corresponds to how the signers voted.
    setup.store_deposit_request(&db).await;
    setup.store_deposit_decisions(&db).await;

    // Normal: create a properly formed complete-deposit transaction object
    // and the corresponding request context.
    let (complete_deposit_tx, req_ctx) = make_complete_deposit(&setup);

    // Create a context object for reaching out to the database and bitcoin
    // core. This will create a bitcoin core client that connects to the
    // bitcoin-core at the [bitcoin].endpoints[0] endpoint from the default
    // toml config file.
    let mut ctx = TestContext::builder()
        .with_storage(db.clone())
        .with_first_bitcoin_core_client()
        .with_mocked_stacks_client()
        .with_mocked_emily_client()
        .build();

    // Normal: the request is not completed in the smart contract.
    set_deposit_incomplete(&mut ctx).await;

    // Check to see if validation passes.
    complete_deposit_tx.validate(&ctx, &req_ctx).await.unwrap();

    testing::storage::drop_db(db).await;
}

/// Check that the `CompleteDepositV1::validate` function accepts a
/// complete-deposit contract call for a v2 deposit.
///
/// This is `complete_deposit_validation_happy_path`, except that the
/// signers' UTXOs and the deposit are locked by an 11-of-15 v2 key set,
/// so there is no DKG or WSTS involved.
#[tokio::test]
async fn complete_deposit_validation_v2_happy_path() {
    // Normal: this generates the blockchain as well as deposit request
    // transactions and a transaction sweeping in the deposited funds.
    let db = testing::storage::new_test_database().await;
    let mut rng = get_rng();
    let (rpc, faucet) = regtest::initialize_blockchain();

    // Different: everything is locked by an 11-of-15 v2 key set, like
    // the signer set on mainnet.
    let signers = TestSignerSet::new_with_threshold(&mut rng, 15, 11);
    let amounts = SweepAmounts {
        amount: 1_000_000,
        max_fee: 500_000,
        kind: SweepRequestKind::DepositV2,
    };
    let versions = SignerUtxoVersions {
        signer_utxo: KeySetVersion::V2,
        signer_output: KeySetVersion::V2,
    };
    let mut setup = TestSweepSetup2::new_setup_with_key_sets(
        signers,
        BitcoinCoreClient::new_regtest(),
        faucet,
        &[amounts],
        versions,
    );

    // Normal: the signers' block observer should be getting new block
    // events from bitcoin-core. We haven't hooked up our block observer,
    // so we need to manually update the database with new bitcoin block
    // headers and at least one stacks block.
    backfill_bitcoin_blocks(&db, rpc, &setup.deposit_block_hash).await;
    setup.store_stacks_genesis_block(&db).await;

    // Normal: we take the deposit transaction as is from the test setup
    // and store it in the database. This is necessary for when we fetch
    // outstanding unfulfilled deposit requests.
    setup.store_deposit_txs(&db).await;

    // Normal: we submit the transaction sweeping the funds. It gets
    // confirmed; this generates a new bitcoin block behind the scene.
    // Bitcoin Core only accepts the sweep if the v2 witnesses are valid.
    setup.submit_sweep_tx(faucet);
    backfill_bitcoin_blocks(&db, rpc, &setup.sweep_block_hash().unwrap()).await;
    setup.store_sweep_tx(&db).await;

    // Normal: the request and how the signers voted needs to be added to
    // the database. Here the bitmap in the deposit request object
    // corresponds to how the signers voted.
    setup.store_deposit_request(&db).await;
    setup.store_deposit_decisions(&db).await;

    // Make sure everything in the sweep is locked by the v2 key set.
    let key_set = setup.signers.v2_key_set();
    let (deposit_info, _, _) = &setup.deposits[0];
    let deposit_key_set = match &deposit_info.signing_info {
        DepositSigningInfo::V2 { key_set } => key_set,
        DepositSigningInfo::V1 { .. } => panic!("expected a v2 deposit"),
    };
    assert_eq!(deposit_key_set, &key_set);

    let sweep = &setup.sweep_tx_info.as_ref().unwrap().tx_info;
    let signer_prevout = sweep.vin[0].prevout.as_ref().unwrap();
    assert_eq!(signer_prevout.script_pubkey.script, key_set.script_pubkey());
    assert_eq!(sweep.tx.input[1].previous_output, deposit_info.outpoint);
    assert_eq!(sweep.tx.output[0].script_pubkey, key_set.script_pubkey());

    // Normal: create a properly formed complete-deposit transaction object
    // and the corresponding request context.
    let (complete_deposit_tx, req_ctx) = make_complete_deposit(&setup);

    let mut ctx = TestContext::builder()
        .with_storage(db.clone())
        .with_first_bitcoin_core_client()
        .with_mocked_stacks_client()
        .with_mocked_emily_client()
        .build();

    // Normal: the request is not completed in the smart contract.
    set_deposit_incomplete(&mut ctx).await;

    // Check to see if validation passes.
    complete_deposit_tx.validate(&ctx, &req_ctx).await.unwrap();

    testing::storage::drop_db(db).await;
}

/// For this test we check that the `CompleteDepositV1::validate` function
/// correctly validates a complete deposit contract call when the signer
/// was not part of the signing set, so no DKG shares, but has information
/// about the sweep transaction nonetheless because it has been following
/// the sweeps using the bootstrap aggregate key.
#[tokio::test]
async fn complete_deposit_validation_signer_no_dkg_shares() {
    // Normal: this generates the blockchain as well as deposit request
    // transactions and a transaction sweeping in the deposited funds.
    let db = testing::storage::new_test_database().await;
    let mut rng = get_rng();
    let (rpc, faucet) = regtest::initialize_blockchain();
    let signers = TestSignerSet::new(&mut rng);
    let amounts = SweepAmounts {
        amount: 1_000_000,
        max_fee: 500_000,
        kind: SweepRequestKind::DepositV1,
    };
    let mut setup = TestSweepSetup2::new_setup(
        signers,
        BitcoinCoreClient::new_regtest(),
        faucet,
        &[amounts],
    );
    setup.submit_sweep_tx(faucet);

    // Normal: the signers' block observer should be getting new block
    // events from bitcoin-core. We haven't hooked up our block observer,
    // so we need to manually update the database with new bitcoin block
    // headers and at least one stacks block.
    backfill_bitcoin_blocks(&db, rpc, &setup.sweep_block_hash().unwrap()).await;
    // Normal: This stores a genesis stacks block anchored to the bitcoin
    // blockchain identified by setup.sweep_block_hash.
    setup.store_stacks_genesis_block(&db).await;

    // Normal: we take the deposit transaction as is from the test setup
    // and store it in the database. This is necessary for when we fetch
    // outstanding unfulfilled deposit requests.
    setup.store_deposit_txs(&db).await;

    // Normal: we take the sweep transaction as is from the test setup and
    // store it in the database.
    setup.store_sweep_tx(&db).await;

    // Different: we normally add a row in the dkg_shares table so that we
    // have a record of the scriptPubKey that the signers control. Here we
    // exclude it, so it looks like the first UTXO in the transaction is
    // not controlled by the signers.
    //
    // However, we assume that the signer has been picking up on the
    // signers' sweep transactions, so there are rows in the
    // bitcoin_tx_outputs table for the signers' outputs. This allows the
    // signer to check for whether this is indeed a valid sweep.

    // Normal: the request and how the signers voted needs to be added to
    // the database. Here the bitmap in the deposit request object
    // corresponds to how the signers voted.
    setup.store_deposit_request(&db).await;
    setup.store_deposit_decisions(&db).await;

    // Normal: create a properly formed complete-deposit transaction object
    // and the corresponding request context.
    let (complete_deposit_tx, req_ctx) = make_complete_deposit(&setup);

    let mut ctx = TestContext::builder()
        .with_storage(db.clone())
        .with_first_bitcoin_core_client()
        .with_mocked_stacks_client()
        .with_mocked_emily_client()
        .build();

    // Normal: the request is not completed in the smart contract.
    set_deposit_incomplete(&mut ctx).await;

    complete_deposit_tx.validate(&ctx, &req_ctx).await.unwrap();

    testing::storage::drop_db(db).await;
}

/// For this test we check that the `CompleteDepositV1::validate` function
/// returns a deposit validation error with a DeployerMismatch message when
/// the deployer doesn't match but everything else is okay.
#[tokio::test]
async fn complete_deposit_validation_deployer_mismatch() {
    // Normal: this generates the blockchain as well as deposit request
    // transactions and a transaction sweeping in the deposited funds.
    let db = testing::storage::new_test_database().await;
    let mut rng = get_rng();
    let (rpc, faucet) = regtest::initialize_blockchain();
    let signers = TestSignerSet::new(&mut rng);
    let amounts = SweepAmounts {
        amount: 1_000_000,
        max_fee: 500_000,
        kind: SweepRequestKind::DepositV1,
    };
    let mut setup = TestSweepSetup2::new_setup(
        signers,
        BitcoinCoreClient::new_regtest(),
        faucet,
        &[amounts],
    );
    setup.submit_sweep_tx(faucet);

    // Normal: the signers' block observer should be getting new block
    // events from bitcoin-core. We haven't hooked up our block observer,
    // so we need to manually update the database with new bitcoin block
    // headers and at least one stacks block.
    backfill_bitcoin_blocks(&db, rpc, &setup.sweep_block_hash().unwrap()).await;
    // Normal: This stores a genesis stacks block anchored to the bitcoin
    // blockchain identified by setup.sweep_block_hash.
    setup.store_stacks_genesis_block(&db).await;

    // Normal: we take the deposit transaction as is from the test setup
    // and store it in the database. This is necessary for when we fetch
    // outstanding unfulfilled deposit requests.
    setup.store_deposit_txs(&db).await;

    // Normal: we take the sweep transaction as is from the test setup and
    // store it in the database.
    setup.store_sweep_tx(&db).await;

    // Normal: we need to store a row in the dkg_shares table so that we
    // have a record of the scriptPubKey that the signers control.
    setup.store_dkg_shares(&db).await;

    // Normal: the request and how the signers voted needs to be added to
    // the database. Here the bitmap in the deposit request object
    // corresponds to how the signers voted.
    setup.store_deposit_request(&db).await;
    setup.store_deposit_decisions(&db).await;

    // Normal: create a properly formed complete-deposit transaction object
    // and the corresponding request context.
    let (mut complete_deposit_tx, mut req_ctx) = make_complete_deposit(&setup);
    // Different: Okay, let's make sure we get the deployers do not match.
    complete_deposit_tx.deployer = StacksAddress::p2pkh(false, &setup.signers.keys[0].into());
    req_ctx.deployer = StacksAddress::p2pkh(false, &setup.signers.keys[1].into());

    let mut ctx = TestContext::builder()
        .with_storage(db.clone())
        .with_first_bitcoin_core_client()
        .with_mocked_stacks_client()
        .with_mocked_emily_client()
        .build();

    // Normal: the request is not completed in the smart contract.
    set_deposit_incomplete(&mut ctx).await;

    let validate_future = complete_deposit_tx.validate(&ctx, &req_ctx);
    match validate_future.await.unwrap_err() {
        Error::DepositValidation(ref err) => {
            assert_eq!(err.error, DepositErrorMsg::DeployerMismatch)
        }
        err => panic!("unexpected error during validation {err}"),
    }

    testing::storage::drop_db(db).await;
}

/// For this test we check that the `CompleteDepositV1::validate` function
/// returns a deposit validation error with a DepositRequestMissing message
/// when the signer does not have a record of the deposit request doesn't
/// match but everything else is okay.
#[tokio::test]
async fn complete_deposit_validation_missing_deposit_request() {
    // Normal: this generates the blockchain as well as deposit request
    // transactions and a transaction sweeping in the deposited funds.
    let db = testing::storage::new_test_database().await;
    let mut rng = get_rng();
    let (rpc, faucet) = regtest::initialize_blockchain();
    let signers = TestSignerSet::new(&mut rng);
    let amounts = SweepAmounts {
        amount: 1_000_000,
        max_fee: 500_000,
        kind: SweepRequestKind::DepositV1,
    };
    let mut setup = TestSweepSetup2::new_setup(
        signers,
        BitcoinCoreClient::new_regtest(),
        faucet,
        &[amounts],
    );
    setup.submit_sweep_tx(faucet);

    // Normal: the signers' block observer should be getting new block
    // events from bitcoin-core. We haven't hooked up our block observer,
    // so we need to manually update the database with new bitcoin block
    // headers and at least one stacks block.
    backfill_bitcoin_blocks(&db, rpc, &setup.sweep_block_hash().unwrap()).await;
    // Normal: This stores a genesis stacks block anchored to the bitcoin
    // blockchain identified by setup.sweep_block_hash.
    setup.store_stacks_genesis_block(&db).await;

    // Normal: we take the deposit transaction as is from the test setup
    // and store it in the database. This is necessary for when we fetch
    // outstanding unfulfilled deposit requests.
    setup.store_deposit_txs(&db).await;

    // Normal: we take the sweep transaction as is from the test setup and
    // store it in the database.
    setup.store_sweep_tx(&db).await;

    // Normal: we need to store a row in the dkg_shares table so that we
    // have a record of the scriptPubKey that the signers control.
    setup.store_dkg_shares(&db).await;

    // Different: We do not store the deposit request and the associated
    // decisions in the database.

    // Normal: create a properly formed complete-deposit transaction object
    // and the corresponding request context.
    let (complete_deposit_tx, req_ctx) = make_complete_deposit(&setup);

    let mut ctx = TestContext::builder()
        .with_storage(db.clone())
        .with_first_bitcoin_core_client()
        .with_mocked_stacks_client()
        .with_mocked_emily_client()
        .build();

    // Normal: the request is not completed in the smart contract.
    set_deposit_incomplete(&mut ctx).await;

    let validation_result = complete_deposit_tx.validate(&ctx, &req_ctx).await;
    match validation_result.unwrap_err() {
        Error::DepositValidation(ref err) => {
            assert_eq!(err.error, DepositErrorMsg::RequestMissing)
        }
        err => panic!("unexpected error during validation {err}"),
    }

    testing::storage::drop_db(db).await;
}

/// For this test we check that the `CompleteDepositV1::validate` function
/// returns a deposit validation error with a RecipientMismatch message
/// when the recipient in the complete-deposit transaction does not match
/// the recipient in our records.
#[tokio::test]
async fn complete_deposit_validation_recipient_mismatch() {
    // Normal: this generates the blockchain as well as deposit request
    // transactions and a transaction sweeping in the deposited funds.
    let db = testing::storage::new_test_database().await;
    let mut rng = get_rng();
    let (rpc, faucet) = regtest::initialize_blockchain();
    let signers = TestSignerSet::new(&mut rng);
    let amounts = SweepAmounts {
        amount: 1_000_000,
        max_fee: 500_000,
        kind: SweepRequestKind::DepositV1,
    };
    let mut setup = TestSweepSetup2::new_setup(
        signers,
        BitcoinCoreClient::new_regtest(),
        faucet,
        &[amounts],
    );
    setup.submit_sweep_tx(faucet);

    // Normal: the signers' block observer should be getting new block
    // events from bitcoin-core. We haven't hooked up our block observer,
    // so we need to manually update the database with new bitcoin block
    // headers and at least one stacks block.
    backfill_bitcoin_blocks(&db, rpc, &setup.sweep_block_hash().unwrap()).await;
    // Normal: This stores a genesis stacks block anchored to the bitcoin
    // blockchain identified by setup.sweep_block_hash.
    setup.store_stacks_genesis_block(&db).await;

    // Normal: we take the deposit transaction as is from the test setup
    // and store it in the database. This is necessary for when we fetch
    // outstanding unfulfilled deposit requests.
    setup.store_deposit_txs(&db).await;

    // Normal: we take the sweep transaction as is from the test setup and
    // store it in the database.
    setup.store_sweep_tx(&db).await;

    // Normal: we need to store a row in the dkg_shares table so that we
    // have a record of the scriptPubKey that the signers control.
    setup.store_dkg_shares(&db).await;

    // Normal: the request and how the signers voted needs to be added to
    // the database. Here the bitmap in the deposit request object
    // corresponds to how the signers voted.
    setup.store_deposit_request(&db).await;
    setup.store_deposit_decisions(&db).await;

    // Normal: create a properly formed complete-deposit transaction object
    // and the corresponding request context.
    let (mut complete_deposit_tx, req_ctx) = make_complete_deposit(&setup);
    // Different: Okay, let's make sure we the recipients do not match.
    complete_deposit_tx.recipient = fake::Faker
        .fake_with_rng::<StacksPrincipal, _>(&mut rng)
        .into();

    let mut ctx = TestContext::builder()
        .with_storage(db.clone())
        .with_first_bitcoin_core_client()
        .with_mocked_stacks_client()
        .with_mocked_emily_client()
        .build();

    // Normal: the request is not completed in the smart contract.
    set_deposit_incomplete(&mut ctx).await;

    let validate_future = complete_deposit_tx.validate(&ctx, &req_ctx);
    match validate_future.await.unwrap_err() {
        Error::DepositValidation(ref err) => {
            assert_eq!(err.error, DepositErrorMsg::RecipientMismatch)
        }
        err => panic!("unexpected error during validation {err}"),
    }

    testing::storage::drop_db(db).await;
}

/// For this test we check that the `CompleteDepositV1::validate` function
/// returns a deposit validation error with a AmountBelowDustLimit message
/// when the sweep transaction does not have a prevout with a scriptPubKey
/// that the signers control.
///
/// Unfortunately, this test is a bit opaque and complex. We try to set
/// things so that the mint amount is less than the dust amount, but for
/// that we need to take into consideration fees. The fee rate for these
/// tests are 10 sats per vbyte, and this test constructs a sweep
/// transaction that is 235 bytes. Adding more deposits, including
/// deposits outputs, and changing the fee rate would change the
/// calculation specified in this test, so that's why we use the magic
/// deposit amount here.
///
/// Moreover, our testing apparatus goes through code that filters deposits
/// based off of the DUST amount, so we need custom code to trigger this
/// error.
#[tokio::test]
async fn complete_deposit_validation_fee_too_low() {
    // Normal: this generates the blockchain as well as deposit request
    // transactions and a transaction sweeping in the deposited funds.
    let db = testing::storage::new_test_database().await;
    let mut rng = get_rng();
    let (rpc, faucet) = regtest::initialize_blockchain();

    let signers = TestSignerSet::new(&mut rng);
    // We are trying to trigger the AmountBelowDustLimit error.
    // Specifically, we want to choose a deposit amount that is still
    // positive after fees but below the dust limit. But our test code goes
    // through the production code that refuses to construct transactions
    // where we could hit the dust limit. So we construct a deposit with a
    // certain high amount, and then modify the database to store an amount
    // that would trigger the limit. This is tricky because we reach out to
    // bitcoin core for some things and rely on the database for others.
    // Hopefully this test does not become an issue down the line due to a
    // refactor.
    let amounts = SweepAmounts {
        amount: 50000,
        max_fee: 80_000,
        kind: SweepRequestKind::DepositV1,
    };
    let mut setup = TestSweepSetup2::new_setup(
        signers,
        BitcoinCoreClient::new_regtest(),
        faucet,
        &[amounts],
    );

    // Normal: the signers' block observer should be getting new block
    // events from bitcoin-core. We haven't hooked up our block observer,
    // so we need to manually update the database with new bitcoin block
    // headers and at least one stacks block.
    backfill_bitcoin_blocks(&db, rpc, &setup.deposit_block_hash).await;
    // Normal: This stores a genesis stacks block anchored to the bitcoin
    // blockchain identified by setup.sweep_block_hash.
    setup.store_stacks_genesis_block(&db).await;

    // Normal: we take the deposit transaction as is from the test setup
    // and store it in the database. This is necessary for when we fetch
    // outstanding unfulfilled deposit requests.
    setup.store_deposit_txs(&db).await;

    // Normal: we submit the transaction sweeping the funds. It gets
    // confirmed; this generates a new bitcoin block behind the scene.
    setup.submit_sweep_tx(faucet);

    // Normal: When a new bitcoin block is generated, we need to update the
    // signer's database with blockchain data.
    backfill_bitcoin_blocks(&db, rpc, &setup.sweep_block_hash().unwrap()).await;
    // Normal: we take the sweep transaction as is from the test setup and
    // store it in the database.
    setup.store_sweep_tx(&db).await;

    // Normal: we need to store a row in the dkg_shares table so that we
    // have a record of the scriptPubKey that the signers control.
    setup.store_dkg_shares(&db).await;

    // Normal: the request and how the signers voted needs to be added to
    // the database. Here the bitmap in the deposit request object
    // corresponds to how the signers voted.
    setup.store_deposit_request(&db).await;
    setup.store_deposit_decisions(&db).await;

    // Different: We need to update the amount to be something that
    // validation would reject. To do that we update our database.
    //
    // We want to trigger the AmountBelowDustLimit error by calculating a deposit amount
    // that results in a value just below the dust limit after fees are subtracted:
    //
    // 1. Get the actual fee from the sweep transaction (info.tx_info.fee)
    // 2. Calculate: deposit_amount = actual_fee + DEPOSIT_DUST_LIMIT - 1
    //
    // This ensures when fee is subtracted from the deposit amount:
    // deposit_amount - actual_fee = DEPOSIT_DUST_LIMIT - 1
    //
    // Which is exactly 1 satoshi below the dust limit, triggering the error regardless
    // of the exact transaction size or fee rate used in tests.
    let deposit_amount = setup
        .sweep_tx_info
        .as_ref()
        .and_then(|info| Some(info.tx_info.fee?.to_sat() + DEPOSIT_DUST_LIMIT - 1))
        .expect("sweep_tx_info not set");

    sqlx::query(
        r#"
        UPDATE deposit_requests AS dr
        SET amount = $1
        WHERE
            dr.txid = $2
            AND dr.output_index = $3;
    "#,
    )
    .bind(deposit_amount as i32)
    .bind(BitcoinTxId::from(setup.deposits[0].0.outpoint.txid))
    .bind(setup.deposits[0].0.outpoint.vout as i32)
    .execute(db.pool())
    .await
    .unwrap();
    setup.deposits[0].1.amount = deposit_amount;

    // Normal: create a properly formed complete-deposit transaction object
    // and the corresponding request context.
    let (complete_deposit_tx, req_ctx) = make_complete_deposit(&setup);

    let mut ctx = TestContext::builder()
        .with_storage(db.clone())
        .with_first_bitcoin_core_client()
        .with_mocked_stacks_client()
        .with_mocked_emily_client()
        .build();

    // Normal: the request is not completed in the smart contract.
    set_deposit_incomplete(&mut ctx).await;

    let validation_result = complete_deposit_tx.validate(&ctx, &req_ctx).await;
    match validation_result.unwrap_err() {
        Error::DepositValidation(ref err) => {
            assert_eq!(err.error, DepositErrorMsg::AmountBelowDustLimit)
        }
        err => panic!("unexpected error during validation {err}"),
    }

    // Now a sanity check to see what happens if we are above the dust limit.
    let deposit_amount = deposit_amount + 1;
    sqlx::query(
        r#"
        UPDATE deposit_requests AS dr
        SET amount = $1
        WHERE
            dr.txid = $2
            AND dr.output_index = $3;
    "#,
    )
    .bind(deposit_amount as i32)
    .bind(BitcoinTxId::from(setup.deposits[0].0.outpoint.txid))
    .bind(setup.deposits[0].0.outpoint.vout as i32)
    .execute(db.pool())
    .await
    .unwrap();
    setup.deposits[0].1.amount = deposit_amount;

    // Normal: create a properly formed complete-deposit transaction object
    // and the corresponding request context.
    let (complete_deposit_tx, req_ctx) = make_complete_deposit(&setup);
    assert!(complete_deposit_tx.validate(&ctx, &req_ctx).await.is_ok());

    testing::storage::drop_db(db).await;
}

/// For this test we check that the `CompleteDepositV1::validate` function
/// returns a deposit validation error with a FeeTooHigh message when the
/// amount of sBTC to mint is less than the `amount - max-fee` from in the
/// signer's deposit request record.
#[tokio::test]
async fn complete_deposit_validation_fee_too_high() {
    // Normal: this generates the blockchain as well as deposit request
    // transactions and a transaction sweeping in the deposited funds.
    let db = testing::storage::new_test_database().await;
    let mut rng = get_rng();
    let (rpc, faucet) = regtest::initialize_blockchain();
    let signers = TestSignerSet::new(&mut rng);
    let amounts = SweepAmounts {
        amount: 1_000_000,
        max_fee: 500_000,
        kind: SweepRequestKind::DepositV1,
    };
    let mut setup = TestSweepSetup2::new_setup(
        signers,
        BitcoinCoreClient::new_regtest(),
        faucet,
        &[amounts],
    );
    setup.submit_sweep_tx(faucet);

    // Normal: the signers' block observer should be getting new block
    // events from bitcoin-core. We haven't hooked up our block observer,
    // so we need to manually update the database with new bitcoin block
    // headers and at least one stacks block.
    backfill_bitcoin_blocks(&db, rpc, &setup.sweep_block_hash().unwrap()).await;
    // Normal: This stores a genesis stacks block anchored to the bitcoin
    // blockchain identified by setup.sweep_block_hash.
    setup.store_stacks_genesis_block(&db).await;

    // Normal: we take the deposit transaction as is from the test setup
    // and store it in the database. This is necessary for when we fetch
    // outstanding unfulfilled deposit requests.
    setup.store_deposit_txs(&db).await;

    // Normal: we take the sweep transaction as is from the test setup and
    // store it in the database.
    setup.store_sweep_tx(&db).await;

    // Normal: we need to store a row in the dkg_shares table so that we
    // have a record of the scriptPubKey that the signers control.
    setup.store_dkg_shares(&db).await;

    // Different: the actual assessed fee cannot be greater than the
    // max-fee, so here we adjust the max fee to pretend what would happen
    // during validation if assessed transaction fee exceeded that amount.
    let outpoint = setup.deposits[0].1.outpoint;
    let sweep_tx_info = &setup.sweep_tx_info.as_ref().unwrap().tx_info;
    let assessed_fee = sweep_tx_info.assess_input_fee(&outpoint);
    setup.deposits[0].0.max_fee = assessed_fee.unwrap().to_sat() - 1;

    // Normal: the request and how the signers voted needs to be added to
    // the database. Here the bitmap in the deposit request object
    // corresponds to how the signers voted.
    setup.store_deposit_request(&db).await;
    setup.store_deposit_decisions(&db).await;

    // Normal: create a properly formed complete-deposit transaction object
    // and the corresponding request context.
    let (complete_deposit_tx, req_ctx) = make_complete_deposit(&setup);

    let mut ctx = TestContext::builder()
        .with_storage(db.clone())
        .with_first_bitcoin_core_client()
        .with_mocked_stacks_client()
        .with_mocked_emily_client()
        .build();

    // Normal: the request is not completed in the smart contract.
    set_deposit_incomplete(&mut ctx).await;

    let validate_future = complete_deposit_tx.validate(&ctx, &req_ctx);
    match validate_future.await.unwrap_err() {
        Error::DepositValidation(ref err) => {
            assert_eq!(err.error, DepositErrorMsg::FeeTooHigh)
        }
        err => panic!("unexpected error during validation {err}"),
    }

    testing::storage::drop_db(db).await;
}

/// For this test we check that the `CompleteDepositV1::validate` function
/// returns a deposit validation error with a SweepTransactionMissing
/// message when the signer does not have a record of the sweep
/// transaction.
#[tokio::test]
async fn complete_deposit_validation_sweep_tx_missing() {
    // Normal: this generates the blockchain as well as deposit request
    // transactions and a transaction sweeping in the deposited funds.
    let db = testing::storage::new_test_database().await;
    let mut rng = get_rng();
    let (rpc, faucet) = regtest::initialize_blockchain();
    let signers = TestSignerSet::new(&mut rng);
    let amounts = SweepAmounts {
        amount: 1_000_000,
        max_fee: 500_000,
        kind: SweepRequestKind::DepositV1,
    };
    let mut setup = TestSweepSetup2::new_setup(
        signers,
        BitcoinCoreClient::new_regtest(),
        faucet,
        &[amounts],
    );
    setup.submit_sweep_tx(faucet);

    // Normal: the signers' block observer should be getting new block
    // events from bitcoin-core. We haven't hooked up our block observer,
    // so we need to manually update the database with new bitcoin block
    // headers and at least one stacks block.
    backfill_bitcoin_blocks(&db, rpc, &setup.sweep_block_hash().unwrap()).await;
    // Normal: This stores a genesis stacks block anchored to the bitcoin
    // blockchain identified by setup.sweep_block_hash.
    setup.store_stacks_genesis_block(&db).await;

    // Normal: we take the deposit transaction as is from the test setup
    // and store it in the database. This is necessary for when we fetch
    // outstanding unfulfilled deposit requests.
    setup.store_deposit_txs(&db).await;

    // Normal: we take the sweep transaction as is from the test setup and
    // store it in the database.
    setup.store_sweep_tx(&db).await;

    // Normal: we need to store a row in the dkg_shares table so that we
    // have a record of the scriptPubKey that the signers control.
    setup.store_dkg_shares(&db).await;

    // Normal: the request and how the signers voted needs to be added to
    // the database. Here the bitmap in the deposit request object
    // corresponds to how the signers voted.
    setup.store_deposit_request(&db).await;
    setup.store_deposit_decisions(&db).await;

    // Normal: create a properly formed complete-deposit transaction object
    // and the corresponding request context.
    let (mut complete_deposit_tx, req_ctx) = make_complete_deposit(&setup);

    // Different: there is supposed to be sweep transaction in
    // bitcoin-core, but we make sure that such a transaction does not
    // exist.
    complete_deposit_tx.sweep_txid = fake::Faker.fake_with_rng(&mut rng);

    let mut ctx = TestContext::builder()
        .with_storage(db.clone())
        .with_first_bitcoin_core_client()
        .with_mocked_stacks_client()
        .with_mocked_emily_client()
        .build();

    // Normal: the request is not completed in the smart contract.
    set_deposit_incomplete(&mut ctx).await;

    let validation_result = complete_deposit_tx.validate(&ctx, &req_ctx).await;
    match validation_result.unwrap_err() {
        Error::DepositValidation(ref err) => {
            assert_eq!(err.error, DepositErrorMsg::SweepTransactionMissing)
        }
        err => panic!("unexpected error during validation {err}"),
    }

    testing::storage::drop_db(db).await;
}

/// For this test we check that the `CompleteDepositV1::validate` function
/// returns a deposit validation error with a SweepTransactionReorged
/// message when the sweep transaction is in our records but is not on what
/// the signer thinks is the canonical bitcoin blockchain.
#[tokio::test]
async fn complete_deposit_validation_sweep_reorged() {
    // Normal: this generates the blockchain as well as deposit request
    // transactions and a transaction sweeping in the deposited funds.
    let db = testing::storage::new_test_database().await;
    let mut rng = get_rng();
    let (rpc, faucet) = regtest::initialize_blockchain();
    let signers = TestSignerSet::new(&mut rng);
    let amounts = SweepAmounts {
        amount: 1_000_000,
        max_fee: 500_000,
        kind: SweepRequestKind::DepositV1,
    };
    let mut setup = TestSweepSetup2::new_setup(
        signers,
        BitcoinCoreClient::new_regtest(),
        faucet,
        &[amounts],
    );
    setup.submit_sweep_tx(faucet);

    // Normal: the signers' block observer should be getting new block
    // events from bitcoin-core. We haven't hooked up our block observer,
    // so we need to manually update the database with new bitcoin block
    // headers and at least one stacks block.
    backfill_bitcoin_blocks(&db, rpc, &setup.sweep_block_hash().unwrap()).await;
    // Normal: This stores a genesis stacks block anchored to the bitcoin
    // blockchain identified by setup.sweep_block_hash.
    setup.store_stacks_genesis_block(&db).await;

    // Normal: we take the deposit transaction as is from the test setup
    // and store it in the database. This is necessary for when we fetch
    // outstanding unfulfilled deposit requests.
    setup.store_deposit_txs(&db).await;

    // Normal: we take the sweep transaction as is from the test setup and
    // store it in the database.
    setup.store_sweep_tx(&db).await;

    // Normal: we need to store a row in the dkg_shares table so that we
    // have a record of the scriptPubKey that the signers control.
    setup.store_dkg_shares(&db).await;

    // Normal: the request and how the signers voted needs to be added to
    // the database. Here the bitmap in the deposit request object
    // corresponds to how the signers voted.
    setup.store_deposit_request(&db).await;
    setup.store_deposit_decisions(&db).await;

    // Normal: create a properly formed complete-deposit transaction object
    // and the corresponding request context.
    let (complete_deposit_tx, mut req_ctx) = make_complete_deposit(&setup);

    // Different: the transaction that sweeps in the deposit has been
    // confirmed, but let's suppose that it gets confirmed on a bitcoin
    // blockchain that is not the canonical one. To test that we set a
    // chain tip to be some other blockchain. The important part is that
    // our sweep transaction is not on the canonical one.
    req_ctx.chain_tip = BitcoinBlockRef {
        block_hash: fake::Faker.fake_with_rng(&mut rng),
        // This value kind of matters, but that's more of an implementation
        // detail. All that should matter is that the block_hash does not
        // identify the bitcoin blockchain that includes the sweep
        // transaction.
        block_height: 30000u64.into(),
    };

    let mut ctx = TestContext::builder()
        .with_storage(db.clone())
        .with_first_bitcoin_core_client()
        .with_mocked_stacks_client()
        .with_mocked_emily_client()
        .build();

    // Normal: the request is not completed in the smart contract.
    set_deposit_incomplete(&mut ctx).await;

    let validation_result = complete_deposit_tx.validate(&ctx, &req_ctx).await;
    match validation_result.unwrap_err() {
        Error::DepositValidation(ref err) => {
            assert_eq!(err.error, DepositErrorMsg::SweepTransactionReorged)
        }
        err => panic!("unexpected error during validation {err}"),
    }

    testing::storage::drop_db(db).await;
}

/// For this test we check that the `CompleteDepositV1::validate` function
/// returns a deposit validation error with a MissingFromSweep
/// message when the sweep transaction is in our records, is on what the
/// signer thinks is the canonical bitcoin blockchain, but it does not have
/// an input that that matches the deposit request outpoint.
#[tokio::test]
async fn complete_deposit_validation_deposit_not_in_sweep() {
    // Normal: this generates the blockchain as well as deposit request
    // transactions and a transaction sweeping in the deposited funds.
    let db = testing::storage::new_test_database().await;
    let mut rng = get_rng();
    let (rpc, faucet) = regtest::initialize_blockchain();
    let signers = TestSignerSet::new(&mut rng);
    let amounts = SweepAmounts {
        amount: 1_000_000,
        max_fee: 500_000,
        kind: SweepRequestKind::DepositV1,
    };
    let mut setup = TestSweepSetup2::new_setup(
        signers,
        BitcoinCoreClient::new_regtest(),
        faucet,
        &[amounts],
    );
    setup.submit_sweep_tx(faucet);

    // Normal: the signers' block observer should be getting new block
    // events from bitcoin-core. We haven't hooked up our block observer,
    // so we need to manually update the database with new bitcoin block
    // headers and at least one stacks block.
    backfill_bitcoin_blocks(&db, rpc, &setup.sweep_block_hash().unwrap()).await;
    // Normal: This stores a genesis stacks block anchored to the bitcoin
    // blockchain identified by setup.sweep_block_hash.
    setup.store_stacks_genesis_block(&db).await;

    // Normal: we take the deposit transaction as is from the test setup
    // and store it in the database. This is necessary for when we fetch
    // outstanding unfulfilled deposit requests.
    setup.store_deposit_txs(&db).await;

    // Normal: we take the sweep transaction as is from the test setup and
    // store it in the database.
    setup.store_sweep_tx(&db).await;

    // Normal: we need to store a row in the dkg_shares table so that we
    // have a record of the scriptPubKey that the signers control.
    setup.store_dkg_shares(&db).await;

    // Normal: the request and how the signers voted needs to be added to
    // the database. Here the bitmap in the deposit request object
    // corresponds to how the signers voted.
    setup.store_deposit_request(&db).await;
    setup.store_deposit_decisions(&db).await;

    // Normal: create a properly formed complete-deposit transaction object
    // and the corresponding request context.
    let (mut complete_deposit_tx, req_ctx) = make_complete_deposit(&setup);

    // Different: We want to simulate what would happen if the sweep
    // transaction did not include the deposit request UTXO as an input. To
    // do that we set the outpoint of the deposit to be different from any
    // of the prevout outpoints in the sweep transaction.
    complete_deposit_tx.outpoint.vout = 5000;

    let mut ctx = TestContext::builder()
        .with_storage(db.clone())
        .with_first_bitcoin_core_client()
        .with_mocked_stacks_client()
        .with_mocked_emily_client()
        .build();

    // Normal: the request is not completed in the smart contract.
    set_deposit_incomplete(&mut ctx).await;

    let validation_result = complete_deposit_tx.validate(&ctx, &req_ctx).await;
    match validation_result.unwrap_err() {
        Error::DepositValidation(ref err) => {
            assert_eq!(err.error, DepositErrorMsg::MissingFromSweep)
        }
        err => panic!("unexpected error during validation {err}"),
    }

    testing::storage::drop_db(db).await;
}

/// For this test we check that the `CompleteDepositV1::validate` function
/// returns a deposit validation error with a IncorrectMintAmount message
/// when the sweep transaction is in our records, is on what the signer
/// thinks is the canonical bitcoin blockchain, but the expected mint
/// amount differs from what we would expect.
#[test_case::test_case(|expected_amount| expected_amount - 1; "mint one too little")]
#[test_case::test_case(|expected_amount| expected_amount + 1; "mint one too much")]
#[test_case::test_case(|_| u64::MAX; "mint is u64 MAX")]
#[test_case::test_case(|_| DEPOSIT_DUST_LIMIT; "mint is dust limit")]
#[tokio::test]
async fn complete_deposit_validation_incorrect_mint_amount<F>(amount_fn: F)
where
    F: Fn(u64) -> u64,
{
    // Normal: this generates the blockchain as well as deposit request
    // transactions and a transaction sweeping in the deposited funds.
    let db = testing::storage::new_test_database().await;
    let mut rng = get_rng();
    let (rpc, faucet) = regtest::initialize_blockchain();
    let signers = TestSignerSet::new(&mut rng);
    let amounts = SweepAmounts {
        amount: 1_000_000,
        max_fee: 500_000,
        kind: SweepRequestKind::DepositV1,
    };
    let mut setup = TestSweepSetup2::new_setup(
        signers,
        BitcoinCoreClient::new_regtest(),
        faucet,
        &[amounts],
    );
    setup.submit_sweep_tx(faucet);

    // Normal: the signers' block observer should be getting new block
    // events from bitcoin-core. We haven't hooked up our block observer,
    // so we need to manually update the database with new bitcoin block
    // headers and at least one stacks block.
    backfill_bitcoin_blocks(&db, rpc, &setup.sweep_block_hash().unwrap()).await;
    // Normal: This stores a genesis stacks block anchored to the bitcoin
    // blockchain identified by setup.sweep_block_hash.
    setup.store_stacks_genesis_block(&db).await;

    // Normal: we take the deposit transaction as is from the test setup
    // and store it in the database. This is necessary for when we fetch
    // outstanding unfulfilled deposit requests.
    setup.store_deposit_txs(&db).await;

    // Normal: we take the sweep transaction as is from the test setup and
    // store it in the database.
    setup.store_sweep_tx(&db).await;

    // Normal: we need to store a row in the dkg_shares table so that we
    // have a record of the scriptPubKey that the signers control.
    setup.store_dkg_shares(&db).await;

    // Normal: the request and how the signers voted needs to be added to
    // the database. Here the bitmap in the deposit request object
    // corresponds to how the signers voted.
    setup.store_deposit_request(&db).await;
    setup.store_deposit_decisions(&db).await;

    // Normal: create a properly formed complete-deposit transaction object
    // and the corresponding request context.
    let (mut complete_deposit_tx, req_ctx) = make_complete_deposit(&setup);

    // Different: the amount here is different from what we would think
    // that it should be.
    let new_amount = amount_fn(complete_deposit_tx.amount);
    assert_ne!(new_amount, complete_deposit_tx.amount);

    complete_deposit_tx.amount = new_amount;

    let mut ctx = TestContext::builder()
        .with_storage(db.clone())
        .with_first_bitcoin_core_client()
        .with_mocked_stacks_client()
        .with_mocked_emily_client()
        .build();

    // Normal: the request is not completed in the smart contract.
    set_deposit_incomplete(&mut ctx).await;

    let validation_result = complete_deposit_tx.validate(&ctx, &req_ctx).await;
    match validation_result.unwrap_err() {
        Error::DepositValidation(ref err) => {
            assert_eq!(err.error, DepositErrorMsg::IncorrectMintAmount)
        }
        err => panic!("unexpected error during validation {err}"),
    }

    testing::storage::drop_db(db).await;
}

/// For this test we check that the `CompleteDepositV1::validate` function
/// returns a deposit validation error with a InvalidSweep message when the
/// sweep transaction does not have a prevout with a scriptPubKey that the
/// signers control.
#[tokio::test]
async fn complete_deposit_validation_deposit_invalid_sweep() {
    // Normal: this generates the blockchain as well as deposit request
    // transactions and a transaction sweeping in the deposited funds.
    let db = testing::storage::new_test_database().await;
    let mut rng = get_rng();
    let (rpc, faucet) = regtest::initialize_blockchain();
    let signers = TestSignerSet::new(&mut rng);
    let amounts = SweepAmounts {
        amount: 1_000_000,
        max_fee: 500_000,
        kind: SweepRequestKind::DepositV1,
    };
    let mut setup = TestSweepSetup2::new_setup(
        signers,
        BitcoinCoreClient::new_regtest(),
        faucet,
        &[amounts],
    );
    setup.submit_sweep_tx(faucet);

    // Normal: the signers' block observer should be getting new block
    // events from bitcoin-core. We haven't hooked up our block observer,
    // so we need to manually update the database with new bitcoin block
    // headers and at least one stacks block.
    backfill_bitcoin_blocks(&db, rpc, &setup.sweep_block_hash().unwrap()).await;
    // Normal: This stores a genesis stacks block anchored to the bitcoin
    // blockchain identified by setup.sweep_block_hash.
    setup.store_stacks_genesis_block(&db).await;

    // Normal: we take the deposit transaction as is from the test setup
    // and store it in the database. This is necessary for when we fetch
    // outstanding unfulfilled deposit requests.
    setup.store_deposit_txs(&db).await;

    // Normal: we take the sweep transaction as is from the test setup and
    // store it in the database.
    setup.store_sweep_tx(&db).await;

    // Different: we normally add a row in the dkg_shares table so that we
    // have a record of the scriptPubKey that the signers control. Here we
    // exclude it, so it looks like the first UTXO in the transaction is
    // not controlled by the signers.
    //
    // We also truncate the bitcoin_tx_outputs table because we use that
    // table to identify the signers' scriptPubKeys.
    sqlx::query("TRUNCATE TABLE sbtc_signer.bitcoin_tx_outputs CASCADE")
        .execute(db.pool())
        .await
        .unwrap();

    // Normal: the request and how the signers voted needs to be added to
    // the database. Here the bitmap in the deposit request object
    // corresponds to how the signers voted.
    setup.store_deposit_request(&db).await;
    setup.store_deposit_decisions(&db).await;

    // Normal: create a properly formed complete-deposit transaction object
    // and the corresponding request context.
    let (complete_deposit_tx, req_ctx) = make_complete_deposit(&setup);

    let mut ctx = TestContext::builder()
        .with_storage(db.clone())
        .with_first_bitcoin_core_client()
        .with_mocked_stacks_client()
        .with_mocked_emily_client()
        .build();

    // Normal: the request is not completed in the smart contract.
    set_deposit_incomplete(&mut ctx).await;

    let validation_result = complete_deposit_tx.validate(&ctx, &req_ctx).await;
    match validation_result.unwrap_err() {
        Error::DepositValidation(ref err) => {
            assert_eq!(err.error, DepositErrorMsg::InvalidSweep)
        }
        err => panic!("unexpected error during validation {err}"),
    }

    testing::storage::drop_db(db).await;
}

/// For this test we check that the `CompleteDepositV1::validate` function
/// returns a deposit validation error with a DepositCompleted message when
/// the stacks node thinks that the deposit has been completed already.
#[tokio::test]
async fn complete_deposit_validation_request_completed() {
    // Normal: this generates the blockchain as well as deposit request
    // transactions and a transaction sweeping in the deposited funds.
    // This is just setup and should be essentially the same between tests.
    let db = testing::storage::new_test_database().await;
    let mut rng = get_rng();
    let (rpc, faucet) = regtest::initialize_blockchain();
    let signers = TestSignerSet::new(&mut rng);
    let amounts = SweepAmounts {
        amount: 1_000_000,
        max_fee: 500_000,
        kind: SweepRequestKind::DepositV1,
    };
    let mut setup = TestSweepSetup2::new_setup(
        signers,
        BitcoinCoreClient::new_regtest(),
        faucet,
        &[amounts],
    );
    setup.submit_sweep_tx(faucet);

    // Normal: the signers' block observer should be getting new block
    // events from bitcoin-core. We haven't hooked up our block observer,
    // so we need to manually update the database with new bitcoin block
    // headers and at least one stacks block.
    backfill_bitcoin_blocks(&db, rpc, &setup.sweep_block_hash().unwrap()).await;
    // Normal: This stores a genesis stacks block anchored to the bitcoin
    // blockchain identified by setup.sweep_block_hash.
    setup.store_stacks_genesis_block(&db).await;

    // Normal: we take the deposit transaction as is from the test setup
    // and store it in the database. This is necessary for when we fetch
    // outstanding unfulfilled deposit requests.
    setup.store_deposit_txs(&db).await;

    // Normal: we take the sweep transaction as is from the test setup and
    // store it in the database.
    setup.store_sweep_tx(&db).await;

    // Normal: we need to store a row in the dkg_shares table so that we
    // have a record of the scriptPubKey that the signers control.
    setup.store_dkg_shares(&db).await;

    // Normal: the request and how the signers voted needs to be added to
    // the database. Here the bitmap in the deposit request object
    // corresponds to how the signers voted.
    setup.store_deposit_request(&db).await;
    setup.store_deposit_decisions(&db).await;

    // Normal: create a properly formed complete-deposit transaction object
    // and the corresponding request context.
    let (complete_deposit_tx, req_ctx) = make_complete_deposit(&setup);

    // Create a context object for reaching out to the database and bitcoin
    // core. This will create a bitcoin core client that connects to the
    // bitcoin-core at the [bitcoin].endpoints[0] endpoint from the default
    // toml config file.
    let mut ctx = TestContext::builder()
        .with_storage(db.clone())
        .with_first_bitcoin_core_client()
        .with_mocked_stacks_client()
        .with_mocked_emily_client()
        .build();

    // Different: the request is marked as completed in the smart contract.
    set_deposit_completed(&mut ctx).await;

    let validation_result = complete_deposit_tx.validate(&ctx, &req_ctx).await;
    match validation_result.unwrap_err() {
        Error::DepositValidation(ref err) => {
            assert_eq!(err.error, DepositErrorMsg::DepositCompleted)
        }
        err => panic!("unexpected error during validation {err}"),
    }

    testing::storage::drop_db(db).await;
}
