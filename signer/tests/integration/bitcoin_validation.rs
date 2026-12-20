use std::collections::HashSet;
use std::ops::Deref as _;

use bitcoin::ScriptBuf;
use bitcoin::hashes::Hash as _;
use fake::Fake as _;
use fake::Faker;
use rand::Rng as _;
use rand::rngs::OsRng;
use rand::seq::SliceRandom as _;
use sbtc::testing::containers::TestContainersBuilder;
use test_case::test_case;

use sbtc::WITHDRAWAL_MIN_CONFIRMATIONS;
use signer::WITHDRAWAL_BLOCKS_EXPIRY;
use signer::bitcoin::op_return::OpReturnVersion;
use signer::bitcoin::utxo::BitcoinSignerSet;
use signer::bitcoin::utxo::InputSigners;
use signer::bitcoin::utxo::SbtcRequests;
use signer::bitcoin::utxo::SignerBtcState;
use signer::bitcoin::validation::BitcoinSweepErrorMsg;
use signer::bitcoin::validation::BitcoinTxContext;
use signer::bitcoin::validation::BitcoinTxValidationData;
use signer::bitcoin::validation::InputValidationResult;
use signer::bitcoin::validation::TxRequestIds;
use signer::bitcoin::validation::WithdrawalValidationResult;
use signer::context::Context;
use signer::context::SbtcLimits;
use signer::error::Error;
use signer::keys::PublicKey;
use signer::message::BitcoinPreSignRequest;
use signer::stacks::contracts::AsContractCall as _;
use signer::storage::DbRead as _;
use signer::storage::DbWrite as _;
use signer::storage::model;
use signer::storage::model::BitcoinBlockHeight;
use signer::storage::model::TxPrevoutType;
use signer::testing;
use signer::testing::context::TestContext;
use signer::testing::context::*;
use signer::testing::get_rng;

use crate::complete_deposit::make_complete_deposit_for;
use crate::containers::BitcoinContainerExt as _;
use crate::setup::SweepAmounts;
use crate::setup::TestSignerSet;
use crate::setup::TestSweepSetup2;
use crate::setup::backfill_bitcoin_blocks;
use crate::setup::set_deposit_incomplete;
use crate::setup::set_withdrawal_incomplete;
use crate::withdrawal_accept::make_withdrawal_accept_for;

const TEST_FEE_RATE: f64 = 10.0;

/// Create the signers' Bitcoin state object.
async fn signer_btc_state<C>(
    ctx: &C,
    request: &BitcoinPreSignRequest,
    btc_ctx: &BitcoinTxContext,
) -> SignerBtcState
where
    C: Context + Send + Sync,
{
    let signer_utxo = ctx
        .get_storage()
        .get_signer_utxo(&btc_ctx.chain_tip)
        .await
        .unwrap()
        .unwrap();
    let op_return_version = ctx
        .config()
        .signer
        .op_return_version(btc_ctx.chain_tip_height);
    SignerBtcState {
        output_key_set: btc_ctx.signer_set.output_key_set(),
        utxo: signer_utxo,
        fee_rate: request.fee_rate,
        last_fees: request
            .last_fees
            .map(TryInto::try_into)
            .transpose()
            .unwrap(),
        op_return_version,
        magic_bytes: *b"T3",
    }
}

pub trait AssertConstantInvariants {
    fn packages(&self) -> &[BitcoinTxValidationData];
    fn assert_invariants(&self) {
        for package in self.packages() {
            let input_rows = package.to_input_rows();
            let withdrawal_rows = package.to_withdrawal_rows();
            let txids: HashSet<_> = input_rows
                .iter()
                .map(|row| row.txid)
                .chain(withdrawal_rows.iter().map(|row| row.bitcoin_txid))
                .collect();
            let is_valid_tx: HashSet<_> = input_rows
                .iter()
                .map(|row| row.is_valid_tx)
                .chain(withdrawal_rows.iter().map(|row| row.is_valid_tx))
                .collect();
            let chain_tip: HashSet<_> = input_rows
                .iter()
                .map(|row| row.chain_tip)
                .chain(withdrawal_rows.iter().map(|row| row.bitcoin_chain_tip))
                .collect();

            assert_eq!(txids.len(), 1);
            assert_eq!(is_valid_tx.len(), 1);
            assert_eq!(chain_tip.len(), 1);
        }
    }
}

impl AssertConstantInvariants for Vec<BitcoinTxValidationData> {
    fn packages(&self) -> &[BitcoinTxValidationData] {
        self
    }
}

/// Signer validation commits to the configured OP_RETURN version on both
/// sides of the even-fees activation boundary.
#[test_case(1, OpReturnVersion::V1; "before activation")]
#[test_case(0, OpReturnVersion::V2; "at activation")]
#[tokio::test]
async fn one_tx_per_request_set(
    activation_offset: u64,
    expected_op_return_version: OpReturnVersion,
) {
    let db = testing::storage::new_test_database().await;
    let mut rng = get_rng();

    let stack = TestContainersBuilder::start_bitcoin().await;
    let bitcoin = stack.bitcoin().await;
    let rpc = bitcoin.rpc();
    let faucet = &bitcoin.get_faucet();

    let mut ctx = TestContext::builder()
        .with_storage(db.clone())
        .with_bitcoin_client(bitcoin.get_client())
        .with_mocked_stacks_client()
        .with_mocked_emily_client()
        .build();
    ctx.state().update_current_limits(SbtcLimits::unlimited());

    let signers = TestSignerSet::new(&mut rng);
    let amounts = [SweepAmounts {
        amount: 1_000_000,
        max_fee: 500_000,
        is_deposit: true,
    }];

    let mut setup = TestSweepSetup2::new_setup(signers, bitcoin.get_client(), faucet, &amounts);
    setup.deposits.sort_by_key(|(x, _, _)| x.outpoint);
    backfill_bitcoin_blocks(&db, rpc, &setup.deposit_block_hash).await;

    setup.store_stacks_genesis_block(&db).await;
    setup.store_dkg_shares(&db).await;
    setup.store_donation(&db).await;
    setup.store_deposit_txs(&db).await;
    setup.store_deposit_request(&db).await;
    setup.store_deposit_decisions(&db).await;

    let chain_tip = db.get_bitcoin_canonical_chain_tip().await.unwrap().unwrap();
    let chain_tip_block = db.get_bitcoin_block(&chain_tip).await.unwrap().unwrap();
    ctx.config_mut().signer.even_fees_block_height =
        Some(chain_tip_block.block_height + activation_offset);

    let stacks_chain_tip = db.get_stacks_chain_tip(&chain_tip).await.unwrap().unwrap();
    ctx.state().set_stacks_chain_tip(stacks_chain_tip.into());

    let aggregate_key = setup.signers.signer.keypair.public_key().into();

    let request = BitcoinPreSignRequest {
        request_package: vec![TxRequestIds {
            deposits: setup.deposit_outpoints(),
            withdrawals: Vec::new(),
        }],
        fee_rate: TEST_FEE_RATE,
        last_fees: None,
    };

    let btc_ctx = BitcoinTxContext {
        chain_tip: chain_tip_block.block_hash,
        chain_tip_height: chain_tip_block.block_height,
        withdrawal_finality_height: None,
        signer_public_key: setup.signers.keys[0],
        signer_set: BitcoinSignerSet::V1 {
            aggregate_key,
            signer_public_keys: setup.signers.keys.iter().copied().collect(),
            signatures_required: setup.signatures_required,
        },
    };

    let validation_data = request
        .construct_package_sighashes(&ctx, &btc_ctx)
        .await
        .unwrap();
    // There are a few invariants that we uphold for our validation data.
    // These are things like "the transaction ID per package must be the
    // same", we check for them here.
    validation_data.assert_invariants();
    // We only had a package with one set of requests that were being
    // handled.
    assert_eq!(validation_data.len(), 1);

    // We didn't give any withdrawals so the outputs vector should be
    // empty (it only has signer outputs).
    let set = &validation_data[0];
    assert!(set.to_withdrawal_rows().is_empty());
    let expected_script_pubkey =
        ScriptBuf::new_op_return([b'T', b'3', expected_op_return_version.to_byte()]);
    assert_eq!(set.tx.output[1].script_pubkey, expected_script_pubkey);

    // This transaction package
    let input_rows = set.to_input_rows();
    let [signer, deposit] = input_rows.last_chunk().unwrap();
    assert_eq!(signer.prevout_type, TxPrevoutType::SignersInput);
    assert_eq!(signer.validation_result, InputValidationResult::Ok);
    assert_eq!(signer.prevout_txid.deref(), &setup.donation.txid);
    assert_eq!(signer.prevout_output_index, setup.donation.vout);
    assert!(signer.will_sign);
    assert!(signer.is_valid_tx);

    let deposit_outpoint = setup.deposits[0].0.outpoint;
    assert_eq!(deposit.prevout_type, TxPrevoutType::Deposit);
    assert_eq!(deposit.validation_result, InputValidationResult::Ok);
    assert_eq!(deposit.prevout_txid.deref(), &deposit_outpoint.txid);
    assert_eq!(deposit.prevout_output_index, deposit_outpoint.vout);
    assert!(deposit.will_sign);
    assert!(deposit.is_valid_tx);

    testing::storage::drop_db(db).await;
}

/// Test that including a single invalid transaction in a set of requests
/// results in the entire bitcoin transaction being invalid, and that will
/// sign for the associated sighashes are all false.
#[tokio::test]
async fn one_invalid_deposit_invalidates_tx() {
    let low_fee = 10;

    let db = testing::storage::new_test_database().await;
    let mut rng = get_rng();

    let stack = TestContainersBuilder::start_bitcoin().await;
    let bitcoin = stack.bitcoin().await;
    let rpc = bitcoin.rpc();
    let faucet = &bitcoin.get_faucet();

    let ctx = TestContext::builder()
        .with_storage(db.clone())
        .with_bitcoin_client(bitcoin.get_client())
        .with_mocked_stacks_client()
        .with_mocked_emily_client()
        .build();
    ctx.state().update_current_limits(SbtcLimits::unlimited());

    let signers = TestSignerSet::new(&mut rng);
    let amounts = [
        SweepAmounts {
            amount: 1_000_000,
            max_fee: low_fee,
            is_deposit: true,
        },
        SweepAmounts {
            amount: 1_000_000,
            max_fee: 500_000,
            is_deposit: true,
        },
    ];

    // When making assertions below, we need to make sure that we're
    // comparing the right deposits transaction outputs, so we sort.
    let mut setup = TestSweepSetup2::new_setup(signers, bitcoin.get_client(), faucet, &amounts);
    setup.deposits.sort_by_key(|(x, _, _)| x.outpoint);
    backfill_bitcoin_blocks(&db, rpc, &setup.deposit_block_hash).await;

    setup.store_stacks_genesis_block(&db).await;
    setup.store_dkg_shares(&db).await;
    setup.store_donation(&db).await;
    setup.store_deposit_txs(&db).await;
    setup.store_deposit_request(&db).await;
    setup.store_deposit_decisions(&db).await;

    let chain_tip = db.get_bitcoin_canonical_chain_tip().await.unwrap().unwrap();
    let chain_tip_block = db.get_bitcoin_block(&chain_tip).await.unwrap().unwrap();

    let stacks_chain_tip = db.get_stacks_chain_tip(&chain_tip).await.unwrap().unwrap();
    ctx.state().set_stacks_chain_tip(stacks_chain_tip.into());

    let aggregate_key = setup.signers.signer.keypair.public_key().into();

    let request = BitcoinPreSignRequest {
        request_package: vec![TxRequestIds {
            deposits: setup.deposit_outpoints(),
            withdrawals: Vec::new(),
        }],
        fee_rate: TEST_FEE_RATE,
        last_fees: None,
    };

    let btc_ctx = BitcoinTxContext {
        chain_tip: chain_tip_block.block_hash,
        chain_tip_height: chain_tip_block.block_height,
        withdrawal_finality_height: None,
        signer_public_key: setup.signers.keys[0],
        signer_set: BitcoinSignerSet::V1 {
            aggregate_key,
            signer_public_keys: setup.signers.keys.iter().copied().collect(),
            signatures_required: setup.signatures_required,
        },
    };

    let validation_data = request
        .construct_package_sighashes(&ctx, &btc_ctx)
        .await
        .unwrap();
    // There are a few invariants that we uphold for our validation data.
    // These are things like "the transaction ID per package must be the
    // same", we check for them here.
    validation_data.assert_invariants();
    // We only had a package with one set of requests that were being
    // handled.
    assert_eq!(validation_data.len(), 1);

    // We didn't give any withdrawals so the outputs vector should be
    // empty (it only has signer outputs).
    let set = &validation_data[0];
    assert!(set.to_withdrawal_rows().is_empty());

    // The signer won't sign any of the sighashes, even though only one of
    // the deposits have failed validation.
    let input_rows = set.to_input_rows();
    let signer = input_rows.first().unwrap();
    assert_eq!(signer.prevout_type, TxPrevoutType::SignersInput);
    assert_eq!(signer.validation_result, InputValidationResult::Ok);
    assert_eq!(signer.prevout_txid.deref(), &setup.donation.txid);
    assert_eq!(signer.prevout_output_index, setup.donation.vout);
    assert!(!signer.will_sign);
    assert!(!signer.is_valid_tx);

    let [deposit1, deposit2] = input_rows.last_chunk().unwrap();

    let (validation_result1, validation_result2) = if setup.deposits[0].0.max_fee == low_fee {
        (InputValidationResult::FeeTooHigh, InputValidationResult::Ok)
    } else {
        (InputValidationResult::Ok, InputValidationResult::FeeTooHigh)
    };

    let outpoint = setup.deposits[0].0.outpoint;
    assert_eq!(deposit1.prevout_type, TxPrevoutType::Deposit);
    assert_eq!(deposit1.validation_result, validation_result1);
    assert_eq!(deposit1.prevout_txid.deref(), &outpoint.txid);
    assert_eq!(deposit1.prevout_output_index, outpoint.vout);
    assert!(!deposit1.will_sign);
    assert!(!deposit1.is_valid_tx);

    let outpoint = setup.deposits[1].0.outpoint;
    assert_eq!(deposit2.prevout_type, TxPrevoutType::Deposit);
    assert_eq!(deposit2.validation_result, validation_result2);
    assert_eq!(deposit2.prevout_txid.deref(), &outpoint.txid);
    assert_eq!(deposit2.prevout_output_index, outpoint.vout);
    assert!(!deposit2.will_sign);
    assert!(!deposit2.is_valid_tx);

    testing::storage::drop_db(db).await;
}

#[test_case(vec![
    SweepAmounts {
        amount: 700_000,
        max_fee: 500_000,
        is_deposit: true,
    },
    SweepAmounts {
        amount: 1_000_000,
        max_fee: 500_000,
        is_deposit: false,
    },
]; "one-withdrawal-one-deposit")]
#[test_case(vec![
    SweepAmounts {
        amount: 123_456,
        max_fee: 50_000,
        is_deposit: false,
    },
    SweepAmounts {
        amount: 1_000_000,
        max_fee: 500_000,
        is_deposit: false,
    },
    SweepAmounts {
        amount: 456_789,
        max_fee: 900_000,
        is_deposit: false,
    },
]; "three-withdrawals")]
#[test_case(vec![
    SweepAmounts {
        amount: 123_456,
        max_fee: 50_000,
        is_deposit: true,
    },
    SweepAmounts {
        amount: 1_000_000,
        max_fee: 500_000,
        is_deposit: false,
    },
    SweepAmounts {
        amount: 456_789,
        max_fee: 900_000,
        is_deposit: false,
    },
]; "two-withdrawals-one-deposit")]
#[tokio::test]
async fn withdrawals_and_deposits_can_pass_validation(amounts: Vec<SweepAmounts>) {
    let db = testing::storage::new_test_database().await;
    let mut rng = get_rng();

    let stack = TestContainersBuilder::start_bitcoin().await;
    let bitcoin = stack.bitcoin().await;
    let rpc = bitcoin.rpc();
    let faucet = &bitcoin.get_faucet();

    let ctx = TestContext::builder()
        .with_storage(db.clone())
        .with_bitcoin_client(bitcoin.get_client())
        .with_mocked_stacks_client()
        .with_mocked_emily_client()
        .build();

    ctx.state().update_current_limits(SbtcLimits::unlimited());

    let signers = TestSignerSet::new(&mut rng);

    // When making assertions below, we need to make sure that we're
    // comparing the right deposits transaction outputs, so we sort.
    let mut setup = TestSweepSetup2::new_setup(signers, bitcoin.get_client(), faucet, &amounts);
    setup.deposits.sort_by_key(|(x, _, _)| x.outpoint);
    backfill_bitcoin_blocks(&db, rpc, &setup.deposit_block_hash).await;

    setup.store_stacks_genesis_block(&db).await;
    setup.store_dkg_shares(&db).await;
    setup.store_donation(&db).await;
    setup.store_deposit_txs(&db).await;
    setup.store_deposit_request(&db).await;
    setup.store_deposit_decisions(&db).await;
    // For the withdrawal
    setup.store_withdrawal_requests(&db).await;
    setup.store_withdrawal_decisions(&db).await;

    let chain_tip = faucet
        .generate_blocks(WITHDRAWAL_MIN_CONFIRMATIONS)
        .pop()
        .unwrap();
    backfill_bitcoin_blocks(&db, rpc, &chain_tip).await;

    let chain_tip_ref = db
        .get_bitcoin_canonical_chain_tip_ref()
        .await
        .unwrap()
        .unwrap();
    // Sanity check
    assert_eq!(chain_tip, chain_tip_ref.block_hash.into());

    let stacks_chain_tip = db
        .get_stacks_chain_tip(&chain_tip.into())
        .await
        .unwrap()
        .unwrap();
    ctx.state().set_stacks_chain_tip(stacks_chain_tip.into());

    let aggregate_key = setup.signers.signer.keypair.public_key().into();

    let request = BitcoinPreSignRequest {
        request_package: vec![TxRequestIds {
            deposits: setup.deposit_outpoints(),
            withdrawals: setup.withdrawal_ids(),
        }],
        fee_rate: TEST_FEE_RATE,
        last_fees: None,
    };

    let btc_ctx = BitcoinTxContext {
        chain_tip: chain_tip_ref.block_hash,
        chain_tip_height: chain_tip_ref.block_height,
        withdrawal_finality_height: Some(chain_tip_ref.block_height.saturating_add(1u64)),
        signer_public_key: setup.signers.keys[0],
        signer_set: BitcoinSignerSet::V1 {
            aggregate_key,
            signer_public_keys: setup.signers.keys.iter().copied().collect(),
            signatures_required: setup.signatures_required,
        },
    };

    let validation_data = request
        .construct_package_sighashes(&ctx, &btc_ctx)
        .await
        .unwrap();

    // There are a few invariants that we uphold for our validation data.
    // These are things like "the transaction ID per package must be the
    // same", we check for them here.
    validation_data.assert_invariants();
    // We only had a package with one set of requests that were being
    // handled.
    assert_eq!(validation_data.len(), 1);

    let output_rows = validation_data[0].to_withdrawal_rows();
    let num_withdrawals = amounts.iter().filter(|am| !am.is_deposit).count();
    assert_eq!(output_rows.len(), num_withdrawals);
    let iter = output_rows.iter().zip(setup.withdrawals.iter()).enumerate();

    for (output_index, (row, withdrawal)) in iter {
        assert_eq!(row.validation_result, WithdrawalValidationResult::Ok);
        assert_eq!(row.request_id, withdrawal.request.request_id);
        assert_eq!(row.stacks_block_hash, withdrawal.request.block_hash);
        assert_eq!(row.stacks_txid, withdrawal.request.txid);
        assert_eq!(row.output_index, output_index as u32 + 2);
        assert!(row.is_valid_tx);
    }

    testing::storage::drop_db(db).await;
}

#[tokio::test]
async fn swept_withdrawals_fail_validation() {
    let db = testing::storage::new_test_database().await;
    let mut rng = get_rng();

    let stack = TestContainersBuilder::start_bitcoin().await;
    let bitcoin = stack.bitcoin().await;
    let rpc = bitcoin.rpc();
    let faucet = &bitcoin.get_faucet();

    let ctx = TestContext::builder()
        .with_storage(db.clone())
        .with_bitcoin_client(bitcoin.get_client())
        .with_mocked_stacks_client()
        .with_mocked_emily_client()
        .build();

    ctx.state().update_current_limits(SbtcLimits::unlimited());

    let signers = TestSignerSet::new(&mut rng);
    let amounts = [SweepAmounts {
        amount: 700_000,
        max_fee: 500_000,
        is_deposit: false,
    }];

    // When making assertions below, we need to make sure that we're
    // comparing the right deposits transaction outputs, so we sort.
    let mut setup = TestSweepSetup2::new_setup(signers, bitcoin.get_client(), faucet, &amounts);
    setup.deposits.sort_by_key(|(x, _, _)| x.outpoint);
    backfill_bitcoin_blocks(&db, rpc, &setup.deposit_block_hash).await;

    setup.store_stacks_genesis_block(&db).await;
    setup.store_dkg_shares(&db).await;
    setup.store_donation(&db).await;
    setup.store_deposit_txs(&db).await;
    setup.store_deposit_request(&db).await;
    setup.store_deposit_decisions(&db).await;
    // For the withdrawal
    setup.store_withdrawal_requests(&db).await;
    setup.store_withdrawal_decisions(&db).await;

    // Let's confirm a sweep transaction
    setup.submit_sweep_tx(faucet);
    setup.store_bitcoin_withdrawals_outputs(&db).await;
    setup.store_sweep_tx(&db).await;

    // The sweep happened right away, even before the withdrawal request
    // was final, so when we go to do validation without generated enough
    // votes, it's possible that validation will fail for a reason that's
    // different from what we're expecting.
    let chain_tip = faucet
        .generate_blocks(WITHDRAWAL_MIN_CONFIRMATIONS)
        .pop()
        .unwrap();
    backfill_bitcoin_blocks(&db, rpc, &chain_tip).await;

    let chain_tip_ref = db
        .get_bitcoin_canonical_chain_tip_ref()
        .await
        .unwrap()
        .unwrap();

    let stacks_chain_tip = db
        .get_stacks_chain_tip(&chain_tip.into())
        .await
        .unwrap()
        .unwrap();
    ctx.state().set_stacks_chain_tip(stacks_chain_tip.into());

    let aggregate_key = setup.signers.signer.keypair.public_key().into();

    let request = BitcoinPreSignRequest {
        request_package: vec![TxRequestIds {
            deposits: setup.deposit_outpoints(),
            withdrawals: setup.withdrawal_ids(),
        }],
        fee_rate: TEST_FEE_RATE,
        last_fees: None,
    };

    let btc_ctx = BitcoinTxContext {
        chain_tip: chain_tip_ref.block_hash,
        chain_tip_height: chain_tip_ref.block_height,
        withdrawal_finality_height: Some(chain_tip_ref.block_height.saturating_add(1u64)),
        signer_public_key: setup.signers.keys[0],
        signer_set: BitcoinSignerSet::V1 {
            aggregate_key,
            signer_public_keys: setup.signers.keys.iter().copied().collect(),
            signatures_required: setup.signatures_required,
        },
    };

    let validation_data = request
        .construct_package_sighashes(&ctx, &btc_ctx)
        .await
        .unwrap();

    // There are a few invariants that we uphold for our validation data.
    // These are things like "the transaction ID per package must be the
    // same", we check for them here.
    validation_data.assert_invariants();
    // We only had a package with one set of requests that were being
    // handled.
    assert_eq!(validation_data.len(), 1);

    let output_rows = validation_data[0].to_withdrawal_rows();
    assert_eq!(output_rows.len(), 1);

    let iter = output_rows.iter().zip(setup.withdrawals.iter()).enumerate();

    for (output_index, (row, withdrawal)) in iter {
        assert_eq!(
            row.validation_result,
            WithdrawalValidationResult::RequestFulfilled
        );
        assert_eq!(row.request_id, withdrawal.request.request_id);
        assert_eq!(row.stacks_block_hash, withdrawal.request.block_hash);
        assert_eq!(row.stacks_txid, withdrawal.request.txid);
        assert_eq!(row.output_index, output_index as u32 + 2);
        assert!(!row.is_valid_tx);
    }

    testing::storage::drop_db(db).await;
}

#[tokio::test]
async fn cannot_sign_deposit_is_ok() {
    let db = testing::storage::new_test_database().await;
    let mut rng = get_rng();

    let stack = TestContainersBuilder::start_bitcoin().await;
    let bitcoin = stack.bitcoin().await;
    let rpc = bitcoin.rpc();
    let faucet = &bitcoin.get_faucet();

    let signers = TestSignerSet::new(&mut rng);

    let ctx = TestContext::builder()
        .with_storage(db.clone())
        .with_bitcoin_client(bitcoin.get_client())
        .with_mocked_stacks_client()
        .with_mocked_emily_client()
        .build();
    ctx.state().update_current_limits(SbtcLimits::unlimited());

    let amounts = [
        SweepAmounts {
            amount: 700_000,
            max_fee: 500_000,
            is_deposit: true,
        },
        SweepAmounts {
            amount: 1_000_000,
            max_fee: 500_000,
            is_deposit: true,
        },
    ];

    // When making assertions below, we need to make sure that we're
    // comparing the right deposits transaction outputs, so we sort.
    let mut setup = TestSweepSetup2::new_setup(signers, bitcoin.get_client(), faucet, &amounts);
    setup.deposits.sort_by_key(|(x, _, _)| x.outpoint);
    // Let's suppose that signer 0 cannot sign for the deposit, but that
    // they still accept the deposit. That means the bitmap at signer 0
    // will have a 1, since that means the signer did not sign for all
    // the inputs in the transaction.
    setup.deposits[0].1.signer_bitmap.set(0, true);

    backfill_bitcoin_blocks(&db, rpc, &setup.deposit_block_hash).await;

    setup.store_stacks_genesis_block(&db).await;
    setup.store_dkg_shares(&db).await;
    setup.store_donation(&db).await;
    setup.store_deposit_txs(&db).await;
    setup.store_deposit_request(&db).await;
    setup.store_deposit_decisions(&db).await;

    // Here we update the database to specifically say that we cannot sign,
    // but we accept the deposit, so we would if we could.
    sqlx::query(
        "
        UPDATE sbtc_signer.deposit_signers
           SET can_sign = FALSE
             , can_accept = TRUE
         WHERE txid = $1
           AND output_index = $2
           AND signer_pub_key = $3
    ",
    )
    .bind(setup.deposits[0].0.outpoint.txid.to_byte_array())
    .bind(setup.deposits[0].0.outpoint.vout as i32)
    .bind(setup.signers.keys[0])
    .execute(db.pool())
    .await
    .unwrap();

    let chain_tip = db.get_bitcoin_canonical_chain_tip().await.unwrap().unwrap();
    let chain_tip_block = db.get_bitcoin_block(&chain_tip).await.unwrap().unwrap();

    let stacks_chain_tip = db.get_stacks_chain_tip(&chain_tip).await.unwrap().unwrap();
    ctx.state().set_stacks_chain_tip(stacks_chain_tip.into());

    // Now we construct the validation data, including the sighashes.
    let aggregate_key = setup.signers.signer.keypair.public_key().into();

    let request = BitcoinPreSignRequest {
        request_package: vec![TxRequestIds {
            deposits: setup.deposit_outpoints(),
            withdrawals: Vec::new(),
        }],
        fee_rate: TEST_FEE_RATE,
        last_fees: None,
    };

    let btc_ctx = BitcoinTxContext {
        chain_tip: chain_tip_block.block_hash,
        chain_tip_height: chain_tip_block.block_height,
        withdrawal_finality_height: None,
        signer_public_key: setup.signers.keys[0],
        signer_set: BitcoinSignerSet::V1 {
            aggregate_key,
            signer_public_keys: setup.signers.keys.iter().copied().collect(),
            signatures_required: setup.signatures_required,
        },
    };

    let validation_data = request
        .construct_package_sighashes(&ctx, &btc_ctx)
        .await
        .unwrap();

    // There are a few invariants that we uphold for our validation data.
    // These are things like "the transaction ID per package must be the
    // same", we check for them here.
    validation_data.assert_invariants();
    // We only had a package with one set of requests that were being
    // handled.
    assert_eq!(validation_data.len(), 1);

    // We didn't give any withdrawals so the outputs vector should be
    // empty (it only has signer outputs).
    let set = &validation_data[0];
    assert!(set.to_withdrawal_rows().is_empty());

    // The signer won't sign the sighashes where they cannot sign, but the
    // transaction is still valid, so they will sign the other sighashes.
    let input_rows = set.to_input_rows();
    let signer = input_rows.first().unwrap();
    assert_eq!(input_rows.len(), 3);
    assert_eq!(signer.prevout_type, TxPrevoutType::SignersInput);
    assert_eq!(signer.validation_result, InputValidationResult::Ok);
    assert_eq!(signer.prevout_txid.deref(), &setup.donation.txid);
    assert_eq!(signer.prevout_output_index, setup.donation.vout);
    assert!(signer.will_sign);
    assert!(signer.is_valid_tx);

    let [deposit1, deposit2] = input_rows.last_chunk().unwrap();
    let outpoint = setup.deposits[0].0.outpoint;
    assert_eq!(deposit1.prevout_type, TxPrevoutType::Deposit);
    assert_eq!(
        deposit1.validation_result,
        InputValidationResult::CannotSignUtxo
    );
    assert_eq!(deposit1.prevout_txid.deref(), &outpoint.txid);
    assert_eq!(deposit1.prevout_output_index, outpoint.vout);
    assert!(!deposit1.will_sign);
    assert!(deposit1.is_valid_tx);

    let outpoint = setup.deposits[1].0.outpoint;
    assert_eq!(deposit2.prevout_type, TxPrevoutType::Deposit);
    assert_eq!(deposit2.validation_result, InputValidationResult::Ok);
    assert_eq!(deposit2.prevout_txid.deref(), &outpoint.txid);
    assert_eq!(deposit2.prevout_output_index, outpoint.vout);
    assert!(deposit2.will_sign);
    assert!(deposit2.is_valid_tx);

    // Let's make sure the sighashes still match
    let sbtc_requests = SbtcRequests {
        deposits: setup
            .deposits
            .iter()
            .map(|(_, req, _)| req.clone())
            .collect(),
        withdrawals: Vec::new(),
        signer_state: signer_btc_state(&ctx, &request, &btc_ctx).await,
        accept_threshold: 2,
        num_signers: 3,
        signer_utxo_signers: InputSigners::unconstrained(),
        sbtc_limits: SbtcLimits::unlimited(),
        max_deposits_per_bitcoin_tx: ctx.config().signer.max_deposits_per_bitcoin_tx.get(),
    };
    let txs = sbtc_requests.construct_transactions().unwrap();
    assert_eq!(txs.len(), 1);

    let tx = &txs[0];
    let sighashes = tx.construct_digests().unwrap();
    assert_eq!(sighashes.signers, *signer.sighash);

    assert_eq!(sighashes.deposits.len(), 2);
    assert_eq!(sighashes.deposits[0].1, *deposit1.sighash);
    assert_eq!(sighashes.deposits[1].1, *deposit2.sighash);

    testing::storage::drop_db(db).await;
}

#[tokio::test]
async fn sighashes_match_from_sbtc_requests_object() {
    let db = testing::storage::new_test_database().await;
    let mut rng = get_rng();

    let stack = TestContainersBuilder::start_bitcoin().await;
    let bitcoin = stack.bitcoin().await;
    let rpc = bitcoin.rpc();
    let faucet = &bitcoin.get_faucet();

    let ctx = TestContext::builder()
        .with_storage(db.clone())
        .with_bitcoin_client(bitcoin.get_client())
        .with_mocked_stacks_client()
        .with_mocked_emily_client()
        .build();
    ctx.state().update_current_limits(SbtcLimits::unlimited());

    let signers = TestSignerSet::new(&mut rng);
    let amounts = [
        SweepAmounts {
            amount: 700_000,
            max_fee: 500_000,
            is_deposit: true,
        },
        SweepAmounts {
            amount: 1_000_000,
            max_fee: 500_000,
            is_deposit: true,
        },
    ];

    let mut setup = TestSweepSetup2::new_setup(signers, bitcoin.get_client(), faucet, &amounts);
    setup.deposits.sort_by_key(|(x, _, _)| x.outpoint);
    backfill_bitcoin_blocks(&db, rpc, &setup.deposit_block_hash).await;

    setup.store_stacks_genesis_block(&db).await;
    setup.store_dkg_shares(&db).await;
    setup.store_donation(&db).await;
    setup.store_deposit_txs(&db).await;
    setup.store_deposit_request(&db).await;
    setup.store_deposit_decisions(&db).await;

    let chain_tip = db.get_bitcoin_canonical_chain_tip().await.unwrap().unwrap();
    let chain_tip_block = db.get_bitcoin_block(&chain_tip).await.unwrap().unwrap();

    let stacks_chain_tip = db.get_stacks_chain_tip(&chain_tip).await.unwrap().unwrap();
    ctx.state().set_stacks_chain_tip(stacks_chain_tip.into());

    let aggregate_key = setup.signers.signer.keypair.public_key().into();

    let request = BitcoinPreSignRequest {
        request_package: vec![TxRequestIds {
            deposits: setup.deposit_outpoints(),
            withdrawals: Vec::new(),
        }],
        fee_rate: TEST_FEE_RATE,
        last_fees: None,
    };

    let btc_ctx = BitcoinTxContext {
        chain_tip: chain_tip_block.block_hash,
        chain_tip_height: chain_tip_block.block_height,
        withdrawal_finality_height: Some(chain_tip_block.block_height.saturating_add(1u64)),
        signer_public_key: setup.signers.keys[0],
        signer_set: BitcoinSignerSet::V1 {
            aggregate_key,
            signer_public_keys: setup.signers.keys.iter().copied().collect(),
            signatures_required: setup.signatures_required,
        },
    };

    let validation_data = request
        .construct_package_sighashes(&ctx, &btc_ctx)
        .await
        .unwrap();
    // There are a few invariants that we uphold for our validation data.
    // These are things like "the transaction ID per package must be the
    // same", we check for them here.
    validation_data.assert_invariants();
    // We only had a package with one set of requests that were being
    // handled.
    assert_eq!(validation_data.len(), 1);

    // We didn't give any withdrawals so the outputs vector should be
    // empty (it only has signer outputs).
    let set = &validation_data[0];
    assert!(set.to_withdrawal_rows().is_empty());

    // The signer won't sign any of the sighashes, even though all deposits
    // have passed validation. The withdrawal will fail validation,
    // invalidating the transaction.
    let input_rows = set.to_input_rows();
    let signer = input_rows.first().unwrap();
    assert_eq!(input_rows.len(), 3);
    assert_eq!(signer.prevout_type, TxPrevoutType::SignersInput);
    assert_eq!(signer.validation_result, InputValidationResult::Ok);
    assert_eq!(signer.prevout_txid.deref(), &setup.donation.txid);
    assert_eq!(signer.prevout_output_index, setup.donation.vout);
    assert!(signer.will_sign);
    assert!(signer.is_valid_tx);

    let [deposit1, deposit2] = input_rows.last_chunk().unwrap();
    let outpoint = setup.deposits[0].0.outpoint;
    assert_eq!(deposit1.prevout_type, TxPrevoutType::Deposit);
    assert_eq!(deposit1.validation_result, InputValidationResult::Ok);
    assert_eq!(deposit1.prevout_txid.deref(), &outpoint.txid);
    assert_eq!(deposit1.prevout_output_index, outpoint.vout);
    assert!(deposit1.will_sign);
    assert!(deposit1.is_valid_tx);

    let outpoint = setup.deposits[1].0.outpoint;
    assert_eq!(deposit2.prevout_type, TxPrevoutType::Deposit);
    assert_eq!(deposit2.validation_result, InputValidationResult::Ok);
    assert_eq!(deposit2.prevout_txid.deref(), &outpoint.txid);
    assert_eq!(deposit2.prevout_output_index, outpoint.vout);
    assert!(deposit2.will_sign);
    assert!(deposit2.is_valid_tx);

    let sbtc_requests = SbtcRequests {
        deposits: setup
            .deposits
            .iter()
            .map(|(_, req, _)| req.clone())
            .collect(),
        withdrawals: Vec::new(),
        signer_state: signer_btc_state(&ctx, &request, &btc_ctx).await,
        accept_threshold: 2,
        num_signers: 3,
        signer_utxo_signers: InputSigners::unconstrained(),
        sbtc_limits: SbtcLimits::unlimited(),
        max_deposits_per_bitcoin_tx: ctx.config().signer.max_deposits_per_bitcoin_tx.get(),
    };
    let txs = sbtc_requests.construct_transactions().unwrap();
    assert_eq!(txs.len(), 1);

    let tx = &txs[0];
    let sighashes = tx.construct_digests().unwrap();
    assert_eq!(sighashes.signers, *signer.sighash);

    assert_eq!(sighashes.deposits.len(), 2);
    assert_eq!(sighashes.deposits[0].1, *deposit1.sighash);
    assert_eq!(sighashes.deposits[1].1, *deposit2.sighash);

    testing::storage::drop_db(db).await;
}

#[tokio::test]
async fn outcome_is_independent_of_input_order() {
    let db = testing::storage::new_test_database().await;
    let mut rng = OsRng;

    let stack = TestContainersBuilder::start_bitcoin().await;
    let bitcoin = stack.bitcoin().await;
    let rpc = bitcoin.rpc();
    let faucet = &bitcoin.get_faucet();

    let ctx = TestContext::builder()
        .with_storage(db.clone())
        .with_bitcoin_client(bitcoin.get_client())
        .with_mocked_stacks_client()
        .with_mocked_emily_client()
        .build();
    ctx.state().update_current_limits(SbtcLimits::unlimited());

    let signers = TestSignerSet::new(&mut rng);
    let amounts = [
        SweepAmounts {
            amount: 1_500_000,
            max_fee: 500_000,
            is_deposit: true,
        },
        SweepAmounts {
            amount: 700_000,
            max_fee: 500_000,
            is_deposit: true,
        },
        SweepAmounts {
            amount: 1_000_000,
            max_fee: 500_000,
            is_deposit: true,
        },
        SweepAmounts {
            amount: 2_000_000,
            max_fee: 500_000,
            is_deposit: true,
        },
    ];

    let mut setup = TestSweepSetup2::new_setup(signers, bitcoin.get_client(), faucet, &amounts);
    setup.deposits.sort_by_key(|(x, _, _)| x.outpoint);
    backfill_bitcoin_blocks(&db, rpc, &setup.deposit_block_hash).await;

    setup.store_stacks_genesis_block(&db).await;
    setup.store_dkg_shares(&db).await;
    setup.store_donation(&db).await;
    setup.store_deposit_txs(&db).await;
    setup.store_deposit_request(&db).await;
    setup.store_deposit_decisions(&db).await;

    let chain_tip = db.get_bitcoin_canonical_chain_tip().await.unwrap().unwrap();
    let chain_tip_block = db.get_bitcoin_block(&chain_tip).await.unwrap().unwrap();

    let stacks_chain_tip = db.get_stacks_chain_tip(&chain_tip).await.unwrap().unwrap();
    ctx.state().set_stacks_chain_tip(stacks_chain_tip.into());

    let aggregate_key = setup.signers.signer.keypair.public_key().into();

    let mut request = BitcoinPreSignRequest {
        request_package: vec![TxRequestIds {
            deposits: setup.deposit_outpoints(),
            withdrawals: Vec::new(),
        }],
        fee_rate: TEST_FEE_RATE,
        last_fees: None,
    };

    let btc_ctx = BitcoinTxContext {
        chain_tip: chain_tip_block.block_hash,
        chain_tip_height: chain_tip_block.block_height,
        withdrawal_finality_height: Some(chain_tip_block.block_height.saturating_add(1u64)),
        signer_public_key: setup.signers.keys[0],
        signer_set: BitcoinSignerSet::V1 {
            aggregate_key,
            signer_public_keys: setup.signers.keys.iter().copied().collect(),
            signatures_required: setup.signatures_required,
        },
    };

    let validation_data1 = request
        .construct_package_sighashes(&ctx, &btc_ctx)
        .await
        .unwrap();
    let set1 = &validation_data1[0];
    let input_rows1 = set1.to_input_rows();

    request.request_package[0].deposits.shuffle(&mut rng);
    let validation_data2 = request
        .construct_package_sighashes(&ctx, &btc_ctx)
        .await
        .unwrap();
    let set2 = &validation_data2[0];
    let input_rows2 = set2.to_input_rows();

    assert_eq!(input_rows1, input_rows2);

    testing::storage::drop_db(db).await;
}

/// Deposits and withdrawals swept together under the even fee rule are
/// all charged the same share of the sweep's fee. The shares together
/// cover the fee, none exceeds its request's max fee, and the signers
/// accept the Stacks settlement calls that charge them.
#[test_case(1, 1; "one deposit and one withdrawal")]
#[test_case(25, 50; "25 deposits and 50 withdrawals")]
#[tokio::test]
async fn even_fee_sweep_settles_requests_equally(num_deposits: usize, num_withdrawals: usize) {
    let db = testing::storage::new_test_database().await;
    let mut rng = get_rng();

    let stack = TestContainersBuilder::start_bitcoin().await;
    let bitcoin = stack.bitcoin().await;
    let rpc = bitcoin.rpc();
    let faucet = &bitcoin.get_faucet();

    // The max fees are well above what the even fee rule asks of each
    // request at the test fee rate, so every request makes it into the
    // sweep.
    let is_deposit =
        std::iter::repeat_n(true, num_deposits).chain(std::iter::repeat_n(false, num_withdrawals));
    let amounts: Vec<SweepAmounts> = is_deposit
        .map(|is_deposit| SweepAmounts {
            amount: if is_deposit {
                rng.gen_range(200_000..2_000_000)
            } else {
                rng.gen_range(100_000..1_000_000)
            },
            max_fee: rng.gen_range(10_000..100_000),
            is_deposit,
        })
        .collect();

    let signers = TestSignerSet::new(&mut rng);
    let mut setup = TestSweepSetup2::new_setup(signers, bitcoin.get_client(), faucet, &amounts);
    setup.op_return_version = OpReturnVersion::V2;

    // Normal: the signers follow the bitcoin blockchain, so we store the
    // blocks with the deposits and the deposit transactions themselves.
    backfill_bitcoin_blocks(&db, rpc, &setup.deposit_block_hash).await;
    setup.store_deposit_txs(&db).await;

    // Normal: the deposits and withdrawals are swept in one transaction,
    // which gets confirmed.
    setup.submit_sweep_tx(faucet);
    backfill_bitcoin_blocks(&db, rpc, &setup.sweep_block_hash().unwrap()).await;
    setup.store_sweep_tx(&db).await;
    setup.store_bitcoin_withdrawals_outputs(&db).await;

    // Normal: we need to store a row in the dkg_shares table so that we
    // have a record of the scriptPubKey that the signers control.
    setup.store_dkg_shares(&db).await;

    // Normal: the requests and how the signers voted on them. Storing the
    // withdrawal requests also stores the stacks blocks, including the
    // genesis block that deposit validation needs.
    setup.store_deposit_request(&db).await;
    setup.store_deposit_decisions(&db).await;
    setup.store_withdrawal_requests(&db).await;
    setup.store_withdrawal_decisions(&db).await;

    // The sweep commits to even fees and services every request.
    let sweep_tx = &setup.sweep_tx_info.as_ref().unwrap().tx_info;
    assert_eq!(
        OpReturnVersion::from_tx(&sweep_tx.tx),
        Some(OpReturnVersion::V2)
    );
    assert_eq!(sweep_tx.tx.input.len(), num_deposits + 1);
    assert_eq!(sweep_tx.tx.output.len(), num_withdrawals + 2);
    let tx_fee = sweep_tx.fee.unwrap().to_sat();

    let complete_deposits: Vec<_> = (0..num_deposits)
        .map(|index| make_complete_deposit_for(&setup, index))
        .collect();
    let accept_withdrawals: Vec<_> = (0..num_withdrawals)
        .map(|index| make_withdrawal_accept_for(&setup, index))
        .collect();

    // A deposit's charge is the difference between what was deposited and
    // what gets minted, while a withdrawal's charge is its fee. We pair
    // each charge with the max fee of its request.
    let deposit_charges = setup
        .deposits
        .iter()
        .zip(&complete_deposits)
        .map(|((_, request, _), (call, _))| (request.amount - call.amount, request.max_fee));
    let withdrawal_charges = setup
        .withdrawals
        .iter()
        .zip(&accept_withdrawals)
        .map(|(withdrawal, (call, _))| (call.tx_fee, withdrawal.request.max_fee));
    let charges: Vec<(u64, u64)> = deposit_charges.chain(withdrawal_charges).collect();

    let num_requests = charges.len() as u64;
    let (first_charge, _) = charges[0];
    let total_charged: u64 = charges.iter().map(|(charge, _)| charge).sum();
    assert!(charges.iter().all(|&(charge, _)| charge == first_charge));
    assert_eq!(first_charge, tx_fee.div_ceil(num_requests));
    // Rounding each share up adds less than one sat per request, so the
    // shares cover the fee without overcharging.
    more_asserts::assert_ge!(total_charged, tx_fee);
    more_asserts::assert_lt!(total_charged, tx_fee + num_requests);
    for &(charge, max_fee) in &charges {
        more_asserts::assert_le!(charge, max_fee);
    }

    let mut ctx = TestContext::builder()
        .with_storage(db.clone())
        .with_bitcoin_client(bitcoin.get_client())
        .with_mocked_stacks_client()
        .with_mocked_emily_client()
        .build();

    // Normal: none of the requests are completed in the smart contract.
    set_deposit_incomplete(&mut ctx).await;
    set_withdrawal_incomplete(&mut ctx).await;

    for (call, req_ctx) in &complete_deposits {
        call.validate(&ctx, req_ctx).await.unwrap();
    }
    for (call, req_ctx) in &accept_withdrawals {
        call.validate(&ctx, req_ctx).await.unwrap();
    }

    testing::storage::drop_db(db).await;
}

/// Check that pre-sign validation rejects unknown and expired withdrawals
/// before it builds any withdrawal report.
#[test_case(Some(WITHDRAWAL_BLOCKS_EXPIRY + 1), Some(WithdrawalValidationResult::RequestExpired); "expired")]
#[test_case(Some(WITHDRAWAL_BLOCKS_EXPIRY), None; "at the expiry limit")]
#[test_case(None, Some(WithdrawalValidationResult::Unknown); "unknown")]
#[tokio::test]
async fn presign_rejects_unknown_and_expired_withdrawals(
    request_age: Option<u64>,
    expected: Option<WithdrawalValidationResult>,
) {
    let db = testing::storage::new_test_database().await;
    let mut rng = get_rng();

    let ctx = TestContext::builder()
        .with_storage(db.clone())
        .with_mocked_clients()
        .build();

    let stacks_block = model::StacksBlock {
        block_height: 10u64.into(),
        ..Faker.fake_with_rng(&mut rng)
    };
    db.write_stacks_block(&stacks_block).await.unwrap();
    ctx.state()
        .set_stacks_chain_tip(stacks_block.clone().into());

    let request_height = BitcoinBlockHeight::from(1_000u64);
    let withdrawal = model::WithdrawalRequest {
        block_hash: stacks_block.block_hash,
        bitcoin_block_height: request_height,
        ..Faker.fake_with_rng(&mut rng)
    };
    if request_age.is_some() {
        db.write_withdrawal_request(&withdrawal).await.unwrap();
    }

    let request = BitcoinPreSignRequest {
        request_package: vec![TxRequestIds {
            deposits: Vec::new(),
            withdrawals: vec![withdrawal.qualified_id()],
        }],
        fee_rate: TEST_FEE_RATE,
        last_fees: None,
    };

    let signer_key: PublicKey = Faker.fake_with_rng(&mut rng);
    let chain_tip_height = request_height.saturating_add(request_age.unwrap_or(0));
    let btc_ctx = BitcoinTxContext {
        chain_tip: Faker.fake_with_rng(&mut rng),
        chain_tip_height,
        withdrawal_finality_height: None,
        signer_public_key: signer_key,
        signer_set: BitcoinSignerSet::V1 {
            aggregate_key: signer_key,
            signer_public_keys: [signer_key].into_iter().collect(),
            signatures_required: 1,
        },
    };

    // Requests that pass the pre-check fail later for other reasons,
    // since this test sets up nothing else.
    let error = request
        .construct_package_sighashes(&ctx, &btc_ctx)
        .await
        .unwrap_err();
    let result = match error {
        Error::BitcoinValidation(err) => match err.error {
            BitcoinSweepErrorMsg::Withdrawal(result) => Some(result),
            BitcoinSweepErrorMsg::Deposit(_) => None,
        },
        _ => None,
    };
    let is_precheck_result = matches!(
        result,
        Some(WithdrawalValidationResult::RequestExpired | WithdrawalValidationResult::Unknown)
    );
    match expected {
        Some(expected) => assert_eq!(result, Some(expected)),
        None => assert!(!is_precheck_result, "unexpected result: {result:?}"),
    }

    testing::storage::drop_db(db).await;
}
