//! Test utilities for the transaction coordinator

use std::cell::RefCell;
use std::collections::HashSet;
use std::time::Duration;

use super::get_rng;
use crate::bitcoin::MockBitcoinInteract;
use crate::bitcoin::rpc::BitcoinTxInfo;
use crate::bitcoin::rpc::BitcoinTxVin;
use crate::bitcoin::rpc::BitcoinTxVinPrevout;
use crate::bitcoin::rpc::OutputScriptPubKey;
use crate::bitcoin::utxo::BitcoinSignerSet;
use crate::bitcoin::utxo::SignerUtxo;
use crate::bitcoin::utxo::SignerUtxoKeySet;
use crate::context::Context;
use crate::emily_client::MockEmilyInteract;
use crate::keys;
use crate::keys::PrivateKey;
use crate::keys::PublicKey;
use crate::keys::SignerScriptPubKey as _;
use crate::network::in_memory2::SignerNetwork;
use crate::stacks::api::MockStacksInteract;
use crate::stacks::contracts::AcceptWithdrawalV1;
use crate::stacks::contracts::AsContractCall as _;
use crate::stacks::contracts::ContractCall;
use crate::stacks::contracts::RejectWithdrawalV1;
use crate::stacks::contracts::StacksTx;
use crate::storage::DbRead;
use crate::storage::DbWrite;
use crate::storage::Transactable;
use crate::storage::model;
use crate::storage::model::StacksBlock;
use crate::storage::model::ToLittleEndianOrder as _;
use crate::testing;
use crate::testing::signers::SignerInfo;
use crate::testing::signers::generate_signer_info;
use crate::testing::signers::signer_keys;
use crate::testing::signers::v2_key_set;
use crate::testing::storage::DbReadTestExt as _;
use crate::testing::storage::model::TestBitcoinTxInfo;
use crate::testing::storage::model::TestData;
use crate::transaction_coordinator::TxCoordinatorEventLoop;
use crate::transaction_coordinator::coordinator_public_key;
use bitcoin::hashes::Hash as _;

use bitcoin::Amount;
use blockstack_lib::chainstate::stacks::TransactionContractCall;
use blockstack_lib::chainstate::stacks::TransactionPayload;
use clarity::vm::Value;
use clarity::vm::types::BuffData;
use clarity::vm::types::SequenceData;
use fake::Fake as _;
use rand::seq::IteratorRandom as _;
use sbtc::SignerKeySet;

use super::context::TestContext;
use super::context::WrappedMock;
use super::wallet::WALLET;

const EMPTY_BITCOIN_TX: bitcoin::Transaction = bitcoin::Transaction {
    version: bitcoin::transaction::Version::TWO,
    lock_time: bitcoin::absolute::LockTime::ZERO,
    input: vec![],
    output: vec![],
};

/// Method which gets the coordinator private key based on the given list
/// of `SignerInfo`.
pub fn select_coordinator(
    bitcoin_chain_tip: &model::BitcoinBlockHash,
    signer_info: &[testing::signers::SignerInfo],
) -> keys::PrivateKey {
    // Ensure signer_info is not empty and grab the first one.
    let first_signer_info = signer_info.first().expect("signer_info cannot be empty");

    // Get the signer set public keys from the signer info. All of the provided
    // signer info's should have the same set of public keys.
    let signer_public_keys = &first_signer_info.signer_public_keys;

    // Determine the coordinator's public key.
    let coordinator_pub_key = coordinator_public_key(bitcoin_chain_tip, signer_public_keys)
        .expect("couldn't determine coordinator");

    // Find the coordinator's private key from the signer info based on the
    // public key we just determined.
    signer_info
        .iter()
        .find(|info| PublicKey::from_private_key(&info.signer_private_key) == coordinator_pub_key)
        .expect("couldn't find coordinator from public key")
        .signer_private_key
}

/// Test environment.
pub struct TestEnvironment<Context> {
    /// Signer context
    pub context: Context,
    /// Bitcoin context window
    pub context_window: u16,
    /// Num signers
    pub num_signers: u16,
    /// Signing threshold
    pub signing_threshold: u16,
    /// Test model parameters
    pub test_model_parameters: testing::storage::model::Params,
}

impl<Storage>
    TestEnvironment<
        TestContext<
            Storage,
            WrappedMock<MockBitcoinInteract>, // We specify this explicitly to gain access to the mock client
            WrappedMock<MockStacksInteract>, // We specify this explicitly to gain access to the mock client
            WrappedMock<MockEmilyInteract>, // We specify this explicitly to gain access to the mock client
        >,
    >
where
    Storage: DbRead + DbWrite + Transactable + Clone + Sync + Send + 'static,
{
    /// Asserts that TxCoordinatorEventLoop::get_pending_requests processes withdrawals
    pub async fn assert_processes_withdrawals(mut self) {
        // Setup network and signer info

        let mut rng = get_rng();
        let context = self.context.clone();
        let storage = context.get_storage();
        let (signer_info, key_set, bitcoin_chain_tip, mut test_data) =
            self.prepare_database(&mut rng).await;
        let signer_keys = signer_keys(&signer_info);
        let script_pubkey = key_set.script_pubkey();
        let original_test_data = test_data.clone();

        // Add signer utxo to storage
        let tx_1 = bitcoin::Transaction {
            output: vec![bitcoin::TxOut {
                value: bitcoin::Amount::from_sat(1_337_000_000_000),
                script_pubkey: script_pubkey.clone(),
            }],
            ..EMPTY_BITCOIN_TX
        };
        let signer_script_pubkeys = HashSet::from([script_pubkey.clone()]);
        let tx_info = TestBitcoinTxInfo {
            tx: tx_1.clone(),
            prevouts: Vec::new(),
        };
        test_data.push_bitcoin_txs(&bitcoin_chain_tip, vec![tx_info], &signer_script_pubkeys);

        // Also ensure one valid withdrawal exists for test consistency
        let stacks_blocks = test_data
            .stacks_blocks
            .iter()
            .filter_map(|b| {
                if b.bitcoin_anchor == bitcoin_chain_tip.block_hash {
                    Some(b.block_hash)
                } else {
                    None
                }
            })
            .collect::<HashSet<_>>();
        let mut withdrawal = test_data
            .withdraw_requests
            .iter()
            .find(|w| stacks_blocks.contains(&w.block_hash))
            .unwrap()
            .clone();

        let mut withdrawal_votes = test_data
            .withdraw_signers
            .iter()
            .filter(|ws| ws.qualified_id() == withdrawal.qualified_id())
            .cloned()
            .collect::<Vec<_>>();

        withdrawal.request_id *= 100;
        withdrawal_votes.iter_mut().for_each(|ws| {
            ws.is_accepted = true;
            ws.request_id = withdrawal.request_id;
        });

        test_data.withdraw_requests.push(withdrawal);
        test_data.withdraw_signers.append(&mut withdrawal_votes);

        test_data.remove(original_test_data);
        self.write_test_data(&test_data).await;

        // Add estimate_fee_rate
        self.context
            .with_bitcoin_client(|client| {
                client
                    .expect_estimate_fee_rate()
                    .times(1)
                    .returning(|_| Box::pin(async { Ok(1.3) }));
            })
            .await;

        // Create the coordinator
        context.state().set_sbtc_contracts_deployed();
        let signer_network = SignerNetwork::single(&context);

        let coordinator = TxCoordinatorEventLoop {
            context: self.context,
            network: signer_network.spawn(),
            private_key: select_coordinator(&bitcoin_chain_tip.block_hash, &signer_info),
            context_window: self.context_window,
            signing_round_max_duration: Duration::from_millis(500),
            bitcoin_presign_request_max_duration: Duration::from_millis(500),
            dkg_max_duration: Duration::from_millis(500),
            is_epoch3: true,
        };

        let bitcoin_signer_set = BitcoinSignerSet::V2 {
            signer_public_keys: signer_keys.into_iter().collect(),
            key_set,
        };

        // Get the chain tips from storage.
        let (bitcoin_chain_tip, stacks_chain_tip) = storage.get_chain_tips().await;
        let withdrawal_finality_height = bitcoin_chain_tip.block_height.saturating_add(1u64);
        context
            .state()
            .set_withdrawal_finality_height(Some(withdrawal_finality_height));

        // Get pending withdrawals from coordinator
        let pending_requests = coordinator
            .get_pending_requests(&bitcoin_chain_tip, &stacks_chain_tip, &bitcoin_signer_set)
            .await
            .expect("Error getting pending requests")
            .expect("Empty pending requests");
        let withdrawals = pending_requests.withdrawals;

        // Calculate the minimum processable block height for withdrawals.
        let min_withdrawal_block_height = bitcoin_chain_tip
            .block_height
            .saturating_sub(crate::WITHDRAWAL_BLOCKS_EXPIRY);

        // Get pending withdrawals before applying the in-memory finality
        // constraint.
        let withdrawals_in_storage = storage
            .get_pending_accepted_withdrawal_requests(
                bitcoin_chain_tip.as_ref(),
                &stacks_chain_tip,
                min_withdrawal_block_height,
                self.signing_threshold,
            )
            .await
            .expect("Error extracting withdrawals from db");

        let min_processable_height = bitcoin_chain_tip
            .block_height
            .saturating_sub(crate::WITHDRAWAL_BLOCKS_EXPIRY)
            .saturating_add(crate::WITHDRAWAL_EXPIRY_BUFFER);

        // Assert that there are some withdrawals for test consistency
        assert!(!withdrawals_in_storage.is_empty());
        for withdrawal in withdrawals_in_storage {
            if withdrawal.bitcoin_block_height <= min_processable_height {
                assert!(!withdrawals
                    .iter()
                    .any(|w| w.request_id == withdrawal.request_id && w.txid == withdrawal.txid));
                tracing::info!(
                    request_id = %withdrawal.request_id,
                    block_height = %withdrawal.bitcoin_block_height,
                    %min_processable_height,
                    "skipping asserting withdrawal exists as it is expired");
                continue;
            }

            if withdrawal.bitcoin_block_height >= withdrawal_finality_height {
                assert!(!withdrawals
                    .iter()
                    .any(|w| w.request_id == withdrawal.request_id && w.txid == withdrawal.txid));
                tracing::info!(
                    request_id = %withdrawal.request_id,
                    block_height = %withdrawal.bitcoin_block_height,
                    %withdrawal_finality_height,
                    "skipping asserting withdrawal exists as it is not final");
                continue;
            }

            tracing::info!(
                request_id = %withdrawal.request_id,
                block_height = %withdrawal.bitcoin_block_height,
                "checking withdrawal");
            assert!(
                withdrawals
                    .iter()
                    .any(|w| w.request_id == withdrawal.request_id && w.txid == withdrawal.txid)
            );
        }
    }

    /// Assert we get a withdrawal accept tx
    pub async fn assert_construct_withdrawal_accept_stacks_sign_request(self) {
        let mut rng = get_rng();
        let signer_network = SignerNetwork::single(&self.context);
        let private_key = PrivateKey::new(&mut rng);
        let bitcoin_aggregate_key = PublicKey::from_private_key(&private_key);

        // Create test data for the withdrawal request
        let stacks_block: StacksBlock = fake::Faker.fake_with_rng(&mut rng);
        let withdrawal_req = model::WithdrawalRequest {
            block_hash: stacks_block.block_hash,
            ..fake::Faker.fake_with_rng::<model::WithdrawalRequest, _>(&mut rng)
        };

        // Too big outindex will make this test slow and don't really happen in practice
        // Output index smaller than 2 is invalid in our case
        let output_index: u32 = (2..200).choose(&mut rng).unwrap();

        let mut output = vec![bitcoin::TxOut::NULL; output_index as usize];
        output[1] = bitcoin::TxOut {
            value: bitcoin::Amount::ZERO,
            script_pubkey: bitcoin::ScriptBuf::new_op_return([0; 3]),
        };
        output.push(bitcoin::TxOut {
            value: bitcoin::Amount::from_sat(withdrawal_req.amount),
            script_pubkey: bitcoin_aggregate_key.signers_script_pubkey(),
        });

        // Create test data for the withdrawal sweep tx
        let sweep_block_hash = bitcoin::BlockHash::all_zeros();
        let sweep_tx = bitcoin::Transaction {
            input: vec![bitcoin::TxIn {
                previous_output: bitcoin::OutPoint::new(bitcoin::Txid::all_zeros(), 0),
                ..Default::default()
            }],
            output,
            version: bitcoin::transaction::Version::TWO,
            lock_time: bitcoin::absolute::LockTime::ZERO,
        };

        let store = self.context.get_storage_mut();
        store.write_stacks_block(&stacks_block).await.unwrap();
        store
            .write_withdrawal_request(&withdrawal_req)
            .await
            .unwrap();

        let sweep_tx_info = BitcoinTxInfo {
            fee: Some(bitcoin::Amount::from_sat(1000)),
            tx: sweep_tx.clone(),
            vin: vec![BitcoinTxVin {
                txid: Some(bitcoin::Txid::all_zeros()),
                vout: Some(0),
                prevout: Some(BitcoinTxVinPrevout {
                    value: bitcoin::Amount::from_sat(1000),
                    script_pubkey: OutputScriptPubKey {
                        script: bitcoin_aggregate_key.signers_script_pubkey(),
                    },
                }),
            }],
        };

        let withdrawal_req = model::SweptWithdrawalRequest {
            output_index,
            request_id: withdrawal_req.request_id,
            txid: withdrawal_req.txid,
            block_hash: stacks_block.block_hash,
            sweep_txid: sweep_tx_info.compute_txid().into(),
            sweep_block_hash: sweep_block_hash.into(),
            sweep_block_height: 0u64.into(),
            ..fake::Faker.fake_with_rng(&mut rng)
        };

        let withdrawal_fee = sweep_tx_info
            .assess_output_fee(output_index as usize)
            .unwrap()
            .to_sat();

        // Add estimate_fee_rate
        self.context
            .with_stacks_client(|client| {
                client
                    .expect_estimate_fees()
                    .times(1)
                    .returning(|_, _, _| Box::pin(async { Ok(123000) }));
            })
            .await;

        self.context
            .with_bitcoin_client(|client| {
                client.expect_get_tx_info().times(1).returning(move |_, _| {
                    let sweep_tx_info = sweep_tx_info.clone();
                    Box::pin(async { Ok(Some(sweep_tx_info)) })
                });
            })
            .await;
        let coordinator = TxCoordinatorEventLoop {
            context: self.context,
            network: signer_network.spawn(),
            private_key,
            context_window: self.context_window,
            signing_round_max_duration: Duration::from_millis(500),
            bitcoin_presign_request_max_duration: Duration::from_millis(500),
            dkg_max_duration: Duration::from_millis(500),
            is_epoch3: true,
        };
        let (sign_request, multi_tx) = coordinator
            .construct_withdrawal_accept_stacks_sign_request(withdrawal_req.clone(), &WALLET.0)
            .await
            .expect("Failed to construct withdrawal accept stacks sign request");

        let outpoint = withdrawal_req.withdrawal_outpoint();
        assert_eq!(sign_request.tx_fee, 123000);
        assert_eq!(sign_request.txid, multi_tx.tx().txid().into());
        assert_eq!(sign_request.nonce, multi_tx.tx().get_origin_nonce());
        if let StacksTx::ContractCall(ContractCall::AcceptWithdrawalV1(call)) =
            sign_request.contract_tx
        {
            assert_eq!(call.tx_fee, withdrawal_fee);
            assert_eq!(call.id.request_id, withdrawal_req.request_id);
            assert_eq!(call.outpoint, outpoint);
            assert_eq!(call.signer_bitmap, 0);
            assert_eq!(call.sweep_block_hash, withdrawal_req.sweep_block_hash);
            assert_eq!(call.sweep_block_height, withdrawal_req.sweep_block_height);
        } else {
            panic!("Expected ContractCall::AcceptWithdrawalV1");
        }

        if let TransactionPayload::ContractCall(TransactionContractCall {
            address,
            contract_name,
            function_name,
            function_args,
        }) = &multi_tx.tx().payload
        {
            assert_eq!(*address, *WALLET.0.address());
            assert_eq!(contract_name.to_string(), AcceptWithdrawalV1::CONTRACT_NAME);
            assert_eq!(function_name.to_string(), AcceptWithdrawalV1::FUNCTION_NAME);
            assert_eq!(
                *function_args,
                vec![
                    Value::UInt(withdrawal_req.request_id as u128),
                    Value::Sequence(SequenceData::Buffer(BuffData {
                        data: outpoint.txid.to_le_bytes().to_vec()
                    })),
                    Value::UInt(0),
                    Value::UInt(outpoint.vout as u128),
                    Value::UInt(withdrawal_fee as u128),
                    Value::Sequence(SequenceData::Buffer(BuffData {
                        data: withdrawal_req.sweep_block_hash.to_le_bytes().to_vec()
                    })),
                    Value::UInt(withdrawal_req.sweep_block_height.into()),
                    Value::Sequence(SequenceData::Buffer(BuffData {
                        data: outpoint.txid.to_le_bytes().to_vec()
                    })),
                ]
            );
        } else {
            panic!("Expected TransactionPayload::ContractCall(TransactionContractCall)");
        }
    }

    /// Assert we get a withdrawal reject tx
    pub async fn assert_construct_withdrawal_reject_stacks_sign_request(self) {
        let mut rng = get_rng();
        let signer_network = SignerNetwork::single(&self.context);
        let private_key = PrivateKey::new(&mut rng);

        // Create test data for the withdrawal request
        let stacks_block: StacksBlock = fake::Faker.fake_with_rng(&mut rng);
        let withdrawal_req = model::WithdrawalRequest {
            block_hash: stacks_block.block_hash,
            ..fake::Faker.fake_with_rng(&mut rng)
        };

        let store = self.context.get_storage_mut();
        store.write_stacks_block(&stacks_block).await.unwrap();
        store
            .write_withdrawal_request(&withdrawal_req)
            .await
            .unwrap();

        // Add estimate_fee_rate
        self.context
            .with_stacks_client(|client| {
                client
                    .expect_estimate_fees()
                    .times(1)
                    .returning(|_, _, _| Box::pin(async { Ok(123000) }));
            })
            .await;

        let coordinator = TxCoordinatorEventLoop {
            context: self.context,
            network: signer_network.spawn(),
            private_key,
            context_window: self.context_window,
            signing_round_max_duration: Duration::from_millis(500),
            bitcoin_presign_request_max_duration: Duration::from_millis(500),
            dkg_max_duration: Duration::from_millis(500),
            is_epoch3: true,
        };

        let (sign_request, multi_tx) = coordinator
            .construct_withdrawal_reject_stacks_sign_request(&withdrawal_req, &WALLET.0)
            .await
            .expect("Failed to construct withdrawal reject stacks sign request");

        assert_eq!(sign_request.tx_fee, 123000);
        assert_eq!(sign_request.txid, multi_tx.tx().txid().into());
        assert_eq!(sign_request.nonce, multi_tx.tx().get_origin_nonce());

        let StacksTx::ContractCall(ContractCall::RejectWithdrawalV1(call)) =
            sign_request.contract_tx
        else {
            panic!("Expected ContractCall::RejectWithdrawalV1");
        };

        assert_eq!(call.id, withdrawal_req.qualified_id());
        assert_eq!(call.signer_bitmap, 0);

        let TransactionPayload::ContractCall(TransactionContractCall {
            address,
            contract_name,
            function_name,
            function_args,
        }) = &multi_tx.tx().payload
        else {
            panic!("Expected TransactionPayload::ContractCall(TransactionContractCall)");
        };

        assert_eq!(*address, *WALLET.0.address());
        assert_eq!(contract_name.to_string(), RejectWithdrawalV1::CONTRACT_NAME);
        assert_eq!(function_name.to_string(), RejectWithdrawalV1::FUNCTION_NAME);
        assert_eq!(
            *function_args,
            vec![
                Value::UInt(withdrawal_req.request_id as u128),
                Value::UInt(0),
            ]
        );
    }
}

impl<C> TestEnvironment<C>
where
    C: Context,
{
    /// Assert we get the correct UTXO in a simple case
    pub async fn assert_get_signer_utxo_simple(mut self) {
        let mut rng = get_rng();
        let (signer_info, key_set, bitcoin_chain_tip, mut test_data) =
            self.prepare_database(&mut rng).await;
        let signer_keys = signer_keys(&signer_info);
        let script_pubkey = key_set.script_pubkey();

        let original_test_data = test_data.clone();

        let tx = bitcoin::Transaction {
            output: vec![bitcoin::TxOut {
                value: bitcoin::Amount::from_sat(42),
                script_pubkey: script_pubkey.clone(),
            }],
            input: vec![TestBitcoinTxInfo::random_prevout(&mut rng)],
            ..EMPTY_BITCOIN_TX
        };

        let (block, block_ref) = test_data.new_block(
            &mut rng,
            &signer_keys,
            &self.test_model_parameters,
            Some(&bitcoin_chain_tip),
        );

        let signer_script_pubkeys = HashSet::from([script_pubkey.clone()]);
        let tx_info = TestBitcoinTxInfo {
            tx: tx.clone(),
            prevouts: vec![bitcoin::TxOut {
                value: bitcoin::Amount::from_sat(1000),
                script_pubkey: script_pubkey.clone(),
            }],
        };
        test_data.push_bitcoin_txs(&block_ref, vec![tx_info], &signer_script_pubkeys);
        test_data.push(block);

        let expected = SignerUtxo {
            outpoint: bitcoin::OutPoint::new(tx.compute_txid(), 0),
            amount: 42,
            key_set: SignerUtxoKeySet::V2(key_set.clone()),
        };

        test_data.remove(original_test_data);
        self.write_test_data(&test_data).await;

        let storage = self.context.get_storage();

        let chain_tip = storage
            .get_bitcoin_canonical_chain_tip()
            .await
            .expect("storage failure")
            .expect("missing block");
        assert_eq!(chain_tip, block_ref.block_hash);

        let signer_utxo = storage
            .get_signer_utxo(&chain_tip)
            .await
            .unwrap()
            .expect("no signer utxo");

        assert_eq!(signer_utxo, expected);
    }

    /// Assert we get the correct UTXO in a fork
    pub async fn assert_get_signer_utxo_fork(mut self) {
        let mut rng = get_rng();
        let (signer_info, key_set, bitcoin_chain_tip, test_data) =
            self.prepare_database(&mut rng).await;
        let signer_keys = signer_keys(&signer_info);
        let script_pubkey = key_set.script_pubkey();

        let original_test_data = test_data.clone();

        let test_data_rc = RefCell::new(test_data);
        let rng_rc = RefCell::new(rng);
        let push_block = |parent| {
            let (block, block_ref) = test_data_rc.borrow_mut().new_block(
                &mut *rng_rc.borrow_mut(),
                &signer_keys,
                &self.test_model_parameters,
                Some(parent),
            );
            test_data_rc.borrow_mut().push(block);
            block_ref
        };
        let signer_script_pubkeys = HashSet::from([script_pubkey.clone()]);
        let push_utxo = |block_ref, sat_amt| {
            // These are sweep transactions, so they need inputs so that
            // they get labeled as such.
            let tx = bitcoin::Transaction {
                output: vec![bitcoin::TxOut {
                    value: bitcoin::Amount::from_sat(sat_amt),
                    script_pubkey: script_pubkey.clone(),
                }],
                input: vec![TestBitcoinTxInfo::random_prevout(&mut *rng_rc.borrow_mut())],
                ..EMPTY_BITCOIN_TX
            };
            let tx_info = TestBitcoinTxInfo {
                tx: tx.clone(),
                prevouts: vec![bitcoin::TxOut {
                    value: bitcoin::Amount::from_sat(1000),
                    script_pubkey: script_pubkey.clone(),
                }],
            };
            test_data_rc.borrow_mut().push_bitcoin_txs(
                block_ref,
                vec![tx_info],
                &signer_script_pubkeys,
            );
            tx
        };

        // The scenario is: (* = no utxo)
        // [initial chain tip] +- [block a1] - [block a2] - [block a3*]
        //                     +- [block b1] - [block b2] - [block b3*]
        //                     +- [block c1] - [block c2*]

        let block_a1 = push_block(&bitcoin_chain_tip);
        let tx_a1 = push_utxo(&block_a1, 0xA1);

        let block_a2 = push_block(&block_a1);
        let tx_a2 = push_utxo(&block_a2, 0xA2);

        let block_a3 = push_block(&block_a2);

        let block_b1 = push_block(&bitcoin_chain_tip);
        let tx_b1 = push_utxo(&block_b1, 0xB1);

        let block_b2 = push_block(&block_b1);
        let tx_b2 = push_utxo(&block_b2, 0xB2);

        let block_b3 = push_block(&block_b2);

        let block_c1 = push_block(&bitcoin_chain_tip);
        let tx_c1 = push_utxo(&block_c1, 0xC1);

        let block_c2 = push_block(&block_c1);

        let mut test_data = test_data_rc.into_inner();
        test_data.remove(original_test_data);
        self.write_test_data(&test_data).await;

        let storage = self.context.get_storage();

        for (chain_tip, tx, amt) in [
            (&block_a1, &tx_a1, 0xA1),
            (&block_a2, &tx_a2, 0xA2),
            (&block_a3, &tx_a2, 0xA2),
            (&block_b1, &tx_b1, 0xB1),
            (&block_b2, &tx_b2, 0xB2),
            (&block_b3, &tx_b2, 0xB2),
            (&block_c1, &tx_c1, 0xC1),
            (&block_c2, &tx_c1, 0xC1),
        ] {
            let expected = SignerUtxo {
                outpoint: bitcoin::OutPoint::new(tx.compute_txid(), 0),
                amount: amt,
                key_set: SignerUtxoKeySet::V2(key_set.clone()),
            };
            let signer_utxo = storage
                .get_signer_utxo(&chain_tip.block_hash)
                .await
                .unwrap()
                .expect("no signer utxo");
            assert_eq!(signer_utxo, expected);
        }

        // Check context window
        assert!(
            storage
                .get_signer_utxo(&block_c2.block_hash)
                .await
                .unwrap()
                .is_some()
        );
    }

    /// Assert we get the correct UTXO with a spending chain in a block
    pub async fn assert_get_signer_utxo_unspent(mut self) {
        let mut rng = get_rng();
        let (signer_info, key_set, bitcoin_chain_tip, mut test_data) =
            self.prepare_database(&mut rng).await;
        let signer_keys = signer_keys(&signer_info);
        let script_pubkey = key_set.script_pubkey();

        let original_test_data = test_data.clone();

        let tx_1 = bitcoin::Transaction {
            output: vec![bitcoin::TxOut {
                value: bitcoin::Amount::from_sat(1),
                script_pubkey: script_pubkey.clone(),
            }],
            input: vec![TestBitcoinTxInfo::random_prevout(&mut rng)],
            ..EMPTY_BITCOIN_TX
        };
        let tx_2 = bitcoin::Transaction {
            output: vec![bitcoin::TxOut {
                value: bitcoin::Amount::from_sat(2),
                script_pubkey: script_pubkey.clone(),
            }],
            input: vec![TestBitcoinTxInfo::random_prevout(&mut rng)],
            ..EMPTY_BITCOIN_TX
        };
        let tx_3 = bitcoin::Transaction {
            input: vec![
                bitcoin::TxIn {
                    previous_output: bitcoin::OutPoint {
                        txid: tx_1.compute_txid(),
                        vout: 0,
                    },
                    sequence: bitcoin::Sequence::ZERO,
                    ..Default::default()
                },
                bitcoin::TxIn {
                    previous_output: bitcoin::OutPoint {
                        txid: tx_2.compute_txid(),
                        vout: 0,
                    },
                    sequence: bitcoin::Sequence::ZERO,
                    ..Default::default()
                },
            ],
            output: vec![bitcoin::TxOut {
                value: bitcoin::Amount::from_sat(3),
                script_pubkey: script_pubkey.clone(),
            }],
            ..EMPTY_BITCOIN_TX
        };
        let (block, block_ref) = test_data.new_block(
            &mut rng,
            &signer_keys,
            &self.test_model_parameters,
            Some(&bitcoin_chain_tip),
        );

        let signer_script_pubkeys = HashSet::from([script_pubkey.clone()]);
        let tx_info_1 = TestBitcoinTxInfo {
            tx: tx_1.clone(),
            prevouts: vec![bitcoin::TxOut {
                value: bitcoin::Amount::from_sat(1000),
                script_pubkey: script_pubkey.clone(),
            }],
        };
        let tx_info_2 = TestBitcoinTxInfo {
            tx: tx_2.clone(),
            prevouts: vec![bitcoin::TxOut {
                value: bitcoin::Amount::from_sat(2000),
                script_pubkey: script_pubkey.clone(),
            }],
        };
        let tx_info_3 = TestBitcoinTxInfo {
            tx: tx_3.clone(),
            prevouts: vec![
                bitcoin::TxOut {
                    value: bitcoin::Amount::from_sat(3000),
                    script_pubkey: script_pubkey.clone(),
                },
                bitcoin::TxOut {
                    value: bitcoin::Amount::from_sat(4000),
                    script_pubkey: bitcoin::ScriptBuf::new(),
                },
            ],
        };
        test_data.push_bitcoin_txs(
            &block_ref,
            vec![tx_info_1, tx_info_2, tx_info_3],
            &signer_script_pubkeys,
        );

        test_data.push(block);

        let expected = SignerUtxo {
            outpoint: bitcoin::OutPoint::new(tx_3.compute_txid(), 0),
            amount: 3,
            key_set: SignerUtxoKeySet::V2(key_set.clone()),
        };

        test_data.remove(original_test_data);
        self.write_test_data(&test_data).await;

        let storage = self.context.get_storage();

        let chain_tip = storage
            .get_bitcoin_canonical_chain_tip()
            .await
            .expect("storage failure")
            .expect("missing block");
        assert_eq!(chain_tip, block_ref.block_hash);

        let signer_utxo = storage
            .get_signer_utxo(&chain_tip)
            .await
            .unwrap()
            .expect("no signer utxo");

        assert_eq!(signer_utxo, expected);
    }

    /// Assert we get the correct UTXO in case of donations
    pub async fn assert_get_signer_utxo_donations(mut self) {
        let mut rng = get_rng();
        let (signer_info, key_set, bitcoin_chain_tip, mut test_data) =
            self.prepare_database(&mut rng).await;
        let signer_keys = signer_keys(&signer_info);
        let script_pubkey = key_set.script_pubkey();

        let original_test_data = test_data.clone();

        // The scenario is:
        // [initial chain tip] +- [block a1 with signer utxo] - [block a2 with donation]
        //                     +- [block b1 with donation]

        let (block, block_a1) = test_data.new_block(
            &mut rng,
            &signer_keys,
            &self.test_model_parameters,
            Some(&bitcoin_chain_tip),
        );
        let tx_a1 = bitcoin::Transaction {
            output: vec![bitcoin::TxOut {
                value: bitcoin::Amount::from_sat(0xA1),
                script_pubkey: script_pubkey.clone(),
            }],
            input: vec![TestBitcoinTxInfo::random_prevout(&mut rng)],
            ..EMPTY_BITCOIN_TX
        };
        let signer_script_pubkeys = HashSet::from([script_pubkey.clone()]);
        let tx_info = TestBitcoinTxInfo {
            tx: tx_a1.clone(),
            prevouts: vec![bitcoin::TxOut {
                value: Amount::from_sat(0xA1),
                script_pubkey: script_pubkey.clone(),
            }],
        };
        test_data.push_bitcoin_txs(&block_a1, vec![tx_info], &signer_script_pubkeys);
        test_data.push(block);

        let (block, block_a2) = test_data.new_block(
            &mut rng,
            &signer_keys,
            &self.test_model_parameters,
            Some(&block_a1),
        );
        // This is a donation. It should be labeled as such since the first
        // input (which doesn't exist), is not locked by the signers
        // scriptPubKey.
        let tx_a2 = bitcoin::Transaction {
            output: vec![bitcoin::TxOut {
                value: bitcoin::Amount::from_sat(0xA2),
                script_pubkey: script_pubkey.clone(),
            }],
            ..EMPTY_BITCOIN_TX
        };
        let tx_info = TestBitcoinTxInfo {
            tx: tx_a2.clone(),
            prevouts: Vec::new(),
        };
        test_data.push_bitcoin_txs(&block_a2, vec![tx_info], &signer_script_pubkeys);
        test_data.push(block);

        let (block, block_b1) = test_data.new_block(
            &mut rng,
            &signer_keys,
            &self.test_model_parameters,
            Some(&bitcoin_chain_tip),
        );
        // This is a donation as well
        let tx_b1 = bitcoin::Transaction {
            output: vec![bitcoin::TxOut {
                value: bitcoin::Amount::from_sat(0xB1),
                script_pubkey: script_pubkey.clone(),
            }],
            ..EMPTY_BITCOIN_TX
        };
        let tx_info = TestBitcoinTxInfo {
            tx: tx_b1.clone(),
            prevouts: Vec::new(),
        };
        test_data.push_bitcoin_txs(&block_b1, vec![tx_info], &signer_script_pubkeys);
        test_data.push(block);

        test_data.remove(original_test_data);
        self.write_test_data(&test_data).await;

        let storage = self.context.get_storage();

        // Check with chain tip A1
        let signer_utxo = storage
            .get_signer_utxo(&block_a1.block_hash)
            .await
            .unwrap()
            .expect("no signer utxo");
        assert_eq!(
            signer_utxo,
            SignerUtxo {
                outpoint: bitcoin::OutPoint::new(tx_a1.compute_txid(), 0),
                amount: 0xA1,
                key_set: SignerUtxoKeySet::V2(key_set.clone()),
            }
        );

        // Check with chain tip A2
        let signer_utxo = storage
            .get_signer_utxo(&block_a2.block_hash)
            .await
            .unwrap()
            .expect("no signer utxo");
        assert_eq!(
            signer_utxo,
            SignerUtxo {
                outpoint: bitcoin::OutPoint::new(tx_a1.compute_txid(), 0),
                amount: 0xA1,
                key_set: SignerUtxoKeySet::V2(key_set.clone()),
            }
        );

        // Check with chain tip B1
        let signer_utxo = storage
            .get_signer_utxo(&block_b1.block_hash)
            .await
            .unwrap()
            .expect("no signer utxo");
        assert_eq!(
            signer_utxo,
            SignerUtxo {
                outpoint: bitcoin::OutPoint::new(tx_b1.compute_txid(), 0),
                amount: 0xB1,
                key_set: SignerUtxoKeySet::V2(key_set.clone()),
            }
        );
    }

    /// Generate a signer set and test data, and write the test data and
    /// the v2 key set of the signers to the database.
    ///
    /// The deposits in the test data are locked by the key set.
    async fn prepare_database<Rng>(
        &mut self,
        rng: &mut Rng,
    ) -> (
        Vec<SignerInfo>,
        SignerKeySet,
        model::BitcoinBlockRef,
        TestData,
    )
    where
        Rng: rand::CryptoRng + rand::RngCore,
    {
        let storage = self.context.get_storage_mut();

        let signer_info = generate_signer_info(rng, self.num_signers as usize);
        let signer_keys = signer_keys(&signer_info);
        let key_set = v2_key_set(&signer_keys, self.signing_threshold);
        let stored_key_set = model::SignerKeySet::from(key_set.clone());
        storage.write_signer_key_set(&stored_key_set).await.unwrap();

        let mut test_data = TestData::generate(rng, &signer_keys, &self.test_model_parameters);
        test_data.set_deposit_key_set(&stored_key_set);
        self.write_test_data(&test_data).await;

        let bitcoin_chain_tip = storage
            .get_bitcoin_canonical_chain_tip_ref()
            .await
            .expect("storage error")
            .expect("no chain tip");

        (signer_info, key_set, bitcoin_chain_tip, test_data)
    }

    async fn write_test_data(&self, test_data: &TestData) {
        test_data.write_to(&self.context.get_storage_mut()).await;
    }
}
