//! Test the RPC clients

use crate::containers::BitcoinContainerExt as _;
use crate::setup::SweepAmounts;
use crate::setup::TestSignerSet;
use crate::setup::TestSweepSetup2;
use bitcoin::AddressType;
use sbtc::testing::containers::TestContainersBuilder;
use sbtc::testing::regtest::Recipient;
use signer::testing::get_rng;

mod serial {
    use std::time::Duration;

    use bitcoin::AddressType;
    use bitcoin::Amount;
    use bitcoin::OutPoint;
    use bitcoin::ScriptBuf;
    use bitcoin::Sequence;
    use bitcoin::Txid;
    use bitcoin::Witness;
    use bitcoin::absolute::LockTime;
    use bitcoin::hashes::Hash as _;
    use bitcoin::transaction::Version;
    use bitcoincore_rpc::RpcApi as _;
    use bitcoincore_rpc_json::Utxo;
    use fake::{Fake as _, Faker};
    use rand::rngs::OsRng;
    use sbtc::testing::regtest;
    use sbtc::testing::regtest::AsUtxo as _;
    use sbtc::testing::regtest::Recipient;
    use sbtc::testing::regtest::p2wpkh_sign_transaction;
    use signer::bitcoin::BitcoinInteract as _;
    use signer::bitcoin::rpc::BitcoinCoreClient;
    use signer::storage::model::BitcoinBlockHash;
    use signer::storage::model::BitcoinTxId;

    #[test]
    fn bitcoin_timeout_works() {
        // With normal timeout bitcoin client works.
        let client = BitcoinCoreClient::new(
            regtest::BITCOIN_CORE_RPC_ENDPOINT,
            regtest::BITCOIN_CORE_RPC_USERNAME.to_string(),
            regtest::BITCOIN_CORE_RPC_PASSWORD.to_string(),
            Duration::from_secs(10),
        )
        .unwrap();
        let _hash = client.get_best_block_hash().unwrap();
        // With too small timeout bitcoin client fails.
        let client = BitcoinCoreClient::new(
            regtest::BITCOIN_CORE_RPC_ENDPOINT,
            regtest::BITCOIN_CORE_RPC_USERNAME.to_string(),
            regtest::BITCOIN_CORE_RPC_PASSWORD.to_string(),
            Duration::from_nanos(1),
        )
        .unwrap();
        let error = client.get_best_block_hash().unwrap_err();

        let signer::error::Error::BitcoinCoreRpc(bitcoincore_rpc::Error::JsonRpc(
            jsonrpc::Error::Transport(transport_error),
        )) = error
        else {
            panic!("wrong error format")
        };
        assert_eq!(
            format!("{}", transport_error),
            "Couldn't connect to host: connection timed out".to_string(),
        )
    }

    #[test]
    fn btc_client_getstransaction() {
        let client = BitcoinCoreClient::new(
            regtest::BITCOIN_CORE_RPC_ENDPOINT,
            regtest::BITCOIN_CORE_RPC_USERNAME.to_string(),
            regtest::BITCOIN_CORE_RPC_PASSWORD.to_string(),
            Duration::from_secs(10),
        )
        .unwrap();
        let (rpc, faucet) = regtest::initialize_blockchain();
        let signer = Recipient::new(AddressType::P2tr);

        // Newly created "recipients" do not have any UTXOs associated with
        // their address.
        let balance = signer.get_balance(rpc);
        assert_eq!(balance.to_sat(), 0);

        // Okay now we send coins to an address from the one address that
        // coins have been mined to.
        let outpoint = faucet.send_to(500_000, &signer.address);
        let vout = outpoint.vout as usize;

        let response = client.get_tx(&outpoint.txid).unwrap().unwrap();
        // Let's make sure we got the right transaction
        assert_eq!(response.tx.compute_txid(), outpoint.txid);
        assert_eq!(response.tx.output[vout].value.to_sat(), 500_000);
        // The transaction has not been confirmed, so these should be None.
        assert!(response.block_hash.is_none());
        assert!(response.block_time.is_none());
        assert!(response.confirmations.is_none());

        // Now let's confirm it and try again
        faucet.generate_blocks(1);

        let response = client.get_tx(&outpoint.txid).unwrap().unwrap();
        // Let's make sure we got the right transaction
        assert_eq!(response.tx.compute_txid(), outpoint.txid);
        assert_eq!(response.tx.output[vout].value.to_sat(), 500_000);
        // The transaction has been confirmed, so these should be `Some(_)`.
        assert!(response.block_hash.is_some());
        assert!(response.block_time.is_some());
        assert_eq!(response.confirmations, Some(1));
    }

    #[test]
    fn btc_client_getblockheader() {
        let client = BitcoinCoreClient::new(
            regtest::BITCOIN_CORE_RPC_ENDPOINT,
            regtest::BITCOIN_CORE_RPC_USERNAME.to_string(),
            regtest::BITCOIN_CORE_RPC_PASSWORD.to_string(),
            Duration::from_secs(10),
        )
        .unwrap();
        let (rpc, _) = regtest::initialize_blockchain();

        // Let's get the chain-tip
        let block_hash = rpc.get_best_block_hash().unwrap();
        let header = client.get_block_header(&block_hash).unwrap().unwrap();

        let block = rpc.get_block(&block_hash).unwrap();

        assert_eq!(header.hash, block.block_hash());
        assert_eq!(header.previous_block_hash, block.header.prev_blockhash);
        assert_eq!(header.height, block.bip34_block_height().unwrap().into());
        assert_eq!(header.time, block.header.time as u64);

        let random_hash = bitcoin::BlockHash::from_byte_array([13; 32]);
        assert!(client.get_block_header(&random_hash).unwrap().is_none());
    }

    #[test]
    fn btc_client_gets_transaction_info() {
        let client = BitcoinCoreClient::new(
            regtest::BITCOIN_CORE_RPC_ENDPOINT,
            regtest::BITCOIN_CORE_RPC_USERNAME.to_string(),
            regtest::BITCOIN_CORE_RPC_PASSWORD.to_string(),
            Duration::from_secs(10),
        )
        .unwrap();
        let (rpc, faucet) = regtest::initialize_blockchain();
        let signer = Recipient::new(AddressType::P2tr);

        // Newly created "recipients" do not have any UTXOs associated with
        // their address.
        let balance = signer.get_balance(rpc);
        assert_eq!(balance.to_sat(), 0);

        // Okay now we send coins to an address from the one address that
        // coins have been mined to.
        let outpoint = faucet.send_to(500_000, &signer.address);
        let vout = outpoint.vout as usize;

        let response = client.get_tx(&outpoint.txid).unwrap().unwrap();
        // Let's make sure we got the right transaction
        assert_eq!(response.tx.compute_txid(), outpoint.txid);
        assert_eq!(response.tx.output[vout].value.to_sat(), 500_000);
        // The transaction has not been confirmed, so these should be None.
        assert!(response.block_hash.is_none());
        assert!(response.block_time.is_none());
        assert!(response.confirmations.is_none());

        // Now let's confirm it and try again
        let block_hash = faucet.generate_blocks(1).pop().unwrap();

        let response = client
            .get_tx_info(&outpoint.txid, &block_hash)
            .unwrap()
            .unwrap();
        // Let's make sure we got the right transaction
        assert_eq!(response.tx.compute_txid(), outpoint.txid);
        assert_eq!(response.tx.output[vout].value.to_sat(), 500_000);
    }

    #[test]
    fn btc_client_gets_transaction_info_missing_tx() {
        let client = BitcoinCoreClient::new(
            regtest::BITCOIN_CORE_RPC_ENDPOINT,
            regtest::BITCOIN_CORE_RPC_USERNAME.to_string(),
            regtest::BITCOIN_CORE_RPC_PASSWORD.to_string(),
            Duration::from_secs(10),
        )
        .unwrap();
        let (rpc, faucet) = regtest::initialize_blockchain();
        let signer = Recipient::new(AddressType::P2tr);

        // Newly created "recipients" do not have any UTXOs associated with
        // their address.
        let balance = signer.get_balance(rpc);
        assert_eq!(balance.to_sat(), 0);

        // Okay now we send coins to an address from the one address that
        // coins have been mined to.
        let outpoint = faucet.send_to(500_000, &signer.address);
        //
        let _ = client.get_tx(&outpoint.txid).unwrap();

        // Now let's confirm it and try again
        let block_hash = faucet.generate_blocks(1).pop().unwrap();

        let fake_block_hash: BitcoinBlockHash = Faker.fake_with_rng(&mut OsRng);

        let response = client
            .get_tx_info(&outpoint.txid, &fake_block_hash)
            .unwrap();

        assert!(response.is_none());

        let fake_txid: BitcoinTxId = Faker.fake_with_rng(&mut OsRng);

        let response = client.get_tx_info(&fake_txid, &block_hash).unwrap();

        assert!(response.is_none());
    }

    #[test]
    fn btc_client_unsubmitted_tx() {
        let client = BitcoinCoreClient::new(
            regtest::BITCOIN_CORE_RPC_ENDPOINT,
            regtest::BITCOIN_CORE_RPC_USERNAME.to_string(),
            regtest::BITCOIN_CORE_RPC_PASSWORD.to_string(),
            Duration::from_secs(10),
        )
        .unwrap();
        let _ = regtest::initialize_blockchain();
        let txid = bitcoin::Txid::all_zeros();

        assert!(client.get_tx(&txid).unwrap().is_none());
    }

    /// bitcoin-core will return a fee rate estimate if there are enough
    /// transactions for it to do so. If this test runs last among integration
    /// tests in this repo then there will be enough data for bitcoin-core to
    /// estimate the fee rate, otherwise it will return an error. Since we do
    /// not ensure that bitcoin-core has enough transactions to estimate fees
    /// in the test, we just check that fee is positive.
    #[test]
    fn estimate_fee_rate() {
        let _ = regtest::initialize_blockchain();
        let btc_client = BitcoinCoreClient::new(
            regtest::BITCOIN_CORE_RPC_ENDPOINT,
            regtest::BITCOIN_CORE_RPC_USERNAME.to_string(),
            regtest::BITCOIN_CORE_RPC_PASSWORD.to_string(),
            Duration::from_secs(10),
        )
        .unwrap();
        let resp = btc_client.estimate_fee_rate(1);

        if let Ok(res) = resp {
            more_asserts::assert_gt!(res.sats_per_vbyte, 0.0);
        }
    }

    #[tokio::test]
    async fn get_tx_spending_prevout() {
        let client = BitcoinCoreClient::new(
            regtest::BITCOIN_CORE_RPC_ENDPOINT,
            regtest::BITCOIN_CORE_RPC_USERNAME.to_string(),
            regtest::BITCOIN_CORE_RPC_PASSWORD.to_string(),
            Duration::from_secs(10),
        )
        .unwrap();

        let (rpc, faucet) = regtest::initialize_blockchain();
        let addr1 = Recipient::new(AddressType::P2wpkh);

        // Get some coins to spend (and our "utxo" outpoint).
        let outpoint = faucet.send_to(500_000, &addr1.address);
        // A coinbase transaction is not spendable until it has 100 confirmations.
        faucet.generate_blocks(1);

        // We should not have any transactions spending this outpoint in the mempool.
        let response = client.get_tx_spending_prevout(&outpoint).unwrap();
        assert!(response.is_empty());

        // Get a utxo to spend.
        let utxo = addr1.get_utxos(rpc, Some(1_000)).pop().unwrap();

        // Create a transaction that spends the utxo.
        let mut tx = bitcoin::Transaction {
            version: Version::ONE,
            lock_time: LockTime::ZERO,
            input: vec![bitcoin::TxIn {
                previous_output: utxo.outpoint(),
                script_sig: ScriptBuf::new(),
                sequence: Sequence::ZERO,
                witness: Witness::new(),
            }],
            output: vec![
                bitcoin::TxOut {
                    value: Amount::from_sat(1_000),
                    script_pubkey: addr1.address.script_pubkey(),
                },
                bitcoin::TxOut {
                    value: utxo.amount - Amount::from_sat(1_000) * 2,
                    script_pubkey: addr1.address.script_pubkey(),
                },
            ],
        };

        // Sign and broadcast the transaction
        p2wpkh_sign_transaction(&mut tx, 0, &utxo, &addr1.keypair);
        client.broadcast_transaction(&tx).await.unwrap();

        // We should now have a transaction spending this outpoint in the mempool.
        let response = client.get_tx_spending_prevout(&outpoint).unwrap();

        assert_eq!(response.len(), 1);
        assert_eq!(response[0], tx.compute_txid());

        // Confirm the transaction and check again. It should no longer be in the
        // mempool, and so this should be empty.
        faucet.generate_blocks(1);

        let response = client.get_tx_spending_prevout(&outpoint).unwrap();

        assert!(response.is_empty());
    }

    #[tokio::test]
    async fn get_tx_spending_prevout_nonexistent_txid() {
        let client = BitcoinCoreClient::new(
            regtest::BITCOIN_CORE_RPC_ENDPOINT,
            regtest::BITCOIN_CORE_RPC_USERNAME.to_string(),
            regtest::BITCOIN_CORE_RPC_PASSWORD.to_string(),
            Duration::from_secs(10),
        )
        .unwrap();

        // Make a little noise on the blockchain so it's not empty.
        let (_, faucet) = regtest::initialize_blockchain();
        let addr = Recipient::new(AddressType::P2wpkh);
        faucet.send_to(500_000, &addr.address);
        faucet.generate_blocks(1);

        // Try to tx's spending a non-existent outpoint. It should return an empty
        // list.
        let result = client
            .get_tx_spending_prevout(&OutPoint::new(Txid::all_zeros(), 123))
            .unwrap();
        assert!(result.is_empty());
    }

    #[tokio::test]
    async fn get_mempool_descendants() {
        let client = BitcoinCoreClient::new(
            regtest::BITCOIN_CORE_RPC_ENDPOINT,
            regtest::BITCOIN_CORE_RPC_USERNAME.to_string(),
            regtest::BITCOIN_CORE_RPC_PASSWORD.to_string(),
            Duration::from_secs(10),
        )
        .unwrap();

        let (rpc, faucet) = regtest::initialize_blockchain();
        let addr1 = Recipient::new(AddressType::P2wpkh);

        // Get some coins to spend (and our "utxo" outpoint).
        let outpoint = faucet.send_to(10_000, &addr1.address);
        faucet.generate_blocks(1);

        // There should be no transactions in the mempool spending this txid.
        let response = client.get_tx_spending_prevout(&outpoint).unwrap();
        assert!(response.is_empty());

        // Get a utxo to spend.
        let utxo = addr1.get_utxos(rpc, Some(10_000)).pop().unwrap();
        assert_eq!(utxo.txid, outpoint.txid);

        // Create a transaction that spends the utxo.
        let mut tx1 = bitcoin::Transaction {
            version: Version::ONE,
            lock_time: LockTime::ZERO,
            input: vec![bitcoin::TxIn {
                previous_output: utxo.outpoint(),
                script_sig: ScriptBuf::new(),
                sequence: Sequence::ZERO,
                witness: Witness::new(),
            }],
            output: vec![bitcoin::TxOut {
                value: Amount::from_sat(9_000),
                script_pubkey: addr1.address.script_pubkey(),
            }],
        };

        // Sign and broadcast the transaction
        p2wpkh_sign_transaction(&mut tx1, 0, &utxo, &addr1.keypair);
        client.broadcast_transaction(&tx1).await.unwrap();

        // This should be the only transaction in the mempool now, and it should not
        // have any descendants.
        let response = client.get_mempool_descendants(&tx1.compute_txid()).unwrap();

        assert_eq!(response.len(), 0);

        // Create a transaction that spends the utxo.
        let mut tx2 = bitcoin::Transaction {
            version: Version::ONE,
            lock_time: LockTime::ZERO,
            input: vec![bitcoin::TxIn {
                previous_output: bitcoin::OutPoint {
                    txid: tx1.compute_txid(),
                    vout: 0,
                },
                script_sig: ScriptBuf::new(),
                sequence: Sequence::ZERO,
                witness: Witness::new(),
            }],
            output: vec![bitcoin::TxOut {
                value: Amount::from_sat(8_000),
                script_pubkey: addr1.address.script_pubkey(),
            }],
        };

        let utxo2 = Utxo {
            amount: Amount::from_sat(9_000),
            script_pub_key: addr1.address.script_pubkey(),
            txid: tx1.compute_txid(),
            vout: 0,
            height: 0,
            descriptor: "".into(),
        };

        // Sign and broadcast transaction #2.
        p2wpkh_sign_transaction(&mut tx2, 0, &utxo2, &addr1.keypair);
        client.broadcast_transaction(&tx2).await.unwrap();

        // Now there should be one transaction in the mempool which is a descendant
        // of tx1.
        let response = client.get_mempool_descendants(&tx1.compute_txid()).unwrap();

        assert_eq!(response.len(), 1);
        assert_eq!(response[0], tx2.compute_txid());

        // Create a new transaction that spends tx #2, creating a chain.
        let mut tx3 = bitcoin::Transaction {
            version: Version::ONE,
            lock_time: LockTime::ZERO,
            input: vec![bitcoin::TxIn {
                previous_output: bitcoin::OutPoint {
                    txid: tx2.compute_txid(),
                    vout: 0,
                },
                script_sig: ScriptBuf::new(),
                sequence: Sequence::ZERO,
                witness: Witness::new(),
            }],
            output: vec![bitcoin::TxOut {
                value: Amount::from_sat(7_000),
                script_pubkey: addr1.address.script_pubkey(),
            }],
        };

        let utxo3 = Utxo {
            amount: Amount::from_sat(8_000),
            script_pub_key: addr1.address.script_pubkey(),
            txid: tx2.compute_txid(),
            vout: 0,
            height: 0,
            descriptor: "".into(),
        };

        // Sign and broadcast transaction #3.
        p2wpkh_sign_transaction(&mut tx3, 0, &utxo3, &addr1.keypair);
        client.broadcast_transaction(&tx3).await.unwrap();

        // Now there should be two transactions in the mempool which are descendants
        // of tx1.
        let response = client.get_mempool_descendants(&tx1.compute_txid()).unwrap();

        assert_eq!(response.len(), 2);
        // Ordering is not guaranteed, so we just check that both tx2 and tx3 are
        // in the response.
        assert!(response.contains(&tx2.compute_txid()));
        assert!(response.contains(&tx3.compute_txid()));
    }

    #[tokio::test]
    async fn get_tx_out_confirmed_no_mempool() {
        let client = BitcoinCoreClient::new(
            regtest::BITCOIN_CORE_RPC_ENDPOINT,
            regtest::BITCOIN_CORE_RPC_USERNAME.to_string(),
            regtest::BITCOIN_CORE_RPC_PASSWORD.to_string(),
            Duration::from_secs(10),
        )
        .unwrap();

        let (_, faucet) = regtest::initialize_blockchain();
        let addr1 = Recipient::new(AddressType::P2wpkh);

        // Get some coins to spend (and our "utxo" outpoint).
        let outpoint = faucet.send_to(10_000, &addr1.address);
        faucet.generate_blocks(1);

        let txout = client
            .get_tx_out(&outpoint, false)
            .expect("error calling gettxout")
            .expect("no txout found");

        assert_eq!(txout.value, Amount::from_sat(10_000));
        assert_eq!(txout.confirmations, 1);
    }

    #[tokio::test]
    async fn get_tx_out_confirmed_with_mempool() {
        let client = BitcoinCoreClient::new(
            regtest::BITCOIN_CORE_RPC_ENDPOINT,
            regtest::BITCOIN_CORE_RPC_USERNAME.to_string(),
            regtest::BITCOIN_CORE_RPC_PASSWORD.to_string(),
            Duration::from_secs(10),
        )
        .unwrap();

        let (_, faucet) = regtest::initialize_blockchain();
        let addr1 = Recipient::new(AddressType::P2wpkh);

        // Get some coins to spend (and our "utxo" outpoint).
        let outpoint = faucet.send_to(10_000, &addr1.address);
        faucet.generate_blocks(1);

        let txout = client
            .get_tx_out(&outpoint, true)
            .expect("error calling gettxout")
            .expect("no txout found");

        assert_eq!(txout.value, Amount::from_sat(10_000));
        assert_eq!(txout.confirmations, 1);
    }

    #[tokio::test]
    async fn get_tx_out_unconfirmed_no_mempool() {
        let client = BitcoinCoreClient::new(
            regtest::BITCOIN_CORE_RPC_ENDPOINT,
            regtest::BITCOIN_CORE_RPC_USERNAME.to_string(),
            regtest::BITCOIN_CORE_RPC_PASSWORD.to_string(),
            Duration::from_secs(10),
        )
        .unwrap();

        let (_, faucet) = regtest::initialize_blockchain();
        let addr1 = Recipient::new(AddressType::P2wpkh);

        // Get some coins to spend (and our "utxo" outpoint).
        let outpoint = faucet.send_to(10_000, &addr1.address);

        let txout = client
            .get_tx_out(&outpoint, false)
            .expect("error calling gettxout");

        assert!(txout.is_none());
    }

    #[tokio::test]
    async fn get_tx_out_unconfirmed_with_mempool() {
        let client = BitcoinCoreClient::new(
            regtest::BITCOIN_CORE_RPC_ENDPOINT,
            regtest::BITCOIN_CORE_RPC_USERNAME.to_string(),
            regtest::BITCOIN_CORE_RPC_PASSWORD.to_string(),
            Duration::from_secs(10),
        )
        .unwrap();

        let (_, faucet) = regtest::initialize_blockchain();
        let addr1 = Recipient::new(AddressType::P2wpkh);

        // Get some coins to spend (and our "utxo" outpoint).
        let outpoint = faucet.send_to(10_000, &addr1.address);

        let txout = client
            .get_tx_out(&outpoint, true)
            .expect("error calling gettxout")
            .expect("expected txout from mempool");

        assert_eq!(txout.value, Amount::from_sat(10_000));
        assert_eq!(txout.confirmations, 0); // Unconfirmed txs will have 0 confirmations
    }
}

/// [`BitcoinCoreClient::get_utxo_info`] returns information about outputs
/// that are confirmed, and unspent. If an output is being spent in a
/// transaction that is in the mempool, then it is still considered
/// unspent until that transaction is confirmed.
#[tokio::test]
async fn get_utxo_info_confirmed_unspent_mempool_only_and_spent() {
    let stack = TestContainersBuilder::start_bitcoin().await;
    let bitcoin = stack.bitcoin().await;
    let faucet = &bitcoin.get_faucet();
    let client = bitcoin.get_client();

    let mut rng = get_rng();

    // Now let's confirm a deposit output and see what our UTXO function
    // does.
    let signers = TestSignerSet::new(&mut rng);
    let amounts = [SweepAmounts {
        amount: 1_000_000,
        max_fee: 500_000,
        is_deposit: true,
    }];
    // When this object is created, it creates a deposit transaction and
    // confirms it in a block.
    let mut setup = TestSweepSetup2::new_setup(signers, client.clone(), faucet, &amounts);
    let deposit_outpoint = setup.deposits[0].0.outpoint;

    // The deposit output should be confirmed and unspent. So get_utxo_info
    // should return information about it.
    let summary = client.get_utxo_info(&deposit_outpoint).unwrap().unwrap();

    assert_eq!(summary.block_hash, setup.deposit_block_hash);
    assert!(!summary.is_coinbase);

    // After a transaction spending the deposit is in the mempool, the
    // deposit output is still considered unspent, so get_utxo_info should
    // return the same summary as before.
    setup.broadcast_sweep_tx();

    let summary2 = client
        .get_utxo_info(&deposit_outpoint)
        .expect("get_utxo_info")
        .expect("confirmed deposit UTXO should be visible");

    assert_eq!(summary2, summary);

    // Let's do another check about what happens for transactions in the
    // mempool. In this case the signer's UTXO is just in the mempool, so
    // it is not considered to be a UTXO yet.
    let txid = setup.broadcast_info.as_ref().unwrap().txid;
    let signer_output = bitcoin::OutPoint::new(txid, 0);
    let sweep_in_mempool = client.get_utxo_info(&signer_output).unwrap();

    assert!(sweep_in_mempool.is_none());

    // Let's create a transaction, spending to some recipient and broadcast
    // it to the mempool. Since it is not confirmed, it should not be
    // considered a UTXO yet.
    let addr = Recipient::new(AddressType::P2wpkh);
    let random_outpoint = faucet.send_to(20_000, &addr.address);
    assert!(client.get_utxo_info(&random_outpoint).unwrap().is_none());

    // Let's generate a block confirming the sweep transaction, as well as
    // the `random_outpoint` transaction that we created above.
    let block_hash = faucet.generate_block();

    // The deposit output is no longer considered unspent so get_utxo_info
    // should return None.
    assert!(client.get_utxo_info(&deposit_outpoint).unwrap().is_none());
    // But that random output that we created should be confirmed now, so
    // it is an unspent output.
    let random_utxo = client.get_utxo_info(&random_outpoint).unwrap().unwrap();
    assert_eq!(random_utxo.block_hash, block_hash);
    assert!(!random_utxo.is_coinbase);

    // The signer's new UTXO exists so get_utxo_info should return it.
    let signer_utxo = client.get_utxo_info(&signer_output).unwrap().unwrap();

    assert_eq!(signer_utxo.block_hash, block_hash);
    assert!(!signer_utxo.is_coinbase);

    // Lastly, let's take a coinbase transaction and check that we label it
    // as such.
    let block = client.get_block(&block_hash).unwrap().unwrap();
    // The coinbase is always first in the block.
    let coinbase = &block.transactions[0];
    assert!(coinbase.tx.is_coinbase());

    // And now we check that we get consistent information.
    let coinbase_outpoint = bitcoin::OutPoint::new(coinbase.tx.compute_txid(), 0);
    let coinbase_utxo = client.get_utxo_info(&coinbase_outpoint).unwrap().unwrap();
    assert_eq!(coinbase_utxo.block_hash, block_hash);
    assert!(coinbase_utxo.is_coinbase);
}

/// [`BitcoinCoreClient::find_confirmed_utxos`] finds exactly the outputs
/// that [`BitcoinCoreClient::get_utxo_info`] finds, with the confirmations
/// `gettxout` reports for each, across batches.
#[tokio::test]
async fn find_confirmed_utxos_matches_get_utxo_info() {
    use fake::Fake as _;

    let stack = TestContainersBuilder::start_bitcoin().await;
    let bitcoin = stack.bitcoin().await;
    let faucet = &bitcoin.get_faucet();
    let client = bitcoin.get_client();
    let mut rng = get_rng();

    let signers = TestSignerSet::new(&mut rng);
    let amounts = [SweepAmounts {
        amount: 1_000_000,
        max_fee: 500_000,
        is_deposit: true,
    }];
    let mut setup = TestSweepSetup2::new_setup(signers, client.clone(), faucet, &amounts);
    let spent = setup.deposits[0].0.outpoint;
    let confirmed = faucet.send_to(20_000, &Recipient::new(AddressType::P2wpkh).address);
    faucet.generate_block();
    setup.broadcast_sweep_tx();
    let swept_to = bitcoin::OutPoint::new(setup.broadcast_info.as_ref().unwrap().txid, 0);
    faucet.generate_blocks(3);
    let mempool_only = faucet.send_to(20_000, &Recipient::new(AddressType::P2tr).address);

    // Unknown outpoints around the real ones, which land in three batches.
    let mut outpoints: Vec<bitcoin::OutPoint> = std::iter::repeat_with(|| {
        let txid: signer::storage::model::BitcoinTxId = fake::Faker.fake_with_rng(&mut rng);
        bitcoin::OutPoint::new(txid.into(), 0)
    })
    .take(2_500)
    .collect();
    outpoints.insert(10, spent);
    outpoints.insert(999, mempool_only);
    outpoints.insert(1_200, bitcoin::OutPoint::new(confirmed.txid, 99));
    outpoints.insert(1_500, swept_to);
    outpoints.insert(2_200, confirmed);

    let expected: std::collections::BTreeMap<_, _> = outpoints
        .iter()
        .filter(|outpoint| client.get_utxo_info(outpoint).unwrap().is_some())
        .map(|outpoint| {
            let txout = client.get_tx_out(outpoint, false).unwrap().unwrap();
            (*outpoint, txout.confirmations)
        })
        .collect();
    let found = client.find_confirmed_utxos(&outpoints).unwrap();

    assert_eq!(found, expected);
    assert_eq!(found.get(&swept_to), Some(&3));
    assert_eq!(found.get(&confirmed), Some(&4));
    assert_eq!(found.len(), 2);
}
