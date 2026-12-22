//! End-to-end integration coverage for sweeps of v1 and v2 inputs.

use std::collections::BTreeSet;
use std::time::Duration;

use bitcoin::Address;
use bitcoin::AddressType;
use bitcoin::OutPoint;
use bitcoin::ScriptBuf;
use bitcoin::Transaction;
use bitcoincore_rpc::RpcApi as _;
use emily_client::apis::deposit_api;
use sbtc::deposits::DepositInfo;
use sbtc::testing::containers::TestContainersBuilder;
use sbtc::testing::emily::EmilyTables;
use sbtc::testing::regtest::Faucet;
use sbtc::testing::regtest::Recipient;
use secp256k1::Keypair;
use signer::context::Context as _;
use signer::emily_client::EmilyClient;
use signer::keys::PublicKey;
use signer::keys::SignerScriptPubKey as _;
use signer::message::WstsMessageId;
use signer::network::in_memory::InMemoryNetwork;
use signer::network::in_memory2::SignerNetwork;
use signer::network::in_memory2::WanNetwork;
use signer::stacks::api::StacksClient;
use signer::stacks::api::StacksInteract as _;
use signer::storage::DbRead as _;
use signer::storage::DbWrite as _;
use signer::storage::model;
use signer::storage::model::DkgSharesStatus;
use signer::storage::postgres::PgStore;
use signer::testing;
use signer::testing::signers::SignerInfo;
use signer::testing::wsts::SignerSet;

use crate::containers::BitcoinContainerExt as _;
use crate::containers::StacksContainerExt as _;
use crate::e2e::start_signers;
use crate::setup::clean_emily_setup;
use crate::setup::new_emily_setup;
use crate::stacks::wait_for_new_nonce;
use crate::transaction_coordinator::IntegrationTestContext;
use crate::transaction_coordinator::wait_for_tenure_completed;
use crate::utxo_construction::make_deposit_request;
use crate::utxo_construction::make_v2_deposit_request;

const NUM_SIGNERS: usize = 3;
const SIGNATURES_REQUIRED: u16 = 2;
const SIGNER_UTXO_AMOUNT: u64 = 100_000;
const DEPOSITOR_FUNDS: u64 = 50_000_000;
const DEPOSIT_AMOUNT: u64 = 2_500_000;
const PROCESSING_DELAY: Duration = Duration::from_secs(2);

/// A running signer and the resources owned by its integration harness.
type TestSigner = (
    IntegrationTestContext<StacksClient>,
    PgStore,
    Keypair,
    SignerNetwork,
);

/// Deploy the sBTC contracts and register the signers' key set.
async fn bootstrap(signers: &[TestSigner], faucet: &Faucet<'_>, stacks_client: &StacksClient) {
    let deployer = signers[0].0.config().signer.deployer.clone();

    // The first tenure deploys the contracts and the second one submits the
    // rotate-keys transaction.
    for _ in 0..2 {
        let old_nonce = stacks_client.get_account(&deployer).await.unwrap().nonce;
        let chain_tip = faucet.generate_block().into();
        wait_for_tenure_completed(signers, chain_tip).await;
        wait_for_new_nonce(stacks_client, &deployer, old_nonce).await;
    }

    let registry_key = stacks_client
        .get_current_signers_aggregate_key(&deployer)
        .await
        .unwrap()
        .expect("the initial key rotation was not mined");
    assert_eq!(registry_key.v1_public_key(), None);
}

/// Store verified v1 key shares for the given signers and return their
/// aggregate key.
///
/// The signers cannot create new v1 keys, but they still sign for inputs
/// that are locked by the v1 keys that they already have.
async fn store_v1_shares(signers: &[TestSigner], chain_tip: model::BitcoinBlockHash) -> PublicKey {
    let public_keys = signers
        .iter()
        .map(|(_, _, keypair, _)| keypair.public_key().into())
        .collect::<BTreeSet<PublicKey>>();
    let signer_info: Vec<SignerInfo> = signers
        .iter()
        .map(|(_, _, keypair, _)| SignerInfo {
            signer_private_key: keypair.secret_key().into(),
            signer_public_keys: public_keys.clone(),
        })
        .collect();

    let network = InMemoryNetwork::new();
    let threshold = SIGNATURES_REQUIRED.into();
    let mut signer_set = SignerSet::new(&signer_info, threshold, || network.connect());
    let (aggregate_key, all_shares) = signer_set
        .run_dkg(
            chain_tip,
            WstsMessageId::Dkg([0; 32]),
            DkgSharesStatus::Verified,
        )
        .await;

    for ((_, database, _, _), shares) in signers.iter().zip(all_shares) {
        database.write_encrypted_dkg_shares(&shares).await.unwrap();
    }
    aggregate_key
}

/// Submit a deposit transaction to Bitcoin and register it with Emily.
async fn submit_deposit(
    rpc: &bitcoincore_rpc::Client,
    emily_client: &EmilyClient,
    transaction: &Transaction,
    info: &DepositInfo,
) {
    rpc.send_raw_transaction(transaction).unwrap();
    let body = signer::testing::btc::build_emily_request(info, transaction);
    deposit_api::create_deposit(emily_client.config(), body)
        .await
        .unwrap();
}

/// Find a mempool transaction that sweeps all expected deposits.
fn find_sweep(
    rpc: &bitcoincore_rpc::Client,
    signer_script: &ScriptBuf,
    deposits: &[OutPoint],
) -> Option<Transaction> {
    rpc.get_raw_mempool().unwrap().into_iter().find_map(|txid| {
        let transaction = rpc.get_raw_transaction(&txid, None).unwrap();
        let has_signer_output = transaction
            .output
            .first()
            .is_some_and(|output| &output.script_pubkey == signer_script);
        let has_all_deposits = deposits.iter().all(|outpoint| {
            transaction
                .input
                .iter()
                .any(|input| input.previous_output == *outpoint)
        });
        (has_signer_output && has_all_deposits).then_some(transaction)
    })
}

/// Mine blocks until request decisions have propagated and a sweep is broadcast.
async fn wait_for_sweep(
    signers: &[TestSigner],
    faucet: &Faucet<'_>,
    rpc: &bitcoincore_rpc::Client,
    signer_script: &ScriptBuf,
    deposits: &[OutPoint],
) -> Transaction {
    for _ in 0..2 {
        let chain_tip = faucet.generate_block().into();
        wait_for_tenure_completed(signers, chain_tip).await;
        if let Some(transaction) = find_sweep(rpc, signer_script, deposits) {
            return transaction;
        }
    }
    panic!("the signers did not broadcast the expected sweep transaction");
}

/// Load the scriptPubKey of the output spent by a transaction input.
fn input_script_pubkey(
    rpc: &bitcoincore_rpc::Client,
    transaction: &Transaction,
    input_index: usize,
) -> ScriptBuf {
    let outpoint = transaction.input[input_index].previous_output;
    let previous_transaction = rpc.get_raw_transaction(&outpoint.txid, None).unwrap();
    previous_transaction.output[outpoint.vout as usize]
        .script_pubkey
        .clone()
}

/// Drop the signer databases and remove the per-test Emily tables.
async fn clean_up(signers: Vec<TestSigner>, emily_tables: EmilyTables) {
    for (_, database, _, _) in signers {
        testing::storage::drop_db(database).await;
    }
    clean_emily_setup(emily_tables).await;
}

/// Three signers sweep v1 and v2 deposits while their UTXO is v1. The new
/// signers' UTXO is v2.
#[tokio::test]
async fn v1_signer_utxo_sweeps_v1_and_v2_deposits() {
    let stack = TestContainersBuilder::start_stacks().await;
    let bitcoin = stack.bitcoin().await;
    let stacks = stack.stacks().await;
    let rpc = bitcoin.rpc();
    let faucet = bitcoin.get_faucet();
    let stacks_client = stacks.get_client();
    let (emily_client, emily_tables) = new_emily_setup().await;
    let network = WanNetwork::default();

    faucet.generate_fee_data();
    let poller = bitcoin.start_chain_tip_poller().await;
    let signers = start_signers(
        &bitcoin.get_client(),
        &poller,
        &stacks_client,
        &emily_client,
        &network,
        NUM_SIGNERS,
        SIGNATURES_REQUIRED,
        PROCESSING_DELAY,
    )
    .await;
    let chain_tip = rpc.get_best_block_hash().unwrap().into();
    let aggregate_key = store_v1_shares(&signers, chain_tip).await;
    bootstrap(&signers, &faucet, &stacks_client).await;

    let v1_script = aggregate_key.signers_script_pubkey();
    faucet.send_to(
        SIGNER_UTXO_AMOUNT,
        &Address::from_script(&v1_script, bitcoin::Network::Regtest).unwrap(),
    );
    let v1_depositor = Recipient::new(AddressType::P2tr);
    let v2_depositor = Recipient::new(AddressType::P2tr);
    faucet.send_to(DEPOSITOR_FUNDS, &v1_depositor.address);
    faucet.send_to(DEPOSITOR_FUNDS, &v2_depositor.address);
    let chain_tip = faucet.generate_block().into();
    wait_for_tenure_completed(&signers, chain_tip).await;

    let max_fee = DEPOSIT_AMOUNT / 2;
    let v1_utxo = v1_depositor.get_utxos(rpc, None).pop().unwrap();
    let (v1_tx, _, v1_info) = make_deposit_request(
        &v1_depositor,
        DEPOSIT_AMOUNT,
        v1_utxo,
        max_fee,
        aggregate_key.into(),
    );
    submit_deposit(rpc, &emily_client, &v1_tx, &v1_info).await;

    let v2_key_set = signers[0].0.config().signer.v2_signer_key_set().unwrap();
    let v2_utxo = v2_depositor.get_utxos(rpc, None).pop().unwrap();
    let (v2_tx, _, v2_info) =
        make_v2_deposit_request(&v2_depositor, DEPOSIT_AMOUNT, v2_utxo, max_fee, &v2_key_set);
    submit_deposit(rpc, &emily_client, &v2_tx, &v2_info).await;

    let sweep = wait_for_sweep(
        &signers,
        &faucet,
        rpc,
        &v2_key_set.script_pubkey(),
        &[v1_info.outpoint, v2_info.outpoint],
    )
    .await;

    assert_eq!(input_script_pubkey(rpc, &sweep, 0), v1_script);
    assert!(
        sweep
            .input
            .iter()
            .any(|input| input.previous_output == v1_info.outpoint)
    );
    assert!(
        sweep
            .input
            .iter()
            .any(|input| input.previous_output == v2_info.outpoint)
    );
    assert_eq!(sweep.output[0].script_pubkey, v2_key_set.script_pubkey());

    clean_up(signers, emily_tables).await;
}

/// Three signers sweep v1 and v2 deposits while their UTXO is v2.
#[test_log::test(tokio::test)]
async fn v2_signer_utxo_sweeps_v1_and_v2_deposits() {
    let stack = TestContainersBuilder::start_stacks().await;
    let bitcoin = stack.bitcoin().await;
    let stacks = stack.stacks().await;
    let rpc = bitcoin.rpc();
    let faucet = bitcoin.get_faucet();
    let stacks_client = stacks.get_client();
    let (emily_client, emily_tables) = new_emily_setup().await;
    let network = WanNetwork::default();

    faucet.generate_fee_data();
    let poller = bitcoin.start_chain_tip_poller().await;
    let signers = start_signers(
        &bitcoin.get_client(),
        &poller,
        &stacks_client,
        &emily_client,
        &network,
        NUM_SIGNERS,
        SIGNATURES_REQUIRED,
        PROCESSING_DELAY,
    )
    .await;
    let chain_tip = rpc.get_best_block_hash().unwrap().into();
    let aggregate_key = store_v1_shares(&signers, chain_tip).await;
    bootstrap(&signers, &faucet, &stacks_client).await;

    let key_set = signers[0].0.config().signer.v2_signer_key_set().unwrap();
    faucet.send_to(
        SIGNER_UTXO_AMOUNT,
        &Address::from_script(&key_set.script_pubkey(), bitcoin::Network::Regtest).unwrap(),
    );
    let v1_depositor = Recipient::new(AddressType::P2tr);
    let v2_depositor = Recipient::new(AddressType::P2tr);
    faucet.send_to(DEPOSITOR_FUNDS, &v1_depositor.address);
    faucet.send_to(DEPOSITOR_FUNDS, &v2_depositor.address);
    let chain_tip = faucet.generate_block().into();
    wait_for_tenure_completed(&signers, chain_tip).await;

    let max_fee = DEPOSIT_AMOUNT / 2;
    let v1_utxo = v1_depositor.get_utxos(rpc, None).pop().unwrap();
    let (v1_tx, _, v1_info) = make_deposit_request(
        &v1_depositor,
        DEPOSIT_AMOUNT,
        v1_utxo,
        max_fee,
        aggregate_key.into(),
    );
    submit_deposit(rpc, &emily_client, &v1_tx, &v1_info).await;

    let v2_utxo = v2_depositor.get_utxos(rpc, None).pop().unwrap();
    let (v2_tx, _, v2_info) =
        make_v2_deposit_request(&v2_depositor, DEPOSIT_AMOUNT, v2_utxo, max_fee, &key_set);
    submit_deposit(rpc, &emily_client, &v2_tx, &v2_info).await;

    let sweep = wait_for_sweep(
        &signers,
        &faucet,
        rpc,
        &key_set.script_pubkey(),
        &[v1_info.outpoint, v2_info.outpoint],
    )
    .await;

    assert_eq!(input_script_pubkey(rpc, &sweep, 0), key_set.script_pubkey());
    assert!(
        sweep
            .input
            .iter()
            .any(|input| input.previous_output == v1_info.outpoint)
    );
    assert!(
        sweep
            .input
            .iter()
            .any(|input| input.previous_output == v2_info.outpoint)
    );
    assert_eq!(sweep.output[0].script_pubkey, key_set.script_pubkey());

    clean_up(signers, emily_tables).await;
}

/// Two current signers sweep a 2-of-3 deposit whose third key is an outsider.
#[test_log::test(tokio::test)]
async fn v2_deposit_for_a_different_signer_set_is_swept() {
    let stack = TestContainersBuilder::start_stacks().await;
    let bitcoin = stack.bitcoin().await;
    let stacks = stack.stacks().await;
    let rpc = bitcoin.rpc();
    let faucet = bitcoin.get_faucet();
    let stacks_client = stacks.get_client();
    let (emily_client, emily_tables) = new_emily_setup().await;
    let network = WanNetwork::default();

    faucet.generate_fee_data();
    let poller = bitcoin.start_chain_tip_poller().await;
    let signers = start_signers(
        &bitcoin.get_client(),
        &poller,
        &stacks_client,
        &emily_client,
        &network,
        NUM_SIGNERS,
        SIGNATURES_REQUIRED,
        PROCESSING_DELAY,
    )
    .await;
    bootstrap(&signers, &faucet, &stacks_client).await;

    let current_key_set = signers[0].0.config().signer.v2_signer_key_set().unwrap();
    faucet.send_to(
        SIGNER_UTXO_AMOUNT,
        &Address::from_script(&current_key_set.script_pubkey(), bitcoin::Network::Regtest).unwrap(),
    );
    let depositor = Recipient::new(AddressType::P2tr);
    faucet.send_to(DEPOSITOR_FUNDS, &depositor.address);
    let chain_tip = faucet.generate_block().into();
    wait_for_tenure_completed(&signers, chain_tip).await;

    let mut alternate_keys: BTreeSet<_> = signers
        .iter()
        .take(2)
        .map(|(_, _, keypair, _)| sbtc::derive_signing_public_key(keypair.public_key()))
        .collect();
    let outsider = Keypair::new_global(&mut rand::rngs::OsRng);
    alternate_keys.insert(sbtc::derive_signing_public_key(outsider.public_key()));
    let alternate_key_set = sbtc::SignerKeySet::new(alternate_keys, SIGNATURES_REQUIRED).unwrap();
    let stored_alternate_key_set = model::SignerKeySet::from(alternate_key_set.clone());
    for (_, database, _, _) in &signers {
        database
            .write_signer_key_set(&stored_alternate_key_set)
            .await
            .unwrap();
    }

    let utxo = depositor.get_utxos(rpc, None).pop().unwrap();
    let max_fee = DEPOSIT_AMOUNT / 2;
    let (deposit_tx, _, deposit_info) = make_v2_deposit_request(
        &depositor,
        DEPOSIT_AMOUNT,
        utxo,
        max_fee,
        &alternate_key_set,
    );
    submit_deposit(rpc, &emily_client, &deposit_tx, &deposit_info).await;

    let sweep = wait_for_sweep(
        &signers,
        &faucet,
        rpc,
        &current_key_set.script_pubkey(),
        &[deposit_info.outpoint],
    )
    .await;

    assert_eq!(
        input_script_pubkey(rpc, &sweep, 0),
        current_key_set.script_pubkey()
    );
    assert!(
        sweep
            .input
            .iter()
            .any(|input| input.previous_output == deposit_info.outpoint)
    );
    assert_eq!(
        sweep.output[0].script_pubkey,
        current_key_set.script_pubkey()
    );

    let alternate_script = alternate_key_set.script_pubkey().into_bytes();
    for (_, database, _, _) in signers.iter().take(2) {
        let known_scripts = database.get_signers_script_pubkeys().await.unwrap();
        assert!(known_scripts.contains(&alternate_script));
    }

    clean_up(signers, emily_tables).await;
}
