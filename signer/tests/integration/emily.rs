use std::time::Duration;

use bitcoin::consensus::encode::serialize_hex;
use futures::future::join_all;
use signer::emily_client::EmilyClientError;
use test_case::test_case;

use emily_client::apis::deposit_api;
use emily_client::models::CreateDepositRequestBody;
use emily_client::models::DepositStatus;
use emily_client::models::DepositUpdate;
use emily_client::models::UpdateDepositsRequestBody;
use signer::config::DEFAULT_EMILY_MAX_DEPOSITS_PER_STATUS;
use signer::emily_client::EmilyClient;
use signer::emily_client::EmilyInteract as _;
use signer::error::Error;

use crate::setup::clean_emily_setup;
use crate::setup::new_emily_setup;

#[tokio::test]
async fn get_deposit_request_works() {
    let max_fee: u64 = 15000;
    let amount_sats = 49_900_000;
    let lock_time = 150;

    let (emily_client, emily_tables) = new_emily_setup().await;

    let setup = sbtc::testing::deposits::tx_setup(lock_time, max_fee, &[amount_sats]);
    let deposit = setup.deposits.first().unwrap();
    let reclaim = setup.reclaims.first().unwrap();

    let emily_request = CreateDepositRequestBody {
        bitcoin_tx_output_index: 0,
        bitcoin_txid: setup.tx.compute_txid().to_string(),
        deposit_script: deposit.deposit_script().to_hex_string(),
        reclaim_script: reclaim.reclaim_script().to_hex_string(),
        transaction_hex: serialize_hex(&setup.tx),
        recipient: None,
        max_fee: None,
    };

    deposit_api::create_deposit(emily_client.config(), emily_request.clone())
        .await
        .expect("cannot create emily deposit");

    let txid = setup.tx.compute_txid().into();
    let request = emily_client.get_deposit(&txid, 0).await.unwrap().unwrap();

    assert_eq!(request.deposit_script, deposit.deposit_script());
    assert_eq!(request.reclaim_script, reclaim.reclaim_script());
    assert_eq!(request.outpoint.txid, setup.tx.compute_txid());
    assert_eq!(request.outpoint.vout, 0);

    // This one doesn't exist
    let request = emily_client.get_deposit(&txid, 50).await.unwrap();
    assert!(request.is_none());

    clean_emily_setup(emily_tables).await;
}

#[test_case(3, Duration::from_secs(10), Some(2), 10, 3; "handles paging")]
#[test_case(3, Duration::from_secs(0), Some(2), 10, 2; "handles timeout")]
#[test_case(5, Duration::from_secs(10), Some(2), 4, 4; "stops at the cap on a page boundary")]
#[test_case(5, Duration::from_secs(10), Some(2), 3, 3; "stops at the cap within a page")]
#[tokio::test]
async fn test_get_deposits_with_status_request_paging(
    num_deposits: usize,
    timeout: Duration,
    page_size: Option<u16>,
    max_deposits: usize,
    expected_result: usize,
) {
    let max_fee: u64 = 15000;
    let amount_sats = 49_900_000;
    let lock_time = 150;

    let (emily_client, emily_tables) = new_emily_setup().await;
    let emily_client = EmilyClient::new(
        emily_client.config().clone(),
        timeout,
        page_size,
        max_deposits,
    );

    let futures = (0..num_deposits).map(|_| {
        let setup = sbtc::testing::deposits::tx_setup(lock_time, max_fee, &[amount_sats]);
        let create_deposit_request_body = CreateDepositRequestBody {
            bitcoin_tx_output_index: 0,
            bitcoin_txid: setup.tx.compute_txid().to_string(),
            deposit_script: setup
                .deposits
                .first()
                .unwrap()
                .deposit_script()
                .to_hex_string(),
            reclaim_script: setup
                .reclaims
                .first()
                .unwrap()
                .reclaim_script()
                .to_hex_string(),
            transaction_hex: serialize_hex(&setup.tx),
            recipient: None,
            max_fee: None,
        };
        deposit_api::create_deposit(emily_client.config(), create_deposit_request_body)
    });

    let results = join_all(futures).await;
    for result in results {
        result.expect("cannot create emily deposit");
    }

    let deposits = emily_client
        .get_deposits_with_status(DepositStatus::Pending)
        .await
        .unwrap();
    assert_eq!(deposits.len(), expected_result);

    clean_emily_setup(emily_tables).await;
}

#[tokio::test]
async fn test_get_deposits_returns_pending_and_accepted() {
    let max_fee: u64 = 15000;
    let amount_sats = 49_900_000;
    let lock_time = 150;
    let num_deposits = 5;
    let num_accepted = 2;

    let (emily_client, emily_tables) = new_emily_setup().await;

    // Create deposits
    let tx_setups: Vec<sbtc::testing::deposits::TxSetup> = (0..num_deposits)
        .map(|_| sbtc::testing::deposits::tx_setup(lock_time, max_fee, &[amount_sats]))
        .collect();
    let futures = tx_setups.iter().map(|setup| {
        let create_deposit_request_body = CreateDepositRequestBody {
            bitcoin_tx_output_index: 0,
            bitcoin_txid: setup.tx.compute_txid().to_string(),
            deposit_script: setup
                .deposits
                .first()
                .unwrap()
                .deposit_script()
                .to_hex_string(),
            reclaim_script: setup
                .reclaims
                .first()
                .unwrap()
                .reclaim_script()
                .to_hex_string(),
            transaction_hex: serialize_hex(&setup.tx),
            recipient: None,
            max_fee: None,
        };
        deposit_api::create_deposit(emily_client.config(), create_deposit_request_body)
    });

    let results = join_all(futures).await;
    for result in results {
        result.expect("cannot create emily deposit");
    }

    // Update some deposits to accepted
    let deposits = tx_setups[0..num_accepted]
        .iter()
        .map(|setup| DepositUpdate {
            bitcoin_tx_output_index: 0,
            bitcoin_txid: setup.tx.compute_txid().to_string(),
            fulfillment: None,
            status: DepositStatus::Accepted,
            status_message: "accepted".to_string(),
            replaced_by_tx: None,
        })
        .collect();

    deposit_api::update_deposits_signer(
        emily_client.config(),
        UpdateDepositsRequestBody { deposits },
    )
    .await
    .expect("cannot update deposits");

    // Check that we get all deposits
    let deposits = emily_client.get_deposits().await.unwrap();
    let accepted_deposits = emily_client
        .get_deposits_with_status(DepositStatus::Accepted)
        .await
        .unwrap();
    let pending_deposits = emily_client
        .get_deposits_with_status(DepositStatus::Pending)
        .await
        .unwrap();

    assert_eq!(deposits.len(), num_deposits);
    assert_eq!(accepted_deposits.len(), num_accepted);
    assert_eq!(pending_deposits.len(), num_deposits - num_accepted);

    clean_emily_setup(emily_tables).await;
}

mod serial {
    use super::*;

    #[tokio::test]
    async fn emily_timeout_works() {
        // Client with 1 sec timeout works normally
        let client = EmilyClient::try_new(
            &url::Url::parse("http://testApiKey@localhost:3031").unwrap(),
            Duration::from_secs(1),
            Duration::from_secs(1),
            None,
            DEFAULT_EMILY_MAX_DEPOSITS_PER_STATUS,
        )
        .unwrap();
        let limits = client.get_limits().await;
        limits.unwrap();
        // Client with 1 nanosec timeout should fail with timeout
        let client = EmilyClient::try_new(
            &url::Url::parse("http://testApiKey@localhost:3031").unwrap(),
            Duration::from_nanos(1),
            Duration::from_secs(1),
            None,
            DEFAULT_EMILY_MAX_DEPOSITS_PER_STATUS,
        )
        .unwrap();
        let limits = client.get_limits().await;
        let limits_err = limits.unwrap_err();
        let Error::EmilyApi(EmilyClientError::GetLimits(emily_client::apis::Error::Reqwest(
            inner_error,
        ))) = limits_err
        else {
            panic!("wrong error format")
        };
        assert!(inner_error.is_timeout())
    }
}
