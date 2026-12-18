use std::collections::HashMap;

use clarity::vm::Value;
use clarity::vm::types::TupleData;
use test_case::test_case;

use testing_emily_client::apis;
use testing_emily_client::models;
use testing_emily_client::models::AccountLimits;
use testing_emily_client::models::Chainstate;
use testing_emily_client::models::Limits;
use testing_emily_client::models::{CreateWithdrawalRequestBody, WithdrawalParameters};

use crate::common::StandardError;
use crate::common::clean_test_setup;
use crate::common::{batch_set_chainstates, new_test_chainstate, new_test_setup};

const WITHDRAWAL_ACCEPT_WEBHOOK: &str =
    include_str!("../../../../signer/tests/fixtures/withdrawal-accept-event.json");

#[tokio::test]
async fn empty_default_is_as_expected() {
    let (configuration, tables) = new_test_setup().await;

    let expected_empty_default = models::Limits {
        available_to_withdraw: Some(None),
        peg_cap: Some(None),
        per_deposit_minimum: Some(None),
        per_deposit_cap: Some(None),
        per_withdrawal_cap: Some(None),
        rolling_withdrawal_blocks: Some(None),
        rolling_withdrawal_cap: Some(None),
        throttle_mode_initiator: Some(None),
        account_caps: HashMap::new(),
    };

    let limits = apis::limits_api::get_limits(&configuration)
        .await
        .expect("Failed to get limits during empty default test.");

    assert_eq!(limits, expected_empty_default);

    clean_test_setup(tables).await;
}

#[tokio::test]
async fn adding_and_then_updating_single_accout_limit_works() {
    let (configuration, tables) = new_test_setup().await;

    // Arrange.
    // --------
    let limits_to_set = [
        (
            "test_account",
            AccountLimits {
                peg_cap: Some(Some(100)),
                per_deposit_minimum: Some(Some(100)),
                per_deposit_cap: Some(Some(100)),
                per_withdrawal_cap: Some(Some(100)),
                rolling_withdrawal_blocks: Some(Some(100)),
                rolling_withdrawal_cap: Some(Some(100)),
                throttle_mode_initiator: Some(None),
            },
        ),
        (
            "test_account_2",
            AccountLimits {
                peg_cap: Some(Some(1200)),
                per_deposit_minimum: Some(Some(1200)),
                per_deposit_cap: Some(Some(1200)),
                per_withdrawal_cap: Some(Some(1200)),
                rolling_withdrawal_blocks: Some(Some(1200)),
                rolling_withdrawal_cap: Some(Some(1200)),
                throttle_mode_initiator: Some(None),
            },
        ),
        (
            "test_account_2",
            AccountLimits {
                peg_cap: Some(Some(100)),
                per_deposit_minimum: Some(Some(200)),
                per_deposit_cap: Some(Some(300)),
                per_withdrawal_cap: Some(Some(500)),
                rolling_withdrawal_blocks: Some(Some(600)),
                rolling_withdrawal_cap: Some(Some(700)),
                throttle_mode_initiator: Some(None),
            },
        ),
        (
            "test_account_2",
            AccountLimits {
                peg_cap: Some(Some(200)),
                per_deposit_minimum: Some(Some(200)),
                per_deposit_cap: Some(Some(200)),
                per_withdrawal_cap: Some(Some(200)),
                rolling_withdrawal_blocks: Some(Some(200)),
                rolling_withdrawal_cap: Some(Some(200)),
                throttle_mode_initiator: Some(None),
            },
        ),
        (
            "test_account",
            AccountLimits {
                peg_cap: Some(Some(300)),
                per_deposit_minimum: Some(Some(300)),
                per_deposit_cap: Some(Some(300)),
                per_withdrawal_cap: Some(Some(300)),
                rolling_withdrawal_blocks: Some(Some(300)),
                rolling_withdrawal_cap: Some(Some(300)),
                throttle_mode_initiator: Some(None),
            },
        ),
    ];

    // Set the expected account caps at the end to be the most recently
    // applied limits.
    let expected_account_caps: HashMap<String, AccountLimits> = [
        (
            "test_account_2",
            AccountLimits {
                peg_cap: Some(Some(200)),
                per_deposit_minimum: Some(Some(200)),
                per_deposit_cap: Some(Some(200)),
                per_withdrawal_cap: Some(Some(200)),
                rolling_withdrawal_blocks: Some(Some(200)),
                rolling_withdrawal_cap: Some(Some(200)),
                throttle_mode_initiator: Some(None),
            },
        ),
        (
            "test_account",
            AccountLimits {
                peg_cap: Some(Some(300)),
                per_deposit_minimum: Some(Some(300)),
                per_deposit_cap: Some(Some(300)),
                per_withdrawal_cap: Some(Some(300)),
                rolling_withdrawal_blocks: Some(Some(300)),
                rolling_withdrawal_cap: Some(Some(300)),
                throttle_mode_initiator: Some(None),
            },
        ),
    ]
    .iter()
    .map(|(account_name, limits)| (account_name.to_string(), limits.clone()))
    .collect();

    // The global limits should show the latest account caps.
    let expected_limits = Limits {
        available_to_withdraw: Some(None),
        peg_cap: Some(None),
        per_deposit_minimum: Some(None),
        per_deposit_cap: Some(None),
        per_withdrawal_cap: Some(None),
        rolling_withdrawal_blocks: Some(None),
        rolling_withdrawal_cap: Some(None),
        account_caps: expected_account_caps.clone(),
        throttle_mode_initiator: Some(None),
    };

    // Act.
    // ----
    for (account_name, limit_to_set) in limits_to_set {
        apis::limits_api::set_limits_for_account(
            &configuration,
            account_name,
            limit_to_set.clone(),
        )
        .await
        .expect("Failed to set limit for an account during test.");
    }

    // Get the account limits for each account that we expect to have a value for
    // individually to check the `get_limits_for_account` api.
    let mut individually_retrieved_account_caps: HashMap<String, AccountLimits> = HashMap::new();
    for (account_name, _) in expected_account_caps.clone() {
        individually_retrieved_account_caps.insert(
            account_name.clone(),
            apis::limits_api::get_limits_for_account(&configuration, &account_name)
                .await
                .expect("Failed to get limit for a specific account during test."),
        );
    }

    // Get the global limits.
    let global_limits = apis::limits_api::get_limits(&configuration)
        .await
        .expect("Failed to get limits during test.");

    // Assert.
    // -------
    assert_eq!(individually_retrieved_account_caps, expected_account_caps);
    assert_eq!(global_limits, expected_limits);

    clean_test_setup(tables).await;
}

#[tokio::test]
async fn test_updating_account_limits_via_global_limit_works() {
    let (configuration, tables) = new_test_setup().await;

    // Arrange.
    // --------
    let account_limits_to_set_individually = [
        (
            "test_account_1",
            AccountLimits {
                peg_cap: Some(Some(100)),
                per_deposit_minimum: Some(Some(100)),
                per_deposit_cap: Some(Some(100)),
                per_withdrawal_cap: Some(Some(100)),
                rolling_withdrawal_blocks: Some(Some(100)),
                rolling_withdrawal_cap: Some(Some(100)),
                throttle_mode_initiator: Some(None),
            },
        ),
        (
            "test_account_2",
            AccountLimits {
                peg_cap: Some(Some(150)),
                per_deposit_minimum: Some(Some(150)),
                per_deposit_cap: Some(Some(150)),
                per_withdrawal_cap: Some(Some(150)),
                rolling_withdrawal_blocks: Some(Some(150)),
                rolling_withdrawal_cap: Some(Some(150)),
                throttle_mode_initiator: Some(None),
            },
        ),
        (
            "test_account_4",
            AccountLimits {
                peg_cap: Some(Some(150)),
                per_deposit_minimum: Some(Some(150)),
                per_deposit_cap: Some(Some(150)),
                per_withdrawal_cap: Some(Some(150)),
                rolling_withdrawal_blocks: Some(Some(150)),
                rolling_withdrawal_cap: Some(Some(150)),
                throttle_mode_initiator: Some(None),
            },
        ),
    ];

    // Set the expected account caps at the end to be the most recently
    // applied limits.
    let account_limits_to_set_globally: HashMap<String, AccountLimits> = [
        (
            "test_account_2",
            AccountLimits {
                peg_cap: Some(Some(200)),
                per_deposit_minimum: Some(Some(200)),
                per_deposit_cap: Some(Some(200)),
                per_withdrawal_cap: Some(Some(200)),
                rolling_withdrawal_blocks: Some(Some(200)),
                rolling_withdrawal_cap: Some(Some(200)),
                throttle_mode_initiator: Some(None),
            },
        ),
        (
            "test_account_3",
            AccountLimits {
                peg_cap: Some(Some(300)),
                per_deposit_minimum: Some(Some(300)),
                per_deposit_cap: Some(Some(300)),
                per_withdrawal_cap: Some(Some(300)),
                rolling_withdrawal_blocks: Some(Some(300)),
                rolling_withdrawal_cap: Some(Some(300)),
                throttle_mode_initiator: Some(None),
            },
        ),
        // Set all the values to none so this account should no longer show up
        // in any lists.
        (
            "test_account_4",
            AccountLimits {
                peg_cap: Some(None),
                per_deposit_minimum: Some(None),
                per_deposit_cap: Some(None),
                per_withdrawal_cap: Some(None),
                rolling_withdrawal_blocks: Some(None),
                rolling_withdrawal_cap: Some(None),
                throttle_mode_initiator: Some(None),
            },
        ),
    ]
    .iter()
    .map(|(account_name, limits)| (account_name.to_string(), limits.clone()))
    .collect();
    let global_limits_to_set = Limits {
        available_to_withdraw: Some(None),
        peg_cap: Some(Some(123)),
        per_deposit_minimum: Some(Some(654)),
        per_deposit_cap: Some(Some(456)),
        per_withdrawal_cap: Some(Some(789)),
        rolling_withdrawal_blocks: Some(Some(101)),
        rolling_withdrawal_cap: Some(Some(112)),
        throttle_mode_initiator: Some(None),
        account_caps: account_limits_to_set_globally.clone(),
    };

    // Set the expected account caps at the end to be the most recently
    // applied limits.
    let expected_global_account_limits: HashMap<String, AccountLimits> = [
        (
            "test_account_1",
            AccountLimits {
                peg_cap: Some(Some(100)),
                per_deposit_minimum: Some(Some(100)),
                per_deposit_cap: Some(Some(100)),
                per_withdrawal_cap: Some(Some(100)),
                rolling_withdrawal_blocks: Some(Some(100)),
                rolling_withdrawal_cap: Some(Some(100)),
                throttle_mode_initiator: Some(None),
            },
        ),
        (
            "test_account_2",
            AccountLimits {
                peg_cap: Some(Some(200)),
                per_deposit_minimum: Some(Some(200)),
                per_deposit_cap: Some(Some(200)),
                per_withdrawal_cap: Some(Some(200)),
                rolling_withdrawal_blocks: Some(Some(200)),
                rolling_withdrawal_cap: Some(Some(200)),
                throttle_mode_initiator: Some(None),
            },
        ),
        (
            "test_account_3",
            AccountLimits {
                peg_cap: Some(Some(300)),
                per_deposit_minimum: Some(Some(300)),
                per_deposit_cap: Some(Some(300)),
                per_withdrawal_cap: Some(Some(300)),
                rolling_withdrawal_blocks: Some(Some(300)),
                rolling_withdrawal_cap: Some(Some(300)),
                throttle_mode_initiator: Some(None),
            },
        ),
    ]
    .iter()
    .map(|(account_name, limits)| (account_name.to_string(), limits.clone()))
    .collect();
    let expected_global_limits = Limits {
        // Nothing is counted until a new block starts the counting.
        available_to_withdraw: Some(None),
        peg_cap: Some(Some(123)),
        per_deposit_minimum: Some(Some(654)),
        per_deposit_cap: Some(Some(456)),
        per_withdrawal_cap: Some(Some(789)),
        rolling_withdrawal_blocks: Some(Some(101)),
        rolling_withdrawal_cap: Some(Some(112)),
        throttle_mode_initiator: Some(None),
        account_caps: expected_global_account_limits.clone(),
    };

    let chainstates: Vec<Chainstate> = (0..103)
        .map(|height| new_test_chainstate(height, height, 0))
        .collect();
    let _ = batch_set_chainstates(&configuration, chainstates).await;

    // Act.
    // ----
    for (account_name, limit_to_set) in account_limits_to_set_individually {
        apis::limits_api::set_limits_for_account(
            &configuration,
            account_name,
            limit_to_set.clone(),
        )
        .await
        .expect("Failed to set limit for an account during test.");
    }
    let global_limits_returned_on_set =
        apis::limits_api::set_limits(&configuration, global_limits_to_set.clone())
            .await
            .expect("Failed to set global limits during test.");

    // Get the account limits for each account that we expect to have a value for
    // individually to check the `get_limits_for_account` api.
    let mut individually_retrieved_account_caps: HashMap<String, AccountLimits> = HashMap::new();
    for (account_name, _) in expected_global_account_limits.clone() {
        individually_retrieved_account_caps.insert(
            account_name.clone(),
            apis::limits_api::get_limits_for_account(&configuration, &account_name)
                .await
                .expect("Failed to get limit for a specific account during test."),
        );
    }

    // Get the global limits.
    let global_limits = apis::limits_api::get_limits(&configuration)
        .await
        .expect("Failed to get limits during test.");

    // Assert.
    // -------
    assert_eq!(
        individually_retrieved_account_caps,
        expected_global_account_limits
    );
    assert_eq!(global_limits_returned_on_set, expected_global_limits);
    assert_eq!(global_limits, expected_global_limits);

    clean_test_setup(tables).await;
}

#[test_case(Some(100), None)]
#[test_case(None, Some(100))]
#[tokio::test]
async fn test_incomplete_rolling_withdrawal_limit_config_returns_error(
    rolling_withdrawal_blocks: Option<u64>,
    rolling_withdrawal_cap: Option<u64>,
) {
    let (configuration, tables) = new_test_setup().await;

    // Arrange.
    let limits = Limits {
        available_to_withdraw: Some(None),
        peg_cap: Some(None),
        per_deposit_minimum: Some(None),
        per_deposit_cap: Some(None),
        per_withdrawal_cap: Some(None),
        rolling_withdrawal_blocks: Some(rolling_withdrawal_blocks),
        rolling_withdrawal_cap: Some(rolling_withdrawal_cap),
        throttle_mode_initiator: Some(None),
        account_caps: HashMap::new(),
    };

    // Act.
    let result: StandardError = apis::limits_api::set_limits(&configuration, limits.clone())
    .await
    .expect_err("Expected an error to be returned when setting incomplete withdrawal limit configuration.")
    .into();

    // Assert.
    assert_eq!(result.status_code, 400);

    clean_test_setup(tables).await;
}

#[test_case(Some(100), Some(100))]
#[test_case(None, None)]
#[tokio::test]
async fn test_complete_rolling_withdrawal_limit_config_works(
    rolling_withdrawal_blocks: Option<u64>,
    rolling_withdrawal_cap: Option<u64>,
) {
    let (configuration, tables) = new_test_setup().await;

    let limits = Limits {
        available_to_withdraw: Some(None),
        peg_cap: Some(None),
        per_deposit_minimum: Some(None),
        per_deposit_cap: Some(None),
        per_withdrawal_cap: Some(None),
        rolling_withdrawal_blocks: Some(rolling_withdrawal_blocks),
        rolling_withdrawal_cap: Some(rolling_withdrawal_cap),
        throttle_mode_initiator: Some(None),
        account_caps: HashMap::new(),
    };
    if let Some(window_size) = rolling_withdrawal_blocks {
        // Set some chainstates to make set_limits work
        let chainstates: Vec<Chainstate> = (0..window_size + 2)
            .map(|height| new_test_chainstate(height, height, 0))
            .collect();
        let _ = batch_set_chainstates(&configuration, chainstates).await;
    }

    let result = apis::limits_api::set_limits(&configuration, limits.clone()).await;
    assert!(result.is_ok());

    let global_limits = apis::limits_api::get_limits(&configuration).await;
    assert!(global_limits.is_ok());
    assert_eq!(global_limits.unwrap(), limits);

    clean_test_setup(tables).await;
}

/// Builds a new block webhook with one withdrawal-accept event for each
/// (request id, sweep height) pair.
fn new_block_body(stacks_height: u64, burn_height: u64, accepts: &[(u64, u64)]) -> String {
    let mut body: serde_json::Value = serde_json::from_str(WITHDRAWAL_ACCEPT_WEBHOOK).unwrap();
    let template = body["events"][0].clone();
    let events: Vec<serde_json::Value> = accepts
        .iter()
        .map(|&(request_id, sweep_height)| {
            let tuple = TupleData::from_data(vec![
                (
                    "topic".into(),
                    Value::string_ascii_from_bytes(b"withdrawal-accept".to_vec()).unwrap(),
                ),
                ("request-id".into(), Value::UInt(request_id.into())),
                ("signer-bitmap".into(), Value::UInt(0)),
                ("fee".into(), Value::UInt(0)),
                (
                    "bitcoin-txid".into(),
                    Value::buff_from(vec![1; 32]).unwrap(),
                ),
                ("output-index".into(), Value::UInt(0)),
                ("burn-hash".into(), Value::buff_from(vec![2; 32]).unwrap()),
                ("burn-height".into(), Value::UInt(sweep_height.into())),
                ("sweep-txid".into(), Value::buff_from(vec![3; 32]).unwrap()),
            ])
            .unwrap();
            let raw_value = Value::Tuple(tuple).serialize_to_hex().unwrap();
            let mut event = template.clone();
            event["contract_event"]["raw_value"] = format!("0x{raw_value}").into();
            event
        })
        .collect();
    body["events"] = events.into();
    body["block_height"] = stacks_height.into();
    body["burn_block_height"] = burn_height.into();
    body["index_block_hash"] = format!("0x{stacks_height:064x}").into();
    body.to_string()
}

#[tokio::test]
async fn test_available_to_withdraw_counts_accepted_withdrawals_in_window() {
    let (configuration, tables) = new_test_setup().await;

    for (request_id, amount) in [(1, 1_000), (2, 999), (3, 1_000)] {
        let request = CreateWithdrawalRequestBody {
            amount,
            parameters: Box::new(WithdrawalParameters { max_fee: 100 }),
            recipient: "test_recipient".into(),
            sender: "test_sender".into(),
            request_id,
            stacks_block_hash: "test_hash".into(),
            stacks_block_height: 1,
            txid: "test_txid".into(),
        };
        apis::withdrawal_api::create_withdrawal(&configuration, request)
            .await
            .expect("failed to create withdrawal");
    }

    // Counting starts at bitcoin height 100.
    apis::new_block_api::new_block(&configuration, &new_block_body(1, 100, &[]))
        .await
        .expect("failed to send new block");

    let limits = Limits {
        available_to_withdraw: Some(None),
        peg_cap: Some(None),
        per_deposit_minimum: Some(None),
        per_deposit_cap: Some(None),
        per_withdrawal_cap: Some(None),
        rolling_withdrawal_blocks: Some(Some(10)),
        rolling_withdrawal_cap: Some(Some(10_000)),
        throttle_mode_initiator: Some(None),
        account_caps: HashMap::new(),
    };
    apis::limits_api::set_limits(&configuration, limits)
        .await
        .expect("failed to set limits");

    // The window [100, 109] starts where counting started, so it may miss
    // withdrawals.
    apis::new_block_api::new_block(&configuration, &new_block_body(2, 109, &[]))
        .await
        .expect("failed to send new block");
    let limits = apis::limits_api::get_limits(&configuration).await.unwrap();
    assert_eq!(limits.available_to_withdraw, Some(None));

    // The window is [111, 120], so request 2 is swept just before it.
    // Request 4 is unknown to Emily and is skipped.
    let body = new_block_body(3, 120, &[(1, 111), (2, 110), (3, 120), (4, 115)]);
    apis::new_block_api::new_block(&configuration, &body)
        .await
        .expect("failed to send new block");
    let limits = apis::limits_api::get_limits(&configuration).await.unwrap();
    assert_eq!(limits.available_to_withdraw, Some(Some(8_000)));

    // A retried block is not counted twice.
    apis::new_block_api::new_block(&configuration, &body)
        .await
        .expect("failed to send new block");
    let limits = apis::limits_api::get_limits(&configuration).await.unwrap();
    assert_eq!(limits.available_to_withdraw, Some(Some(8_000)));

    clean_test_setup(tables).await;
}
