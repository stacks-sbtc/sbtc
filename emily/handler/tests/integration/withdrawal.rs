use std::cmp::Ordering;
use std::collections::HashMap;

use emily_handler::database::accessors;
use emily_handler::database::entries::chainstate::{
    ApiStatus, ChainstateEntry, ChainstateEntryKey,
};
use test_case::test_case;

use testing_emily_client::apis;
use testing_emily_client::apis::chainstate_api::get_chain_tip;
use testing_emily_client::apis::chainstate_api::set_chainstate;
use testing_emily_client::apis::configuration::Configuration;
use testing_emily_client::models::{
    Chainstate, CreateWithdrawalRequestBody, ExpectedFulfillmentInfo, Fulfillment,
    UpdateWithdrawalsRequestBody, Withdrawal, WithdrawalInfo, WithdrawalParameters,
    WithdrawalStatus, WithdrawalUpdate,
};

use crate::common::batch_set_chainstates;
use crate::common::clean_test_setup;
use crate::common::handler_withdrawal_status;
use crate::common::new_test_chainstate;
use crate::common::new_test_context;
use crate::common::new_test_setup;

const RECIPIENT: &str = "TEST_RECIPIENT";
const SENDER: &str = "TEST_SENDER";
const BLOCK_HASH: &str = "TEST_BLOCK_HASH";
const BLOCK_HEIGHT: u64 = 0;
const INITIAL_WITHDRAWAL_STATUS_MESSAGE: &str = "Just received withdrawal";

/// An arbitrary fully ordered partial cmp comparator for WithdrawalInfos.
/// This is useful for sorting vectors of withdrawal infos so that vectors with
/// the same elements will be considered equal in a test assert.
fn arbitrary_withdrawal_info_partial_cmp(a: &WithdrawalInfo, b: &WithdrawalInfo) -> Ordering {
    let a_str: String = format!("{}-{}", a.stacks_block_hash, a.request_id);
    let b_str: String = format!("{}-{}", b.stacks_block_hash, b.request_id);
    b_str
        .partial_cmp(&a_str)
        .expect("Failed to compare two strings that should be comparable")
}

/// An arbitrary fully ordered partial cmp comparator for Withdrawals.
/// This is useful for sorting vectors of withdrawal so that vectors with
/// the same elements will be considered equal in a test assert.
fn arbitrary_withdrawal_partial_cmp(a: &Withdrawal, b: &Withdrawal) -> Ordering {
    let a_str: String = format!("{}-{}", a.stacks_block_hash, a.request_id);
    let b_str: String = format!("{}-{}", b.stacks_block_hash, b.request_id);
    b_str
        .partial_cmp(&a_str)
        .expect("Failed to compare two strings that should be comparable")
}

/// Makes a bunch of withdrawals.
async fn batch_create_withdrawals(
    configuration: &Configuration,
    create_requests: Vec<CreateWithdrawalRequestBody>,
) -> Vec<Withdrawal> {
    let mut created: Vec<Withdrawal> = Vec::with_capacity(create_requests.len());
    for request in create_requests {
        created.push(
            apis::withdrawal_api::create_withdrawal(configuration, request)
                .await
                .expect(
                    "Received an error after making a valid create withdrawal request api call.",
                ),
        );
    }
    created
}

#[tokio::test]
async fn create_and_get_withdrawal_happy_path() {
    let (configuration, tables) = new_test_setup().await;

    // Arrange.
    // --------
    let amount = 0;
    let parameters = WithdrawalParameters { max_fee: 123 };
    let request_id = 1;

    let request = CreateWithdrawalRequestBody {
        amount,
        parameters: Box::new(parameters.clone()),
        recipient: RECIPIENT.into(),
        sender: SENDER.into(),
        request_id,
        stacks_block_hash: BLOCK_HASH.into(),
        stacks_block_height: BLOCK_HEIGHT,
        txid: "test_txid".to_string(),
    };

    let expected = Withdrawal {
        amount,
        fulfillment: None,
        expected_fulfillment_info: Box::new(ExpectedFulfillmentInfo {
            bitcoin_block_height: None,
            bitcoin_txid: None,
        }),
        last_update_block_hash: BLOCK_HASH.into(),
        last_update_height: BLOCK_HEIGHT,
        parameters: Box::new(parameters.clone()),
        recipient: RECIPIENT.into(),
        sender: SENDER.into(),
        request_id,
        stacks_block_hash: BLOCK_HASH.into(),
        stacks_block_height: BLOCK_HEIGHT,
        status: WithdrawalStatus::Pending,
        status_message: INITIAL_WITHDRAWAL_STATUS_MESSAGE.into(),
        txid: "test_txid".to_string(),
    };

    // Act.
    // ----
    let created = apis::withdrawal_api::create_withdrawal(&configuration, request)
        .await
        .expect("Received an error after making a valid create withdrawal request api call.");

    let gotten = apis::withdrawal_api::get_withdrawal(&configuration, request_id)
        .await
        .expect("Received an error after making a valid get withdrawal request api call.");

    // Assert.
    // -------
    assert_eq!(expected, created);
    assert_eq!(expected, gotten);

    clean_test_setup(tables).await;
}

#[tokio::test]
async fn get_withdrawals() {
    let (configuration, tables) = new_test_setup().await;

    // Arrange.
    // --------
    let withdrawal_request_ids = vec![1, 2, 3, 4, 5, 6];
    let mut create_requests: Vec<CreateWithdrawalRequestBody> = Vec::new();
    let mut expected_withdrawal_infos: Vec<WithdrawalInfo> = Vec::new();

    let amount = 0;
    let parameters = WithdrawalParameters { max_fee: 123 };

    for request_id in withdrawal_request_ids {
        let request = CreateWithdrawalRequestBody {
            amount,
            parameters: Box::new(parameters.clone()),
            recipient: RECIPIENT.into(),
            sender: SENDER.into(),
            request_id,
            stacks_block_hash: BLOCK_HASH.into(),
            stacks_block_height: BLOCK_HEIGHT,
            txid: "test_txid".to_string(),
        };
        create_requests.push(request);

        let expected_withdrawal_info = WithdrawalInfo {
            amount,
            last_update_block_hash: BLOCK_HASH.into(),
            last_update_height: BLOCK_HEIGHT,
            recipient: RECIPIENT.into(),
            sender: SENDER.into(),
            request_id,
            stacks_block_hash: BLOCK_HASH.into(),
            stacks_block_height: BLOCK_HEIGHT,
            status: WithdrawalStatus::Pending,
            txid: "test_txid".to_string(),
        };
        expected_withdrawal_infos.push(expected_withdrawal_info);
    }

    let chunksize = 2;
    // If the number of elements is an exact multiple of the chunk size the "final"
    // query will still have a next token, and the next query will now have a next
    // token and will return no additional data.
    let expected_chunks = expected_withdrawal_infos.len() / chunksize + 1;

    // Act.
    // ----
    batch_create_withdrawals(&configuration, create_requests).await;

    let status = testing_emily_client::models::WithdrawalStatus::Pending;
    let mut next_token: Option<String> = None;
    let mut gotten_withdrawal_info_chunks: Vec<Vec<WithdrawalInfo>> = Vec::new();
    loop {
        let response = apis::withdrawal_api::get_withdrawals(
            &configuration,
            status,
            next_token.as_deref(),
            Some(chunksize as u32),
        )
        .await
        .expect("Received an error after making a valid get withdrawal api call.");
        gotten_withdrawal_info_chunks.push(response.withdrawals);
        // If there's no next token then break.
        next_token = match response.next_token.flatten() {
            Some(token) => Some(token),
            None => break,
        };
    }

    // Assert.
    // -------
    assert_eq!(expected_chunks, gotten_withdrawal_info_chunks.len());
    let max_chunk_size = gotten_withdrawal_info_chunks
        .iter()
        .map(|chunk| chunk.len())
        .max()
        .unwrap();
    assert!(chunksize >= max_chunk_size);

    let mut gotten_withdrawal_infos = gotten_withdrawal_info_chunks
        .into_iter()
        .flatten()
        .collect::<Vec<_>>();

    expected_withdrawal_infos.sort_by(arbitrary_withdrawal_info_partial_cmp);
    gotten_withdrawal_infos.sort_by(arbitrary_withdrawal_info_partial_cmp);
    assert_eq!(expected_withdrawal_infos, gotten_withdrawal_infos);

    clean_test_setup(tables).await;
}

#[tokio::test]
async fn get_withdrawals_by_recipient() {
    let (configuration, tables) = new_test_setup().await;

    // Arrange.
    // --------
    let recipients = vec!["recipient_1", "recipient_2", "recipient_3"];
    let withdrawals_per_recipient = 5;
    let mut create_requests: Vec<CreateWithdrawalRequestBody> = Vec::new();
    let mut expected_recipient_data: HashMap<String, Vec<WithdrawalInfo>> = HashMap::new();

    let amount = 0;
    let parameters = WithdrawalParameters { max_fee: 123 };

    let mut request_id = 1;
    for recipient in recipients {
        let mut expected_withdrawal_infos: Vec<WithdrawalInfo> = Vec::new();
        for _ in 1..=withdrawals_per_recipient {
            let request = CreateWithdrawalRequestBody {
                amount,
                parameters: Box::new(parameters.clone()),
                recipient: recipient.into(),
                sender: SENDER.into(),
                request_id,
                stacks_block_hash: BLOCK_HASH.into(),
                stacks_block_height: BLOCK_HEIGHT,
                txid: "test_txid".to_string(),
            };
            create_requests.push(request);

            let expected_withdrawal_info = WithdrawalInfo {
                amount,
                last_update_block_hash: BLOCK_HASH.into(),
                last_update_height: BLOCK_HEIGHT,
                recipient: recipient.into(),
                sender: SENDER.into(),
                request_id,
                stacks_block_hash: BLOCK_HASH.into(),
                stacks_block_height: BLOCK_HEIGHT,
                status: WithdrawalStatus::Pending,
                txid: "test_txid".to_string(),
            };
            request_id += 1;
            expected_withdrawal_infos.push(expected_withdrawal_info);
        }
        // Add the recipient data to the recipient data hashmap that stores what
        // we expect to see from the recipient.
        expected_recipient_data.insert(recipient.to_string(), expected_withdrawal_infos.clone());
    }

    let chunksize = 2;

    // Act.
    // ----
    batch_create_withdrawals(&configuration, create_requests).await;

    let mut actual_recipient_data: HashMap<String, Vec<WithdrawalInfo>> = HashMap::new();
    for recipient in expected_recipient_data.keys() {
        let mut gotten_withdrawal_info_chunks: Vec<Vec<WithdrawalInfo>> = Vec::new();
        let mut next_token: Option<String> = None;

        loop {
            let response = apis::withdrawal_api::get_withdrawals_for_recipient(
                &configuration,
                recipient,
                next_token.as_deref(),
                Some(chunksize as u32),
            )
            .await
            .expect("Received an error after making a valid get withdrawal api call.");
            gotten_withdrawal_info_chunks.push(response.withdrawals);
            // If there's no next token then break.
            next_token = match response.next_token.flatten() {
                Some(token) => Some(token),
                None => break,
            };
        }
        // Store the actual data received from the api.
        actual_recipient_data.insert(
            recipient.clone(),
            gotten_withdrawal_info_chunks
                .into_iter()
                .flatten()
                .collect(),
        );
    }

    // Assert.
    // -------
    for recipient in expected_recipient_data.keys() {
        let mut expected_withdrawal_infos = expected_recipient_data.get(recipient).unwrap().clone();
        expected_withdrawal_infos.sort_by(arbitrary_withdrawal_info_partial_cmp);
        let mut actual_withdrawal_infos = actual_recipient_data.get(recipient).unwrap().clone();
        actual_withdrawal_infos.sort_by(arbitrary_withdrawal_info_partial_cmp);
        // Assert that the expected and actual withdrawal infos are the same.
        assert_eq!(expected_withdrawal_infos, actual_withdrawal_infos);
    }

    clean_test_setup(tables).await;
}

#[tokio::test]
async fn get_withdrawals_by_sender() {
    let (configuration, tables) = new_test_setup().await;

    // Arrange.
    // --------
    let senders = vec![
        "SN1Z0WW5SMN4J99A1G1725PAB8H24CWNA7Z8H7214.my-contract",
        "SN1Z0WW5SMN4J99A1G1725PAB8H24CWNA7Z8H7214",
    ];
    let withdrawals_per_sender = 5;
    let mut create_requests: Vec<CreateWithdrawalRequestBody> = Vec::new();
    let mut expected_sender_data: HashMap<String, Vec<WithdrawalInfo>> = HashMap::new();

    let amount = 0;
    let parameters = WithdrawalParameters { max_fee: 123 };

    let mut request_id = 1;
    for sender in senders {
        let mut expected_withdrawal_infos: Vec<WithdrawalInfo> = Vec::new();
        for _ in 1..=withdrawals_per_sender {
            let request = CreateWithdrawalRequestBody {
                amount,
                parameters: Box::new(parameters.clone()),
                recipient: RECIPIENT.into(),
                sender: sender.into(),
                request_id,
                stacks_block_hash: BLOCK_HASH.into(),
                stacks_block_height: BLOCK_HEIGHT,
                txid: "test_txid".to_string(),
            };
            create_requests.push(request);

            let expected_withdrawal_info = WithdrawalInfo {
                amount,
                last_update_block_hash: BLOCK_HASH.into(),
                last_update_height: BLOCK_HEIGHT,
                recipient: RECIPIENT.into(),
                sender: sender.into(),
                request_id,
                stacks_block_hash: BLOCK_HASH.into(),
                stacks_block_height: BLOCK_HEIGHT,
                status: WithdrawalStatus::Pending,
                txid: "test_txid".to_string(),
            };
            request_id += 1;
            expected_withdrawal_infos.push(expected_withdrawal_info);
        }
        // Add the sender data to the sender data hashmap that stores what
        // we expect to see from the sender.
        expected_sender_data.insert(sender.to_string(), expected_withdrawal_infos.clone());
    }

    let chunksize = 2;

    // Act.
    // ----
    batch_create_withdrawals(&configuration, create_requests).await;

    let mut actual_sender_data: HashMap<String, Vec<WithdrawalInfo>> = HashMap::new();
    for sender in expected_sender_data.keys() {
        let mut gotten_withdrawal_info_chunks: Vec<Vec<WithdrawalInfo>> = Vec::new();
        let mut next_token: Option<String> = None;

        loop {
            let response = apis::withdrawal_api::get_withdrawals_for_sender(
                &configuration,
                sender,
                next_token.as_deref(),
                Some(chunksize as u32),
            )
            .await
            .expect("Received an error after making a valid get withdrawal api call.");
            gotten_withdrawal_info_chunks.push(response.withdrawals);
            // If there's no next token then break.
            next_token = match response.next_token.flatten() {
                Some(token) => Some(token),
                None => break,
            };
        }
        // Store the actual data received from the api.
        actual_sender_data.insert(
            sender.clone(),
            gotten_withdrawal_info_chunks
                .into_iter()
                .flatten()
                .collect(),
        );
    }

    // Assert.
    // -------
    for recipient in expected_sender_data.keys() {
        let mut expected_withdrawal_infos = expected_sender_data.get(recipient).unwrap().clone();
        expected_withdrawal_infos.sort_by(arbitrary_withdrawal_info_partial_cmp);
        let mut actual_withdrawal_infos = actual_sender_data.get(recipient).unwrap().clone();
        actual_withdrawal_infos.sort_by(arbitrary_withdrawal_info_partial_cmp);
        // Assert that the expected and actual withdrawal infos are the same.
        assert_eq!(expected_withdrawal_infos, actual_withdrawal_infos);
    }

    clean_test_setup(tables).await;
}

#[tokio::test]
async fn update_withdrawals() {
    let (configuration, tables) = new_test_setup().await;

    // Arrange.
    // --------
    let withdrawal_request_ids = vec![1, 2, 3, 4, 5, 7, 9, 111];

    let amount = 0;
    let parameters = WithdrawalParameters { max_fee: 123 };

    let update_status_message: &str = "test_status_message";
    let update_chainstate = Chainstate {
        stacks_block_hash: "update_block_hash".to_string(),
        stacks_block_height: 42,
        bitcoin_block_height: Some(Some(42)),
    };
    let update_status = WithdrawalStatus::Confirmed;

    let update_fulfillment: Fulfillment = Fulfillment {
        bitcoin_block_hash: "bitcoin_block_hash".to_string(),
        bitcoin_block_height: 23,
        bitcoin_tx_index: 45,
        bitcoin_txid: "test_fulfillment_bitcoin_txid".to_string(),
        btc_fee: 2314,
        stacks_txid: "test_fulfillment_stacks_txid".to_string(),
    };

    let mut create_requests: Vec<CreateWithdrawalRequestBody> =
        Vec::with_capacity(withdrawal_request_ids.len());
    let mut withdrawal_updates: Vec<WithdrawalUpdate> =
        Vec::with_capacity(withdrawal_request_ids.len());
    let mut expected_withdrawals: Vec<Withdrawal> =
        Vec::with_capacity(withdrawal_request_ids.len());
    for request_id in withdrawal_request_ids {
        let request = CreateWithdrawalRequestBody {
            amount,
            parameters: Box::new(parameters.clone()),
            recipient: RECIPIENT.into(),
            sender: SENDER.into(),
            request_id,
            stacks_block_hash: BLOCK_HASH.into(),
            stacks_block_height: BLOCK_HEIGHT,
            txid: "test_txid".to_string(),
        };
        create_requests.push(request);

        let withdrawal_update = WithdrawalUpdate {
            request_id,
            fulfillment: Some(Some(Box::new(update_fulfillment.clone()))),
            expected_fulfillment_info: None,
            status: update_status,
            status_message: update_status_message.into(),
        };
        withdrawal_updates.push(withdrawal_update);

        let expected = Withdrawal {
            amount,
            fulfillment: Some(Some(Box::new(update_fulfillment.clone()))),
            expected_fulfillment_info: Box::new(ExpectedFulfillmentInfo {
                bitcoin_block_height: None,
                bitcoin_txid: None,
            }),
            last_update_block_hash: update_chainstate.stacks_block_hash.clone(),
            last_update_height: update_chainstate.stacks_block_height,
            parameters: Box::new(parameters.clone()),
            recipient: RECIPIENT.into(),
            sender: SENDER.into(),
            request_id,
            stacks_block_hash: BLOCK_HASH.into(),
            stacks_block_height: BLOCK_HEIGHT,
            status: update_status,
            status_message: update_status_message.into(),
            txid: "test_txid".to_string(),
        };
        expected_withdrawals.push(expected);
    }

    let update_request = UpdateWithdrawalsRequestBody {
        withdrawals: withdrawal_updates,
    };

    // Act.
    // ----
    batch_create_withdrawals(&configuration, create_requests).await;

    // Not strictly necessary, but we do it to make sure that the updates
    // are connected with the current chainstate.
    set_chainstate(&configuration, update_chainstate.clone())
        .await
        .expect("Received an error after making a valid set chainstate api call.");

    let update_withdrawals_response =
        apis::withdrawal_api::update_withdrawals_sidecar(&configuration, update_request)
            .await
            .expect("Received an error after making a valid update withdrawals api call.");

    // Assert.
    // -------
    let mut updated_withdrawals = update_withdrawals_response
        .withdrawals
        .iter()
        .map(|withdrawal| *withdrawal.withdrawal.clone().unwrap().unwrap())
        .collect::<Vec<_>>();
    updated_withdrawals.sort_by(arbitrary_withdrawal_partial_cmp);
    expected_withdrawals.sort_by(arbitrary_withdrawal_partial_cmp);
    assert_eq!(expected_withdrawals, updated_withdrawals);

    clean_test_setup(tables).await;
}

#[test_case(WithdrawalStatus::Pending, WithdrawalStatus::Pending, true; "pending_to_pending")]
#[test_case(WithdrawalStatus::Pending, WithdrawalStatus::Accepted, false; "pending_to_accepted")]
#[test_case(WithdrawalStatus::Pending, WithdrawalStatus::Confirmed, true; "pending_to_confirmed")]
#[test_case(WithdrawalStatus::Pending, WithdrawalStatus::Failed, true; "pending_to_failed")]
#[test_case(WithdrawalStatus::Accepted, WithdrawalStatus::Pending, true; "accepted_to_pending")]
#[test_case(WithdrawalStatus::Failed, WithdrawalStatus::Pending, true; "failed_to_pending")]
#[test_case(WithdrawalStatus::Confirmed, WithdrawalStatus::Pending, true; "confirmed_to_pending")]
#[test_case(WithdrawalStatus::Accepted, WithdrawalStatus::Accepted, false; "accepted_to_accepted")]
#[test_case(WithdrawalStatus::Failed, WithdrawalStatus::Accepted, true; "failed_to_accepted")]
#[test_case(WithdrawalStatus::Confirmed, WithdrawalStatus::Accepted, true; "confirmed_to_accepted")]
#[tokio::test]
async fn update_withdrawals_is_forbidden_for_signer(
    previous_status: WithdrawalStatus,
    new_status: WithdrawalStatus,
    is_forbidden: bool,
) {
    // the testing configuration has privileged access to all endpoints.
    let (testing_configuration, tables) = new_test_setup().await;

    // the user configuration access depends on the api_key.
    let user_configuration = testing_configuration.clone();
    // Arrange.
    // --------
    let request_id = 1;

    let chainstate = Chainstate {
        stacks_block_hash: "test_block_hash".to_string(),
        stacks_block_height: 1,
        bitcoin_block_height: Some(Some(1)),
    };

    set_chainstate(&testing_configuration, chainstate.clone())
        .await
        .expect("Received an error after making a valid set chainstate api call.");

    // Setup test withdrawal transaction.
    let request = CreateWithdrawalRequestBody {
        amount: 10000,
        parameters: Box::new(WithdrawalParameters { max_fee: 100 }),
        recipient: RECIPIENT.into(),
        sender: SENDER.into(),
        request_id,
        stacks_block_hash: chainstate.stacks_block_hash.clone(),
        stacks_block_height: chainstate.stacks_block_height,
        txid: "test_txid".to_string(),
    };

    // Create the withdrawal with the privileged configuration.
    apis::withdrawal_api::create_withdrawal(&testing_configuration, request.clone())
        .await
        .expect("Received an error after making a valid create withdrawal request api call.");

    // Update the withdrawal status with the privileged configuration.
    if previous_status != WithdrawalStatus::Pending {
        let mut fulfillment: Option<Option<Box<Fulfillment>>> = None;

        if previous_status == WithdrawalStatus::Confirmed {
            fulfillment = Some(Some(Box::new(Fulfillment {
                bitcoin_block_hash: "bitcoin_block_hash".to_string(),
                bitcoin_block_height: 23,
                bitcoin_tx_index: 45,
                bitcoin_txid: "test_fulfillment_bitcoin_txid".to_string(),
                btc_fee: 2314,
                stacks_txid: "test_fulfillment_stacks_txid".to_string(),
            })));
        }

        apis::withdrawal_api::update_withdrawals_sidecar(
            &testing_configuration,
            UpdateWithdrawalsRequestBody {
                withdrawals: vec![WithdrawalUpdate {
                    request_id,
                    fulfillment,
                    expected_fulfillment_info: None,
                    status: previous_status,
                    status_message: "foo".into(),
                }],
            },
        )
        .await
        .expect("Received an error after making a valid update withdrawal api call.");
    }

    let mut fulfillment: Option<Option<Box<Fulfillment>>> = None;

    if new_status == WithdrawalStatus::Confirmed {
        fulfillment = Some(Some(Box::new(Fulfillment {
            bitcoin_block_hash: "bitcoin_block_hash".to_string(),
            bitcoin_block_height: 23,
            bitcoin_tx_index: 45,
            bitcoin_txid: "test_fulfillment_bitcoin_txid".to_string(),
            btc_fee: 2314,
            stacks_txid: "test_fulfillment_stacks_txid".to_string(),
        })));
    }

    let response = apis::withdrawal_api::update_withdrawals_signer(
        &user_configuration,
        UpdateWithdrawalsRequestBody {
            withdrawals: vec![WithdrawalUpdate {
                request_id,
                expected_fulfillment_info: None,
                fulfillment,
                status: new_status,
                status_message: "foo".into(),
            }],
        },
    )
    .await;

    if is_forbidden {
        // Check response correctness.
        let response = response.expect("Batch update should return 200 OK");
        let withdrawals = response.withdrawals;
        assert_eq!(withdrawals.len(), 1);
        let withdrawal = withdrawals.first().unwrap();
        assert_eq!(withdrawal.status, 403);
        assert!(withdrawal.withdrawal.clone().unwrap().is_none());
        assert_eq!(withdrawal.error.clone().unwrap().unwrap(), "Forbidden");

        // Check withdrawal wasn't updated
        let response = apis::withdrawal_api::get_withdrawal(&user_configuration, request_id)
            .await
            .expect("Received an error after making a valid get withdrawal api call.");
        assert_eq!(response.request_id, request_id);
        assert_eq!(response.status, previous_status);
    } else {
        assert!(response.is_ok());
        let response = response.unwrap();
        let withdrawal = response
            .withdrawals
            .first()
            .expect("No withdrawal in response")
            .withdrawal
            .clone()
            .unwrap()
            .unwrap();
        assert_eq!(withdrawal.request_id, request_id);
        assert_eq!(withdrawal.status, new_status);
    }

    clean_test_setup(tables).await;
}

#[test_case(WithdrawalStatus::Pending, WithdrawalStatus::Accepted; "pending_to_accepted")]
#[test_case(WithdrawalStatus::Pending, WithdrawalStatus::Pending; "pending_to_pending")]
#[test_case(WithdrawalStatus::Pending, WithdrawalStatus::Confirmed; "pending_to_confirmed")]
#[test_case(WithdrawalStatus::Pending, WithdrawalStatus::Failed; "pending_to_failed")]
#[test_case(WithdrawalStatus::Confirmed, WithdrawalStatus::Pending; "confirmed_to_pending")]
#[tokio::test]
async fn update_withdrawals_is_not_forbidden_for_sidecar(
    previous_status: WithdrawalStatus,
    new_status: WithdrawalStatus,
) {
    // the testing configuration has privileged access to all endpoints.
    let (testing_configuration, tables) = new_test_setup().await;

    // the user configuration access depends on the api_key.
    let user_configuration = testing_configuration.clone();
    // Arrange.
    // --------
    let request_id = 1;

    let chainstate = Chainstate {
        stacks_block_hash: "test_block_hash".to_string(),
        stacks_block_height: 1,
        bitcoin_block_height: Some(Some(1)),
    };

    set_chainstate(&testing_configuration, chainstate.clone())
        .await
        .expect("Received an error after making a valid set chainstate api call.");

    // Setup test withdrawal transaction.
    let request = CreateWithdrawalRequestBody {
        amount: 10000,
        parameters: Box::new(WithdrawalParameters { max_fee: 100 }),
        recipient: RECIPIENT.into(),
        sender: SENDER.into(),
        request_id,
        stacks_block_hash: chainstate.stacks_block_hash.clone(),
        stacks_block_height: chainstate.stacks_block_height,
        txid: "test_txid".to_string(),
    };

    // Create the withdrawal with the privileged configuration.
    apis::withdrawal_api::create_withdrawal(&testing_configuration, request.clone())
        .await
        .expect("Received an error after making a valid create withdrawal request api call.");

    // Update the withdrawal status with the privileged configuration.
    if previous_status != WithdrawalStatus::Pending {
        let mut fulfillment: Option<Option<Box<Fulfillment>>> = None;

        if previous_status == WithdrawalStatus::Confirmed {
            fulfillment = Some(Some(Box::new(Fulfillment {
                bitcoin_block_hash: "bitcoin_block_hash".to_string(),
                bitcoin_block_height: 23,
                bitcoin_tx_index: 45,
                bitcoin_txid: "test_fulfillment_bitcoin_txid".to_string(),
                btc_fee: 2314,
                stacks_txid: "test_fulfillment_stacks_txid".to_string(),
            })));
        }

        apis::withdrawal_api::update_withdrawals_sidecar(
            &testing_configuration,
            UpdateWithdrawalsRequestBody {
                withdrawals: vec![WithdrawalUpdate {
                    request_id,
                    expected_fulfillment_info: None,
                    fulfillment,
                    status: previous_status,
                    status_message: "foo".into(),
                }],
            },
        )
        .await
        .expect("Received an error after making a valid update withdrawal api call.");
    }

    let mut fulfillment: Option<Option<Box<Fulfillment>>> = None;

    if new_status == WithdrawalStatus::Confirmed {
        fulfillment = Some(Some(Box::new(Fulfillment {
            bitcoin_block_hash: "bitcoin_block_hash".to_string(),
            bitcoin_block_height: 23,
            bitcoin_tx_index: 45,
            bitcoin_txid: "test_fulfillment_bitcoin_txid".to_string(),
            btc_fee: 2314,
            stacks_txid: "test_fulfillment_stacks_txid".to_string(),
        })));
    }

    let response = apis::withdrawal_api::update_withdrawals_sidecar(
        &user_configuration,
        UpdateWithdrawalsRequestBody {
            withdrawals: vec![WithdrawalUpdate {
                request_id,
                expected_fulfillment_info: None,
                fulfillment,
                status: new_status,
                status_message: "foo".into(),
            }],
        },
    )
    .await;

    assert!(response.is_ok());
    let response = response.unwrap();
    let withdrawal = response
        .withdrawals
        .first()
        .expect("No withdrawal in response")
        .withdrawal
        .clone()
        .unwrap()
        .unwrap();
    assert_eq!(withdrawal.request_id, request_id);
    assert_eq!(withdrawal.status, new_status);

    clean_test_setup(tables).await;
}

#[tokio::test]
async fn emily_process_withdrawal_updates_when_some_of_them_already_accepted() {
    // the testing configuration has privileged access to all endpoints.
    let (testing_configuration, tables) = new_test_setup().await;

    // Create two withdrawals
    let chainstate = Chainstate {
        stacks_block_hash: "test_block_hash".to_string(),
        stacks_block_height: 1,
        bitcoin_block_height: Some(Some(1)),
    };

    set_chainstate(&testing_configuration, chainstate.clone())
        .await
        .expect("Received an error after making a valid set chainstate api call.");

    let create_withdrawal_body1 = CreateWithdrawalRequestBody {
        amount: 10000,
        parameters: Box::new(WithdrawalParameters { max_fee: 100 }),
        recipient: RECIPIENT.into(),
        sender: SENDER.into(),
        request_id: 1,
        stacks_block_hash: chainstate.stacks_block_hash.clone(),
        stacks_block_height: chainstate.stacks_block_height,
        txid: "test_txid".to_string(),
    };

    let create_withdrawal_body2 = CreateWithdrawalRequestBody {
        amount: 10000,
        parameters: Box::new(WithdrawalParameters { max_fee: 100 }),
        recipient: RECIPIENT.into(),
        sender: SENDER.into(),
        request_id: 2,
        stacks_block_hash: chainstate.stacks_block_hash.clone(),
        stacks_block_height: chainstate.stacks_block_height,
        txid: "test_txid2".to_string(),
    };

    // Sanity check that the two withdrawals are different.
    assert_ne!(
        create_withdrawal_body1.request_id, create_withdrawal_body2.request_id,
        "The two withdrawals should have different request ids."
    );
    assert_ne!(
        create_withdrawal_body1.txid, create_withdrawal_body2.txid,
        "The two withdrawals should have different transaction hex."
    );

    apis::withdrawal_api::create_withdrawal(
        &testing_configuration,
        create_withdrawal_body1.clone(),
    )
    .await
    .expect("Received an error after making a valid create withdrawal request api call.");
    apis::withdrawal_api::create_withdrawal(
        &testing_configuration,
        create_withdrawal_body2.clone(),
    )
    .await
    .expect("Received an error after making a valid create withdrawal request api call.");

    // Now we should have 2 pending withdrawals.
    let withdrawals = apis::withdrawal_api::get_withdrawals(
        &testing_configuration,
        WithdrawalStatus::Pending,
        None,
        None,
    )
    .await
    .expect("Received an error after making a valid get withdrawals api call.");
    assert_eq!(withdrawals.withdrawals.len(), 2);

    // Update first withdrawal to Accepted.
    let update_withdrawals_request_body = UpdateWithdrawalsRequestBody {
        withdrawals: vec![WithdrawalUpdate {
            request_id: create_withdrawal_body1.request_id,
            fulfillment: None,
            expected_fulfillment_info: None,
            status: WithdrawalStatus::Accepted,
            status_message: "First update".into(),
        }],
    };
    let response = apis::withdrawal_api::update_withdrawals_signer(
        &testing_configuration,
        update_withdrawals_request_body,
    )
    .await
    .expect("Received an error after making a valid update withdrawal request api call.");

    assert!(
        response
            .withdrawals
            .iter()
            .all(|withdrawal| withdrawal.status == 200)
    );
    assert_eq!(response.withdrawals.len(), 1);

    // Now we should have 1 pending and 1 accepted withdrawal.
    let withdrawals = apis::withdrawal_api::get_withdrawals(
        &testing_configuration,
        WithdrawalStatus::Pending,
        None,
        None,
    )
    .await
    .expect("Received an error after making a valid get withdrawals api call.");
    assert_eq!(withdrawals.withdrawals.len(), 1);
    let withdrawals = apis::withdrawal_api::get_withdrawals(
        &testing_configuration,
        WithdrawalStatus::Accepted,
        None,
        None,
    )
    .await
    .expect("Received an error after making a valid get withdrawals api call.");
    assert_eq!(withdrawals.withdrawals.len(), 1);

    // Now we update both withdrawals to Accepted in a batch. This still should be a valid api call.
    let update_withdrawals_request_body = UpdateWithdrawalsRequestBody {
        withdrawals: vec![
            WithdrawalUpdate {
                request_id: create_withdrawal_body1.request_id,
                fulfillment: None,
                expected_fulfillment_info: None,
                status: WithdrawalStatus::Accepted,
                status_message: "Second update".into(),
            },
            WithdrawalUpdate {
                request_id: create_withdrawal_body2.request_id,
                fulfillment: None,
                expected_fulfillment_info: None,
                status: WithdrawalStatus::Accepted,
                status_message: "Second update".into(),
            },
        ],
    };
    let response = apis::withdrawal_api::update_withdrawals_signer(
        &testing_configuration,
        update_withdrawals_request_body,
    )
    .await
    .expect("Received an error after making a valid update withdrawal request api call.");

    assert!(
        response
            .withdrawals
            .iter()
            .all(|withdrawal| withdrawal.status == 200)
    );
    assert_eq!(response.withdrawals.len(), 2);

    // Now we should have 2 accepted withdrawals.
    let withdrawals = apis::withdrawal_api::get_withdrawals(
        &testing_configuration,
        WithdrawalStatus::Accepted,
        None,
        None,
    )
    .await
    .expect("Received an error after making a valid get withdrawals api call.");
    assert_eq!(withdrawals.withdrawals.len(), 2);

    clean_test_setup(tables).await;
}

#[tokio::test]
async fn emily_process_withdrawal_updates_when_some_of_them_are_unknown() {
    // the testing configuration has privileged access to all endpoints.
    let (testing_configuration, tables) = new_test_setup().await;

    // Create two withdrawals
    let chainstate = Chainstate {
        stacks_block_hash: "test_block_hash".to_string(),
        stacks_block_height: 1,
        bitcoin_block_height: Some(Some(1)),
    };

    set_chainstate(&testing_configuration, chainstate.clone())
        .await
        .expect("Received an error after making a valid set chainstate api call.");

    let create_withdrawal_body1 = CreateWithdrawalRequestBody {
        amount: 10000,
        parameters: Box::new(WithdrawalParameters { max_fee: 100 }),
        recipient: RECIPIENT.into(),
        sender: SENDER.into(),
        request_id: 1,
        stacks_block_hash: chainstate.stacks_block_hash.clone(),
        stacks_block_height: chainstate.stacks_block_height,
        txid: "test_txid".to_string(),
    };

    let create_withdrawal_body2 = CreateWithdrawalRequestBody {
        amount: 10000,
        parameters: Box::new(WithdrawalParameters { max_fee: 100 }),
        recipient: RECIPIENT.into(),
        sender: SENDER.into(),
        request_id: 2,
        stacks_block_hash: chainstate.stacks_block_hash.clone(),
        stacks_block_height: chainstate.stacks_block_height,
        txid: "test_txid2".to_string(),
    };

    // Sanity check that the two withdrawals are different.
    assert_ne!(
        create_withdrawal_body1.request_id, create_withdrawal_body2.request_id,
        "The two withdrawals should have different request ids."
    );
    assert_ne!(
        create_withdrawal_body1.txid, create_withdrawal_body2.txid,
        "The two withdrawals should have different transaction hex."
    );

    apis::withdrawal_api::create_withdrawal(
        &testing_configuration,
        create_withdrawal_body1.clone(),
    )
    .await
    .expect("Received an error after making a valid create withdrawal request api call.");

    // Now we should have 1 pending withdrawal.
    let withdrawals = apis::withdrawal_api::get_withdrawals(
        &testing_configuration,
        WithdrawalStatus::Pending,
        None,
        None,
    )
    .await
    .expect("Received an error after making a valid get withdrawals api call.");
    assert_eq!(withdrawals.withdrawals.len(), 1);

    // Now we update both withdrawals to Accepted in a batch. This still should be a valid api call
    // and existing withdrawal should be updated.
    let update_withdrawals_request_body = UpdateWithdrawalsRequestBody {
        withdrawals: vec![
            WithdrawalUpdate {
                request_id: create_withdrawal_body1.request_id,
                fulfillment: None,
                expected_fulfillment_info: None,
                status: WithdrawalStatus::Accepted,
                status_message: "Second update".into(),
            },
            WithdrawalUpdate {
                request_id: create_withdrawal_body2.request_id,
                fulfillment: None,
                expected_fulfillment_info: None,
                status: WithdrawalStatus::Accepted,
                status_message: "Second update".into(),
            },
        ],
    };
    let update_response = apis::withdrawal_api::update_withdrawals_signer(
        &testing_configuration,
        update_withdrawals_request_body,
    )
    .await
    .expect("Received an error after making a valid update withdrawal request api call.");

    // Check that multistatus response is returned correctly.
    let [correct_update, wrong_update] = &update_response.withdrawals[..] else {
        panic!("Expected 2 items, got {:?}", update_response.withdrawals);
    };

    assert_eq!(
        correct_update
            .withdrawal
            .clone()
            .unwrap()
            .unwrap()
            .request_id,
        create_withdrawal_body1.request_id
    );
    assert_eq!(correct_update.status, 200);
    assert!(correct_update.error.clone().unwrap().is_none());

    assert!(wrong_update.withdrawal.clone().unwrap().is_none());
    assert_eq!(wrong_update.status, 404);
    assert_eq!(
        wrong_update.error.clone().unwrap().unwrap(),
        "Resource not found"
    );

    // Now we should have 1 accepted withdrawal.
    let withdrawals = apis::withdrawal_api::get_withdrawals(
        &testing_configuration,
        WithdrawalStatus::Accepted,
        None,
        None,
    )
    .await
    .expect("Received an error after making a valid get withdrawals api call.");
    assert_eq!(withdrawals.withdrawals.len(), 1);

    clean_test_setup(tables).await;
}

#[tokio::test]
async fn emily_handles_withdrawal_requests_on_forks() {
    // The only thing we care about regarding these heights is that the block
    // associated with first withdrawal will be orphaned after the reorg.
    const PRE_REORG_BEGIN: u64 = 1000;
    const PRE_REORG_END: u64 = 1015;
    const POST_REORG_BEGIN: u64 = 1010;
    const POST_REORG_END: u64 = 1020;
    const FINAL_REORG_END: u64 = 1025;

    let (configuration, tables) = new_test_setup().await;

    // During this test request ID should be similar for all withdrawals.
    let request_id = 1;

    // Set initial chainstate.
    let pre_reorg_chain: Vec<Chainstate> = (PRE_REORG_BEGIN..PRE_REORG_END)
        .map(|height| new_test_chainstate(height, height, 0))
        .collect();

    batch_set_chainstates(&configuration, pre_reorg_chain.clone()).await;

    // Create a withdrawal request anchored to initial chainstate.

    let chaintip = get_chain_tip(&configuration)
        .await
        .expect("Failed to get chain tip");

    // Saving this chaintip for further checks.
    let old_chaintip = chaintip.clone();

    let withdrawal_request = CreateWithdrawalRequestBody {
        amount: 10000,
        parameters: Box::new(WithdrawalParameters { max_fee: 100 }),
        recipient: RECIPIENT.into(),
        sender: SENDER.into(),
        request_id,
        stacks_block_hash: chaintip.stacks_block_hash.clone(),
        stacks_block_height: chaintip.stacks_block_height,
        txid: "test_txid_pre_reorg".to_string(),
    };
    apis::withdrawal_api::create_withdrawal(&configuration, withdrawal_request)
        .await
        .expect("Received an error after making a valid create withdrawal request api call.");

    // Check that the withdrawal request is created.
    let withdrawal = apis::withdrawal_api::get_withdrawal(&configuration, request_id)
        .await
        .expect("Received an error after making a valid get withdrawal api call.");

    assert_eq!(withdrawal.txid, "test_txid_pre_reorg".to_string());
    assert_eq!(
        withdrawal.stacks_block_hash,
        chaintip.stacks_block_hash.clone()
    );

    // Now we will create a reorg chain, and update Emily with it.

    let post_reorg_chain: Vec<Chainstate> = (POST_REORG_BEGIN..POST_REORG_END)
        .map(|height| new_test_chainstate(height, height, 1))
        .collect();
    batch_set_chainstates(&configuration, post_reorg_chain).await;

    // Create a withdrawal request with same request ID, but anchored to the new chainstate.

    let chaintip = get_chain_tip(&configuration)
        .await
        .expect("Failed to get chain tip");

    // Sanity check
    assert_ne!(
        chaintip.stacks_block_hash, old_chaintip.stacks_block_hash,
        "Chaintip should be different after reorg"
    );

    let withdrawal_request = CreateWithdrawalRequestBody {
        amount: 10000,
        parameters: Box::new(WithdrawalParameters { max_fee: 100 }),
        recipient: RECIPIENT.into(),
        sender: SENDER.into(),
        request_id,
        stacks_block_hash: chaintip.stacks_block_hash.clone(),
        stacks_block_height: chaintip.stacks_block_height,
        txid: "test_txid_post_reorg".to_string(),
    };

    apis::withdrawal_api::create_withdrawal(&configuration, withdrawal_request)
        .await
        .expect("Received an error after making a valid create withdrawal request api call.");

    // Now, Emily have two withdrawals with the same request ID, but anchored to different chainstates.
    // Emily should return withdrawal anchored to canonical chainstate.

    let withdrawal = apis::withdrawal_api::get_withdrawal(&configuration, request_id)
        .await
        .expect("Received an error after making a valid get withdrawal api call.");

    assert_eq!(
        withdrawal.txid,
        "test_txid_post_reorg".to_string(),
        "Withdrawal should be anchored to the canonical chainstate"
    );
    assert_eq!(
        withdrawal.stacks_block_hash, chaintip.stacks_block_hash,
        "Withdrawal should be anchored to the canonical chainstate"
    );

    // Now we reorg back to initial chain
    let mut new_chain: Vec<Chainstate> = (PRE_REORG_END..FINAL_REORG_END)
        .map(|height| new_test_chainstate(height, height, 0))
        .collect();
    let mut final_chain = pre_reorg_chain.last_chunk::<2>().unwrap().to_vec();
    final_chain.append(&mut new_chain);
    batch_set_chainstates(&configuration, final_chain.clone()).await;

    // Check that now old withdrawal is returned.
    let withdrawal = apis::withdrawal_api::get_withdrawal(&configuration, request_id)
        .await
        .expect("Received an error after making a valid get withdrawal api call.");

    assert_eq!(withdrawal.txid, "test_txid_pre_reorg".to_string());
    assert_eq!(
        withdrawal.stacks_block_hash,
        old_chaintip.stacks_block_hash.clone()
    );

    clean_test_setup(tables).await;
}

/// Creates a withdrawal request in the given block.
async fn create_withdrawal_at(configuration: &Configuration, chainstate: &Chainstate, txid: &str) {
    let request = CreateWithdrawalRequestBody {
        amount: 10000,
        parameters: Box::new(WithdrawalParameters { max_fee: 100 }),
        recipient: RECIPIENT.into(),
        sender: SENDER.into(),
        request_id: 1,
        stacks_block_hash: chainstate.stacks_block_hash.clone(),
        stacks_block_height: chainstate.stacks_block_height,
        txid: txid.to_string(),
    };
    apis::withdrawal_api::create_withdrawal(configuration, request)
        .await
        .expect("Received an error after making a valid create withdrawal request api call.");
}

#[tokio::test]
async fn reorg_succeeds_with_the_same_withdrawal_request_id_on_two_forks() {
    let (configuration, tables) = new_test_setup().await;

    let fork_0: Vec<Chainstate> = (1000..=1014)
        .map(|height| new_test_chainstate(height, height, 0))
        .collect();
    batch_set_chainstates(&configuration, fork_0.clone()).await;
    create_withdrawal_at(&configuration, fork_0.last().unwrap(), "fork-0").await;

    let fork_1: Vec<Chainstate> = (1010..=1012)
        .map(|height| new_test_chainstate(height, height, 1))
        .collect();
    batch_set_chainstates(&configuration, fork_1.clone()).await;
    create_withdrawal_at(&configuration, fork_1.last().unwrap(), "fork-1").await;

    // The stale chainstate above the fork makes both requests look canonical.
    let fork_2: Vec<Chainstate> = (1011..=1012)
        .map(|height| new_test_chainstate(height, height, 2))
        .collect();
    batch_set_chainstates(&configuration, fork_2.clone()).await;

    let chaintip = get_chain_tip(&configuration)
        .await
        .expect("Failed to get chain tip");
    assert_eq!(&chaintip, fork_2.last().unwrap());

    let pending = apis::withdrawal_api::get_withdrawals(
        &configuration,
        WithdrawalStatus::Pending,
        None,
        None,
    )
    .await
    .expect("Received an error after making a valid get withdrawals api call.");
    let withdrawal = pending
        .withdrawals
        .iter()
        .find(|withdrawal| withdrawal.txid == "fork-1")
        .expect("The fork 1 withdrawal must still exist");
    assert_eq!(withdrawal.last_update_height, fork_2[0].stacks_block_height);
    assert_eq!(
        withdrawal.last_update_block_hash,
        fork_2[0].stacks_block_hash
    );

    clean_test_setup(tables).await;
}

#[test_case(1003; "same_tip")]
#[test_case(1004; "next_block")]
#[tokio::test]
async fn unfinished_reorg_is_resumed_by_the_next_chainstate(next_height: u64) {
    let (configuration, tables) = new_test_setup().await;
    let context = new_test_context(&tables);

    let fork_0: Vec<Chainstate> = (1000..=1005)
        .map(|height| new_test_chainstate(height, height, 0))
        .collect();
    batch_set_chainstates(&configuration, fork_0.clone()).await;
    create_withdrawal_at(&configuration, fork_0.last().unwrap(), "fork-0").await;

    // Leave the API where a failed reorg to the fork 1 block at 1003 stops.
    let reorg_tip = new_test_chainstate(1003, 1003, 1);
    let mut api_state = accessors::get_api_state(&context).await.unwrap();
    api_state.api_status = ApiStatus::Reorg(ChainstateEntry {
        key: ChainstateEntryKey {
            hash: reorg_tip.stacks_block_hash.clone(),
            height: reorg_tip.stacks_block_height,
        },
        bitcoin_height: reorg_tip.bitcoin_block_height.flatten(),
    });
    accessors::set_api_state(&context, &api_state)
        .await
        .unwrap();

    let next = new_test_chainstate(next_height, next_height, 1);
    set_chainstate(&configuration, next.clone())
        .await
        .expect("Received an error after making a valid set chainstate api call.");

    let chaintip = get_chain_tip(&configuration)
        .await
        .expect("Failed to get chain tip");
    assert_eq!(chaintip, next);

    let at_reorg_height = apis::chainstate_api::get_chainstate_at_height(&configuration, 1003)
        .await
        .expect("Received an error after making a valid get chainstate at height api call.");
    assert_eq!(at_reorg_height, reorg_tip);

    let withdrawal = apis::withdrawal_api::get_withdrawal(&configuration, 1)
        .await
        .expect("Received an error after making a valid get withdrawal api call.");
    assert_eq!(withdrawal.last_update_height, reorg_tip.stacks_block_height);
    assert_eq!(
        withdrawal.last_update_block_hash,
        reorg_tip.stacks_block_hash
    );

    clean_test_setup(tables).await;
}

#[test_case(WithdrawalStatus::Accepted, true; "accepted_sidecar")]
#[test_case(WithdrawalStatus::Pending, true; "pending_sidecar")]
#[test_case(WithdrawalStatus::Confirmed, true; "confirmed_sidecar")]
#[test_case(WithdrawalStatus::Failed, true; "failed_sidecar")]
#[test_case(WithdrawalStatus::Accepted, false; "accepted_signer")]
#[tokio::test]
async fn only_confirmed_withdrawals_can_have_fulfillment(
    status: WithdrawalStatus,
    is_sidecar: bool,
) {
    // the testing configuration has privileged access to all endpoints.
    let (testing_configuration, tables) = new_test_setup().await;

    // the user configuration access depends on the api_key.
    let user_configuration = testing_configuration.clone();
    // Arrange.
    // --------
    let request_id = 1;

    let chainstate = Chainstate {
        stacks_block_hash: "test_block_hash".to_string(),
        stacks_block_height: 1,
        bitcoin_block_height: Some(Some(1)),
    };

    set_chainstate(&testing_configuration, chainstate.clone())
        .await
        .expect("Received an error after making a valid set chainstate api call.");

    // Setup test withdrawal transaction.
    let request = CreateWithdrawalRequestBody {
        amount: 10000,
        parameters: Box::new(WithdrawalParameters { max_fee: 100 }),
        recipient: RECIPIENT.into(),
        sender: SENDER.into(),
        request_id,
        stacks_block_hash: chainstate.stacks_block_hash.clone(),
        stacks_block_height: chainstate.stacks_block_height,
        txid: "test_txid".to_string(),
    };

    // Create the withdrawal with the privileged configuration.
    apis::withdrawal_api::create_withdrawal(&testing_configuration, request.clone())
        .await
        .expect("Received an error after making a valid create withdrawal request api call.");

    let fulfillment = Some(Some(Box::new(Fulfillment {
        bitcoin_block_hash: "bitcoin_block_hash".to_string(),
        bitcoin_block_height: 23,
        bitcoin_tx_index: 45,
        bitcoin_txid: "test_fulfillment_bitcoin_txid".to_string(),
        btc_fee: 2314,
        stacks_txid: "test_fulfillment_stacks_txid".to_string(),
    })));

    let request = UpdateWithdrawalsRequestBody {
        withdrawals: vec![WithdrawalUpdate {
            request_id,
            fulfillment: fulfillment.clone(),
            expected_fulfillment_info: Some(Some(Box::new(ExpectedFulfillmentInfo {
                bitcoin_block_height: None,
                bitcoin_txid: None,
            }))),
            status,
            status_message: "foo".into(),
        }],
    };
    let withdrawals = if is_sidecar {
        apis::withdrawal_api::update_withdrawals_sidecar(&user_configuration, request)
            .await
            .unwrap()
            .withdrawals
    } else {
        apis::withdrawal_api::update_withdrawals_signer(&user_configuration, request)
            .await
            .unwrap()
            .withdrawals
    };

    assert_eq!(withdrawals.len(), 1);
    let withdrawal = withdrawals.first().unwrap();

    if status == WithdrawalStatus::Confirmed {
        assert_eq!(withdrawal.status, 200);
        let withdrawal = withdrawal.withdrawal.clone().unwrap().unwrap();
        assert_eq!(withdrawal.request_id, request_id);
        assert_eq!(withdrawal.status, status);
        assert_eq!(withdrawal.fulfillment, fulfillment);
    } else {
        // Check response correctness
        assert_eq!(withdrawal.status, 400);
        assert!(withdrawal.withdrawal.clone().unwrap().is_none());
        let expected_error =
            emily_handler::common::error::ValidationError::WithdrawalFulfillmentNotConfirmed(
                handler_withdrawal_status(status),
                request_id,
            )
            .to_string();
        assert_eq!(withdrawal.error.clone().unwrap().unwrap(), expected_error);

        // Check that withdrawal wasn't updated
        let response = apis::withdrawal_api::get_withdrawal(&user_configuration, request_id)
            .await
            .expect("Received an error after making a valid get withdrawal api call.");
        assert_eq!(response.request_id, request_id);
        assert!(matches!(response.status, WithdrawalStatus::Pending));
        assert!(response.fulfillment.is_none());
    }

    clean_test_setup(tables).await;
}

#[tokio::test]
async fn expected_fulfillment_info_stored_correctly() {
    // the testing configuration has privileged access to all endpoints.
    let (testing_configuration, tables) = new_test_setup().await;

    // the user configuration access depends on the api_key.
    let user_configuration = testing_configuration.clone();
    // Arrange.
    // --------
    let request_id = 1;

    let chainstate = Chainstate {
        stacks_block_hash: "test_block_hash".to_string(),
        stacks_block_height: 1,
        bitcoin_block_height: Some(Some(1)),
    };

    set_chainstate(&testing_configuration, chainstate.clone())
        .await
        .expect("Received an error after making a valid set chainstate api call.");

    // Setup test withdrawal transaction.
    let request = CreateWithdrawalRequestBody {
        amount: 10000,
        parameters: Box::new(WithdrawalParameters { max_fee: 100 }),
        recipient: RECIPIENT.into(),
        sender: SENDER.into(),
        request_id,
        stacks_block_hash: chainstate.stacks_block_hash.clone(),
        stacks_block_height: chainstate.stacks_block_height,
        txid: "test_txid".to_string(),
    };

    // Create the withdrawal with the privileged configuration.
    apis::withdrawal_api::create_withdrawal(&testing_configuration, request.clone())
        .await
        .expect("Received an error after making a valid create withdrawal request api call.");

    // Right after creation txid should be none and height should be chainstate.bitcoin_block_height + 6 + 1
    let withdrawal = apis::withdrawal_api::get_withdrawal(&user_configuration, request_id)
        .await
        .unwrap();
    let received_expected_height = withdrawal
        .expected_fulfillment_info
        .bitcoin_block_height
        .unwrap()
        .unwrap();
    assert!(withdrawal.expected_fulfillment_info.bitcoin_txid.is_none());
    assert_eq!(8, received_expected_height);

    // Now signer updates withdrawal with expected txid and height
    let expected_expected_txid = "txid".to_string();
    let expected_fulfillment_info = ExpectedFulfillmentInfo {
        bitcoin_block_height: Some(Some(300)),
        bitcoin_txid: Some(Some(expected_expected_txid.clone())),
    };

    let request = UpdateWithdrawalsRequestBody {
        withdrawals: vec![WithdrawalUpdate {
            request_id,
            fulfillment: None,
            expected_fulfillment_info: Some(Some(Box::new(expected_fulfillment_info))),
            status: WithdrawalStatus::Accepted,
            status_message: "foo".into(),
        }],
    };

    let withdrawals = apis::withdrawal_api::update_withdrawals_signer(&user_configuration, request)
        .await
        .unwrap()
        .withdrawals;

    // After signer's update, txid should be same as signer provided while height should stay untouched

    assert_eq!(withdrawals.len(), 1);
    let withdrawal = withdrawals.first().unwrap().clone();

    let received_expected_fulfillment_info = withdrawal
        .withdrawal
        .unwrap()
        .unwrap()
        .expected_fulfillment_info;
    let received_expected_height = received_expected_fulfillment_info
        .bitcoin_block_height
        .unwrap()
        .unwrap();
    let received_expected_txid = received_expected_fulfillment_info
        .bitcoin_txid
        .unwrap()
        .unwrap();

    assert_eq!(8, received_expected_height);
    assert_eq!(expected_expected_txid, received_expected_txid);

    let withdrawal = apis::withdrawal_api::get_withdrawal(&user_configuration, request_id)
        .await
        .unwrap();

    let received_expected_fulfillment_info = withdrawal.expected_fulfillment_info;
    let received_expected_height = received_expected_fulfillment_info
        .bitcoin_block_height
        .unwrap()
        .unwrap();
    let received_expected_txid = received_expected_fulfillment_info
        .bitcoin_txid
        .unwrap()
        .unwrap();

    assert_eq!(8, received_expected_height);
    assert_eq!(expected_expected_txid, received_expected_txid);

    clean_test_setup(tables).await;
}
