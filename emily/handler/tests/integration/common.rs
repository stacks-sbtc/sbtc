//! Common module for useful test functions.

use std::str::FromStr as _;

use crate::config::SETTINGS;
use clarity::vm::types::PrincipalData;
use emily_handler::api::models::common::DepositStatus as HandlerDepositStatus;
use emily_handler::api::models::common::WithdrawalStatus as HandlerWithdrawalStatus;
use emily_handler::api::models::limits::AccountLimits;
use emily_handler::context::{EmilyContext, Settings};
use sbtc::testing::emily::EmilyTables;
use serde::{Deserialize, Serialize};
use testing_emily_client::models::Chainstate;
use testing_emily_client::models::DepositStatus as TestingDepositStatus;
use testing_emily_client::models::WithdrawalStatus as TestingWithdrawalStatus;
use testing_emily_client::{
    apis::{
        self,
        configuration::{ApiKey, Configuration},
    },
    models::ErrorResponse,
};

/// Standard error type.
pub type StandardError = TestError<ErrorResponse>;

/// Setup test and dynamodb tables
pub async fn new_test_setup() -> (Configuration, EmilyTables) {
    let tables = EmilyTables::new().await;

    let mut configuration = testing_emily_client::apis::configuration::Configuration {
        base_path: format!("http://{}:{}", SETTINGS.server.host, SETTINGS.server.port),
        api_key: Some(ApiKey {
            prefix: None,
            key: SETTINGS.server.api_key.clone(),
        }),
        ..Default::default()
    };

    let mut headers = reqwest::header::HeaderMap::new();
    for (shortname, table_name) in [
        ("deposit", &tables.deposit),
        ("withdrawal", &tables.withdrawal),
        ("chainstate", &tables.chainstate),
        ("limit", &tables.limit),
        ("throttle", &tables.throttle),
    ] {
        headers.insert(
            reqwest::header::HeaderName::from_str(&format!("x-context-{shortname}")).unwrap(),
            reqwest::header::HeaderValue::from_str(table_name).unwrap(),
        );
    }

    configuration.client = reqwest::ClientBuilder::new()
        .default_headers(headers)
        .build()
        .unwrap();

    (configuration, tables)
}

/// Make a context that reads and writes the test tables directly.
pub fn new_test_context(tables: &EmilyTables) -> EmilyContext {
    EmilyContext {
        settings: Settings {
            is_local: true,
            deposit_table_name: tables.deposit.clone(),
            withdrawal_table_name: tables.withdrawal.clone(),
            chainstate_table_name: tables.chainstate.clone(),
            throttle_table_name: tables.throttle.clone(),
            limit_table_name: tables.limit.clone(),
            default_limits: AccountLimits::default(),
            is_mainnet: false,
            version: "test".to_string(),
            deployer_address: PrincipalData::parse_standard_principal(
                "SN3R84XZYA63QS28932XQF3G1J8R9PC3W76P9CSQS",
            )
            .unwrap(),
        },
        dynamodb_client: tables.client.clone(),
    }
}

/// Cleanup dynamodb tables
pub async fn clean_test_setup(tables: EmilyTables) {
    tables.delete().await
}

/// Make a test chainstate.
pub fn new_test_chainstate(bitcoin_height: u64, height: u64, fork_id: i32) -> Chainstate {
    Chainstate {
        stacks_block_hash: format!("test-hash-{height}-fork-{fork_id}"),
        stacks_block_height: height,
        bitcoin_block_height: Some(Some(bitcoin_height)),
    }
}

/// Makes a bunch of chainstates.
pub async fn batch_set_chainstates(
    configuration: &Configuration,
    create_requests: Vec<Chainstate>,
) -> Vec<Chainstate> {
    let mut created: Vec<Chainstate> = Vec::with_capacity(create_requests.len());
    for request in create_requests {
        created.push(
            apis::chainstate_api::set_chainstate(configuration, request)
                .await
                .expect("Received an error after making a valid create deposit request api call."),
        );
    }
    created
}

/// Error type that represents an error
#[derive(Debug, Serialize, Deserialize)]
pub struct TestError<T> {
    /// Http status code.
    pub status_code: u16,
    /// Deserialized response body.
    pub body: T,
}

/// Implement from function for the TestError struct so that the
/// output of the openapi failure can be easily extracted.
impl<E, T> From<apis::Error<E>> for TestError<T>
where
    T: for<'de> Deserialize<'de>,
{
    fn from(openapi_error: apis::Error<E>) -> Self {
        match openapi_error {
            apis::Error::ResponseError(inner) => TestError::<T> {
                status_code: inner.status.as_u16(),
                body: serde_json::from_str(&inner.content)
                    .expect("Failed to deserialize error body during test."),
            },
            e => panic!("Unexpected openapi error type found while extracting error data: {e}."),
        }
    }
}

/// Converts `testing_emily_client::models::DepositStatus` => `emily_handler::api::models::common::DepositStatus`
pub fn handler_deposit_status(status: TestingDepositStatus) -> HandlerDepositStatus {
    match status {
        TestingDepositStatus::Accepted => HandlerDepositStatus::Accepted,
        TestingDepositStatus::Confirmed => HandlerDepositStatus::Confirmed,
        TestingDepositStatus::Failed => HandlerDepositStatus::Failed,
        TestingDepositStatus::Pending => HandlerDepositStatus::Pending,
        TestingDepositStatus::Rbf => HandlerDepositStatus::Rbf,
    }
}
/// Converts `testing_emily_client::models::WithdrawalStatus` => `emily_handler::api::models::common::WithdrawalStatus`
pub fn handler_withdrawal_status(status: TestingWithdrawalStatus) -> HandlerWithdrawalStatus {
    match status {
        TestingWithdrawalStatus::Accepted => HandlerWithdrawalStatus::Accepted,
        TestingWithdrawalStatus::Confirmed => HandlerWithdrawalStatus::Confirmed,
        TestingWithdrawalStatus::Failed => HandlerWithdrawalStatus::Failed,
        TestingWithdrawalStatus::Pending => HandlerWithdrawalStatus::Pending,
    }
}
