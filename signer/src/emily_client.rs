//! Emily API client module

use std::num::NonZeroU32;
use std::str::FromStr as _;
use std::time::Duration;
use std::time::Instant;

use bitcoin::Amount;
use bitcoin::OutPoint;
use bitcoin::ScriptBuf;
use bitcoin::Txid;
use clarity::codec::StacksMessageCodec as _;
use clarity::vm::types::PrincipalData;
use emily_client::apis::Error as EmilyError;
use emily_client::apis::ResponseContent;
use emily_client::apis::configuration::ApiKey;
use emily_client::apis::configuration::Configuration as EmilyApiConfig;
use emily_client::apis::deposit_api;
use emily_client::apis::limits_api;
use emily_client::apis::withdrawal_api;
use emily_client::models::DepositInfo;
use emily_client::models::DepositUpdate;
use emily_client::models::ExpectedFulfillmentInfo;
use emily_client::models::UpdateDepositsRequestBody;
use emily_client::models::UpdateDepositsResponse;
use emily_client::models::UpdateWithdrawalsRequestBody;
use emily_client::models::UpdateWithdrawalsResponse;
use emily_client::models::WithdrawalUpdate;
use emily_client::models::{DepositStatus, WithdrawalStatus};
use sbtc::deposits::CreateDepositRequest;
use url::Url;

use crate::bitcoin::utxo::RequestRef;
use crate::bitcoin::utxo::UnsignedTransaction;
use crate::config::EmilyClientConfig;
use crate::context::SbtcLimits;
use crate::error::Error;
use crate::storage::model::BitcoinTxId;
use crate::util::ApiFallbackClient;

/// how long to keep retrying a failed limits fetch
const LIMITS_RETRY_BUDGET: Duration = Duration::from_secs(5);
/// wait between two attempts to fetch the limits
const LIMITS_RETRY_DELAY: Duration = Duration::from_secs(1);

/// Emily client error variants.
#[derive(Debug, thiserror::Error)]
pub enum EmilyClientError {
    /// Scheme must be HTTP or HTTPS
    #[error("invalid URL scheme: {0}")]
    InvalidUrlScheme(String),

    /// Host is required
    #[error("invalid URL: host is required: {0}")]
    InvalidUrlHostRequired(String),

    /// An error occurred while getting a deposit request
    #[error("error getting a deposit: {0}")]
    GetDeposit(EmilyError<deposit_api::GetDepositError>),

    /// An error occurred while getting deposits
    #[error("error getting deposits: {0}")]
    GetDeposits(EmilyError<deposit_api::GetDepositsError>),

    /// An error occurred while updating deposits
    #[error("error updating deposits: {0}")]
    UpdateDeposits(EmilyError<deposit_api::UpdateDepositsSignerError>),

    /// An error occurred while updating withdrawals
    #[error("error updating withdrawals: {0}")]
    UpdateWithdrawals(EmilyError<withdrawal_api::UpdateWithdrawalsSignerError>),

    /// An error occurred while getting limits
    #[error("error getting limits: {0}")]
    GetLimits(EmilyError<limits_api::GetLimitsError>),
}

/// Trait describing the interactions with Emily API.
#[cfg_attr(any(test, feature = "testing"), mockall::automock())]
pub trait EmilyInteract: Sync + Send {
    /// Get a deposit from Emily.
    fn get_deposit(
        &self,
        txid: &BitcoinTxId,
        output_index: u32,
    ) -> impl std::future::Future<Output = Result<Option<CreateDepositRequest>, Error>> + Send;

    /// Get pending and accepted deposits to process from Emily.
    fn get_deposits(
        &self,
    ) -> impl std::future::Future<Output = Result<Vec<CreateDepositRequest>, Error>> + Send;

    /// Get pending deposits with a specific status from Emily.
    fn get_deposits_with_status(
        &self,
        status: DepositStatus,
    ) -> impl std::future::Future<Output = Result<Vec<CreateDepositRequest>, Error>> + Send;

    /// Update accepted deposits after their sweep bitcoin transaction has been
    /// confirmed (but before being finalized -- the stacks transaction minting
    /// sBTC has not been confirmed yet).
    fn accept_deposits<'a>(
        &'a self,
        transaction: &'a UnsignedTransaction<'a>,
    ) -> impl std::future::Future<Output = Result<UpdateDepositsResponse, Error>> + Send;

    /// Update accepted withdrawals after their sweep bitcoin transaction has
    /// been submitted (but before being finalized -- the stacks transaction
    /// accepting the withdrawal has not been submitted yet).
    fn accept_withdrawals<'a>(
        &'a self,
        transaction: &'a UnsignedTransaction<'a>,
    ) -> impl std::future::Future<Output = Result<UpdateWithdrawalsResponse, Error>> + Send;

    /// Update the status of deposits in Emily.
    fn update_deposits(
        &self,
        update_deposits: Vec<DepositUpdate>,
    ) -> impl std::future::Future<Output = Result<UpdateDepositsResponse, Error>> + Send;

    /// Update the status of withdrawals in Emily.
    fn update_withdrawals(
        &self,
        update_withdrawals: Vec<WithdrawalUpdate>,
    ) -> impl std::future::Future<Output = Result<UpdateWithdrawalsResponse, Error>> + Send;

    /// Gets the current sBTC-cap limits from Emily.
    fn get_limits(&self) -> impl std::future::Future<Output = Result<SbtcLimits, Error>> + Send;
}

/// Emily API client.
#[derive(Clone)]
pub struct EmilyClient {
    config: EmilyApiConfig,
    pagination_timeout: Duration,
    /// Maximum items returned per page. When set, responses will be limited to this many items.
    /// Regardless of the page_size setting, responses are always capped at 1 MB total size.
    /// If None, only the 1 MB cap applies.
    page_size: Option<u32>,
    /// The maximum number of deposits to list from Emily for each deposit
    /// status.
    max_deposits_per_status: usize,
}

impl EmilyClient {
    /// Parse the consensus-encoded Stacks principal returned by Emily.
    fn parse_recipient(recipient: &str) -> Result<PrincipalData, Error> {
        let bytes = hex::decode(recipient).map_err(Error::DecodeHexBytes)?;
        PrincipalData::consensus_deserialize(&mut bytes.as_slice()).map_err(Error::StacksCodec)
    }

    /// Get the client config
    pub fn config(&self) -> &EmilyApiConfig {
        &self.config
    }

    /// Initialize a new Emily client and validate the url.
    pub fn try_new(
        url: &Url,
        timeout: Duration,
        pagination_timeout: Duration,
        page_size: Option<u16>,
        max_deposits_per_status: NonZeroU32,
    ) -> Result<Self, Error> {
        let mut url = url.clone();
        let api_key = if url.username().is_empty() {
            None
        } else {
            Some(ApiKey {
                prefix: None,
                key: url.username().to_string(),
            })
        };

        // Must be HTTP or HTTPS
        if !["http", "https"].contains(&url.scheme()) {
            return Err(EmilyClientError::InvalidUrlScheme(url.to_string()).into());
        }

        // Host cannot be empty
        if url.host_str().is_none() {
            return Err(EmilyClientError::InvalidUrlHostRequired(url.to_string()).into());
        }

        // We don't really care if this fails, the failure modes are handled by
        // the above checks. We just don't want the base_path below to contain
        // the api key.
        let _ = url.set_username("");

        let mut config = EmilyApiConfig::new();
        // Url::parse defaults `path` to `/` even if the parsed url was without the trailing `/`
        // causing the api calls to have two leading slashes in the path (getting a 404)
        config.base_path = url.to_string().trim_end_matches("/").to_string();
        config.api_key = api_key;

        let client = reqwest::Client::builder()
            .timeout(timeout)
            .build()
            .map_err(Error::EmilyReqwestClientCreation)?;

        config.client = client;

        Ok(Self {
            config,
            pagination_timeout,
            // Page size must be u16 despite autogenerated client using u32.
            // This limitation exists because Emily needs to pass the parameter
            // to DynamoDB's as a i32.
            page_size: page_size.map(|size| size as u32),
            max_deposits_per_status: max_deposits_per_status.get() as usize,
        })
    }

    /// Create a new client from a config
    #[cfg(any(test, feature = "testing"))]
    pub fn new(
        config: EmilyApiConfig,
        pagination_timeout: Duration,
        page_size: Option<u16>,
        max_deposits_per_status: usize,
    ) -> Self {
        Self {
            config,
            pagination_timeout,
            page_size: page_size.map(|size| size as u32),
            max_deposits_per_status,
        }
    }

    fn parse_deposit(deposit: &DepositInfo) -> Result<CreateDepositRequest, Error> {
        Ok(CreateDepositRequest {
            outpoint: OutPoint {
                txid: Txid::from_str(&deposit.bitcoin_txid).map_err(Error::DecodeHexTxid)?,
                vout: deposit.bitcoin_tx_output_index,
            },
            reclaim_script: ScriptBuf::from_hex(&deposit.reclaim_script)
                .map_err(Error::DecodeHexScript)?,
            deposit_script: ScriptBuf::from_hex(&deposit.deposit_script)
                .map_err(Error::DecodeHexScript)?,
            recipient: Some(Self::parse_recipient(&deposit.recipient)?),
            max_fee: deposit.max_fee,
        })
    }
}

impl EmilyInteract for EmilyClient {
    async fn get_deposit(
        &self,
        txid: &BitcoinTxId,
        output_index: u32,
    ) -> Result<Option<CreateDepositRequest>, Error> {
        let txid_str = txid.to_string();
        let index = output_index.to_string();

        let resp = deposit_api::get_deposit(&self.config, &txid_str, &index).await;

        let deposit = match resp {
            Ok(deposit) => deposit,
            Err(EmilyError::ResponseError(ResponseContent { status, .. }))
                if status.as_u16() == 404 =>
            {
                return Ok(None);
            }
            error => error.map_err(EmilyClientError::GetDeposit)?,
        };

        Ok(Some(CreateDepositRequest {
            outpoint: OutPoint {
                txid: Txid::from_str(&deposit.bitcoin_txid).map_err(Error::DecodeHexTxid)?,
                vout: deposit.bitcoin_tx_output_index,
            },
            reclaim_script: ScriptBuf::from_hex(&deposit.reclaim_script)
                .map_err(Error::DecodeHexScript)?,
            deposit_script: ScriptBuf::from_hex(&deposit.deposit_script)
                .map_err(Error::DecodeHexScript)?,
            recipient: Some(Self::parse_recipient(&deposit.recipient)?),
            max_fee: Some(deposit.parameters.max_fee),
        }))
    }

    async fn get_deposits(&self) -> Result<Vec<CreateDepositRequest>, Error> {
        let pending_deposits = self.get_deposits_with_status(DepositStatus::Pending).await;
        let accepted_deposits = self.get_deposits_with_status(DepositStatus::Accepted).await;

        match (pending_deposits, accepted_deposits) {
            (Err(pending_err), Err(_accepted_err)) => {
                // If both calls fail, return the error from the first call
                Err(pending_err)
            }
            (Ok(pending), Err(accepted_err)) => {
                // If the pending call succeeds, return the pending deposits
                tracing::warn!("failed to fetch accepted deposits: {:?}", accepted_err);
                Ok(pending)
            }
            (Err(pending_err), Ok(accepted)) => {
                // If the pending call fails, return the accepted deposits
                tracing::warn!("failed to fetch pending deposits: {:?}", pending_err);
                Ok(accepted)
            }
            (Ok(mut pending), Ok(mut accepted)) => {
                // Combine the results
                pending.append(&mut accepted);
                Ok(pending)
            }
        }
    }

    async fn get_deposits_with_status(
        &self,
        status: DepositStatus,
    ) -> Result<Vec<CreateDepositRequest>, Error> {
        let mut all_deposits = Vec::new();
        let mut next_token: Option<String> = None;
        // The number of deposits Emily has listed so far, including ones
        // that we could not parse.
        let mut listed: usize = 0;
        let start_time = Instant::now();
        loop {
            let resp = match deposit_api::get_deposits(
                &self.config,
                status,
                next_token.as_deref(),
                self.page_size,
            )
            .await
            {
                Ok(resp) => resp,
                Err(e) => {
                    if all_deposits.is_empty() {
                        return Err(Error::EmilyApi(EmilyClientError::GetDeposits(e)));
                    }
                    tracing::warn!("failed to fetch page of deposits: {:?}", e);
                    break;
                }
            };
            // Convert each DepositInfo to our CreateDepositRequest, up to
            // the cap.
            let remaining = self.max_deposits_per_status.saturating_sub(listed);
            listed = listed.saturating_add(resp.deposits.len());
            for deposit in resp.deposits.iter().take(remaining) {
                match Self::parse_deposit(deposit) {
                    Ok(req) => all_deposits.push(req),
                    Err(e) => tracing::warn!(
                        "Skipping corrupted deposit (txid: {}): {:?}",
                        deposit.bitcoin_txid,
                        e
                    ),
                }
            }

            // If more pages exist, loop again; otherwise stop
            match resp.next_token.flatten() {
                Some(token) => next_token = Some(token),
                None => break,
            }

            if listed >= self.max_deposits_per_status {
                tracing::warn!(
                    %status,
                    fetched = all_deposits.len(),
                    "reached the cap on deposits listed from Emily; ignoring the rest"
                );
                break;
            }

            if start_time.elapsed() > self.pagination_timeout {
                tracing::warn!(
                    "timeout fetching deposits, breaking at page {:?}, fetched {} deposits",
                    next_token,
                    all_deposits.len()
                );
                break;
            }
        }

        Ok(all_deposits)
    }

    async fn update_deposits(
        &self,
        update_deposits: Vec<DepositUpdate>,
    ) -> Result<UpdateDepositsResponse, Error> {
        if update_deposits.is_empty() {
            return Ok(UpdateDepositsResponse { deposits: vec![] });
        }

        let update_request = UpdateDepositsRequestBody { deposits: update_deposits };
        deposit_api::update_deposits_signer(&self.config, update_request)
            .await
            .map_err(EmilyClientError::UpdateDeposits)
            .map_err(Error::EmilyApi)
    }

    async fn accept_withdrawals<'a>(
        &'a self,
        transaction: &'a UnsignedTransaction<'a>,
    ) -> Result<UpdateWithdrawalsResponse, Error> {
        let withdrawals = transaction
            .requests
            .iter()
            .filter_map(RequestRef::as_withdrawal);

        let bitcoin_txid = transaction.tx.compute_txid().to_string();

        let update_request: Vec<_> = withdrawals
            .map(|withdrawal| WithdrawalUpdate {
                request_id: withdrawal.request_id,
                fulfillment: None,
                status: WithdrawalStatus::Accepted,
                expected_fulfillment_info: Some(Some(Box::new(ExpectedFulfillmentInfo {
                    bitcoin_block_height: None,
                    bitcoin_txid: Some(Some(bitcoin_txid.clone())),
                }))),
                status_message: "".to_string(),
            })
            .collect();

        self.update_withdrawals(update_request).await
    }

    async fn accept_deposits<'a>(
        &'a self,
        transaction: &'a UnsignedTransaction<'a>,
    ) -> Result<UpdateDepositsResponse, Error> {
        let deposits = transaction
            .requests
            .iter()
            .filter_map(RequestRef::as_deposit);

        let update_request: Vec<_> = deposits
            .map(|deposit| DepositUpdate {
                bitcoin_tx_output_index: deposit.outpoint.vout,
                bitcoin_txid: deposit.outpoint.txid.to_string(),
                status: DepositStatus::Accepted,
                fulfillment: None,
                status_message: "".to_string(),
                replaced_by_tx: None,
            })
            .collect();

        self.update_deposits(update_request).await
    }

    async fn update_withdrawals(
        &self,
        update_withdrawals: Vec<WithdrawalUpdate>,
    ) -> Result<UpdateWithdrawalsResponse, Error> {
        if update_withdrawals.is_empty() {
            return Ok(UpdateWithdrawalsResponse { withdrawals: vec![] });
        }

        let update_request = UpdateWithdrawalsRequestBody {
            withdrawals: update_withdrawals,
        };
        withdrawal_api::update_withdrawals_signer(&self.config, update_request)
            .await
            .map_err(EmilyClientError::UpdateWithdrawals)
            .map_err(Error::EmilyApi)
    }

    async fn get_limits(&self) -> Result<SbtcLimits, Error> {
        let limits = limits_api::get_limits(&self.config)
            .await
            .map_err(EmilyClientError::GetLimits)
            .map_err(Error::EmilyApi)?;

        let total_cap = limits.peg_cap.flatten().map(Amount::from_sat);
        let per_deposit_minimum = limits.per_deposit_minimum.flatten().map(Amount::from_sat);
        let per_deposit_cap = limits.per_deposit_cap.flatten().map(Amount::from_sat);
        let per_withdrawal_cap = limits.per_withdrawal_cap.flatten().map(Amount::from_sat);
        let rolling_withdrawal_blocks = limits
            .rolling_withdrawal_blocks
            .flatten()
            .map(|x| x.min(u16::MAX as u64) as u16);
        let rolling_withdrawal_cap = limits.rolling_withdrawal_cap.flatten();

        Ok(SbtcLimits::new(
            total_cap,
            per_deposit_minimum,
            per_deposit_cap,
            per_withdrawal_cap,
            rolling_withdrawal_blocks,
            rolling_withdrawal_cap,
            None,
            None,
        ))
    }
}

impl EmilyInteract for ApiFallbackClient<EmilyClient> {
    async fn get_deposit(
        &self,
        txid: &BitcoinTxId,
        output_index: u32,
    ) -> Result<Option<CreateDepositRequest>, Error> {
        self.exec(|client, _| client.get_deposit(txid, output_index))
            .await
    }

    async fn get_deposits(&self) -> Result<Vec<CreateDepositRequest>, Error> {
        self.exec(|client, _| client.get_deposits()).await
    }

    async fn get_deposits_with_status(
        &self,
        status: DepositStatus,
    ) -> Result<Vec<CreateDepositRequest>, Error> {
        self.exec(|client, _| client.get_deposits_with_status(status))
            .await
    }

    async fn update_deposits(
        &self,
        update_deposits: Vec<DepositUpdate>,
    ) -> Result<UpdateDepositsResponse, Error> {
        self.exec(|client, _| client.update_deposits(update_deposits.clone()))
            .await
    }

    async fn accept_deposits<'a>(
        &'a self,
        transaction: &'a UnsignedTransaction<'a>,
    ) -> Result<UpdateDepositsResponse, Error> {
        self.exec(|client, _| client.accept_deposits(transaction))
            .await
    }

    async fn accept_withdrawals<'a>(
        &'a self,
        transaction: &'a UnsignedTransaction<'a>,
    ) -> Result<UpdateWithdrawalsResponse, Error> {
        self.exec(|client, _| client.accept_withdrawals(transaction))
            .await
    }

    async fn update_withdrawals(
        &self,
        update_withdrawals: Vec<WithdrawalUpdate>,
    ) -> Result<UpdateWithdrawalsResponse, Error> {
        self.exec(|client, _| client.update_withdrawals(update_withdrawals.clone()))
            .await
    }

    /// get the limits, retrying every [`LIMITS_RETRY_DELAY`] until
    /// [`LIMITS_RETRY_BUDGET`] runs out
    async fn get_limits(&self) -> Result<SbtcLimits, Error> {
        let start = tokio::time::Instant::now();
        loop {
            // no timeout here, cancelling the call would skip the endpoint failover
            let result = self.exec(|client, _| client.get_limits()).await;
            let next_attempt = start.elapsed().saturating_add(LIMITS_RETRY_DELAY);
            if result.is_ok() || next_attempt >= LIMITS_RETRY_BUDGET {
                return result;
            }
            tokio::time::sleep(LIMITS_RETRY_DELAY).await;
        }
    }
}

impl TryFrom<&EmilyClientConfig> for ApiFallbackClient<EmilyClient> {
    type Error = Error;

    fn try_from(config: &EmilyClientConfig) -> Result<Self, Self::Error> {
        let clients = config
            .endpoints
            .iter()
            .map(|url| {
                EmilyClient::try_new(
                    url,
                    config.timeout,
                    config.pagination_timeout,
                    None,
                    config.max_deposits_per_status,
                )
            })
            .collect::<Result<Vec<_>, _>>()?;

        Self::new(clients).map_err(Into::into)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use test_case::test_case;

    use crate::config::DEFAULT_EMILY_MAX_DEPOSITS_PER_STATUS;

    #[test]
    fn try_from_url_with_key() {
        // Arrange.
        let url = Url::parse("http://test_key@localhost:8080").unwrap();
        // Act.
        let client = EmilyClient::try_new(
            &url,
            Duration::from_secs(1),
            Duration::from_secs(1),
            None,
            DEFAULT_EMILY_MAX_DEPOSITS_PER_STATUS,
        )
        .unwrap();
        // Assert.
        assert_eq!(client.config.base_path, "http://localhost:8080");
        assert_eq!(client.config.api_key.unwrap().key, "test_key");
    }

    #[test]
    fn try_from_url_without_key() {
        // Arrange.
        let url = Url::parse("http://localhost:8080").unwrap();
        // Act.
        let client = EmilyClient::try_new(
            &url,
            Duration::from_secs(1),
            Duration::from_secs(1),
            None,
            DEFAULT_EMILY_MAX_DEPOSITS_PER_STATUS,
        )
        .unwrap();
        // Assert.
        assert_eq!(client.config.base_path, "http://localhost:8080");
        assert!(client.config.api_key.is_none());
    }

    #[test]
    fn parse_v1_deposit_includes_recipient_and_max_fee() {
        let recipient = PrincipalData::parse("ST1RQHF4VE5CZ6EK3MZPZVQBA0JVSMM9H5PMHMS1Y").unwrap();
        let deposit = DepositInfo {
            bitcoin_txid: "00".repeat(32),
            recipient: hex::encode(recipient.serialize_to_vec()),
            max_fee: Some(12_345),
            version: Some(emily_client::models::DepositVersion::V1),
            ..Default::default()
        };

        let request = EmilyClient::parse_deposit(&deposit).unwrap();

        assert_eq!(request.recipient, Some(recipient));
        assert_eq!(request.max_fee, Some(12_345));
    }

    /// An Emily that predates v2 deposits omits `maxFee` and `version`,
    /// and its deposits must still parse.
    #[test]
    fn parse_deposit_from_an_emily_without_v2_fields() {
        let recipient = PrincipalData::parse("ST1RQHF4VE5CZ6EK3MZPZVQBA0JVSMM9H5PMHMS1Y").unwrap();
        let response = serde_json::json!({
            "bitcoinTxid": "00".repeat(32),
            "bitcoinTxOutputIndex": 0,
            "recipient": hex::encode(recipient.serialize_to_vec()),
            "amount": 100_000,
            "lastUpdateHeight": 1,
            "lastUpdateBlockHash": "00".repeat(32),
            "status": "pending",
            "reclaimScript": "",
            "depositScript": "",
        });
        let deposit: DepositInfo = serde_json::from_value(response).unwrap();

        let request = EmilyClient::parse_deposit(&deposit).unwrap();

        assert_eq!(request.recipient, Some(recipient));
        assert_eq!(request.max_fee, None);
    }

    // paused so the retries take no real time
    #[test_case(4, 1 ; "emily-recovers")]
    #[test_case(10, 0 ; "emily-down")]
    #[tokio::test(start_paused = true)]
    async fn get_limits_retries_within_the_budget(failures: usize, successes: usize) {
        let mut server = mockito::Server::new_async().await;
        // with one endpoint each attempt sends two requests
        let failure = server
            .mock("GET", "/limits")
            .with_status(500)
            .expect(failures)
            .create();
        let success = server
            .mock("GET", "/limits")
            .with_header("content-type", "application/json")
            .with_body(r#"{"accountCaps": {}, "perDepositCap": 2000}"#)
            .expect(successes)
            .create();

        let mut config = EmilyApiConfig::new();
        config.base_path = server.url();
        // the timer of an idle connection would move the paused clock
        config.client = reqwest::Client::builder()
            .pool_max_idle_per_host(0)
            .build()
            .unwrap();
        let client = EmilyClient::new(config, Duration::from_secs(1), None, 1);
        let client = ApiFallbackClient::new(vec![client]).unwrap();

        let cap = client.get_limits().await.map(|x| x.per_deposit_cap()).ok();

        assert_eq!(cap, (successes > 0).then(|| Amount::from_sat(2_000)));
        failure.assert();
        success.assert();
    }
}
