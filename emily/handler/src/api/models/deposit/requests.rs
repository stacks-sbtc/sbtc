//! Request structures for deposit api calls.

use std::str::FromStr as _;

use bitcoin::blockdata::transaction::Transaction;
use bitcoin::consensus::encode;
use bitcoin::{OutPoint, ScriptBuf, Txid};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use warp::http::StatusCode;

use clarity::vm::types::PrincipalData;
use sbtc::deposits::{CreateDepositRequest, DepositInfo};
use stacks_common::codec::StacksMessageCodec as _;

use crate::api::models::chainstate::Chainstate;
use crate::api::models::common::{DepositStatus, Fulfillment, validate_update_field};
use crate::common::error::{self, Error, ValidationError};
use crate::database::entries::DepositStatusEntry;
use crate::database::entries::deposit::{
    DepositEntryKey, DepositEvent, ValidatedDepositUpdate, ValidatedUpdateDepositsRequest,
};

/// Query structure for the GetDepositsQuery struct.
#[derive(Clone, Default, Debug, PartialEq, Hash, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct GetDepositsForTransactionQuery {
    /// Next token for the search.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_token: Option<String>,
    /// Maximum number of results to show.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub page_size: Option<u16>,
}

/// Query structure for the GetDepositsQuery struct.
#[derive(Clone, Default, Debug, PartialEq, Hash, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct GetDepositsQuery {
    /// Operation status.
    pub status: DepositStatus,
    /// Next token for the search.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_token: Option<String>,
    /// Maximum number of results to show.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub page_size: Option<u16>,
}

/// Request structure for create deposit request.
#[derive(Clone, Default, Debug, PartialEq, Hash, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct CreateDepositRequestBody {
    /// Bitcoin transaction id.
    pub bitcoin_txid: String,
    /// Output index on the bitcoin transaction associated with this specific deposit.
    pub bitcoin_tx_output_index: u32,
    /// Reclaim script.
    pub reclaim_script: String,
    /// Deposit script.
    pub deposit_script: String,
    /// The raw transaction hex.
    pub transaction_hex: String,
    /// The consensus-encoded Stacks principal, represented as hex. Required
    /// for v2 deposits.
    pub recipient: Option<String>,
    /// Maximum fee in satoshis. Required for v2 deposits.
    pub max_fee: Option<u64>,
}

fn parse_with_custom_error<T, F, E>(input: &str, parser: F, error_msg: &str) -> Result<T, Error>
where
    F: Fn(&str) -> Result<T, E>,
{
    parser(input).map_err(|_| Error::HttpRequest(StatusCode::BAD_REQUEST, error_msg.to_string()))
}

/// Parse a hex-encoded, consensus-serialized Stacks principal.
///
/// The error variant here is unimportant, since it is only used with
/// parse_with_custom_error, where the error is ignored.
fn parse_recipient(input: &str) -> Result<PrincipalData, ()> {
    let bytes = hex::decode(input).map_err(|_| ())?;
    PrincipalData::consensus_deserialize(&mut bytes.as_slice()).map_err(|_| ())
}

impl CreateDepositRequestBody {
    /// Validates that the deposit request is valid.
    /// This includes validating the request fields and if their content matches the transaction
    pub fn validate(&self, is_mainnet: bool) -> Result<DepositInfo, Error> {
        let deposit_req = CreateDepositRequest {
            outpoint: OutPoint {
                txid: parse_with_custom_error(
                    &self.bitcoin_txid,
                    Txid::from_str,
                    "invalid bitcoin txid",
                )?,
                vout: self.bitcoin_tx_output_index,
            },
            reclaim_script: parse_with_custom_error(
                &self.reclaim_script,
                ScriptBuf::from_hex,
                "invalid reclaim script",
            )?,
            deposit_script: parse_with_custom_error(
                &self.deposit_script,
                ScriptBuf::from_hex,
                "invalid deposit script",
            )?,
            recipient: self
                .recipient
                .as_deref()
                .map(|recipient| {
                    parse_with_custom_error(recipient, parse_recipient, "invalid recipient")
                })
                .transpose()?,
            max_fee: self.max_fee,
        };

        let tx: Transaction = parse_with_custom_error(
            &self.transaction_hex,
            encode::deserialize_hex,
            "invalid transaction hex",
        )?;

        tx.tx_out(self.bitcoin_tx_output_index as usize)
            .map_err(|_| {
                Error::HttpRequest(
                    StatusCode::BAD_REQUEST,
                    "invalid bitcoin output index".to_string(),
                )
            })?;

        deposit_req
            .validate_tx(&tx, is_mainnet)
            .map_err(|e| Error::HttpRequest(StatusCode::BAD_REQUEST, e.to_string()))
    }
}

/// A singular Deposit update that contains only the fields pertinent
/// to updating the status of a deposit. This includes the key related
/// data in addition to status history related data.
#[derive(Clone, Default, Debug, PartialEq, Hash, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct DepositUpdate {
    /// Bitcoin transaction id.
    pub bitcoin_txid: String,
    /// Output index on the bitcoin transaction associated with this specific deposit.
    pub bitcoin_tx_output_index: u32,
    /// The status of the deposit.
    pub status: DepositStatus,
    /// The status message of the deposit.
    pub status_message: String,
    /// Details about the on chain artifacts that fulfilled the deposit.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fulfillment: Option<Fulfillment>,
    /// Transaction ID of the transaction that replaced this one via RBF.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub replaced_by_tx: Option<String>,
}

impl DepositUpdate {
    /// Try to convert the deposit update into a validated deposit update.
    ///
    /// # Errors
    ///
    /// - `ValidationError::DepositMissingFulfillment`: If the deposit update is missing a fulfillment.
    /// - `ValidationError::UpdateFieldTooLong`: If a string is over the size limit.
    pub fn try_into_validated_deposit_update(
        self,
        chainstate: Chainstate,
    ) -> Result<ValidatedDepositUpdate, error::ValidationError> {
        validate_update_field("statusMessage", &self.status_message)?;
        if let Some(replaced_by_tx) = &self.replaced_by_tx {
            validate_update_field("replacedByTx", replaced_by_tx)?;
        }
        if let Some(fulfillment) = &self.fulfillment {
            fulfillment.validate_size()?;
        }
        // Make key.
        let key = DepositEntryKey {
            bitcoin_tx_output_index: self.bitcoin_tx_output_index,
            bitcoin_txid: self.bitcoin_txid.clone(),
        };
        // Only RBF deposits can have a replaced_by_tx.
        if self.status != DepositStatus::Rbf && self.replaced_by_tx.is_some() {
            return Err(error::ValidationError::InvalidReplacedByTxStatus(
                self.status,
                self.bitcoin_txid,
                self.bitcoin_tx_output_index,
            ));
        }
        // Only confirmed deposits can have a fulfillment.
        if self.status != DepositStatus::Confirmed && self.fulfillment.is_some() {
            return Err(error::ValidationError::DepositFulfillmentNotConfirmed(
                self.status,
                self.bitcoin_txid,
                self.bitcoin_tx_output_index,
            ));
        }
        // Make status entry.
        let status_entry: DepositStatusEntry = match self.status {
            DepositStatus::Confirmed => {
                let fulfillment =
                    self.fulfillment
                        .ok_or(ValidationError::DepositMissingFulfillment(
                            key.bitcoin_txid.clone(),
                            key.bitcoin_tx_output_index,
                        ))?;
                DepositStatusEntry::Confirmed(fulfillment)
            }
            DepositStatus::Accepted => DepositStatusEntry::Accepted,
            DepositStatus::Pending => DepositStatusEntry::Pending,
            DepositStatus::Failed => DepositStatusEntry::Failed,
            DepositStatus::Rbf => DepositStatusEntry::Rbf(self.replaced_by_tx.ok_or(
                ValidationError::DepositMissingReplacementTx(
                    self.bitcoin_txid,
                    self.bitcoin_tx_output_index,
                ),
            )?),
        };
        // Make the new event.
        let event = DepositEvent {
            status: status_entry,
            message: self.status_message,
            stacks_block_height: chainstate.stacks_block_height,
            stacks_block_hash: chainstate.stacks_block_hash,
        };
        // Return the validated update.
        Ok(ValidatedDepositUpdate { key, event })
    }
}

/// Request structure for update deposit request.
#[derive(Clone, Default, Debug, PartialEq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct UpdateDepositsRequestBody {
    /// Bitcoin transaction id.
    pub deposits: Vec<DepositUpdate>,
}

impl UpdateDepositsRequestBody {
    /// Try to convert the request body into a validated update request.
    ///
    /// # Errors
    ///
    /// - `ValidationError::DepositsMissingFulfillment`: If any of the deposit updates are missing a fulfillment.
    pub fn into_validated_update_request(
        self,
        chainstate: Chainstate,
    ) -> ValidatedUpdateDepositsRequest {
        // Validate all the deposit updates.
        let mut deposits: Vec<(usize, Result<ValidatedDepositUpdate, ValidationError>)> = vec![];

        for (index, update) in self.deposits.into_iter().enumerate() {
            match update
                .clone()
                .try_into_validated_deposit_update(chainstate.clone())
            {
                Ok(validated_update) => deposits.push((index, Ok(validated_update))),
                Err(
                    ref error @ ValidationError::DepositMissingFulfillment(
                        ref bitcoin_txid,
                        bitcoin_tx_output_index,
                    ),
                ) => {
                    tracing::warn!(
                        %bitcoin_txid,
                        bitcoin_tx_output_index,
                        "failed to update deposit: request missing fulfillment for completed request."
                    );
                    deposits.push((index, Err(error.clone())));
                }
                Err(
                    ref error @ ValidationError::DepositFulfillmentNotConfirmed(
                        ref status,
                        ref bitcoin_txid,
                        bitcoin_tx_output_index,
                    ),
                ) => {
                    tracing::warn!(
                        %bitcoin_txid,
                        bitcoin_tx_output_index,
                        ?status,
                        "failed to update deposit: fulfillment data is only allowed for confirmed deposits.",
                    );
                    deposits.push((index, Err(error.clone())));
                }
                Err(error @ ValidationError::UpdateFieldTooLong(..)) => {
                    tracing::warn!(
                        bitcoin_txid = update.bitcoin_txid,
                        bitcoin_tx_output_index = update.bitcoin_tx_output_index,
                        %error,
                        "failed to update deposit: a field is over the size limit."
                    );
                    deposits.push((index, Err(error)));
                }
                Err(error) => {
                    tracing::error!(
                        bitcoin_txid = update.bitcoin_txid,
                        bitcoin_tx_output_index = update.bitcoin_tx_output_index,
                        %error,
                        "unexpected error while validating deposit update: this error should never happen during a deposit update validation.",
                    );
                    deposits.push((index, Err(error)));
                }
            }
        }

        // Sort updates by stacks_block_height to process them in chronological order.
        deposits.sort_by_key(|(_, update)| match update {
            Ok(validated_update) => validated_update.event.stacks_block_height,
            Err(_) => u64::MAX, // Place errors at the end
        });

        ValidatedUpdateDepositsRequest { deposits }
    }
}

#[cfg(test)]
mod tests {
    use clarity::types::chainstate::StacksAddress;

    use super::*;
    use test_case::test_case;

    const CREATE_DEPOSIT_VALID: &str =
        include_str!("../../../../tests/fixtures/create-deposit-valid.json");

    const CREATE_DEPOSIT_INVALID_TXID: &str =
        include_str!("../../../../tests/fixtures/create-deposit-invalid-txid.json");

    const CREATE_DEPOSIT_INVALID_OUTPUT_INDEX: &str =
        include_str!("../../../../tests/fixtures/create-deposit-invalid-output-index.json");

    const CREATE_DEPOSIT_INVALID_RECLAIM_SCRIPT: &str =
        include_str!("../../../../tests/fixtures/create-deposit-invalid-reclaim-script.json");

    const CREATE_DEPOSIT_INVALID_DEPOSIT_SCRIPT: &str =
        include_str!("../../../../tests/fixtures/create-deposit-invalid-deposit-script.json");

    const CREATE_DEPOSIT_INVALID_TRANSACTION_HEX: &str =
        include_str!("../../../../tests/fixtures/create-deposit-invalid-transaction-hex.json");

    const CREATE_DEPOSIT_MISMATCH_TXID: &str =
        include_str!("../../../../tests/fixtures/create-deposit-mismatch-txid.json");

    const CREATE_DEPOSIT_MISMATCH_RECLAIM_SCRIPT: &str =
        include_str!("../../../../tests/fixtures/create-deposit-mismatch-reclaim-script.json");

    const CREATE_DEPOSIT_MISMATCH_DEPOSIT_SCRIPT: &str =
        include_str!("../../../../tests/fixtures/create-deposit-mismatch-deposit-script.json");

    pub fn parse_request(json: &str) -> CreateDepositRequestBody {
        serde_json::from_str(json).expect("failed to parse request")
    }

    #[test]
    fn recipient_uses_the_same_hex_consensus_encoding_as_responses() {
        let recipient = PrincipalData::from(StacksAddress::burn_address(false));
        let encoded = hex::encode(recipient.serialize_to_vec());

        assert_eq!(parse_recipient(&encoded), Ok(recipient));
    }

    #[test]
    fn recipient_rejects_c32check_encoding() {
        let recipient = StacksAddress::burn_address(false).to_string();

        assert_eq!(parse_recipient(&recipient), Err(()));
    }

    #[tokio::test]
    async fn v1_deposit_does_not_require_v2_fields() {
        let deposit_request = parse_request(CREATE_DEPOSIT_VALID);

        assert_eq!(deposit_request.recipient, None);
        assert_eq!(deposit_request.max_fee, None);
        assert!(deposit_request.validate(true).is_ok());
    }

    #[test_case(CREATE_DEPOSIT_INVALID_TXID, "invalid bitcoin txid"; "invalid_txid")]
    #[test_case(CREATE_DEPOSIT_INVALID_RECLAIM_SCRIPT, "invalid reclaim script"; "invalid_reclaim_script")]
    #[test_case(CREATE_DEPOSIT_INVALID_DEPOSIT_SCRIPT, "invalid deposit script"; "invalid_deposit_script")]
    #[test_case(CREATE_DEPOSIT_INVALID_TRANSACTION_HEX, "invalid transaction hex"; "invalid_transaction_hex")]
    #[test_case(CREATE_DEPOSIT_INVALID_OUTPUT_INDEX, "invalid bitcoin output index"; "invalid_output_index")]
    #[test_case(CREATE_DEPOSIT_MISMATCH_TXID, "The txid of the transaction did not match the given txid"; "mismatch_txid")]
    #[test_case(
        CREATE_DEPOSIT_MISMATCH_RECLAIM_SCRIPT,
        "mismatch in expected and actual ScriptPubKeys. outpoint: f75cb869600c6a75ab90c872435da38d54d53c27afe5e03ac7dedae7822958de:0";
        "mismatch_reclaim_script")]
    #[test_case(
        CREATE_DEPOSIT_MISMATCH_DEPOSIT_SCRIPT,
        "mismatch in expected and actual ScriptPubKeys. outpoint: f75cb869600c6a75ab90c872435da38d54d53c27afe5e03ac7dedae7822958de:0";
        "mismatch_deposit_script")]
    #[tokio::test]
    async fn test_deposit_validate_errors(input: &str, expected_error: &str) {
        let deposit_request = parse_request(input);

        let result = deposit_request.validate(true);
        assert_eq!(
            result.unwrap_err().to_string(),
            format!("HTTP request failed with status code 400 Bad Request: {expected_error}")
        );
    }
}
