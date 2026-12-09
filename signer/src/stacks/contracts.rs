//! This module contains functionality for creating stacks transactions for
//! sBTC contract calls.
//!
//! Contains structs for the following contract calls:
//! * [`CompleteDepositV1`]: Used for calling the complete-deposit-wrapper
//!   function in the sbtc-deposit contract. This finalizes the deposit by
//!   minting sBTC and sending it to the depositor.
//! * [`AcceptWithdrawalV1`]: Used for calling the
//!   accept-withdrawal-request function in the sbtc-withdrawal contract.
//!   This finalizes the withdrawal request by burning the locked sBTC.
//! * [`RejectWithdrawalV1`]: Used for calling the
//!   reject-withdrawal-request function in the sbtc-withdrawal contract.
//!   This finalizes the withdrawal request by returning the locked sBTC to
//!   the requester.
//! * [`RotateKeysV1`]: Used for calling the rotate-keys-wrapper function
//!   in the sbtc-bootstrap-signers contract. This changes the valid caller
//!   of most sBTC related functions to a new multi-sig wallet.

use std::collections::BTreeSet;
use std::future::Future;
use std::ops::Deref as _;
use std::sync::OnceLock;

use bitcoin::Amount;
use bitcoin::OutPoint;
use bitcoin::TxOut;
use blockstack_lib::chainstate::stacks::TokenTransferMemo;
use blockstack_lib::chainstate::stacks::TransactionContractCall;
use blockstack_lib::chainstate::stacks::TransactionPayload;
use blockstack_lib::chainstate::stacks::TransactionPostCondition;
use blockstack_lib::chainstate::stacks::TransactionPostConditionMode;
use blockstack_lib::chainstate::stacks::TransactionSmartContract;
use blockstack_lib::clarity::vm::ClarityName;
use blockstack_lib::clarity::vm::ContractName;
use blockstack_lib::clarity::vm::Value as ClarityValue;
use blockstack_lib::clarity::vm::types::BuffData;
use blockstack_lib::clarity::vm::types::ListData;
use blockstack_lib::clarity::vm::types::ListTypeData;
use blockstack_lib::clarity::vm::types::PrincipalData;
use blockstack_lib::clarity::vm::types::SequenceData;
use blockstack_lib::types::chainstate::StacksAddress;
use blockstack_lib::util_lib::strings::StacksString;
use clarity::vm::types::TypeSignature;

use crate::DEPOSIT_DUST_LIMIT;
use crate::ROTATION_READINESS_MARGIN;
use crate::WITHDRAWAL_BLOCKS_EXPIRY;
use crate::bitcoin::BitcoinInteract as _;
use crate::bitcoin::utxo::FeeAssessmentError;
use crate::bitcoin::validation::WithdrawalRequestStatus;
use crate::context::Context;
use crate::error::Error;
use crate::keys::PublicKey;
use crate::rotation_readiness::num_ready_signers;
use crate::stacks::api::AccountInfo;
use crate::stacks::api::SignerSetInfo;
use crate::stacks::wallet::SignerWallet;
use crate::storage::DbRead;
use crate::storage::model::BitcoinBlockHash;
use crate::storage::model::BitcoinBlockHeight;
use crate::storage::model::BitcoinBlockRef;
use crate::storage::model::BitcoinTxId;
use crate::storage::model::DkgSharesStatus;
use crate::storage::model::QualifiedRequestId;
use crate::storage::model::RegistryKey;
use crate::storage::model::StacksBlockHash;
use crate::storage::model::ToLittleEndianOrder as _;
use sbtc::WITHDRAWAL_MIN_CONFIRMATIONS;

use super::api::StacksInteract;

/// STX left in an old signer principal after a recovery transfer.
pub const STX_RECOVERY_RESERVE_USTX: u128 = 1_000_000;
/// The fixed STX recovery fee, enough for the largest signer set.
pub const STX_RECOVERY_TX_FEE_USTX: u64 = 100_000;
/// Old signer principals with this much spendable STX or less are skipped.
pub const STX_RECOVERY_MIN_BALANCE_USTX: u128 = 10_000_000;

/// The collection sBTC smart contract objects.
///
/// The registry and token contracts need to be deployed first and second
/// respectively. The rest can be deployed in any order.
pub const SMART_CONTRACTS: [SmartContract; 5] = [
    SmartContract::SbtcRegistry,
    SmartContract::SbtcToken,
    SmartContract::SbtcDeposit,
    SmartContract::SbtcWithdrawal,
    SmartContract::SbtcBootstrapSigners,
];

/// This struct is used as supplemental data to help validate a request to
/// sign a contract call transaction.
///
/// Except for the origin, this data is not fetched from the signer that
/// sent the request, but is instead internal to the current signer.
#[derive(Debug, Clone)]
pub struct ReqContext {
    /// This signer's current view of the chain tip of the canonical
    /// bitcoin blockchain. It is the block hash and height of the block on
    /// the bitcoin blockchain with the greatest height. On ties, we sort
    /// by the block hash descending and take the first one.
    pub chain_tip: BitcoinBlockRef,
    /// This signer's current view of the chain tip of the canonical
    /// stacks blockchain.
    pub stacks_chain_tip: StacksBlockHash,
    /// How many bitcoin blocks back from the chain tip the signer will
    /// look for requests.
    pub context_window: u16,
    /// The public key of the signer that created the deposit request
    /// transaction. This is very unlikely to ever be used in the
    /// [`AsContractCall::validate`] function, but is here for logging and
    /// tracking purposes.
    pub origin: PublicKey,
    /// The number of signatures required for an accepted deposit request.
    pub signatures_required: u16,
    /// The expected deployer of the sBTC smart contract.
    pub deployer: StacksAddress,
}

/// A struct describing any transaction post-execution conditions that we'd
/// like to enforce.
///
/// # Note
///
/// * It's unlikely that this will be necessary since the signers control
///   the contract to begin with, we implicitly trust it.
/// * We cannot enforce any conditions on the destination of any sBTC, just
///   the source and the amount.
/// * SIP-005 describes the post conditions, including its limitations, and
///   can be found here
///   https://github.com/stacksgov/sips/blob/main/sips/sip-005/sip-005-blocks-and-transactions.md#transaction-post-conditions
#[derive(Debug)]
pub struct StacksTxPostConditions {
    /// Specifies whether other asset transfers not covered by the
    /// post-conditions are permitted.
    pub post_condition_mode: TransactionPostConditionMode,
    /// Any post-execution conditions that we'd like to enforce.
    pub post_conditions: Vec<TransactionPostCondition>,
}

/// A trait for constructing the payload for a stacks transaction along
/// with any post execution conditions.
pub trait AsTxPayload {
    /// The payload of the transaction
    fn tx_payload(&self) -> TransactionPayload;
    /// Any post-execution conditions that we'd like to enforce. The
    /// deployer corresponds to the principal in the Transaction
    /// post-conditions, which is the address that sent the asset. The
    /// default is that we do not enforce any conditions since we usually
    /// deployed the contract.
    fn post_conditions(&self) -> StacksTxPostConditions;
}

impl AsTxPayload for TransactionPayload {
    fn tx_payload(&self) -> TransactionPayload {
        self.clone()
    }
    fn post_conditions(&self) -> StacksTxPostConditions {
        StacksTxPostConditions {
            post_condition_mode: TransactionPostConditionMode::Allow,
            post_conditions: Vec::new(),
        }
    }
}

/// A trait to ease construction of a StacksTransaction making sBTC related
/// contract calls.
pub trait AsContractCall {
    /// The name of the clarity smart contract that relates to this struct.
    const CONTRACT_NAME: &'static str;
    /// The specific function name that relates to this struct.
    const FUNCTION_NAME: &'static str;
    /// The stacks address that deployed the contract.
    fn deployer_address(&self) -> &StacksAddress;
    /// The arguments to the clarity function.
    fn as_contract_args(&self) -> Vec<ClarityValue>;
    /// Convert this struct to a Stacks contract call.
    fn as_contract_call(&self) -> TransactionContractCall {
        TransactionContractCall {
            address: self.deployer_address().clone(),
            // The following From::from calls are more dangerous than they
            // appear. Under the hood they call their TryFrom::try_from
            // implementation and then unwrap them(!). We check that this
            // is fine in our test.
            function_name: ClarityName::from(Self::FUNCTION_NAME),
            contract_name: ContractName::from(Self::CONTRACT_NAME),
            function_args: self.as_contract_args(),
        }
    }
    /// Any post-execution conditions that we'd like to enforce. The
    /// deployer corresponds to the principal in the Transaction
    /// post-conditions, which is the address that sent the asset. The
    /// default is that we do not enforce any conditions since we usually
    /// deployed the contract.
    fn post_conditions(&self) -> StacksTxPostConditions {
        StacksTxPostConditions {
            post_condition_mode: TransactionPostConditionMode::Allow,
            post_conditions: Vec::new(),
        }
    }
    /// Validate that it is okay to sign this contract call transaction,
    /// because the included data matches what this signer knows from the
    /// stacks and bitcoin blockchains.
    fn validate<C>(
        &self,
        ctx: &C,
        req_ctx: &ReqContext,
    ) -> impl Future<Output = Result<(), Error>> + Send
    where
        C: Context + Send + Sync;
}

/// An enum representing all Contract transaction types that the signers can make.
/// Mainly used for creating StacksTransactionSignRequest messages.
#[derive(Clone, Debug, Hash, PartialEq)]
pub enum StacksTx {
    /// A contract call transaction.
    ContractCall(ContractCall),
    /// A smart contract transaction used for deploying smart contract.
    SmartContract(SmartContract),
    /// An STX transfer from a previous signer principal.
    StxTransfer(StxTransferV1),
}

impl AsTxPayload for StacksTx {
    fn tx_payload(&self) -> TransactionPayload {
        match self {
            StacksTx::ContractCall(call) => call.tx_payload(),
            StacksTx::SmartContract(deploy) => deploy.tx_payload(),
            StacksTx::StxTransfer(transfer) => transfer.tx_payload(),
        }
    }
    fn post_conditions(&self) -> StacksTxPostConditions {
        match self {
            StacksTx::ContractCall(call) => call.post_conditions(),
            StacksTx::SmartContract(deploy) => deploy.post_conditions(),
            StacksTx::StxTransfer(transfer) => transfer.post_conditions(),
        }
    }
}

impl From<StxTransferV1> for StacksTx {
    fn from(val: StxTransferV1) -> Self {
        StacksTx::StxTransfer(val)
    }
}

/// An STX transfer from a previous signer principal to the current one.
#[derive(Clone, Debug, Hash, PartialEq)]
pub struct StxTransferV1 {
    /// The previous signer principal sending the STX.
    pub origin: StacksAddress,
    /// The current signer principal receiving the STX.
    pub recipient: StacksAddress,
    /// The amount of microSTX to transfer.
    pub amount: u64,
}

impl StxTransferV1 {
    /// The exact microSTX a recovery transfer sends from the account, if any.
    pub fn recovery_amount(account: &AccountInfo) -> Option<u64> {
        let spendable = account.balance;
        if spendable <= STX_RECOVERY_MIN_BALANCE_USTX {
            return None;
        }
        let amount = spendable - STX_RECOVERY_RESERVE_USTX - u128::from(STX_RECOVERY_TX_FEE_USTX);
        u64::try_from(amount).ok()
    }

    /// Load the origin's wallet from its stored rotation.
    pub async fn load_origin_wallet<C>(&self, ctx: &C) -> Result<SignerWallet, Error>
    where
        C: Context + Send + Sync,
    {
        let error = |msg| Error::StxTransferValidation(msg, self.origin.clone());
        let config = &ctx.config().signer;

        let origin = PrincipalData::from(self.origin.clone()).into();
        let rotation = ctx
            .get_storage()
            .get_key_rotation_by_address(&origin)
            .await?
            .ok_or_else(|| error(StxTransferErrorMsg::UnknownOrigin))?;
        let signer_set = rotation.signer_set.into_iter().collect::<BTreeSet<_>>();

        let wallet =
            SignerWallet::new(&signer_set, rotation.signatures_required, config.network, 0)?;
        if wallet.address() != &self.origin {
            return Err(error(StxTransferErrorMsg::OriginAddressMismatch));
        }
        Ok(wallet)
    }

    /// Check that this signer may sign this transfer with the given fee.
    pub async fn validate<C>(&self, ctx: &C, tx_fee: u64) -> Result<(), Error>
    where
        C: Context + Send + Sync,
    {
        let error = |msg| Error::StxTransferValidation(msg, self.origin.clone());
        let config = &ctx.config().signer;

        let current_wallet = SignerWallet::load(ctx).await?;
        if &self.recipient != current_wallet.address() {
            return Err(error(StxTransferErrorMsg::RecipientMismatch));
        }
        if self.origin == self.recipient {
            return Err(error(StxTransferErrorMsg::OriginIsRecipient));
        }
        let origin_wallet = self.load_origin_wallet(ctx).await?;
        if !origin_wallet.public_keys().contains(&config.public_key()) {
            return Err(error(StxTransferErrorMsg::NotInOriginSignerSet));
        }
        // Only registry signers that we can reach will sign.
        let current_signer_set = ctx.state().current_signer_set();
        let reachable = origin_wallet
            .public_keys()
            .intersection(current_wallet.public_keys())
            .filter(|key| current_signer_set.is_signer(key))
            .count();
        if reachable < usize::from(origin_wallet.signatures_required()) {
            return Err(error(StxTransferErrorMsg::ThresholdNotReachable));
        }

        if tx_fee != STX_RECOVERY_TX_FEE_USTX {
            return Err(error(StxTransferErrorMsg::FeeMismatch));
        }
        let account = ctx.get_stacks_client().get_account(&self.origin).await?;
        if Some(self.amount) != Self::recovery_amount(&account) {
            return Err(error(StxTransferErrorMsg::AmountMismatch));
        }

        Ok(())
    }
}

/// Why a signer refuses to sign an STX transfer.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum StxTransferErrorMsg {
    /// The recipient is not the current signer principal.
    #[error("the recipient is not the current signer principal")]
    RecipientMismatch,
    /// The origin is the recipient.
    #[error("the origin is the current signer principal")]
    OriginIsRecipient,
    /// No stored rotation has the origin address.
    #[error("the origin is not a known signer principal")]
    UnknownOrigin,
    /// The origin address does not match its signer set and threshold.
    #[error("the origin address does not match its signer set and threshold")]
    OriginAddressMismatch,
    /// This signer's key is not in the origin signer set.
    #[error("this signer is not in the origin signer set")]
    NotInOriginSignerSet,
    /// Too few origin signers are in the current signer set to sign.
    #[error("too few origin signers are in the current signer set")]
    ThresholdNotReachable,
    /// The fee is not the fixed STX recovery fee.
    #[error("the fee is not the fixed STX recovery fee")]
    FeeMismatch,
    /// The amount is not the expected recovery amount.
    #[error("the amount is not the expected recovery amount")]
    AmountMismatch,
}

impl AsTxPayload for StxTransferV1 {
    fn tx_payload(&self) -> TransactionPayload {
        TransactionPayload::TokenTransfer(
            PrincipalData::from(self.recipient.clone()),
            self.amount,
            TokenTransferMemo([0; 34]),
        )
    }
    /// Stacks rejects token transfers that have post-conditions.
    fn post_conditions(&self) -> StacksTxPostConditions {
        StacksTxPostConditions {
            post_condition_mode: TransactionPostConditionMode::Allow,
            post_conditions: Vec::new(),
        }
    }
}

impl From<ContractCall> for StacksTx {
    fn from(val: ContractCall) -> Self {
        StacksTx::ContractCall(val)
    }
}

impl From<SmartContract> for StacksTx {
    fn from(val: SmartContract) -> Self {
        StacksTx::SmartContract(val)
    }
}

/// An enum representing all contract calls that the signers can make.
#[derive(Clone, Debug, Hash, PartialEq)]
pub enum ContractCall {
    /// Call the `complete-deposit-wrapper` function in the `sbtc-deposit`
    /// smart contract
    CompleteDepositV1(Box<CompleteDepositV1>),
    /// Call the `accept-withdrawal-request` function in the
    /// `sbtc-withdrawal` smart contract.
    AcceptWithdrawalV1(Box<AcceptWithdrawalV1>),
    /// Call the `reject-withdrawal-request` function in the
    /// `sbtc-withdrawal` smart contract.
    RejectWithdrawalV1(Box<RejectWithdrawalV1>),
    /// Call the `rotate-keys-wrapper` function in the
    /// `sbtc-bootstrap-signers` smart contract.
    RotateKeysV1(Box<RotateKeysV1>),
}

impl AsTxPayload for ContractCall {
    fn tx_payload(&self) -> TransactionPayload {
        match self {
            ContractCall::AcceptWithdrawalV1(contract) => contract.tx_payload(),
            ContractCall::CompleteDepositV1(contract) => contract.tx_payload(),
            ContractCall::RejectWithdrawalV1(contract) => contract.tx_payload(),
            ContractCall::RotateKeysV1(contract) => contract.tx_payload(),
        }
    }
    fn post_conditions(&self) -> StacksTxPostConditions {
        match self {
            ContractCall::AcceptWithdrawalV1(contract) => {
                AsContractCall::post_conditions(contract.deref())
            }
            ContractCall::CompleteDepositV1(contract) => {
                AsContractCall::post_conditions(contract.deref())
            }
            ContractCall::RejectWithdrawalV1(contract) => {
                AsContractCall::post_conditions(contract.deref())
            }
            ContractCall::RotateKeysV1(contract) => {
                AsContractCall::post_conditions(contract.deref())
            }
        }
    }
}

/// This struct is used to generate a properly formatted Stacks transaction
/// for calling the complete-deposit-wrapper function in the sbtc-deposit
/// smart contract.
#[derive(Clone, Debug, Hash, PartialEq)]
pub struct CompleteDepositV1 {
    /// The outpoint of the bitcoin UTXO that was spent as a deposit for
    /// sBTC. This is used to identify the deposit transaction when doing
    /// validation, as well as in the clarity contract call to avoid double
    /// minting.
    pub outpoint: OutPoint,
    /// The amount of sats swept in by the signers when they moved in the
    /// above UTXO. This amount is less than the amount associated with the
    /// above UTXO because of bitcoin mining fees.
    pub amount: u64,
    /// The address where the newly minted sBTC will be deposited.
    pub recipient: PrincipalData,
    /// The address that deployed the contract.
    pub deployer: StacksAddress,
    /// The transaction ID for the sweep transaction that moved the deposit
    /// UTXO into the signers' UTXO. One of the inputs to this transaction
    /// must be the above `outpoint`.
    pub sweep_txid: BitcoinTxId,
    /// The block hash of the bitcoin block that contains a sweep
    /// transaction with the above `outpoint` as one of its inputs. This
    /// field, with the `sweep_block_height` field, is used by the
    /// `complete-deposit-wrapper` clarity function to ensure that we do
    /// not mint in case a bitcoin reorg affects the sweep transaction
    /// that is included in this block.
    pub sweep_block_hash: BitcoinBlockHash,
    /// The block height associated with the above bitcoin block hash.
    pub sweep_block_height: BitcoinBlockHeight,
}

impl AsTxPayload for CompleteDepositV1 {
    fn tx_payload(&self) -> TransactionPayload {
        TransactionPayload::ContractCall(self.as_contract_call())
    }
    fn post_conditions(&self) -> StacksTxPostConditions {
        AsContractCall::post_conditions(self)
    }
}

impl AsContractCall for CompleteDepositV1 {
    const CONTRACT_NAME: &'static str = "sbtc-deposit";
    const FUNCTION_NAME: &'static str = "complete-deposit-wrapper";

    fn deployer_address(&self) -> &StacksAddress {
        &self.deployer
    }
    /// Construct the input arguments to the complete-deposit-wrapper
    /// contract call.
    fn as_contract_args(&self) -> Vec<ClarityValue> {
        let txid_data = self.outpoint.txid.to_le_bytes().to_vec();
        let txid = BuffData { data: txid_data };
        let sweep_txid_data = self.sweep_txid.to_le_bytes().to_vec();
        let sweep_txid = BuffData { data: sweep_txid_data };
        let burn_hash_data = self.sweep_block_hash.to_le_bytes().to_vec();
        let burn_hash_buff = BuffData { data: burn_hash_data };

        vec![
            ClarityValue::Sequence(SequenceData::Buffer(txid)),
            ClarityValue::UInt(self.outpoint.vout as u128),
            ClarityValue::UInt(self.amount as u128),
            ClarityValue::Principal(self.recipient.clone()),
            ClarityValue::Sequence(SequenceData::Buffer(burn_hash_buff)),
            ClarityValue::UInt(self.sweep_block_height.into()),
            ClarityValue::Sequence(SequenceData::Buffer(sweep_txid)),
        ]
    }
    /// Validates that the Complete deposit request satisfies the following
    /// criteria:
    ///
    ///  1. That the smart contract deployer matches the deployer in our
    ///     context.
    ///  2. That the signer has a record of the deposit request in its list
    ///     of deposit requests.
    ///  3. That the signer sweep transaction is on the canonical bitcoin
    ///     blockchain.
    ///  4. That the sweep transaction uses the indicated deposit outpoint
    ///     as an input.
    ///  5. That the recipients in the transaction matches that of the
    ///     deposit request.
    ///  6. That the amount to mint is above the dust amount.
    ///  7. That the fee matches the expected assessed fee for the
    ///     outpoint.
    ///  8. That the fee is less than the specified max-fee.
    ///  9. That the first input into the sweep transaction is the signers'
    ///     UTXO. This checks that the sweep transaction was generated by
    ///     the signers.
    /// 10. That sBTC has not been minted for the deposit already.
    ///
    /// # Notes
    ///
    /// The `complete-deposit-wrapper` public function will not mint to the
    /// user again if we mistakenly submit two transactions for the same
    /// deposit outpoint. This means we do not need to do a check for
    /// existence of a similar transaction in the stacks mempool. This is
    /// fortunate, because even if we wanted to, the only view into the
    /// stacks-core mempool is through the `POST /new_mempool_tx` webhooks,
    /// which we do not currently ingest.
    async fn validate<C>(&self, ctx: &C, req_ctx: &ReqContext) -> Result<(), Error>
    where
        C: Context + Send + Sync,
    {
        // 10. Check that sBTC has not been minted for the deposit already.
        let stacks = ctx.get_stacks_client();
        let is_deposit_completed = stacks
            .is_deposit_completed(&req_ctx.deployer, &self.outpoint)
            .await?;

        if is_deposit_completed {
            return Err(DepositErrorMsg::DepositCompleted.into_error(req_ctx, self));
        }

        // Covers points 3-4 & 9
        let fee = self.validate_sweep_tx(ctx, req_ctx).await?;
        let db = ctx.get_storage();
        // Covers points 1-2 & 5-8
        self.validate_vars(&db, req_ctx, fee).await
    }
}

impl CompleteDepositV1 {
    /// Validate the variables in this transaction match the input in the
    /// deposit request.
    ///
    /// Specifically, this function checks the following points (from the
    /// docs of [`CompleteDepositV1::validate`]):
    /// 1. That the smart contract deployer matches the deployer in our
    ///    context.
    /// 2. That the signer has a record of the deposit request in its list
    ///    of deposit requests.
    /// 5. That the recipients in the transaction matches that of the
    ///    deposit request.
    /// 6. That the amount to mint is above the dust amount.
    /// 7. That the proposed mint amount matches our expected mint amount.
    /// 8. That the fee is less than the specified max-fee.
    ///
    /// The `fee` input variable is our calculation of the assessed fee for
    /// the deposit.
    async fn validate_vars<S>(&self, db: &S, req_ctx: &ReqContext, fee: Amount) -> Result<(), Error>
    where
        S: DbRead + Send + Sync,
    {
        // 1. That the smart contract deployer matches the deployer in our
        //    context.
        if self.deployer != req_ctx.deployer {
            return Err(DepositErrorMsg::DeployerMismatch.into_error(req_ctx, self));
        }
        // 2. Check that the signer has a record of the deposit request
        //    from our list of deposit requests.
        let txid = self.outpoint.txid.into();
        let output_index = self.outpoint.vout;
        let Some(deposit_request) = db.get_deposit_request(&txid, output_index).await? else {
            return Err(DepositErrorMsg::RequestMissing.into_error(req_ctx, self));
        };

        // 5. Check that the recipients in the transaction matches that of
        //    the deposit request.
        if &self.recipient != deposit_request.recipient.deref() {
            return Err(DepositErrorMsg::RecipientMismatch.into_error(req_ctx, self));
        }
        // 6. Check that the amount to mint is above the dust amount
        //    amount.
        if self.amount < DEPOSIT_DUST_LIMIT {
            return Err(DepositErrorMsg::AmountBelowDustLimit.into_error(req_ctx, self));
        }
        // 7. That the proposed mint amount matches our expected mint
        //    amount.
        if Some(self.amount) != deposit_request.amount.checked_sub(fee.to_sat()) {
            return Err(DepositErrorMsg::IncorrectMintAmount.into_error(req_ctx, self));
        }
        // 8. Check that the fee is less than the specified max-fee.
        //
        // The smart contract cannot check if we exceed the max fee.
        if fee.to_sat() > deposit_request.max_fee {
            return Err(DepositErrorMsg::FeeTooHigh.into_error(req_ctx, self));
        }

        Ok(())
    }

    /// This function validates the sweep transaction.
    ///
    /// Specifically, this function checks the following points (from the
    /// docs of [`CompleteDepositV1::validate`]):
    /// 3. Check that the signer sweep transaction is on the canonical
    ///    bitcoin blockchain.
    /// 4. Check that the sweep transaction uses the indicated deposit
    ///    outpoint as an input.
    /// 9. That the first input into the sweep transaction is the signers'
    ///    UTXO.
    async fn validate_sweep_tx<C>(&self, ctx: &C, req_ctx: &ReqContext) -> Result<Amount, Error>
    where
        C: Context + Send + Sync,
    {
        let db = ctx.get_storage();
        let rpc = ctx.get_bitcoin_client();
        // First we check that bitcoin-core has a record of the transaction
        // where we think it should be.
        let txid = &self.sweep_txid;
        let Some(sweep_tx) = rpc.get_tx_info(txid, &self.sweep_block_hash).await? else {
            return Err(DepositErrorMsg::SweepTransactionMissing.into_error(req_ctx, self));
        };
        // 3. Check that the signer sweep transaction is on the canonical
        //    bitcoin blockchain.
        //
        // From the above, we know that the sweep transaction is in the
        // `sweep_block_hash`. Now we just need to check that this block is
        // on the canonical bitcoin blockchain.
        let block_ref = BitcoinBlockRef {
            block_hash: self.sweep_block_hash,
            block_height: self.sweep_block_height,
        };

        let in_canonical_bitcoin_blockchain = db
            .in_canonical_bitcoin_blockchain(&req_ctx.chain_tip, &block_ref)
            .await?;
        if !in_canonical_bitcoin_blockchain {
            return Err(DepositErrorMsg::SweepTransactionReorged.into_error(req_ctx, self));
        }
        // 4. Check that the sweep transaction uses the indicated deposit
        //    outpoint as an input. Fee assessment also distinguishes a missing
        //    input from missing RPC fee data or an invalid sweep OP_RETURN.
        let assessed_fee = match sweep_tx.assess_input_fee(&self.outpoint) {
            Ok(fee) => fee,
            Err(FeeAssessmentError::InputNotFound) => {
                return Err(DepositErrorMsg::MissingFromSweep.into_error(req_ctx, self));
            }
            Err(FeeAssessmentError::MissingTransactionFee) => {
                return Err(Error::BitcoinTxMissingFields(sweep_tx.compute_txid()));
            }
            Err(FeeAssessmentError::InvalidOpReturn)
            | Err(FeeAssessmentError::InvalidOutputIndex) => {
                return Err(DepositErrorMsg::InvalidSweep.into_error(req_ctx, self));
            }
        };

        // 9. That the first input into the sweep transaction is the
        //    signers' UTXO.
        //
        // There should be a `vin` entry for each input in the transaction,
        // so this shouldn't ever error.
        let script_pub_key = sweep_tx
            .vin
            .first()
            .and_then(|x| Some(x.prevout.as_ref()?.script_pubkey.script.clone().into()))
            .ok_or_else(|| DepositErrorMsg::InvalidSweep.into_error(req_ctx, self))?;

        // The real check that this transaction was actually generated by
        // the signers.
        if !db.is_signer_script_pub_key(&script_pub_key).await? {
            return Err(DepositErrorMsg::InvalidSweep.into_error(req_ctx, self));
        }

        Ok(assessed_fee)
    }
}

/// A struct for a validation error containing all the necessary context.
#[derive(Debug)]
pub struct DepositValidationError {
    /// The specific error that happened during validation.
    pub error: DepositErrorMsg,
    /// The additional information that was used when trying to
    /// validate the complete-deposit contract call. This includes the
    /// public key of the signer that was attempting to generate the
    /// `complete-deposit` transaction.
    pub context: ReqContext,
    /// The specific transaction that was being validated.
    pub tx: CompleteDepositV1,
}

impl std::fmt::Display for DepositValidationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // TODO(191): Add the other variables to the error message.
        self.error.fmt(f)
    }
}

impl std::error::Error for DepositValidationError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.error)
    }
}

/// The responses for validation of a complete-deposit smart contract call
/// transactions.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum DepositErrorMsg {
    /// The smart contract has a dust limit which is used to rejects
    /// contract calls if the mint amount is below that limit. We check for
    /// that condition here before minting.
    #[error("the amount to mint is below the dust limit in the smart contract")]
    AmountBelowDustLimit,
    /// The smart contract deployer is fixed, so this should always match.
    #[error("the deployer in the transaction does not match the expected deployer")]
    DeployerMismatch,
    /// We have already minted sBTC for the given deposit request
    #[error("sBTC has already been minted for the deposit request")]
    DepositCompleted,
    /// The fee paid to the bitcoin miners exceeded the max fee.
    #[error("fee paid to the bitcoin miners exceeded the max fee")]
    FeeTooHigh,
    /// The supplied amount does not match the original deposit amount less
    /// the assessed fees.
    #[error("the proposed mint amount does not match what is expected")]
    IncorrectMintAmount,
    /// The deposit outpoint is missing from the indicated sweep
    /// transaction.
    #[error("deposit outpoint is missing from the indicated sweep transaction")]
    MissingFromSweep,
    /// The transaction that swept in the funds must spend a UTXO that the
    /// signers control.
    #[error("the transaction that swept the funds was not one of the signers' transactions")]
    InvalidSweep,
    /// The recipient did not match the recipient in our deposit request
    /// records.
    #[error("recipient did not match the recipient in our deposit request")]
    RecipientMismatch,
    /// We do not have a record of the deposit request in our list of
    /// pending and accepted deposit requests.
    #[error("no record of deposit request in pending and accepted deposit requests")]
    RequestMissing,
    /// The sweep transaction that included the deposit request is missing
    /// from our records.
    #[error("sweep transaction not found")]
    SweepTransactionMissing,
    /// The sweep transaction has been affected by a reorg. Submitting this
    /// transaction now will likely lead to a failed stacks transaction.
    #[error("sweep transaction has been affected by a reorg")]
    SweepTransactionReorged,
}

impl DepositErrorMsg {
    fn into_error(self, ctx: &ReqContext, tx: &CompleteDepositV1) -> Error {
        Error::DepositValidation(Box::new(DepositValidationError {
            error: self,
            context: ctx.clone(),
            tx: tx.clone(),
        }))
    }
}

/// This struct is used to generate a properly formatted Stacks transaction
/// for calling the accept-withdrawal-request function in the
/// sbtc-withdrawal smart contract.
#[derive(Clone, Debug, Hash, PartialEq)]
pub struct AcceptWithdrawalV1 {
    /// The ID of the withdrawal request generated by the
    /// `initiate-withdrawal-request` function in the sbtc-withdrawal smart
    /// contract along with the transaction ID of the transaction that
    /// generated the request and block hash of the Stacks block that
    /// confirmed the transaction.
    pub id: QualifiedRequestId,
    /// The outpoint of the bitcoin UTXO that was spent to fulfill the
    /// withdrawal request.
    pub outpoint: OutPoint,
    /// Fulfilling the withdrawal request involved a transaction fee spent
    /// to bitcoin miners, this the portion of that transaction fee that
    /// was assessed to this request.
    pub tx_fee: u64,
    /// A bitmap of how the signers voted. This structure supports up to
    /// 128 distinct signers. Here, we assume that a 1 (or true) implies
    /// that the signer voted *against* the transaction.
    ///
    /// This field is currently unused, and is assumed to be zero. See
    /// https://github.com/stacks-network/sbtc/issues/1505.
    pub signer_bitmap: u128,
    /// The address that deployed the contract.
    pub deployer: StacksAddress,
    /// The block hash of the bitcoin block that contains a sweep
    /// transaction with the above `outpoint` as one of its outputs. This
    /// field, with the `sweep_block_height` field, is used by the
    /// `accept-withdrawal-request` clarity function to ensure that we do
    /// not mint in case a bitcoin reorg affects the sweep transaction that
    /// is included in this block.
    pub sweep_block_hash: BitcoinBlockHash,
    /// The block height associated with the above bitcoin block hash.
    pub sweep_block_height: BitcoinBlockHeight,
}

impl AsTxPayload for AcceptWithdrawalV1 {
    fn tx_payload(&self) -> TransactionPayload {
        TransactionPayload::ContractCall(self.as_contract_call())
    }
    fn post_conditions(&self) -> StacksTxPostConditions {
        AsContractCall::post_conditions(self)
    }
}

impl AsContractCall for AcceptWithdrawalV1 {
    const CONTRACT_NAME: &'static str = "sbtc-withdrawal";
    const FUNCTION_NAME: &'static str = "accept-withdrawal-request";

    fn deployer_address(&self) -> &StacksAddress {
        &self.deployer
    }
    fn as_contract_args(&self) -> Vec<ClarityValue> {
        let txid_data = self.outpoint.txid.to_le_bytes().to_vec();
        let txid = BuffData { data: txid_data };
        let burn_hash_data = self.sweep_block_hash.to_le_bytes().to_vec();
        let burn_hash_buff = BuffData { data: burn_hash_data };

        vec![
            ClarityValue::UInt(self.id.request_id as u128),
            ClarityValue::Sequence(SequenceData::Buffer(txid.clone())),
            // This is the signer bitmap field. See the following for more
            // on why this is fixed at zero.
            // https://github.com/stacks-network/sbtc/issues/1505
            ClarityValue::UInt(0),
            ClarityValue::UInt(self.outpoint.vout as u128),
            ClarityValue::UInt(self.tx_fee as u128),
            ClarityValue::Sequence(SequenceData::Buffer(burn_hash_buff)),
            ClarityValue::UInt(self.sweep_block_height.into()),
            ClarityValue::Sequence(SequenceData::Buffer(txid)),
        ]
    }
    /// Validates that the accept-withdrawal-request satisfies the
    /// following criteria:
    ///
    ///  1. That the smart contract deployer matches the deployer in our
    ///     context.
    ///  2. That the signer has a record of the withdrawal request in its
    ///     list of pending and accepted withdrawal requests.
    ///  3. That the signer bitcoin transaction sweeping out the users'
    ///     funds is on the canonical bitcoin blockchain.
    ///  4. That the sweep transaction has the UTXO indicated by the
    ///     `outpoint`.
    ///  5. The `scriptPubKey` of the UTXO matches the one in the
    ///     withdrawal request.
    ///  6. The `amount` of the UTXO matches the one in the withdrawal
    ///     request.
    ///  7. That the fee is less than the desired max-fee.
    ///  8. That the fee matches the expected assessed fee for the output.
    ///  9. That the first input into the sweep transaction is the signers'
    ///     UTXO.
    /// 10. That the withdrawal request is not already completed.
    async fn validate<C>(&self, ctx: &C, req_ctx: &ReqContext) -> Result<(), Error>
    where
        C: Context + Send + Sync,
    {
        // 10. Check whether the withdrawal request is already completed.
        let withdrawal_completed = ctx
            .get_stacks_client()
            .is_withdrawal_completed(&req_ctx.deployer, self.id.request_id)
            .await?;

        if withdrawal_completed {
            return Err(WithdrawalErrorMsg::RequestCompleted.into_error(req_ctx, self));
        }

        // Covers points 3-4 & 8-9
        let tx_out = self.validate_sweep(ctx, req_ctx).await?;
        // Covers points 1-2 & 5-7, & 10
        self.validate_utxo(ctx, req_ctx, tx_out).await
    }
}

impl AcceptWithdrawalV1 {
    /// Validate the variables in this transaction match the inputs in the
    /// withdrawal request and the actual bitcoin transaction that swept
    /// out the users funds.
    ///
    /// Specifically, this function checks the following points (from the
    /// docs of [`AcceptWithdrawalV1::validate`]):
    ///  1. That the smart contract deployer matches the deployer in our
    ///     context.
    ///  2. That the signer has a record of the withdrawal request in its
    ///     list of pending and accepted withdrawal requests.
    ///  5. The `scriptPubKey` of the UTXO matches the recipient in the
    ///     withdrawal request.
    ///  6. The `amount` of the UTXO matches the one in the withdrawal
    ///     request.
    ///  7. That the fee is less than the desired max-fee.
    async fn validate_utxo<C>(
        &self,
        ctx: &C,
        req_ctx: &ReqContext,
        tx_out: TxOut,
    ) -> Result<(), Error>
    where
        C: Context + Send + Sync,
    {
        let db = ctx.get_storage();
        // 1. That the smart contract deployer matches the deployer in our
        //    context.
        if self.deployer != req_ctx.deployer {
            return Err(WithdrawalErrorMsg::DeployerMismatch.into_error(req_ctx, self));
        }

        let signer_public_key = ctx.config().signer.public_key();
        let withdrawal_request = db.get_withdrawal_request_report(
            &req_ctx.chain_tip.block_hash,
            &req_ctx.stacks_chain_tip,
            &self.id,
            &signer_public_key,
        );

        let Some(report) = withdrawal_request.await? else {
            return Err(WithdrawalErrorMsg::RequestMissing.into_error(req_ctx, self));
        };

        // 2. The signer thinks that the withdrawal request has been
        //    fulfilled on the canonical bitcoin blockchain.
        let txid_ref = match report.status {
            WithdrawalRequestStatus::Fulfilled(txid) => txid,
            WithdrawalRequestStatus::Confirmed => {
                return Err(WithdrawalErrorMsg::SweepTransactionMissing.into_error(req_ctx, self));
            }
            WithdrawalRequestStatus::Unconfirmed => {
                return Err(WithdrawalErrorMsg::SweepTransactionMissing.into_error(req_ctx, self));
            }
        };

        if txid_ref.txid.deref() != &self.outpoint.txid {
            return Err(WithdrawalErrorMsg::IncorrectSweepTx.into_error(req_ctx, self));
        }

        // 5. The `scriptPubKey` of the UTXO matches the one in the withdrawal
        //    request.
        if &tx_out.script_pubkey != report.recipient.deref() {
            return Err(WithdrawalErrorMsg::RecipientMismatch.into_error(req_ctx, self));
        }
        // 6. The `amount` of the UTXO matches the one in the withdrawal
        //    request.
        if tx_out.value.to_sat() != report.amount {
            return Err(WithdrawalErrorMsg::InvalidAmount.into_error(req_ctx, self));
        }
        // 7. Check that the fee is less than the desired max-fee.
        //
        // The smart contract cannot check if we exceed the max fee, so we
        // do a check ourselves.
        if self.tx_fee > report.max_fee {
            return Err(WithdrawalErrorMsg::FeeTooHigh.into_error(req_ctx, self));
        }

        Ok(())
    }
    /// This function validates the sweep transaction.
    ///
    /// Specifically, this function checks the following points (from the
    /// docs of [`AcceptWithdrawalV1::validate`]):
    /// 3. That the signer bitcoin transaction sweeping out the users'
    ///    funds is on the canonical bitcoin blockchain.
    /// 4. That the sweep transaction has the UTXO indicated by the
    ///    outpoint.
    /// 8. That the fee matches the expected assessed fee for the output.
    /// 9. That the first input into the sweep transaction is the signers'
    ///    UTXO.
    async fn validate_sweep<C>(&self, ctx: &C, req_ctx: &ReqContext) -> Result<TxOut, Error>
    where
        C: Context + Send + Sync,
    {
        let db = ctx.get_storage();
        let rpc = ctx.get_bitcoin_client();
        // First we check that bitcoin-core has a record of the transaction
        // where we think it should be.
        let txid = &self.outpoint.txid;
        let Some(sweep_tx) = rpc.get_tx_info(txid, &self.sweep_block_hash).await? else {
            return Err(WithdrawalErrorMsg::SweepTransactionMissing.into_error(req_ctx, self));
        };
        // 3. That the signer bitcoin transaction sweeping out the users'
        //    funds is on the canonical bitcoin blockchain.
        //
        // From the above, we know that the sweep transaction is in the
        // `sweep_block_hash`. Now we just need to check that this block is
        // on the canonical bitcoin blockchain.
        let block_ref = BitcoinBlockRef {
            block_hash: self.sweep_block_hash,
            block_height: self.sweep_block_height,
        };

        let in_canonical_bitcoin_blockchain = db
            .in_canonical_bitcoin_blockchain(&req_ctx.chain_tip, &block_ref)
            .await?;
        if !in_canonical_bitcoin_blockchain {
            return Err(WithdrawalErrorMsg::SweepTransactionReorged.into_error(req_ctx, self));
        }
        // 4. That the sweep transaction has the UTXO indicated by the
        //    outpoint. Fee assessment also distinguishes an invalid output
        //    index from missing RPC fee data or an invalid sweep OP_RETURN.
        let expected_fee = match sweep_tx.assess_output_fee(self.outpoint.vout as usize) {
            Ok(fee) => fee,
            Err(FeeAssessmentError::InvalidOutputIndex) => {
                return Err(WithdrawalErrorMsg::UtxoMissingFromSweep.into_error(req_ctx, self));
            }
            Err(FeeAssessmentError::MissingTransactionFee) => {
                return Err(Error::BitcoinTxMissingFields(sweep_tx.compute_txid()));
            }
            Err(FeeAssessmentError::InvalidOpReturn) | Err(FeeAssessmentError::InputNotFound) => {
                return Err(WithdrawalErrorMsg::InvalidSweep.into_error(req_ctx, self));
            }
        };

        // 8. That the fee matches the expected assessed fee for the output.
        if expected_fee.to_sat() != self.tx_fee {
            return Err(WithdrawalErrorMsg::IncorrectFee.into_error(req_ctx, self));
        };

        // 9. That the first input into the sweep transaction is the
        //    signers' UTXO.
        //
        // There should be a `vin` entry for each input in the transaction,
        // so this shouldn't ever error.
        let script_pub_key = sweep_tx
            .vin
            .first()
            .and_then(|x| Some(x.prevout.as_ref()?.script_pubkey.script.clone().into()))
            .ok_or_else(|| WithdrawalErrorMsg::InvalidSweep.into_error(req_ctx, self))?;

        // The real check that this transaction was actually generated by
        // the signers.
        if !db.is_signer_script_pub_key(&script_pub_key).await? {
            return Err(WithdrawalErrorMsg::InvalidSweep.into_error(req_ctx, self));
        }

        sweep_tx
            .tx
            .output
            .get(self.outpoint.vout as usize)
            .cloned()
            .ok_or_else(|| WithdrawalErrorMsg::UtxoMissingFromSweep.into_error(req_ctx, self))
    }
}

/// A struct for a validation error containing all the necessary context.
#[derive(Debug)]
pub struct WithdrawalAcceptValidationError {
    /// The specific error that happened during validation.
    pub error: WithdrawalErrorMsg,
    /// The additional information that was used when trying to validate
    /// the `accept-withdrawal-request` contract call. This includes the
    /// public key of the signer that was attempting to generate the
    /// `accept-withdrawal-request` transaction.
    pub context: ReqContext,
    /// The specific transaction that was being validated.
    pub tx: AcceptWithdrawalV1,
}

impl std::fmt::Display for WithdrawalAcceptValidationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // TODO(191): Add the other variables to the error message.
        self.error.fmt(f)
    }
}

impl std::error::Error for WithdrawalAcceptValidationError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.error)
    }
}

/// A struct for a validation error containing all the necessary context.
#[derive(Debug)]
pub struct WithdrawalRejectValidationError {
    /// The specific error that happened during validation.
    pub error: WithdrawalRejectErrorMsg,
    /// The additional information that was used when trying to validate
    /// the `reject-withdrawal-request` contract call. This includes the
    /// public key of the signer that was attempting to generate the
    /// `reject-withdrawal-request` transaction.
    pub context: ReqContext,
    /// The specific transaction that was being validated.
    pub tx: RejectWithdrawalV1,
}

impl std::fmt::Display for WithdrawalRejectValidationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // TODO(191): Add the other variables to the error message.
        self.error.fmt(f)
    }
}

impl std::error::Error for WithdrawalRejectValidationError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.error)
    }
}

/// The responses for validation of an accept-withdrawal-request smart
/// contract call transaction.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum WithdrawalErrorMsg {
    /// The smart contract deployer is fixed, so this should always match.
    #[error("the deployer in the transaction does not match the expected deployer")]
    DeployerMismatch,
    /// The fee paid to the bitcoin miners exceeded the max fee.
    #[error("fee paid to the bitcoin miners exceeded the max fee")]
    FeeTooHigh,
    /// The supplied fee does not match what is expected.
    #[error("the supplied fee does not match what is expected")]
    IncorrectFee,
    /// The transaction that swept in the funds must match the one in our
    /// records.
    #[error("the transaction that swept the funds was not one that matched our records")]
    IncorrectSweepTx,
    /// The amount to withdraw must equal the amount in the withdrawal
    /// request.
    #[error("amount to withdrawn exceeded the amount in the withdrawal request")]
    InvalidAmount,
    /// The transaction that swept in the funds must spend a UTXO that the
    /// signers control.
    #[error("the transaction that swept the funds was not one of the signers' transactions")]
    InvalidSweep,
    /// The recipient did not match the recipient in our withdrawal request
    /// records.
    #[error("recipient did not match the recipient in our withdrawal request")]
    RecipientMismatch,
    /// We have checked the smart contract for the status of the
    /// withdrawal's request ID and it has indicated that the request has
    /// been either accepted or rejected already.
    #[error("the smart contract has been updated to indicate that the request has been completed")]
    RequestCompleted,
    /// We do not have a record of the withdrawal request in our list of
    /// pending and accepted withdrawal requests.
    #[error("no record of withdrawal request in pending and accepted withdrawal requests")]
    RequestMissing,
    /// The sweep transaction that included the withdrawal request is missing
    /// from our records.
    #[error("sweep transaction for withdrawal request not found")]
    SweepTransactionMissing,
    /// The sweep transaction has been affected by a reorg. Submitting this
    /// transaction now will likely lead to a failed stacks transaction.
    #[error("sweep transaction has been affected by a reorg")]
    SweepTransactionReorged,
    /// The withdrawal outpoint is missing from the indicated sweep
    /// transaction.
    #[error("withdrawal outpoint is missing from the indicated sweep transaction")]
    UtxoMissingFromSweep,
}

impl WithdrawalErrorMsg {
    // TODO: We shouldn't accept references just to clone them; this was the smaller change to
    // make right now for handling epoch 3.3 and stacks-core 3.2.0.0.2.
    fn into_error(self, ctx: &ReqContext, tx: &AcceptWithdrawalV1) -> Error {
        Error::WithdrawalAcceptValidation(Box::new(WithdrawalAcceptValidationError {
            error: self,
            context: ctx.clone(),
            tx: tx.clone(),
        }))
    }
}

/// The responses for validation of a reject-withdrawal-request smart
/// contract call transaction.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum WithdrawalRejectErrorMsg {
    /// The smart contract deployer is fixed, so this should always match.
    #[error("the deployer in the transaction does not match the expected deployer")]
    DeployerMismatch,
    /// The withdrawal request is likely being fulfilled right now.
    #[error("the withdrawal request may be fulfilled by a transaction in the mempool")]
    RequestBeingFulfilled,
    /// We have checked the smart contract for the status of the
    /// withdrawal's request ID and it has indicated that the request has
    /// been either accepted or rejected already.
    #[error("the smart contract has been updated to indicate that the request has been completed")]
    RequestCompleted,
    /// A withdrawal request is still active if it's reasonably possible
    /// for the request to be fulfilled by a sweep transaction on bitcoin.
    #[error("the withdrawal request is still active, we cannot reject it yet")]
    RequestStillActive,
    /// Withdrawal request fulfilled
    #[error("Withdrawal request fulfilled")]
    RequestFulfilled,
    /// We do not have a record of the withdrawal request in our list of
    /// pending and accepted withdrawal requests.
    #[error("no record of withdrawal request in pending and accepted withdrawal requests")]
    RequestMissing,
    /// Withdrawal request is not final
    #[error("Withdrawal request is not final")]
    RequestNotFinal,
    /// Withdrawal request unconfirmed
    #[error("Withdrawal request unconfirmed")]
    RequestUnconfirmed,
}

impl WithdrawalRejectErrorMsg {
    // TODO: We shouldn't accept references just to clone them; this was the smaller change to
    // make right now for handling epoch 3.3 and stacks-core 3.2.0.0.2.
    fn into_error(self, ctx: &ReqContext, tx: &RejectWithdrawalV1) -> Error {
        Error::WithdrawalRejectValidation(Box::new(WithdrawalRejectValidationError {
            error: self,
            context: ctx.clone(),
            tx: tx.clone(),
        }))
    }
}

/// This struct is used to generate a properly formatted Stacks transaction
/// for calling the reject-withdrawal-request function in the
/// sbtc-withdrawal smart contract.
#[derive(Clone, Debug, Hash, PartialEq)]
pub struct RejectWithdrawalV1 {
    /// The ID of the withdrawal request generated by the
    /// `initiate-withdrawal-request` function in the sbtc-withdrawal smart
    /// contract along with the transaction ID of the transaction that
    /// generated the request and block hash of the Stacks block that
    /// confirmed the transaction.
    pub id: QualifiedRequestId,
    /// A bitmap of how the signers voted. This structure supports up to
    /// 128 distinct signers. Here, we assume that a 1 (or true) implies
    /// that the signer voted *against* the transaction.
    ///
    /// This field is currently unused, and is assumed to be zero. See
    /// https://github.com/stacks-network/sbtc/issues/1505.
    pub signer_bitmap: u128,
    /// The address that deployed the contract.
    pub deployer: StacksAddress,
}

impl AsTxPayload for RejectWithdrawalV1 {
    fn tx_payload(&self) -> TransactionPayload {
        TransactionPayload::ContractCall(self.as_contract_call())
    }
    fn post_conditions(&self) -> StacksTxPostConditions {
        AsContractCall::post_conditions(self)
    }
}

impl AsContractCall for RejectWithdrawalV1 {
    const CONTRACT_NAME: &'static str = "sbtc-withdrawal";
    const FUNCTION_NAME: &'static str = "reject-withdrawal-request";

    fn deployer_address(&self) -> &StacksAddress {
        &self.deployer
    }
    fn as_contract_args(&self) -> Vec<ClarityValue> {
        vec![
            ClarityValue::UInt(self.id.request_id as u128),
            // This is the signer bitmap field. See the following for more
            // on why this is fixed at zero.
            // https://github.com/stacks-network/sbtc/issues/1505
            ClarityValue::UInt(0),
        ]
    }
    /// Validates that the reject-withdrawal-request satisfies the
    /// following criteria:
    ///
    /// 1. That the withdrawal request is not already completed.
    /// 2. Whether the smart contract deployer matches the deployer in our
    ///    context.
    /// 3. Whether the associated withdrawal request transaction is
    ///    confirmed on the canonical stacks blockchain. Fail if it is not
    ///    on the canonical stacks blockchain.
    /// 4. Whether the request has been fulfilled. Fail if it has.
    /// 5. Whether the withdrawal request has expired. Fail if it hasn't.
    /// 6. Whether the withdrawal request is being serviced by a sweep
    ///    transaction that is in the mempool.
    /// 7. Whether we need to worry about forks causing the withdrawal to
    ///    be confirmed by a sweep that was broadcast changing the status
    ///    of the request from rejected to accepted.
    async fn validate<C>(&self, ctx: &C, req_ctx: &ReqContext) -> Result<(), Error>
    where
        C: Context + Send + Sync,
    {
        let db = ctx.get_storage();
        // 1. Check whether the withdrawal request is already completed.
        let withdrawal_completed = ctx
            .get_stacks_client()
            .is_withdrawal_completed(&req_ctx.deployer, self.id.request_id)
            .await?;

        if withdrawal_completed {
            return Err(WithdrawalRejectErrorMsg::RequestCompleted.into_error(req_ctx, self));
        }

        // 2. Whether the smart contract deployer matches the deployer in
        //    our context.
        if self.deployer != req_ctx.deployer {
            return Err(WithdrawalRejectErrorMsg::DeployerMismatch.into_error(req_ctx, self));
        }

        // 3. Whether the associated withdrawal request transaction is
        //    confirmed on the canonical stacks blockchain.
        // 4. Whether the request has been fulfilled.
        let maybe_report = db
            .get_withdrawal_request_report(
                &req_ctx.chain_tip.block_hash,
                &req_ctx.stacks_chain_tip,
                &self.id,
                &ctx.config().signer.public_key(),
            )
            .await?;

        let Some(report) = maybe_report else {
            return Err(WithdrawalRejectErrorMsg::RequestMissing.into_error(req_ctx, self));
        };

        match report.status {
            WithdrawalRequestStatus::Confirmed => (),
            WithdrawalRequestStatus::Fulfilled(_txid) => {
                return Err(WithdrawalRejectErrorMsg::RequestFulfilled.into_error(req_ctx, self));
            }
            WithdrawalRequestStatus::Unconfirmed => {
                return Err(WithdrawalRejectErrorMsg::RequestUnconfirmed.into_error(req_ctx, self));
            }
        }

        // 5. Check whether the withdrawal request has expired.
        let blocks_observed = req_ctx
            .chain_tip
            .block_height
            .saturating_sub(report.bitcoin_block_height);

        if blocks_observed <= WITHDRAWAL_BLOCKS_EXPIRY.into() {
            return Err(WithdrawalRejectErrorMsg::RequestNotFinal.into_error(req_ctx, self));
        }

        // 6. Check whether the withdrawal request may be serviced by a
        //    sweep transaction that may be in the mempool.
        let withdrawal_is_inflight = db
            .is_withdrawal_inflight(&self.id, &req_ctx.chain_tip.block_hash)
            .await?;
        if withdrawal_is_inflight {
            return Err(WithdrawalRejectErrorMsg::RequestBeingFulfilled.into_error(req_ctx, self));
        }

        // 7. Check whether the withdrawal request is still active, as in
        //    it could still be fulfilled.
        let withdrawal_is_active = db
            .is_withdrawal_active(&self.id, &req_ctx.chain_tip, WITHDRAWAL_MIN_CONFIRMATIONS)
            .await?;

        if withdrawal_is_active {
            return Err(WithdrawalRejectErrorMsg::RequestStillActive.into_error(req_ctx, self));
        }

        Ok(())
    }
}

/// This struct is used to generate a properly formatted Stacks transaction
/// for calling the rotate-keys-wrapper function in the
/// sbtc-bootstrap-signers smart contract.
#[derive(Clone, Debug, Hash, PartialEq)]
pub struct RotateKeysV1 {
    /// The new set of public keys for all known signers during this
    /// PoX cycle.
    pub new_keys: BTreeSet<PublicKey>,
    /// The v1 aggregate key or unique v2 rotation identifier written to the registry.
    pub aggregate_key: RegistryKey,
    /// The address that deployed the contract.
    pub deployer: StacksAddress,
    /// The number of signatures required for the multi-sig wallet.
    pub signatures_required: u16,
}

impl RotateKeysV1 {
    /// Create a new instance of a RotateKeysV1 transaction object where
    /// the new keys will match those provided by the input wallet.
    pub fn new(
        wallet: &SignerWallet,
        deployer: StacksAddress,
        bitcoin_aggregate_key: &PublicKey,
    ) -> Self {
        Self {
            aggregate_key: (*bitcoin_aggregate_key).into(),
            new_keys: wallet.public_keys().clone(),
            deployer,
            signatures_required: wallet.signatures_required(),
        }
    }

    /// Return whether the registry already contains this rotation's signer
    /// set and threshold.
    pub fn matches_registry(&self, registry: Option<&SignerSetInfo>) -> bool {
        registry.is_some_and(|info| info.matches(&self.new_keys, self.signatures_required))
    }

    /// Require the threshold plus [`ROTATION_READINESS_MARGIN`] ready
    /// members, capped by the new set's size.
    pub fn num_ready_signers_required(&self) -> usize {
        let required = self
            .signatures_required
            .saturating_add(ROTATION_READINESS_MARGIN);
        usize::from(required).min(self.new_keys.len())
    }

    /// Load the key rotation target active at the given Bitcoin block reference.
    ///
    /// Before DKG is disabled, the target is the latest DKG result. At and
    /// after the cutoff, it is the signer key set derived from configuration.
    pub async fn load<C>(ctx: &C, block_ref: &BitcoinBlockRef) -> Result<Self, Error>
    where
        C: Context,
    {
        let config = &ctx.config().signer;
        if config.is_dkg_disabled(block_ref.block_height) {
            return Ok(Self {
                aggregate_key: block_ref.block_hash.into(),
                new_keys: config.bootstrap_signing_set.clone(),
                deployer: config.deployer.clone(),
                signatures_required: config.bootstrap_signatures_required,
            });
        }

        let shares = ctx
            .get_storage()
            .get_latest_encrypted_dkg_shares()
            .await?
            .ok_or(Error::NoDkgShares)?;
        Ok(Self {
            aggregate_key: shares.aggregate_key.into(),
            new_keys: shares.signer_set_public_keys(),
            deployer: config.deployer.clone(),
            signatures_required: shares.signature_share_threshold,
        })
    }

    /// This function returns the clarity description of one of the inputs
    /// to the contract call.
    ///
    /// # Notes
    ///
    /// One of the inputs, new-keys, is a (list 128 (buff 33)). This
    /// function represents this data type.
    fn list_data_type() -> &'static ListTypeData {
        static KEYS_ARGUMENT_DATA_TYPE: OnceLock<ListTypeData> = OnceLock::new();
        KEYS_ARGUMENT_DATA_TYPE.get_or_init(|| {
            // A Result::Err is returned whenever the "depth" of the type
            // is too large or if the maximum size of an input with the
            // given type is too large. None of this is true for us, the
            // depth is 1 or 2 and the size is 128 * 33 bytes, which is
            // under the limit of 1 MB.
            ListTypeData::new_list(TypeSignature::BUFFER_33.clone(), crate::MAX_KEYS as u32)
                .expect("Error: legal ListTypeData marked as invalid")
        })
    }
}

impl AsTxPayload for RotateKeysV1 {
    fn tx_payload(&self) -> TransactionPayload {
        TransactionPayload::ContractCall(self.as_contract_call())
    }
    fn post_conditions(&self) -> StacksTxPostConditions {
        AsContractCall::post_conditions(self)
    }
}

impl AsContractCall for RotateKeysV1 {
    const CONTRACT_NAME: &'static str = "sbtc-bootstrap-signers";
    const FUNCTION_NAME: &'static str = "rotate-keys-wrapper";

    fn deployer_address(&self) -> &StacksAddress {
        &self.deployer
    }

    /// The arguments to the contract call function
    ///
    /// # Notes
    ///
    /// The signature to this function is:
    ///
    ///   (new-keys (list 128 (buff 33))) (new-aggregate-pubkey (buff 33))
    fn as_contract_args(&self) -> Vec<ClarityValue> {
        let new_key_data: Vec<ClarityValue> = self
            .new_keys
            .iter()
            .map(|pk| {
                let data = pk.serialize().to_vec();
                ClarityValue::Sequence(SequenceData::Buffer(BuffData { data }))
            })
            .collect();

        let new_keys = ListData {
            data: new_key_data,
            type_signature: Self::list_data_type().clone(),
        };

        // The public key needs to be exactly 33 bytes in this contract
        // call.
        let key = self.aggregate_key.to_bytes();

        vec![
            ClarityValue::Sequence(SequenceData::List(new_keys)),
            ClarityValue::Sequence(SequenceData::Buffer(BuffData { data: key.to_vec() })),
            ClarityValue::UInt(self.signatures_required as u128),
        ]
    }

    /// Validates that the rotate-keys-wrapper satisfies the following
    /// criteria:
    ///
    /// 1. That the smart contract deployer matches the deployer in our context.
    /// 2. That the signing set matches the signing set for the most recent
    ///    DKG run, or after DKG is disabled the configured signing set.
    /// 3. That the aggregate key matches the one that was output as part of
    ///    the most recent DKG, or after DKG is disabled that it identifies the
    ///    current Bitcoin chain tip.
    /// 4. Before DKG is disabled, that the DKG shares are in the verified
    ///    state.
    /// 5. That the signature threshold matches the one that was used in the
    ///    most recent DKG, or after DKG is disabled the configured threshold.
    /// 6. After DKG is disabled, that the registry does not already hold this
    ///    signer set and threshold.
    /// 7. After DKG is disabled, enough members of the new set have sent
    ///    recent readiness messages for our configured key set.
    /// 8. That there are no other rotate-keys contract calls with these same
    ///    details already confirmed on the canonical Stacks blockchain.
    async fn validate<C>(&self, ctx: &C, req_ctx: &ReqContext) -> Result<(), Error>
    where
        C: Context + Send + Sync,
    {
        let db = ctx.get_storage();

        // 1. That the smart contract deployer matches the deployer in our context.
        if self.deployer != req_ctx.deployer {
            return Err(RotateKeysErrorMsg::DeployerMismatch.into_error(req_ctx, self));
        }

        let config = &ctx.config().signer;
        let dkg_is_disabled = config.is_dkg_disabled(req_ctx.chain_tip.block_height);
        let latest_dkg = if dkg_is_disabled {
            None
        } else {
            Some(
                db.get_latest_encrypted_dkg_shares()
                    .await?
                    .ok_or(Error::NoDkgShares)?,
            )
        };
        let expected_public_keys = latest_dkg
            .as_ref()
            .map(|shares| shares.signer_set_public_keys())
            .unwrap_or_else(|| config.bootstrap_signing_set.clone());

        // 2. That the signing set matches the active key set.
        if self.new_keys != expected_public_keys {
            return Err(RotateKeysErrorMsg::SignerSetMismatch.into_error(req_ctx, self));
        }

        // 3. That the registry key is the active v1 aggregate key or, for a
        //    v2 rotation, is uniquely derived from this Bitcoin chain tip.
        let expected_registry_key = match &latest_dkg {
            Some(shares) => shares.aggregate_key.into(),
            None => req_ctx.chain_tip.block_hash.into(),
        };
        if self.aggregate_key != expected_registry_key {
            return Err(RotateKeysErrorMsg::AggregateKeyMismatch.into_error(req_ctx, self));
        }

        // 4. Before DKG is disabled, the DKG shares must be verified.
        if latest_dkg
            .as_ref()
            .is_some_and(|shares| !matches!(shares.dkg_shares_status, DkgSharesStatus::Verified))
        {
            return Err(RotateKeysErrorMsg::DkgSharesNotVerified.into_error(req_ctx, self));
        }

        // 5. That the signature threshold matches the active key set.
        let expected_threshold = latest_dkg
            .map(|shares| shares.signature_share_threshold)
            .unwrap_or(config.bootstrap_signatures_required);
        if self.signatures_required != expected_threshold {
            return Err(RotateKeysErrorMsg::SignaturesRequiredMismatch.into_error(req_ctx, self));
        }

        // 6. After DKG is disabled, the registry must not already hold
        //    this signer set and threshold. A v2 registry key is unique to
        //    each block, so the check below never catches a rotation that
        //    changes nothing, and each one costs the signers a fee.
        let registry = ctx.state().registry_signer_set_info();
        if dkg_is_disabled && self.matches_registry(registry.as_ref()) {
            return Err(RotateKeysErrorMsg::RegistryUpToDate.into_error(req_ctx, self));
        }

        // 7. After DKG ends, require readiness in place of DKG verification.
        if dkg_is_disabled {
            let num_ready = num_ready_signers(ctx, &req_ctx.chain_tip).await?;
            let num_required = self.num_ready_signers_required();
            if num_ready < num_required {
                let error = RotateKeysErrorMsg::SignerSetNotReady { num_ready, num_required };
                return Err(error.into_error(req_ctx, self));
            }
        }

        // 8. That there are no other rotate-keys contract calls with these same
        //    details already confirmed on the canonical Stacks blockchain.
        let key_rotation_exists_fut = db.key_rotation_exists(
            &req_ctx.stacks_chain_tip,
            &self.new_keys,
            &self.aggregate_key,
            self.signatures_required,
        );
        if key_rotation_exists_fut.await? {
            return Err(RotateKeysErrorMsg::KeyRotationExists.into_error(req_ctx, self));
        }

        Ok(())
    }
}

/// A struct for a validation error containing all the necessary context.
#[derive(Debug)]
pub struct RotateKeysValidationError {
    /// The specific error that happened during validation.
    pub error: RotateKeysErrorMsg,
    /// The additional information that was used when trying to
    /// validate the rotate-keys contract call. This includes the
    /// public key of the signer that was attempting to generate the
    /// transaction.
    pub context: ReqContext,
    /// The specific transaction that was being validated.
    pub tx: RotateKeysV1,
}

impl std::fmt::Display for RotateKeysValidationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // TODO(191): Add the other variables to the error message.
        self.error.fmt(f)
    }
}

impl std::error::Error for RotateKeysValidationError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.error)
    }
}

/// The responses for validation of a rotate-keys smart contract call
/// transactions.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum RotateKeysErrorMsg {
    /// The smart contract deployer is fixed, so this should always match.
    #[error("The deployer in the transaction does not match the expected deployer")]
    DeployerMismatch,
    /// The signer set does not match the latest values, which could be
    /// from a DKG or from a bootstrap signer set.
    #[error("the signer set does not match the latest values")]
    SignerSetMismatch,
    /// The registry key does not match the active rotation target.
    #[error("the registry key does not match the active rotation target")]
    AggregateKeyMismatch,
    /// The number of required signatures does not match the latest values,
    /// which could be from a DKG or from a bootstrap signer set.
    #[error("the number of required signatures does not match the latest values")]
    SignaturesRequiredMismatch,
    /// There is already a key rotation with the same details.
    #[error("there is already a key rotation with the same details")]
    KeyRotationExists,
    /// The registry already contains the signer set and threshold.
    #[error("the registry already contains the signer set and threshold")]
    RegistryUpToDate,
    /// This happens when too few members sent recent readiness messages.
    #[error(
        "too few members of the new signer set are ready; ready: {num_ready}, required: {num_required}"
    )]
    SignerSetNotReady {
        /// The number of members of the new signer set that are ready.
        num_ready: usize,
        /// The number of members of the new signer set that must be ready.
        num_required: usize,
    },
    /// The aggregate key is known but the associated secret shares have
    /// not passed verification.
    #[error("the shares associated with the aggregate key have not passes verification")]
    DkgSharesNotVerified,
}

impl RotateKeysErrorMsg {
    // TODO: We shouldn't accept references just to clone them; this was the smaller change to
    // make right now for handling epoch 3.3 and stacks-core 3.2.0.0.2.
    fn into_error(self, ctx: &ReqContext, tx: &RotateKeysV1) -> Error {
        Error::RotateKeysValidation(Box::new(RotateKeysValidationError {
            error: self,
            context: ctx.clone(),
            tx: tx.clone(),
        }))
    }
}

/// A wrapper type for smart contract deployment that implements
/// AsTxPayload.
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
#[cfg_attr(feature = "testing", derive(fake::Dummy))]
pub enum SmartContract {
    /// The sbtc-registry contract. This contract needs to be deployed
    /// before any other contract.
    SbtcRegistry,
    /// The sbtc-token contract. This contract needs to be deployed right
    /// after the sbtc-registry contract.
    SbtcToken,
    /// The sbtc-deposit contract. Can be deployed after the sbtc-token
    /// contract.
    SbtcDeposit,
    /// The sbtc-withdrawal contract. Can be deployed after the sbtc-token
    /// contract.
    SbtcWithdrawal,
    /// The sbtc-bootstrap-signers contract. Can be deployed after the
    /// sbtc-token contract.
    SbtcBootstrapSigners,
}

impl std::fmt::Display for SmartContract {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.contract_name())
    }
}

impl AsTxPayload for SmartContract {
    fn tx_payload(&self) -> TransactionPayload {
        // The variables below are all effectively constant. Since we
        // exercise this code path in our tests, we know that this will
        // never panic in production.

        // The ContractName::from calls are more dangerous than they
        // appear. Under the hood they call their TryFrom::try_from
        // implementation and then unwraps them(!).
        let name = ContractName::from(self.contract_name());
        // StacksString::from_str checks that string characters are ascii
        // and printable.
        let code_body = StacksString::from_str(self.contract_body())
            .expect("BUG! the clarity contracts source is invalid");

        let contract = TransactionSmartContract { name, code_body };
        TransactionPayload::SmartContract(contract, None)
    }
    fn post_conditions(&self) -> StacksTxPostConditions {
        StacksTxPostConditions {
            post_condition_mode: TransactionPostConditionMode::Allow,
            post_conditions: Vec::new(),
        }
    }
}

impl SmartContract {
    /// The name of the clarity smart contract that relates to this struct.
    pub const fn contract_name(self) -> &'static str {
        match self {
            SmartContract::SbtcToken => "sbtc-token",
            SmartContract::SbtcRegistry => "sbtc-registry",
            SmartContract::SbtcDeposit => "sbtc-deposit",
            SmartContract::SbtcWithdrawal => "sbtc-withdrawal",
            SmartContract::SbtcBootstrapSigners => "sbtc-bootstrap-signers",
        }
    }

    /// The actual body of the clarity contract.
    pub const fn contract_body(self) -> &'static str {
        match self {
            SmartContract::SbtcToken => {
                include_str!("../../../contracts/contracts/sbtc-token.clar")
            }
            SmartContract::SbtcRegistry => {
                include_str!("../../../contracts/contracts/sbtc-registry.clar")
            }
            SmartContract::SbtcDeposit => {
                include_str!("../../../contracts/contracts/sbtc-deposit.clar")
            }
            SmartContract::SbtcWithdrawal => {
                include_str!("../../../contracts/contracts/sbtc-withdrawal.clar")
            }
            SmartContract::SbtcBootstrapSigners => {
                include_str!("../../../contracts/contracts/sbtc-bootstrap-signers.clar")
            }
        }
    }

    /// Check whether this smart contract has been deployed.
    pub async fn is_deployed<S>(&self, stacks: &S, deployer: &StacksAddress) -> Result<bool, Error>
    where
        S: StacksInteract + Send + Sync,
    {
        let contract_name = self.contract_name();
        let contract_source = stacks.get_contract_source(deployer, contract_name).await;

        // If we get an Ok response then we know the contract has been
        // deployed already and we can return early. If we get a 404
        // response then we know the contract has not been deployed yet,
        // and we can proceed with deploying it.
        match contract_source {
            Ok(_) => Ok(true),
            Err(Error::StacksNodeResponse(error))
                if error.status() == Some(reqwest::StatusCode::NOT_FOUND) =>
            {
                Ok(false)
            }
            Err(err) => Err(err),
        }
    }

    /// Validates that The contract is not already deployed on the chain.
    pub async fn validate<C>(&self, ctx: &C, req_ctx: &ReqContext) -> Result<(), Error>
    where
        C: Context + Send + Sync,
    {
        let stacks = ctx.get_stacks_client();
        if self.is_deployed(&stacks, &req_ctx.deployer).await? {
            return Err(Error::ContractAlreadyDeployed(self.contract_name()));
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use fake::Fake as _;
    use secp256k1::SECP256K1;
    use secp256k1::SecretKey;

    use crate::config::NetworkKind;
    use crate::stacks::wallet::MultisigTx;
    use crate::storage::DbWrite as _;
    use crate::storage::model::KeyRotationEvent;
    use crate::storage::model::StacksBlockHash;
    use crate::storage::model::StacksTxId;
    use crate::testing::context::BuildContext as _;
    use crate::testing::context::ConfigureMockedClients as _;
    use crate::testing::context::ConfigureSettings as _;
    use crate::testing::context::ConfigureStorage as _;
    use crate::testing::context::TestContext;
    use crate::testing::get_rng;

    use super::*;

    /// Cap the readiness threshold at the signer set's size.
    #[test_case::test_case(2, 4, 3; "below the signer set size")]
    #[test_case::test_case(2, 3, 3; "at the signer set size")]
    #[test_case::test_case(3, 3, 3; "capped at the signer set size")]
    fn num_ready_signers_required_adds_a_capped_margin(
        signatures_required: u16,
        num_signers: usize,
        num_required: usize,
    ) {
        let mut rng = get_rng();
        let new_keys: BTreeSet<PublicKey> =
            std::iter::repeat_with(|| fake::Faker.fake_with_rng(&mut rng))
                .take(num_signers)
                .collect();
        let rotate_keys = RotateKeysV1 {
            new_keys,
            aggregate_key: fake::Faker.fake_with_rng::<PublicKey, _>(&mut rng).into(),
            deployer: StacksAddress::burn_address(false),
            signatures_required,
        };
        assert_eq!(rotate_keys.num_ready_signers_required(), num_required);
    }

    #[test]
    fn deposit_contract_call_creation() {
        // This is to check that this function doesn't implicitly panic. If
        // it doesn't panic now, it can never panic at runtime.
        let call = CompleteDepositV1 {
            outpoint: OutPoint::null(),
            amount: 15000,
            recipient: PrincipalData::from(StacksAddress::burn_address(true)),
            deployer: StacksAddress::burn_address(false),
            sweep_txid: BitcoinTxId::from([0; 32]),
            sweep_block_hash: BitcoinBlockHash::from([0; 32]),
            sweep_block_height: 7u64.into(),
        };

        let _ = call.as_contract_call();
    }

    #[test]
    fn withdrawal_accept_contract_call_creation() {
        // This is to check that this function doesn't implicitly panic. If
        // it doesn't panic now, it can never panic at runtime.
        let call = AcceptWithdrawalV1 {
            id: QualifiedRequestId {
                request_id: 43,
                txid: StacksTxId::from([0; 32]),
                block_hash: StacksBlockHash::from([0; 32]),
            },
            outpoint: OutPoint::null(),
            tx_fee: 125,
            signer_bitmap: 0,
            deployer: StacksAddress::burn_address(false),
            sweep_block_hash: BitcoinBlockHash::from([0; 32]),
            sweep_block_height: 7u64.into(),
        };

        let _ = call.as_contract_call();
    }

    #[test]
    fn reject_withdrawal_contract_call_creation() {
        // This is to check that this function doesn't implicitly panic. If
        // it doesn't panic now, it can never panic at runtime.
        let call = RejectWithdrawalV1 {
            id: QualifiedRequestId {
                request_id: 1,
                txid: StacksTxId::from([0; 32]),
                block_hash: StacksBlockHash::from([0; 32]),
            },
            signer_bitmap: 0,
            deployer: StacksAddress::burn_address(false),
        };

        let _ = call.as_contract_call();
    }

    #[test]
    fn rotate_keys_wrapper_contract_call_creation() {
        // This is to check that the RotateKeysV1::list_data_type function
        // doesn't panic. If it doesn't panic now, it can never panic at
        // runtime.
        let _ = RotateKeysV1::list_data_type();

        let mut rng = get_rng();
        let secret_keys = [
            SecretKey::new(&mut rng),
            SecretKey::new(&mut rng),
            SecretKey::new(&mut rng),
        ];
        let public_keys = secret_keys.map(|sk| sk.public_key(SECP256K1).into());
        let wallet = SignerWallet::new(&public_keys, 2, NetworkKind::Testnet, 0).unwrap();
        let deployer = StacksAddress::burn_address(false);
        let aggregate_key: PublicKey = fake::Faker.fake_with_rng(&mut rng);

        let call = RotateKeysV1::new(&wallet, deployer, &aggregate_key);

        // This is to check that this function doesn't implicitly panic. If
        // it doesn't panic now, it can never panic at runtime.
        let _ = call.as_contract_call();
    }

    #[test]
    fn v2_rotate_keys_uses_block_hash_registry_encoding() {
        let block_hash = BitcoinBlockHash::from([42; 32]);
        let call = RotateKeysV1 {
            new_keys: BTreeSet::new(),
            aggregate_key: RegistryKey::V2(block_hash),
            deployer: StacksAddress::burn_address(false),
            signatures_required: 1,
        };

        let args = call.as_contract_args();
        let ClarityValue::Sequence(SequenceData::Buffer(buffer)) = &args[1] else {
            panic!("aggregate-key argument must be a buffer");
        };
        assert_eq!(buffer.data, RegistryKey::V2(block_hash).to_bytes());
        assert_eq!(buffer.data[0], 0xff);
        assert_eq!(&buffer.data[1..], block_hash.into_bytes());
    }

    #[tokio::test]
    async fn v2_rotate_keys_loads_the_configured_key_set_without_dkg() {
        let activation_height = BitcoinBlockHeight::from(100_u64);
        let context = TestContext::builder()
            .with_in_memory_storage()
            .with_mocked_clients()
            .modify_settings(|settings| {
                settings.signer.v2_signing_block_height = Some(activation_height);
                settings.signer.dkg_disable_block_height = Some(activation_height);
            })
            .build();

        let block_ref = BitcoinBlockRef {
            block_hash: [42; 32].into(),
            block_height: activation_height,
        };
        let rotate_keys = RotateKeysV1::load(&context, &block_ref).await.unwrap();
        let config = &context.config().signer;

        assert_eq!(rotate_keys.new_keys, config.bootstrap_signing_set);
        assert_eq!(
            rotate_keys.aggregate_key,
            RegistryKey::V2(block_ref.block_hash)
        );
        assert_eq!(
            rotate_keys.signatures_required,
            config.bootstrap_signatures_required
        );
    }

    #[tokio::test]
    async fn rotate_keys_uses_dkg_after_v2_signing_activation() {
        let v2_activation_height = BitcoinBlockHeight::from(100_u64);
        let block_ref = BitcoinBlockRef {
            block_hash: [42; 32].into(),
            block_height: v2_activation_height,
        };
        let mut rng = get_rng();
        let mut shares: crate::storage::model::EncryptedDkgShares =
            fake::Faker.fake_with_rng(&mut rng);
        shares.dkg_shares_status = DkgSharesStatus::Verified;

        let context = TestContext::builder()
            .with_in_memory_storage()
            .with_mocked_clients()
            .modify_settings(|settings| {
                settings.signer.v2_signing_block_height = Some(v2_activation_height);
                settings.signer.dkg_disable_block_height = Some(u64::MAX.into());
            })
            .build();
        context
            .get_storage_mut()
            .write_encrypted_dkg_shares(&shares)
            .await
            .unwrap();

        let rotate_keys = RotateKeysV1::load(&context, &block_ref).await.unwrap();

        assert_eq!(rotate_keys.aggregate_key, shares.aggregate_key.into());
        assert_eq!(rotate_keys.new_keys, shares.signer_set_public_keys());
        assert_eq!(
            rotate_keys.signatures_required,
            shares.signature_share_threshold
        );
    }

    #[test]
    fn registry_match_depends_only_on_the_signer_set_and_threshold() {
        let mut rng = get_rng();
        let signer_set = (0..3)
            .map(|_| fake::Faker.fake_with_rng(&mut rng))
            .collect::<BTreeSet<PublicKey>>();
        let target = RotateKeysV1 {
            new_keys: signer_set.clone(),
            aggregate_key: RegistryKey::V2([1; 32].into()),
            deployer: crate::config::Settings::new_from_default_config()
                .unwrap()
                .signer
                .deployer,
            signatures_required: 2,
        };
        let current = SignerSetInfo {
            signer_set,
            aggregate_key: RegistryKey::V2([2; 32].into()),
            signatures_required: 2,
        };

        // A different v2 rotation identifier does not call for a rotation.
        assert!(target.matches_registry(Some(&current)));

        // Neither does crossing the activation height with a v1 key in the
        // registry.
        let current_v1 = SignerSetInfo {
            aggregate_key: fake::Faker.fake_with_rng::<PublicKey, _>(&mut rng).into(),
            ..current.clone()
        };
        assert!(target.matches_registry(Some(&current_v1)));

        // A change to the signer set or threshold does.
        let mut changed_set = current.clone();
        changed_set.signer_set.pop_first();
        assert!(!target.matches_registry(Some(&changed_set)));

        let changed_threshold = SignerSetInfo {
            signatures_required: 3,
            ..current
        };
        assert!(!target.matches_registry(Some(&changed_threshold)));

        // As does a registry with no signer set yet.
        assert!(!target.matches_registry(None));
    }

    /// After v2 activation the signers reject a rotation that would leave
    /// the registry's signer set and threshold unchanged.
    #[tokio::test]
    async fn v2_rotate_keys_validation_rejects_a_rotation_that_changes_nothing() {
        let activation_height = BitcoinBlockHeight::from(100_u64);
        let context = TestContext::builder()
            .with_in_memory_storage()
            .with_mocked_clients()
            .modify_settings(|settings| {
                settings.signer.v2_signing_block_height = Some(activation_height);
                settings.signer.dkg_disable_block_height = Some(activation_height);
            })
            .build();
        let config = &context.config().signer;

        let chain_tip = BitcoinBlockRef {
            block_hash: [42; 32].into(),
            block_height: activation_height,
        };
        let req_ctx = ReqContext {
            chain_tip,
            stacks_chain_tip: [43; 32].into(),
            context_window: 10,
            origin: config.public_key(),
            signatures_required: config.bootstrap_signatures_required,
            deployer: config.deployer.clone(),
        };
        let rotate_keys = RotateKeysV1::load(&context, &chain_tip).await.unwrap();

        // The registry has the configured signer set and threshold, so
        // this rotation changes nothing.
        context
            .state()
            .update_registry_signer_set_info(SignerSetInfo {
                aggregate_key: RegistryKey::V2([7; 32].into()),
                signer_set: config.bootstrap_signing_set.clone(),
                signatures_required: config.bootstrap_signatures_required,
            });
        let error = rotate_keys.validate(&context, &req_ctx).await.unwrap_err();
        std::assert_matches!(
            error,
            Error::RotateKeysValidation(error)
                if matches!(error.error, RotateKeysErrorMsg::RegistryUpToDate)
        );
    }

    #[test_case::test_case(SmartContract::SbtcBootstrapSigners; "sbtc-bootstrap")]
    #[test_case::test_case(SmartContract::SbtcRegistry; "sbtc-registry")]
    #[test_case::test_case(SmartContract::SbtcDeposit; "sbtc-deposit")]
    #[test_case::test_case(SmartContract::SbtcWithdrawal; "sbtc-withdrawal")]
    #[test_case::test_case(SmartContract::SbtcToken; "sbtc-token")]
    fn smart_contract_deploy_payloads_dont_panic(smart_contract: SmartContract) {
        // This is to check that this function doesn't implicitly panic. If
        // it doesn't panic now, it can never panic at runtime.
        let _ = smart_contract.tx_payload();
    }

    #[test]
    fn stx_transfer_is_sent_from_the_origin_wallet() {
        let network = NetworkKind::Testnet;
        let origin_wallet = SignerWallet::new(&random_keys(3), 2, network, 0).unwrap();
        let transfer = StxTransferV1 {
            origin: origin_wallet.address().clone(),
            recipient: StacksAddress::burn_address(false),
            amount: 1_000,
        };

        let tx = MultisigTx::new_tx(&transfer, &origin_wallet, 100);
        let tx = tx.tx();

        assert_eq!(tx.origin_address(), transfer.origin);
        assert!(tx.post_conditions.is_empty());
        let TransactionPayload::TokenTransfer(recipient, amount, _) = &tx.payload else {
            panic!("expected a token transfer payload");
        };
        assert_eq!(*recipient, PrincipalData::from(transfer.recipient.clone()));
        assert_eq!(*amount, transfer.amount);
    }

    #[test_case::test_case(0, 0, None; "empty")]
    #[test_case::test_case(10_000_000, 0, None; "at-minimum")]
    #[test_case::test_case(10_000_001, 0, Some(8_900_001); "just-above-minimum")]
    #[test_case::test_case(20_000_000, 10_000_000, Some(18_900_000); "locked-stx-excluded")]
    #[test_case::test_case(11_684_940_000, 0, Some(11_683_840_000); "mainnet-sized")]
    fn stx_recovery_amount_keeps_a_reserve(balance: u128, locked: u128, expected: Option<u64>) {
        let account = AccountInfo {
            balance,
            locked,
            unlock_height: 0u64.into(),
            nonce: 0,
        };
        assert_eq!(StxTransferV1::recovery_amount(&account), expected);
    }

    fn random_keys(count: usize) -> BTreeSet<PublicKey> {
        let mut rng = get_rng();
        std::iter::repeat_with(|| fake::Faker.fake_with_rng(&mut rng))
            .take(count)
            .collect()
    }

    /// The origin signer set, and the one the signer has stored for it.
    #[derive(Clone, Copy)]
    enum OriginKeys {
        /// Both include this signer's key.
        WithSigner,
        /// Both exclude this signer's key.
        WithoutSigner,
        /// The stored signer set does not match the origin address.
        Mismatched,
    }

    /// A transfer of 10 STX and the context for it.
    async fn stx_transfer_setup(
        balance: u128,
        locked: u128,
        keys: OriginKeys,
    ) -> (impl Context, StxTransferV1) {
        let mut rng = get_rng();
        let ctx = TestContext::builder()
            .with_in_memory_storage()
            .with_mocked_clients()
            .build();
        let network = ctx.config().signer.network;

        let mut with_signer = random_keys(2);
        with_signer.insert(ctx.config().signer.public_key());
        // The origin address comes from `origin_keys`, and the stored
        // rotation holds `stored_keys`; they differ only for `Mismatched`.
        let (origin_keys, stored_keys) = match keys {
            OriginKeys::WithSigner => (with_signer.clone(), with_signer),
            OriginKeys::WithoutSigner => {
                let keys = random_keys(3);
                (keys.clone(), keys)
            }
            OriginKeys::Mismatched => (with_signer, random_keys(3)),
        };
        let origin = SignerWallet::new(&origin_keys, 2, network, 0)
            .unwrap()
            .address()
            .clone();

        // The registry overlaps the origin, as after a rotation.
        let mut registry_keys = origin_keys.clone();
        registry_keys.extend(random_keys(1));
        ctx.state().update_registry_signer_set_info(SignerSetInfo {
            aggregate_key: fake::Faker.fake_with_rng(&mut rng),
            signer_set: registry_keys,
            signatures_required: 2,
        });
        let recipient = SignerWallet::load(&ctx).await.unwrap().address().clone();
        ctx.state()
            .current_signer_set()
            .replace_signers(origin_keys.clone());

        let rotation = KeyRotationEvent {
            address: PrincipalData::from(origin.clone()).into(),
            signer_set: stored_keys.into_iter().collect(),
            signatures_required: 2,
            ..fake::Faker.fake_with_rng(&mut rng)
        };
        ctx.get_storage_mut()
            .write_rotate_keys_transaction(&rotation)
            .await
            .unwrap();

        ctx.with_stacks_client(|client| {
            client.expect_get_account().returning(move |_| {
                Box::pin(std::future::ready(Ok(AccountInfo {
                    balance,
                    locked,
                    unlock_height: 0u64.into(),
                    nonce: 0,
                })))
            });
        })
        .await;

        let transfer = StxTransferV1 {
            origin,
            recipient,
            amount: 10_000_000,
        };
        (ctx, transfer)
    }

    #[test_case::test_case(|_| {}, OriginKeys::WithSigner, 11_100_000, 0, None; "valid")]
    #[test_case::test_case(|t| t.recipient = StacksAddress::burn_address(false), OriginKeys::WithSigner, 11_100_000, 0,
        Some(StxTransferErrorMsg::RecipientMismatch); "recipient-not-current-principal")]
    #[test_case::test_case(|t| t.origin = t.recipient.clone(), OriginKeys::WithSigner, 11_100_000, 0,
        Some(StxTransferErrorMsg::OriginIsRecipient); "origin-is-recipient")]
    #[test_case::test_case(|t| t.origin = StacksAddress::burn_address(false), OriginKeys::WithSigner, 11_100_000, 0,
        Some(StxTransferErrorMsg::UnknownOrigin); "unknown-origin")]
    #[test_case::test_case(|_| {}, OriginKeys::Mismatched, 11_100_000, 0,
        Some(StxTransferErrorMsg::OriginAddressMismatch); "origin-address-mismatch")]
    #[test_case::test_case(|_| {}, OriginKeys::WithoutSigner, 11_100_000, 0,
        Some(StxTransferErrorMsg::NotInOriginSignerSet); "signer-not-in-origin-set")]
    #[test_case::test_case(|_| {}, OriginKeys::WithSigner, 11_099_999, 0,
        Some(StxTransferErrorMsg::AmountMismatch); "balance-one-short")]
    #[test_case::test_case(|_| {}, OriginKeys::WithSigner, 11_100_001, 0,
        Some(StxTransferErrorMsg::AmountMismatch); "balance-one-over")]
    #[test_case::test_case(|_| {}, OriginKeys::WithSigner, 11_100_000, 5_000_000, None;
        "locked-stx-excluded")]
    #[test_case::test_case(|_| {}, OriginKeys::WithSigner, 10_000_000, 0,
        Some(StxTransferErrorMsg::AmountMismatch); "balance-at-minimum")]
    #[tokio::test]
    async fn stx_transfer_validation(
        mutate: fn(&mut StxTransferV1),
        keys: OriginKeys,
        balance: u128,
        locked: u128,
        expected: Option<StxTransferErrorMsg>,
    ) {
        let (ctx, mut transfer) = stx_transfer_setup(balance, locked, keys).await;
        mutate(&mut transfer);

        let result = transfer.validate(&ctx, STX_RECOVERY_TX_FEE_USTX).await;
        match expected {
            None => result.unwrap(),
            Some(expected) => match result.unwrap_err() {
                Error::StxTransferValidation(error, _) => assert_eq!(error, expected),
                error => panic!("unexpected error: {error}"),
            },
        }
    }

    #[tokio::test]
    async fn stx_transfer_validation_needs_a_reachable_threshold() {
        let (ctx, transfer) = stx_transfer_setup(11_100_000, 0, OriginKeys::WithSigner).await;
        let signer_set = ctx.state().current_signer_set();
        signer_set.replace_signers([ctx.config().signer.public_key()].into());

        match transfer
            .validate(&ctx, STX_RECOVERY_TX_FEE_USTX)
            .await
            .unwrap_err()
        {
            Error::StxTransferValidation(error, _) => {
                assert_eq!(error, StxTransferErrorMsg::ThresholdNotReachable)
            }
            error => panic!("unexpected error: {error}"),
        }
    }

    #[tokio::test]
    async fn stx_transfer_validation_ignores_reachable_non_registry_signers() {
        let (ctx, mut transfer) = stx_transfer_setup(11_100_000, 0, OriginKeys::WithSigner).await;
        // Only this signer's origin key is in the registry; the rest are P2P-only.
        let mut rng = get_rng();
        ctx.state().update_registry_signer_set_info(SignerSetInfo {
            aggregate_key: fake::Faker.fake_with_rng(&mut rng),
            signer_set: [ctx.config().signer.public_key()]
                .into_iter()
                .chain(random_keys(2))
                .collect(),
            signatures_required: 2,
        });
        transfer.recipient = SignerWallet::load(&ctx).await.unwrap().address().clone();

        match transfer
            .validate(&ctx, STX_RECOVERY_TX_FEE_USTX)
            .await
            .unwrap_err()
        {
            Error::StxTransferValidation(error, _) => {
                assert_eq!(error, StxTransferErrorMsg::ThresholdNotReachable)
            }
            error => panic!("unexpected error: {error}"),
        }
    }

    #[tokio::test]
    async fn stx_transfer_validation_needs_the_fixed_fee() {
        let (ctx, transfer) = stx_transfer_setup(11_100_000, 0, OriginKeys::WithSigner).await;
        let fee = STX_RECOVERY_TX_FEE_USTX - 1;

        match transfer.validate(&ctx, fee).await.unwrap_err() {
            Error::StxTransferValidation(error, _) => {
                assert_eq!(error, StxTransferErrorMsg::FeeMismatch)
            }
            error => panic!("unexpected error: {error}"),
        }
    }
}
