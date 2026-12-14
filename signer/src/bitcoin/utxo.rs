//! Utxo management and transaction construction

use std::collections::BTreeMap;
use std::collections::BTreeSet;
use std::collections::HashSet;
use std::num::NonZeroU64;
use std::sync::LazyLock;

use bitcoin::Amount;
use bitcoin::OutPoint;
use bitcoin::ScriptBuf;
use bitcoin::Sequence;
use bitcoin::TapLeafHash;
use bitcoin::TapSighash;
use bitcoin::TapSighashType;
use bitcoin::Transaction;
use bitcoin::TxIn;
use bitcoin::TxOut;
use bitcoin::Txid;
use bitcoin::Weight;
use bitcoin::Witness;
use bitcoin::absolute::LockTime;
use bitcoin::consensus::Encodable as _;
use bitcoin::script::PushBytesBuf;
use bitcoin::sighash::Prevouts;
use bitcoin::sighash::SighashCache;
use bitcoin::taproot::LeafVersion;
use bitcoin::taproot::NodeInfo;
use bitcoin::taproot::Signature;
use bitcoin::taproot::TaprootSpendInfo;
use bitcoin::transaction::Version;
use bitvec::array::BitArray;
use bitvec::field::BitField as _;
use prost::Message as _;
use sbtc::SignerKeySet;
use sbtc::deposits::DepositScriptInputsV2;
use sbtc::idpack::BitmapSegmenter;
use sbtc::idpack::Decodable as _;
use sbtc::idpack::Encodable as _;
use sbtc::idpack::Segmenter as _;
use sbtc::idpack::Segments;
use secp256k1::SECP256K1;
use secp256k1::XOnlyPublicKey;
use serde::Deserialize;
use serde::Serialize;

use crate::DEPOSIT_DUST_LIMIT;
use crate::MAX_BITCOIN_BLOCK_VSIZE;
use crate::MAX_DEPOSITS_PER_BITCOIN_PACKAGE;
use crate::MAX_MEMPOOL_PACKAGE_TX_COUNT;
use crate::MAX_WITHDRAWALS_PER_BITCOIN_PACKAGE;
use crate::bitcoin::op_return::FeeAssessmentMethod;
use crate::bitcoin::op_return::OpReturnVersion;
use crate::bitcoin::packaging::Weighted;
use crate::bitcoin::packaging::compute_optimal_packages;
use crate::bitcoin::rpc::BitcoinTxInfo;
use crate::context::Context;
use crate::context::SbtcLimits;
use crate::error::Error;
use crate::keys::PublicKey;
use crate::keys::PublicKeyXOnly;
use crate::keys::SignerScriptPubKey as _;
use crate::proto;
use crate::stacks::api::SignerSetInfo;
use crate::storage::DbRead as _;
use crate::storage::model;
use crate::storage::model::BitcoinTxId;
use crate::storage::model::KeySetId;
use crate::storage::model::QualifiedRequestId;
use crate::storage::model::ScriptPubKey;
use crate::storage::model::SignerVotes;
use crate::storage::model::StacksBlockHash;
use crate::storage::model::StacksPrincipal;
use crate::storage::model::StacksTxId;
use crate::storage::model::TaprootScriptHash;
use crate::storage::model::TxOutput;
use crate::storage::model::TxOutputType;
use crate::storage::model::TxPrevout;
use crate::storage::model::TxPrevoutType;
use crate::storage::model::WithdrawalTxOutput;

/// The minimum incremental fee rate in sats per virtual byte for RBF
/// transactions.
const DEFAULT_INCREMENTAL_RELAY_FEE_RATE: f64 =
    bitcoin::policy::DEFAULT_INCREMENTAL_RELAY_FEE as f64 / 1000.0;

/// This constant represents the virtual size (in vBytes) of a BTC
/// transaction that includes two inputs and one output. The inputs consist
/// of the signers' input UTXO and a UTXO for a deposit request. The output
/// is the signers' new UTXO. The deposit request is such that the sweep
/// transaction has the largest size of solo deposit sweep transactions.
pub const SOLO_DEPOSIT_TX_VSIZE: f64 = 249.0;

/// This constant represents the virtual size (in vBytes) of a BTC
/// transaction servicing only one withdrawal request, except the
/// withdrawal output is not in the transaction. This way the sweep
/// transaction's OP_RETURN output is the right size, and we can handle the
/// variability of output sizes. The signers' input is a v1 key-path input.
pub const BASE_WITHDRAWAL_TX_VSIZE: f64 = 137.0;

/// The absolute maximum virtual size (in vBytes) of a BTC transaction
/// excluding withdrawal outputs and deposit inputs.
///
/// The package-size limiter needs a hard bound for every valid key set. A v2
/// script-path signer input for a 16-of-16 key set has a weight of 1788 weight
/// units, or 447 vBytes.
pub const ABSOLUTE_MAX_BASE_TX_VSIZE: f64 = BASE_TX_VSIZE_WITHOUT_SIGNER_INPUT + 447.0;

/// The virtual size (in vBytes) of the parts of a sweep transaction that
/// don't depend on its requests or its signers' input: the transaction
/// overhead, the signers' new output, and the largest OP_RETURN output.
/// Adding a v1 key-path signers' input gives [`BASE_WITHDRAWAL_TX_VSIZE`].
pub const BASE_TX_VSIZE_WITHOUT_SIGNER_INPUT: f64 = 79.25;

/// It appears that bitcoin-core tracks fee rates in sats per kilo-vbyte
/// (or BTC per kilo-vbyte). Since we work in sats per vbyte, this constant
/// is the smallest detectable increment for bumping the fee rate in sats
/// per vbyte.
const SATS_PER_VBYTE_INCREMENT: f64 = 0.001;

/// The OP_RETURN header size (magic bytes + version)
const OP_RETURN_HEADER_SIZE: usize = 3;

/// The maximum total size of an OP_RETURN output
const OP_RETURN_MAX_SIZE: usize = 80;

/// Per-item protobuf overhead when an `OutPoint` or `QualifiedRequestId`
/// is embedded as an element of a `repeated` field inside `TxRequestIds`.
///
/// Each element in a protobuf `repeated` message field incurs a 1-byte
/// field tag and a length-delimiting varint. Both `OutPoint` and
/// `QualifiedRequestId` encode to fewer than 128 bytes, so the length
/// varint is always 1 byte, giving 2 bytes of overhead total.
pub const PROTOBUF_ENCODED_SIZE_OVERHEAD: usize = 2;

/// The available size for encoded withdrawal IDs in OP_RETURN
pub(super) const OP_RETURN_AVAILABLE_SIZE: usize = OP_RETURN_MAX_SIZE - OP_RETURN_HEADER_SIZE;

/// A dummy Schnorr signature.
static DUMMY_SIGNATURE: LazyLock<Signature> = LazyLock::new(|| Signature {
    signature: secp256k1::schnorr::Signature::from_slice(&[0; 64]).unwrap(),
    sighash_type: TapSighashType::All,
});

/// A dummy Schnorr signature for v2 signing.
static V2_DUMMY_SIGNATURE: LazyLock<Signature> = LazyLock::new(|| Signature {
    signature: secp256k1::schnorr::Signature::from_slice(&[0; 64]).unwrap(),
    sighash_type: TapSighashType::Default,
});

/// Describes the fees for a transaction package.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct Fees {
    /// The total fee paid in sats for the transaction package.
    pub total: u64,
    /// The size of the transaction package in virtual bytes.
    vsize: NonZeroU64,
}

impl Fees {
    /// Create a new [`Fees`] instance.
    ///
    /// This function will return an error if the total fees are greater
    /// than the maximum amount of bitcoin, or if the vsize is greater than
    /// the maximum bitcoin block vsize. We strongly suspect that something
    /// has gone wrong if these limits are exceeded.
    pub fn new(total: u64, vsize: u64) -> Result<Self, Error> {
        if total > Amount::MAX_MONEY.to_sat() {
            return Err(Error::InvalidLastFee { total, vsize });
        }

        let Some(vsize) = NonZeroU64::new(vsize) else {
            return Err(Error::InvalidLastFee { total, vsize });
        };

        if vsize.get() > MAX_BITCOIN_BLOCK_VSIZE {
            return Err(Error::InvalidLastFee { total, vsize: vsize.get() });
        }

        Ok(Self { total, vsize })
    }

    /// Create a new [`Fees`] instance.
    #[cfg(any(test, feature = "testing"))]
    pub fn new_unchecked(total: u64, vsize: u64) -> Self {
        let vsize = NonZeroU64::new(vsize).unwrap();
        Self { total, vsize }
    }

    /// Compute the fee rate, in sats per vbyte.
    pub fn rate(&self) -> f64 {
        self.total as f64 / self.vsize.get() as f64
    }
}

/// A trait for getting the fees for a given instance.
pub trait GetFees {
    /// Get the [`Fees`] for this instance. If the basis for fee calculation is
    /// not available, this function should return `None`.
    fn get_fees(&self) -> Result<Option<Fees>, Error>;
}

/// Filter out the deposit and withdrawal requests that do not meet the
/// vote, amount or fee requirements.
pub struct RequestPreprocessor<'a> {
    /// The current sBTC limits on deposits and withdrawals.
    sbtc_limits: &'a SbtcLimits,
    /// The current market fee rate in sat/vByte.
    fee_rate: f64,
    /// The total fee amount and the fee rate for the last transaction that
    /// used this UTXO as an input.
    last_fees: Option<Fees>,
    /// The virtual size of the signers' input.
    signer_input_vsize: f64,
    /// The maximum number of votes against a request can have.
    max_votes_against: u32,
    /// The signers that can sign for the signers' UTXO. The packager drops
    /// requests that leave it without enough signers, so we skip them
    /// here too.
    signer_utxo_signers: InputSigners,
    /// The largest virtual size of a signer input in the transaction package.
    max_signer_input_vsize: f64,
    /// The largest virtual-size contribution from a candidate request.
    max_request_vsize: u64,
    /// The rule used to apportion transaction fees to requests.
    fee_assessment_method: FeeAssessmentMethod,
}

impl<'a> RequestPreprocessor<'a> {
    /// Create a new [`DepositFilter`] instance.
    #[cfg(any(test, feature = "testing"))]
    pub fn new(sbtc_limits: &'a SbtcLimits, fee_rate: f64, last_fees: Option<Fees>) -> Self {
        Self {
            sbtc_limits,
            fee_rate,
            last_fees,
            // At this time, this function is only used to test v1
            // functionality, so we assume a v1 signers' input.
            signer_input_vsize: BASE_WITHDRAWAL_TX_VSIZE - BASE_TX_VSIZE_WITHOUT_SIGNER_INPUT,
            max_votes_against: u32::MAX,
            signer_utxo_signers: InputSigners::unconstrained(),
            max_signer_input_vsize: BASE_WITHDRAWAL_TX_VSIZE - BASE_TX_VSIZE_WITHOUT_SIGNER_INPUT,
            max_request_vsize: 0,
            fee_assessment_method: FeeAssessmentMethod::Proportional,
        }
    }

    /// Return the virtual size used to determine whether a request can pay
    /// its assessed fee.
    ///
    /// Proportional fees use the request's solo-sweep size. Even fees use the
    /// largest signer input and request among the package candidates because a
    /// request can share a transaction with a larger request and therefore pay
    /// a larger share than its own solo-sweep fee.
    fn solo_tx_vsize(&self, request_vsize: u64) -> f64 {
        match self.fee_assessment_method {
            FeeAssessmentMethod::Proportional => {
                BASE_TX_VSIZE_WITHOUT_SIGNER_INPUT + self.signer_input_vsize + request_vsize as f64
            }
            FeeAssessmentMethod::Even => {
                BASE_TX_VSIZE_WITHOUT_SIGNER_INPUT
                    + self.max_signer_input_vsize
                    + self.max_request_vsize.max(request_vsize) as f64
            }
        }
    }

    /// Validate deposit requests based on five constraints:
    /// 1. The user's max fee must be >= our minimum required fee for deposits
    ///    (based on fixed deposit tx size)
    /// 2. The deposit amount must be greater than or equal to the per-deposit minimum
    /// 3. The deposit amount must be less than or equal to the per-deposit cap
    /// 4. The total amount being minted must stay under the peg cap
    /// 5. Enough signers must accept the deposit for it to be packaged
    fn validate_deposit_amount(
        &self,
        amount_to_mint: &mut Amount,
        req: &'a DepositRequest,
    ) -> Option<RequestRef<'a>> {
        let tx_vsize = self.solo_tx_vsize(req.vsize());
        let minimum_fee = compute_transaction_fee(tx_vsize, self.fee_rate, self.last_fees);

        let is_fee_valid = req.max_fee.min(req.amount) >= minimum_fee;
        let is_above_dust = req.amount.saturating_sub(minimum_fee) >= DEPOSIT_DUST_LIMIT;
        let req_amount = Amount::from_sat(req.amount);
        let is_above_per_deposit_minimum = req_amount >= self.sbtc_limits.per_deposit_minimum();
        let is_within_per_deposit_cap = req_amount <= self.sbtc_limits.per_deposit_cap();
        let is_within_max_mintable_cap =
            if let Some(new_amount) = amount_to_mint.checked_add(req_amount) {
                new_amount <= self.sbtc_limits.max_mintable_cap()
            } else {
                false
            };
        // The packager drops these deposits too, but we need to drop them
        // before they count towards the amount limits.
        let votes_against = req.votes();
        let is_within_max_votes = votes_against.count_ones() <= self.max_votes_against;
        let has_enough_signers = req.input_signers.has_enough_signers(votes_against);
        let signer_utxo_has_enough_signers =
            self.signer_utxo_signers.has_enough_signers(votes_against);

        if is_fee_valid
            && is_above_dust
            && is_above_per_deposit_minimum
            && is_within_per_deposit_cap
            && is_within_max_mintable_cap
            && is_within_max_votes
            && has_enough_signers
            && signer_utxo_has_enough_signers
        {
            *amount_to_mint += req_amount;
            Some(RequestRef::Deposit(req))
        } else {
            None
        }
    }

    /// Validate withdrawal requests based on four constraints:
    /// 1. The user's max fee must be >= our minimum required fee for
    ///    withdrawals (based on the max transaction size for the allowed
    ///    scriptPubKeys).
    /// 2. The withdrawal amount must be less than or equal to the
    ///    per-withdrawal cap.
    /// 3. The total amount being withdrawn must stay under the rolling
    ///    withdrawal limits.
    /// 4. Enough signers must accept the withdrawal for it to be packaged.
    fn validate_withdrawal_amounts(
        &self,
        withdrawal_amounts: &mut u64,
        req: &'a WithdrawalRequest,
    ) -> Option<RequestRef<'a>> {
        let rolling_limits = self.sbtc_limits.rolling_withdrawal_limits();

        let new_cumulative_total = withdrawal_amounts.saturating_add(req.amount);
        let is_within_rolling_limits = new_cumulative_total <= rolling_limits.cap;

        let is_within_cap = req.amount <= self.sbtc_limits.per_withdrawal_cap().to_sat();

        // This shouldn't be necessary since the smart contract checks
        // that the amount is above the max dust limit for standard
        // outputs. But the smart contract can change and have a mistake,
        // so we check here as well.
        let is_above_minimum = req.script_pubkey.minimal_non_dust().to_sat() <= req.amount;

        let tx_vsize = self.solo_tx_vsize(req.vsize());
        let is_fee_valid =
            req.max_fee >= compute_transaction_fee(tx_vsize, self.fee_rate, self.last_fees);
        let votes_against = req.votes();
        let is_within_max_votes = votes_against.count_ones() <= self.max_votes_against;
        let signer_utxo_has_enough_signers =
            self.signer_utxo_signers.has_enough_signers(votes_against);

        if is_within_rolling_limits
            && is_fee_valid
            && is_within_cap
            && is_above_minimum
            && is_within_max_votes
            && signer_utxo_has_enough_signers
        {
            *withdrawal_amounts = new_cumulative_total;
            Some(RequestRef::Withdrawal(req))
        } else {
            None
        }
    }

    /// Filter sbtc deposits that don't meet the validation criteria.
    pub fn filter_deposits(&self, deposits: &'a [DepositRequest]) -> Vec<RequestRef<'a>> {
        deposits
            .iter()
            .scan(Amount::from_sat(0), |amount_to_mint, deposit| {
                Some(self.validate_deposit_amount(amount_to_mint, deposit))
            })
            .flatten()
            .collect()
    }

    /// Filter withdrawal requests that do not meet the amount validation
    /// criteria.
    ///
    /// The returns vector of withdrawal requests that is sorted by request
    /// ID.
    pub fn preprocess_withdrawals(&self, requests: &'a [WithdrawalRequest]) -> Vec<RequestRef<'a>> {
        let withdrawn_total = self.sbtc_limits.rolling_withdrawal_limits().withdrawn_total;

        // Let's ensure that the withdrawal requests are sorted by their
        // request ID.
        let mut reqs: Vec<_> = requests.iter().map(RequestRef::Withdrawal).collect();
        reqs.sort();

        reqs.iter()
            .filter_map(RequestRef::as_withdrawal)
            .scan(withdrawn_total, |withdrawal_amounts, req| {
                Some(self.validate_withdrawal_amounts(withdrawal_amounts, req))
            })
            .flatten()
            .collect()
    }
}

/// Summary of the Signers' UTXO and information necessary for
/// constructing their next UTXO.
#[derive(Debug, Clone)]
pub struct SignerBtcState {
    /// The outstanding signer UTXO.
    pub utxo: SignerUtxo,
    /// The current market fee rate in sat/vByte.
    pub fee_rate: f64,
    /// The key material and version for newly-created signer outputs.
    pub output_key_set: SignerUtxoKeySet,
    /// The total fee amount and the fee rate for the last transaction that
    /// used this UTXO as an input.
    pub last_fees: Option<Fees>,
    /// The `OP_RETURN` version of sweeps built from this state, which
    /// also determines how fees are apportioned to requests. This is
    /// selected from the pre-sign chain tip and retained across a package.
    pub op_return_version: OpReturnVersion,
    /// Two byte prefix for BTC transactions that are related to the Stacks
    /// blockchain.
    pub magic_bytes: [u8; 2],
}

/// The set of sBTC requests with additional relevant
/// information used to construct the next transaction package.
#[derive(Debug)]
pub struct SbtcRequests {
    /// Accepted and pending deposit requests.
    pub deposits: Vec<DepositRequest>,
    /// Accepted and pending withdrawal requests.
    pub withdrawals: Vec<WithdrawalRequest>,
    /// Summary of the Signers' UTXO and information necessary for
    /// constructing their next UTXO.
    pub signer_state: SignerBtcState,
    /// The minimum acceptable number of votes for any given request.
    pub accept_threshold: u16,
    /// The total number of signers.
    pub num_signers: u16,
    /// The signers that can sign for the signers' UTXO.
    pub signer_utxo_signers: InputSigners,
    /// The maximum amount of sBTC that can be minted in sats.
    pub sbtc_limits: SbtcLimits,
    /// The maximum number of deposit request inputs that can be included
    /// in a single bitcoin transaction. The purpose of this constant is to
    /// ensure that each sweep transaction is constructed in such a way
    /// that there is enough time for the signers to sign all the inputs
    /// during the tenure of a single bitcoin block.
    pub max_deposits_per_bitcoin_tx: u16,
}

impl SbtcRequests {
    /// Construct the next transaction package given requests and the
    /// signers' UTXO.
    ///
    /// This function can fail if the output amounts are greater than the
    /// input amounts.
    pub fn construct_transactions(&self) -> Result<Vec<UnsignedTransaction<'_>>, Error> {
        if self.deposits.is_empty() && self.withdrawals.is_empty() {
            tracing::info!("No deposits or withdrawals so no BTC transaction");
            return Ok(Vec::new());
        }

        let max_votes_against = self.reject_capacity();
        let signer_input_vsize = self.signer_state.utxo.input_vsize();
        let max_signer_input_vsize =
            signer_input_vsize.max(self.signer_state.output_key_set.input_vsize());
        let request_preprocessor = RequestPreprocessor {
            sbtc_limits: &self.sbtc_limits,
            fee_rate: self.signer_state.fee_rate,
            last_fees: self.signer_state.last_fees,
            signer_input_vsize: signer_input_vsize as f64,
            max_votes_against,
            signer_utxo_signers: self.signer_utxo_signers,
            max_signer_input_vsize: max_signer_input_vsize as f64,
            max_request_vsize: self.max_request_vsize(),
            fee_assessment_method: self.signer_state.op_return_version.fee_assessment_method(),
        };
        let deposits = request_preprocessor
            .filter_deposits(&self.deposits)
            .into_iter()
            .take(MAX_DEPOSITS_PER_BITCOIN_PACKAGE);
        // Sorted by request ID, so the oldest withdrawals come first.
        let withdrawals = request_preprocessor
            .preprocess_withdrawals(&self.withdrawals)
            .into_iter()
            .take(MAX_WITHDRAWALS_PER_BITCOIN_PACKAGE);

        // Create a list of requests where each request can be approved on its own.
        let items = deposits.chain(withdrawals);

        let max_needs_signature = self.max_deposits_per_bitcoin_tx;
        // The signers' UTXO may be locked by an older key set. Only the
        // first transaction spends it, but the packager holds every bag to
        // it, since it doesn't know which bag comes first.
        let packages = compute_optimal_packages(
            items,
            max_votes_against,
            max_needs_signature,
            self.signer_utxo_signers,
        );
        packages
            .scan(self.signer_state.clone(), |state, request_refs| {
                let requests = Requests::new(request_refs);
                let tx = UnsignedTransaction::new(requests, state);
                if let Ok(tx_ref) = tx.as_ref() {
                    state.utxo = tx_ref.new_signer_utxo();
                    // The first transaction is the only one whose input
                    // UTXOs that have all been confirmed. Moreover, the
                    // fees that it sets aside are enough to make up for
                    // the remaining transactions in the transaction package.
                    // With that in mind, we do not need to bump their fees
                    // anymore in order for them to be accepted by the
                    // network.
                    state.last_fees = None;
                }
                Some(tx)
            })
            .take(MAX_MEMPOOL_PACKAGE_TX_COUNT as usize)
            .collect()
    }

    fn reject_capacity(&self) -> u32 {
        self.num_signers.saturating_sub(self.accept_threshold) as u32
    }

    /// Return the largest virtual-size contribution among all candidate
    /// deposits and withdrawals.
    fn max_request_vsize(&self) -> u64 {
        self.deposits
            .iter()
            .map(DepositRequest::vsize)
            .chain(self.withdrawals.iter().map(WithdrawalRequest::vsize))
            .max()
            .unwrap_or_default()
    }
}

/// Calculate the total fee necessary for a transaction of the given size
/// to be accepted by the network. Supports computing the fee in case this
/// is a replace-by-fee (RBF) transaction by specifying the fees paid
/// in the prior transaction.
///
/// ## Notes
///
/// Here are the fee related requirements for a replace-by-fee as
/// described in BIP-125:
///
/// 3. The replacement transaction pays an absolute fee of at least the
///    sum paid by the original transactions.
/// 4. The replacement transaction must also pay for its own bandwidth
///    at or above the rate set by the node's minimum relay fee setting.
///    For example, if the minimum relay fee is 1 satoshi/byte and the
///    replacement transaction is 500 bytes total, then the replacement
///    must pay a fee at least 500 satoshis higher than the sum of the
///    originals.
///
/// Also, noteworthy is that the fee rate of the RBF transaction
/// must also be greater than the fee rate of the old transaction.
///
/// ## References
///
/// RBF: https://bitcoinops.org/en/topics/replace-by-fee/
/// BIP-125: https://github.com/bitcoin/bips/blob/master/bip-0125.mediawiki#implementation-details
fn compute_transaction_fee(tx_vsize: f64, fee_rate: f64, last_fees: Option<Fees>) -> u64 {
    match last_fees {
        Some(fees) => {
            // The requirement for an RBF transaction is that the new fee
            // amount be greater than the old fee amount.
            let rate = fees.rate();
            let minimum_fee_rate = fee_rate.max(rate + rate * SATS_PER_VBYTE_INCREMENT);
            let fee_increment = tx_vsize * DEFAULT_INCREMENTAL_RELAY_FEE_RATE;
            (fees.total as f64 + fee_increment)
                .max(tx_vsize * minimum_fee_rate)
                .ceil() as u64
        }
        None => (tx_vsize * fee_rate).ceil() as u64,
    }
}

/// An accepted or pending deposit request.
///
/// Deposit requests are assumed to happen via taproot BTC spend where the
/// key-spend path is assumed to be unspendable since the public key has no
/// known private key.
#[derive(Debug, Clone, Hash, PartialEq, Eq, PartialOrd, Ord)]
pub struct DepositRequest {
    /// The UTXO to be spent by the signers.
    pub outpoint: OutPoint,
    /// The max fee amount to use for the BTC deposit transaction.
    pub max_fee: u64,
    /// A bitmap of how the signers voted. This structure supports up to
    /// 128 distinct signers. Here, we assume that a 1 (or true) implies
    /// that the signer voted *against* the transaction.
    pub signer_bitmap: BitArray<[u8; 16]>,
    /// The signers that can sign for the deposit UTXO.
    pub input_signers: InputSigners,
    /// The amount of sats in the deposit UTXO.
    pub amount: u64,
    /// The deposit script used so that the signers' can spend funds.
    pub deposit_script: ScriptBuf,
    /// The hash of the reclaim script for the deposit.
    pub reclaim_script_hash: TaprootScriptHash,
    /// The signing scheme and key material needed to spend the deposit.
    ///
    /// V1 deposits contain the aggregate x-only public key used for WSTS
    /// signing. V2 deposits contain the independent signer key set and the
    /// recipient needed to construct the preimage committed to by the
    /// deposit script.
    pub signers_public_key: DepositSigningKey,
}

/// Identifies the signing scheme and key material locking a deposit.
#[derive(Debug, Clone, Hash, PartialEq, Eq, PartialOrd, Ord)]
pub enum DepositSigningKey {
    /// A v1 WSTS aggregate x-only public key.
    V1(XOnlyPublicKey),
    /// A v2 key set using independent signatures.
    V2 {
        /// The validated key set in the deposit script's `multi_a` script.
        key_set: SignerKeySet,
        /// The Stacks principal committed to by the deposit script. The
        /// deposit-data preimage is derived from it and the max fee.
        recipient: StacksPrincipal,
    },
}

/// The signers in the current signer set that can sign for an input, and
/// the number of signatures that the input needs.
#[derive(Debug, Clone, Copy, Hash, PartialEq, Eq, PartialOrd, Ord)]
pub struct InputSigners {
    /// A 1 means the signer can sign for the input. The bit positions
    /// match the signer bitmap of the requests.
    pub signer_bitmap: BitArray<[u8; 16]>,
    /// The number of signatures needed to spend the input.
    pub signatures_required: u16,
}

impl InputSigners {
    /// Create a new one from the key set locking an input and the current
    /// signer set. Bit `i` is the `i`-th signer in `signer_set`, which is
    /// the order of [`SignerVotes`].
    pub fn new(key_set: &model::SignerKeySet, signer_set: &BTreeSet<PublicKey>) -> Self {
        let mut signer_bitmap = BitArray::ZERO;

        signer_set
            .iter()
            .enumerate()
            .take(signer_bitmap.len())
            .for_each(|(index, signer_public_key)| {
                // BitArray::set panics on an out-of-bounds index, but we
                // take at most 128 values.
                let member_key = key_set.version.member_key(signer_public_key);
                signer_bitmap.set(index, key_set.public_keys.contains(&member_key));
            });

        Self {
            signer_bitmap,
            signatures_required: key_set.signatures_required,
        }
    }

    /// Return input signers that never constrain packaging.
    #[cfg(any(test, feature = "testing"))]
    pub fn unconstrained() -> Self {
        Self {
            signer_bitmap: BitArray::new([u8::MAX; 16]),
            signatures_required: 0,
        }
    }

    /// Return whether enough signers can sign for the input after we
    /// exclude the signers in `votes_against`.
    pub fn has_enough_signers(&self, votes_against: u128) -> bool {
        let signers: u128 = self.signer_bitmap.load_le();
        let available_signers = signers & !votes_against;
        available_signers.count_ones() >= u32::from(self.signatures_required)
    }
}

impl DepositRequest {
    /// Return the unspendable internal key used by this deposit version.
    fn internal_key(&self) -> XOnlyPublicKey {
        match &self.signers_public_key {
            DepositSigningKey::V1(_) => *sbtc::UNSPENDABLE_TAPROOT_KEY,
            DepositSigningKey::V2 { .. } => *sbtc::V2_UNSPENDABLE_TAPROOT_KEY,
        }
    }

    /// Create a transaction input with a correctly-sized witness for fee
    /// estimation. The v2 witness is intentionally not valid for broadcast.
    fn as_tx_input(&self) -> TxIn {
        TxIn {
            previous_output: self.outpoint,
            script_sig: ScriptBuf::new(),
            sequence: Sequence(0),
            witness: match &self.signers_public_key {
                DepositSigningKey::V1(_) => self.construct_v1_witness_data(*DUMMY_SIGNATURE),
                DepositSigningKey::V2 { key_set, recipient } => {
                    let signatures = dummy_threshold_signatures(key_set, *V2_DUMMY_SIGNATURE);
                    self.construct_v2_witness_data(key_set, recipient, &signatures)
                }
            },
        }
    }

    /// Construct the deposit UTXO associated with this deposit request.
    fn as_tx_out(&self) -> TxOut {
        let ver = LeafVersion::TapScript;
        let merkle_root = self.construct_taproot_info(ver).merkle_root();
        let internal_key = self.internal_key();

        TxOut {
            value: Amount::from_sat(self.amount),
            script_pubkey: ScriptBuf::new_p2tr(SECP256K1, internal_key, merkle_root),
        }
    }

    /// Construct the witness data for the taproot script of the deposit.
    ///
    /// Deposit UTXOs are taproot spend with a "null" key spend path,
    /// a deposit script-path spend, and a reclaim script-path spend. This
    /// function creates the witness data for the deposit script-path
    /// spend where the script takes only one piece of data as input, the
    /// signature. The deposit script is:
    ///
    /// ```text
    ///   <data> OP_DROP <public-key> OP_CHECKSIG
    /// ```
    ///
    /// where `<data>` is the stacks deposit address and <pubkey_hash> is
    /// given by self.signers_public_key. The public key used for key-path
    /// spending is self.taproot_public_key, and is supposed to be a dummy
    /// public key.
    pub fn construct_v1_witness_data(&self, signature: Signature) -> Witness {
        let ver = LeafVersion::TapScript;
        let taproot = self.construct_taproot_info(ver);

        // TaprootSpendInfo::control_block returns None if the key given,
        // (script, version), is not in the tree. But this key is definitely
        // in the tree (see the variable leaf1 in the `construct_taproot_info`
        // function).
        let control_block = taproot
            .control_block(&(self.deposit_script.clone(), ver))
            .expect("We just inserted the deposit script into the tree");

        let witness_data = [
            signature.to_vec(),
            self.deposit_script.to_bytes(),
            control_block.serialize(),
        ];
        Witness::from_slice(&witness_data)
    }

    /// Return the 32-byte preimage that a v2 deposit script commits to,
    /// given the recipient it commits to.
    fn deposit_data_preimage(&self, recipient: &StacksPrincipal) -> [u8; 32] {
        sbtc::deposits::deposit_data_preimage(self.max_fee, recipient)
    }

    /// Construct the witness for the v2 deposit script-path spend.
    ///
    /// The caller must supply exactly `key_set.signatures_required`
    /// signatures, each for a key in `key_set`; the [`SignatureCollector`]
    /// guarantees this. The deposit script is the hash-lock prefix followed
    /// by the key set's `multi_a` script, so the witness is the signatures,
    /// the deposit-data preimage, the script, and the control block.
    fn construct_v2_witness_data(
        &self,
        key_set: &SignerKeySet,
        recipient: &StacksPrincipal,
        signatures: &BTreeMap<XOnlyPublicKey, Signature>,
    ) -> Witness {
        let ver = LeafVersion::TapScript;
        let taproot = self.construct_taproot_info(ver);

        // TaprootSpendInfo::control_block returns None if the key given,
        // (script, version), is not in the tree. But this key is definitely
        // in the tree (see the variable leaf1 in the `construct_taproot_info`
        // function).
        let control_block = taproot
            .control_block(&(self.deposit_script.clone(), ver))
            .expect("We just inserted the deposit script into the tree");

        let mut witness_data = multi_a_signatures(key_set, signatures);
        witness_data.push(self.deposit_data_preimage(recipient).to_vec());
        witness_data.push(self.deposit_script.to_bytes());
        witness_data.push(control_block.serialize());
        Witness::from_slice(&witness_data)
    }

    /// Constructs the taproot spending information for the UTXO associated
    /// with this deposit request.
    fn construct_taproot_info(&self, ver: LeafVersion) -> TaprootSpendInfo {
        // For such a simple tree, we construct it by hand.
        let leaf1 = NodeInfo::new_leaf_with_ver(self.deposit_script.clone(), ver);
        let leaf2 = NodeInfo::new_hidden_node(*self.reclaim_script_hash.clone());

        // A Result::Err is returned by NodeInfo::combine if the depth of
        // our taproot tree exceeds the maximum depth of taproot trees,
        // which is 128. We have two nodes so the depth is 1 so this will
        // never panic.
        let node =
            NodeInfo::combine(leaf1, leaf2).expect("This tree depth greater than max of 128");
        let internal_key = self.internal_key();

        TaprootSpendInfo::from_node_info(SECP256K1, internal_key, node)
    }

    /// Try convert from a model::DepositRequest with some additional info.
    pub fn from_model(
        request: model::DepositRequest,
        votes: SignerVotes,
        input_signers: InputSigners,
    ) -> Result<Self, Error> {
        let signers_public_key = match request.key_set_id {
            KeySetId::V1(public_key) => DepositSigningKey::V1(public_key.into()),
            KeySetId::V2(_) => {
                let script = ScriptBuf::from_bytes(request.spend_script.clone());
                let recipient = request.recipient.clone().into();
                let inputs = DepositScriptInputsV2::parse(&script, recipient, request.max_fee)?;

                DepositSigningKey::V2 {
                    key_set: inputs.signer_key_set,
                    recipient: request.recipient.clone(),
                }
            }
        };
        Ok(Self {
            outpoint: request.outpoint(),
            max_fee: request.max_fee,
            signer_bitmap: votes.into(),
            input_signers,
            amount: request.amount,
            deposit_script: ScriptBuf::from_bytes(request.spend_script),
            reclaim_script_hash: request.reclaim_script_hash,
            signers_public_key,
        })
    }
}

impl Weighted for DepositRequest {
    fn needs_signature(&self) -> bool {
        true
    }
    fn votes(&self) -> u128 {
        self.signer_bitmap.load_le()
    }
    fn input_signers(&self) -> Option<&InputSigners> {
        Some(&self.input_signers)
    }
    fn vsize(&self) -> u64 {
        self.as_tx_input().segwit_weight().to_vbytes_ceil()
    }
    fn presign_weight(&self) -> usize {
        proto::OutPoint::from(self.outpoint)
            .encoded_len()
            .saturating_add(PROTOBUF_ENCODED_SIZE_OVERHEAD)
    }
}

/// An accepted or pending withdrawal request.
#[derive(Debug, Clone, Hash, PartialEq, Eq, PartialOrd, Ord)]
pub struct WithdrawalRequest {
    /// The request id generated by the smart contract when the
    /// `initiate-withdrawal-request` public function was called.
    pub request_id: u64,
    /// The stacks transaction ID that lead to the creation of the
    /// withdrawal request.
    pub txid: StacksTxId,
    /// Stacks block ID of the block that includes the transaction
    /// associated with this withdrawal request.
    pub block_hash: StacksBlockHash,
    /// The amount of BTC, in sats, to withdraw.
    pub amount: u64,
    /// The max fee amount to use for the sBTC deposit transaction.
    pub max_fee: u64,
    /// The script_pubkey of the output.
    pub script_pubkey: ScriptPubKey,
    /// A bitmap of how the signers voted. This structure supports up to
    /// 128 distinct signers. Here, we assume that a 1 (or true) implies
    /// that the signer voted *against* the transaction.
    pub signer_bitmap: BitArray<[u8; 16]>,
}

impl WithdrawalRequest {
    /// Withdrawal UTXOs pay to the given address
    fn as_tx_output(&self) -> TxOut {
        TxOut {
            value: Amount::from_sat(self.amount),
            script_pubkey: self.script_pubkey.clone().into(),
        }
    }

    /// Try convert from a model::DepositRequest with some additional info.
    pub fn from_model(request: model::WithdrawalRequest, votes: SignerVotes) -> Self {
        Self {
            amount: request.amount,
            max_fee: request.max_fee,
            script_pubkey: request.recipient,
            signer_bitmap: votes.into(),
            request_id: request.request_id,
            txid: request.txid,
            block_hash: request.block_hash,
        }
    }

    /// Return the identifier for the withdrawal request.
    pub fn qualified_id(&self) -> QualifiedRequestId {
        QualifiedRequestId {
            request_id: self.request_id,
            txid: self.txid,
            block_hash: self.block_hash,
        }
    }
}

impl Weighted for WithdrawalRequest {
    fn needs_signature(&self) -> bool {
        false
    }
    fn votes(&self) -> u128 {
        self.signer_bitmap.load_le()
    }
    fn input_signers(&self) -> Option<&InputSigners> {
        None
    }
    fn vsize(&self) -> u64 {
        self.as_tx_output().weight().to_vbytes_ceil()
    }
    fn withdrawal_id(&self) -> Option<u64> {
        Some(self.request_id)
    }
    fn presign_weight(&self) -> usize {
        proto::QualifiedRequestId::from(self.qualified_id())
            .encoded_len()
            .saturating_add(PROTOBUF_ENCODED_SIZE_OVERHEAD)
    }
}

/// A reference to either a deposit or withdraw request
#[derive(Debug, Clone, Copy, Hash, PartialEq, Eq, PartialOrd, Ord)]
pub enum RequestRef<'a> {
    /// A reference to a deposit request
    Deposit(&'a DepositRequest),
    /// A reference to a withdrawal request
    Withdrawal(&'a WithdrawalRequest),
}

impl<'a> RequestRef<'a> {
    /// Extract the inner withdraw request if any
    pub fn as_withdrawal(&self) -> Option<&'a WithdrawalRequest> {
        match self {
            RequestRef::Withdrawal(req) => Some(req),
            _ => None,
        }
    }

    /// Extract the inner deposit request if any
    pub fn as_deposit(&self) -> Option<&'a DepositRequest> {
        match self {
            RequestRef::Deposit(req) => Some(req),
            _ => None,
        }
    }

    /// Extract the signer bitmap for the underlying request.
    pub fn signer_bitmap(&self) -> BitArray<[u8; 16]> {
        match self {
            RequestRef::Deposit(req) => req.signer_bitmap,
            RequestRef::Withdrawal(req) => req.signer_bitmap,
        }
    }
}

impl Weighted for RequestRef<'_> {
    fn needs_signature(&self) -> bool {
        match self {
            Self::Deposit(req) => req.needs_signature(),
            Self::Withdrawal(req) => req.needs_signature(),
        }
    }
    fn votes(&self) -> u128 {
        match self {
            Self::Deposit(req) => req.votes(),
            Self::Withdrawal(req) => req.votes(),
        }
    }
    fn input_signers(&self) -> Option<&InputSigners> {
        match self {
            Self::Deposit(req) => req.input_signers(),
            Self::Withdrawal(req) => req.input_signers(),
        }
    }
    fn vsize(&self) -> u64 {
        match self {
            Self::Deposit(req) => req.vsize(),
            Self::Withdrawal(req) => req.vsize(),
        }
    }
    fn withdrawal_id(&self) -> Option<u64> {
        self.as_withdrawal().map(|req| req.request_id)
    }
    fn presign_weight(&self) -> usize {
        match self {
            Self::Deposit(req) => req.presign_weight(),
            Self::Withdrawal(req) => req.presign_weight(),
        }
    }
}

/// A struct for constructing transaction inputs and outputs from deposit
/// and withdrawal requests.
#[derive(Debug)]
pub struct Requests<'a> {
    /// A sorted list of requests.
    request_refs: Vec<RequestRef<'a>>,
}

impl<'a> std::ops::Deref for Requests<'a> {
    type Target = Vec<RequestRef<'a>>;

    fn deref(&self) -> &Self::Target {
        &self.request_refs
    }
}

impl<'a> Requests<'a> {
    /// Create a new one
    pub fn new(mut request_refs: Vec<RequestRef<'a>>) -> Self {
        // We sort them so that we are guaranteed to create the same
        // bitcoin transaction with the same input requests.
        request_refs.sort();
        Self { request_refs }
    }

    /// Return an iterator for the transaction inputs for the deposit
    /// requests. These transaction inputs include a dummy signature so
    /// that the transaction inputs have the correct weight.
    pub fn tx_ins(&'a self) -> impl Iterator<Item = TxIn> + 'a {
        self.request_refs
            .iter()
            .filter_map(|req| Some(req.as_deposit()?.as_tx_input()))
    }

    /// Return an iterator for the transaction outputs for the withdrawal
    /// requests.
    pub fn tx_outs(&'a self) -> impl Iterator<Item = TxOut> + 'a {
        self.request_refs
            .iter()
            .filter_map(|req| Some(req.as_withdrawal()?.as_tx_output()))
    }
}

/// An object for using UTXOs associated with the signers' peg wallet.
///
/// This object is useful for transforming the UTXO into valid input and
/// output in another transaction. Some notes:
///
/// This struct assumes that each signer UTXO uses Taproot. Version 1 UTXOs
/// use a key-path spend, while version 2 UTXOs use a `multi_a` script-path
/// spend.
#[derive(Debug, Clone, PartialEq)]
pub struct SignerUtxo {
    /// The outpoint of the signers' UTXO
    pub outpoint: OutPoint,
    /// The amount associated with the above UTXO
    pub amount: u64,
    /// The key-set version and signing material controlling this UTXO.
    pub key_set: SignerUtxoKeySet,
}

/// The version-specific signer set used to authorize Bitcoin transactions.
///
/// This type keeps the signer identity keys used for request votes together
/// with the Bitcoin spending material derived from the same active set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BitcoinSignerSet {
    /// A legacy signer set that produces a threshold WSTS signature.
    V1 {
        /// The aggregate key in the registry, which locks the next signer
        /// UTXO.
        ///
        /// The signer set and threshold below come from the latest verified
        /// DKG shares instead. Taking this key from the registry prevents an
        /// in-flight rotation from changing the signer UTXO early.
        aggregate_key: PublicKey,
        /// The signer identity keys whose request votes are authoritative.
        signer_public_keys: BTreeSet<PublicKey>,
        /// The number of signer approvals and signature shares required.
        signatures_required: u16,
    },
    /// A signer set that produces independent BIP340 signatures.
    V2 {
        /// The signer identity keys whose request votes are authoritative.
        signer_public_keys: BTreeSet<PublicKey>,
        /// The validated, derived Bitcoin spending key set.
        key_set: SignerKeySet,
    },
}

impl BitcoinSignerSet {
    /// Load the signer set that authorizes Bitcoin transactions at the
    /// given chain tip.
    ///
    /// Before v2 activation, the latest verified DKG shares give the signer
    /// set and threshold, and the aggregate key in the registry locks the
    /// next signer UTXO. At and after activation, the registry signer set
    /// is authoritative and no DKG material is required.
    pub async fn load<C>(ctx: &C, chain_tip: &model::BitcoinBlockRef) -> Result<Self, Error>
    where
        C: Context,
    {
        let signer_set_info = ctx
            .state()
            .registry_signer_set_info()
            .ok_or(Error::NoKeyRotationEvent)?;
        let v2_signing_is_active = ctx
            .config()
            .signer
            .is_v2_signing_active(chain_tip.block_height);

        if v2_signing_is_active {
            return Self::new_v2(signer_set_info);
        }

        let aggregate_key = signer_set_info
            .aggregate_key
            .v1_public_key()
            .ok_or(Error::NoKeyRotationEvent)?;
        let shares = ctx
            .get_storage()
            .get_latest_verified_dkg_shares()
            .await?
            .ok_or(Error::NoVerifiedDkgShares)?;

        Ok(Self::V1 {
            aggregate_key,
            signer_public_keys: shares.signer_set_public_keys(),
            signatures_required: shares.signature_share_threshold,
        })
    }

    /// Construct a v2 Bitcoin signer set from the signer set in the
    /// registry.
    ///
    /// The registry's aggregate-key field is not used, since a v2 key set
    /// is derived from the signer identity keys and the threshold.
    pub fn new_v2(signer_set_info: SignerSetInfo) -> Result<Self, Error> {
        let SignerSetInfo {
            signer_set: signer_public_keys,
            signatures_required,
            ..
        } = signer_set_info;
        let public_keys = signer_public_keys
            .iter()
            .copied()
            .map(secp256k1::PublicKey::from);
        let key_set = SignerKeySet::derive(public_keys, signatures_required)?;
        Ok(Self::V2 { signer_public_keys, key_set })
    }

    /// Return the signer identity keys whose request votes are authoritative.
    pub fn signer_public_keys(&self) -> &BTreeSet<PublicKey> {
        match self {
            Self::V1 { signer_public_keys, .. } | Self::V2 { signer_public_keys, .. } => {
                signer_public_keys
            }
        }
    }

    /// Return the number of approvals and signatures required by this set.
    pub fn signatures_required(&self) -> u16 {
        match self {
            Self::V1 { signatures_required, .. } => *signatures_required,
            Self::V2 { key_set, .. } => key_set.signatures_required(),
        }
    }

    /// Return the key set that should lock the next signer UTXO.
    pub fn output_key_set(&self) -> SignerUtxoKeySet {
        match self {
            Self::V1 { aggregate_key, .. } => {
                SignerUtxoKeySet::V1(XOnlyPublicKey::from(*aggregate_key))
            }
            Self::V2 { key_set, .. } => SignerUtxoKeySet::V2(key_set.clone()),
        }
    }
}

/// The version-specific key material controlling a signer UTXO.
#[derive(Debug, Clone, PartialEq)]
pub enum SignerUtxoKeySet {
    /// A legacy key-path UTXO controlled by a WSTS aggregate key.
    /// The aggregate x-only public key controlling the UTXO.
    V1(XOnlyPublicKey),
    /// A script-path UTXO controlled by independent signatures.
    /// The validated `multi_a` signer key set controlling the UTXO.
    V2(SignerKeySet),
}

impl SignerUtxoKeySet {
    /// Return the stable identifier for this key set.
    pub fn id(&self) -> KeySetId {
        match self {
            Self::V1(public_key) => PublicKeyXOnly::from(*public_key).into(),
            Self::V2(key_set) => key_set.id().into(),
        }
    }

    /// Return the witness for spending a signer UTXO locked by this key
    /// set, with placeholder signatures.
    ///
    /// The v1 witness is a key-path spend and the v2 witness is a
    /// script-path spend, so the variant determines the witness size.
    fn placeholder_witness(&self) -> Witness {
        match self {
            Self::V1(_) => Witness::p2tr_key_spend(&DUMMY_SIGNATURE),
            Self::V2(key_set) => {
                let signatures = dummy_threshold_signatures(key_set, *V2_DUMMY_SIGNATURE);
                SignerUtxo::construct_v2_witness(key_set, &signatures)
            }
        }
    }

    /// Return the virtual size of a signer input controlled by this key set.
    fn input_vsize(&self) -> u64 {
        // Every outpoint has the same encoded size, so the null outpoint
        // gives the same size as the real one.
        let tx_in = TxIn {
            previous_output: OutPoint::null(),
            sequence: Sequence::ZERO,
            witness: self.placeholder_witness(),
            script_sig: ScriptBuf::new(),
        };
        tx_in.segwit_weight().to_vbytes_ceil()
    }
}

impl SignerUtxo {
    /// Create a TxIn object for the signers' UTXO
    ///
    /// The key-set variant determines whether the witness uses the v1 key
    /// path or the v2 script path.
    fn as_tx_input(&self) -> TxIn {
        TxIn {
            previous_output: self.outpoint,
            sequence: Sequence::ZERO,
            witness: self.key_set.placeholder_witness(),
            script_sig: ScriptBuf::new(),
        }
    }

    /// Return the virtual size of this UTXO's input in a sweep
    /// transaction.
    fn input_vsize(&self) -> u64 {
        self.key_set.input_vsize()
    }

    /// Construct the UTXO associated with this outpoint.
    fn as_tx_output(&self) -> TxOut {
        match &self.key_set {
            SignerUtxoKeySet::V2(key_set) => TxOut {
                value: Amount::from_sat(self.amount),
                script_pubkey: key_set.script_pubkey(),
            },
            SignerUtxoKeySet::V1(public_key) => Self::new_tx_output(*public_key, self.amount),
        }
    }

    /// Construct a legacy v1 key-path signers' UTXO.
    fn new_tx_output(public_key: XOnlyPublicKey, sats: u64) -> TxOut {
        TxOut {
            value: Amount::from_sat(sats),
            script_pubkey: public_key.signers_script_pubkey(),
        }
    }

    /// Construct a script-path witness for a v2 signer UTXO.
    ///
    /// The caller must supply exactly `key_set.signatures_required`
    /// signatures, each for a key in `key_set`; the [`SignatureCollector`]
    /// guarantees this.
    fn construct_v2_witness(
        key_set: &SignerKeySet,
        signatures: &BTreeMap<XOnlyPublicKey, Signature>,
    ) -> Witness {
        let mut witness = multi_a_signatures(key_set, signatures);
        witness.push(key_set.signing_script().to_bytes());
        witness.push(key_set.control_block().serialize());
        Witness::from_slice(&witness)
    }
}

/// Serialize the signature elements of a `multi_a` witness.
///
/// Tapscript consumes the top stack item first, so signatures appear in
/// reverse script-key order, with an empty element for each key that did
/// not sign. The `multi_a` script ends in `<k> OP_NUMEQUAL`, so callers
/// must supply exactly `key_set.signatures_required` signatures.
fn multi_a_signatures(
    key_set: &SignerKeySet,
    signatures: &BTreeMap<XOnlyPublicKey, Signature>,
) -> Vec<Vec<u8>> {
    key_set
        .public_keys()
        .iter()
        .rev()
        .map(|key| {
            signatures
                .get(key)
                .map(|sig| sig.to_vec())
                .unwrap_or_default()
        })
        .collect()
}

/// Return `signature` for each of the first `signatures_required` keys in
/// the key set. The result produces a correctly-sized witness for fee
/// estimation, but not one that is valid for broadcast.
fn dummy_threshold_signatures(
    key_set: &SignerKeySet,
    signature: Signature,
) -> BTreeMap<XOnlyPublicKey, Signature> {
    key_set
        .public_keys()
        .iter()
        .take(usize::from(key_set.signatures_required()))
        .map(|key| (*key, signature))
        .collect()
}

/// A transaction input that the signers authorize with independent BIP-340
/// signatures over a `multi_a` script.
#[derive(Debug, Clone, Copy)]
pub enum V2Input<'a> {
    /// A v2 signers' UTXO, spent through its key set's `multi_a` script.
    SignerUtxo(&'a SignerKeySet),
    /// A v2 deposit, spent through its deposit script. The key set and
    /// recipient must be the ones in `request.signers_public_key`.
    Deposit {
        /// The deposit request being spent.
        deposit: &'a DepositRequest,
        /// The key set in the deposit script.
        key_set: &'a SignerKeySet,
        /// The recipient committed to by the deposit script.
        recipient: &'a StacksPrincipal,
    },
}

impl V2Input<'_> {
    /// Return the key set whose signatures authorize this input.
    fn key_set(&self) -> &SignerKeySet {
        match self {
            Self::SignerUtxo(key_set) | Self::Deposit { key_set, .. } => key_set,
        }
    }

    /// Construct this input's witness. The caller must supply exactly the
    /// key set's threshold of signatures, each for a key in the key set.
    fn construct_witness(&self, signatures: &BTreeMap<XOnlyPublicKey, Signature>) -> Witness {
        match self {
            Self::SignerUtxo(key_set) => SignerUtxo::construct_v2_witness(key_set, signatures),
            Self::Deposit { deposit, key_set, recipient } => {
                deposit.construct_v2_witness_data(key_set, recipient, signatures)
            }
        }
    }
}

/// Collects the independent BIP-340 signatures that authorize spending a
/// v2 input, and constructs the input's witness once it has enough of them.
///
/// Every signature is verified against the sighash when it is added, so a
/// witness returned by [`SignatureCollector::add_signature`] holds exactly
/// the key set's threshold of valid signatures.
#[derive(Debug)]
pub struct SignatureCollector<'a> {
    input: V2Input<'a>,
    sighash: TapSighash,
    signatures: BTreeMap<XOnlyPublicKey, Signature>,
}

impl<'a> SignatureCollector<'a> {
    /// Create a collector for signatures over `sighash`, which must be the
    /// script-path sighash of `input`.
    pub fn new(input: V2Input<'a>, sighash: TapSighash) -> Self {
        Self {
            input,
            sighash,
            signatures: BTreeMap::new(),
        }
    }

    /// Return the sighash that signatures must sign.
    pub fn sighash(&self) -> TapSighash {
        self.sighash
    }

    /// Add a signature by the holder of `public_key`.
    ///
    /// Returns the input's witness when this signature brings the number of
    /// collected signatures up to the key set's threshold, and `None`
    /// before then. Returning the witness also clears the collected
    /// signatures. A second signature from a key that has already signed is
    /// ignored.
    ///
    /// Returns an error, and leaves the collector unchanged, if the key is
    /// not in the key set or the signature does not verify against the
    /// sighash.
    pub fn add_signature(
        &mut self,
        public_key: XOnlyPublicKey,
        signature: secp256k1::schnorr::Signature,
    ) -> Result<Option<Witness>, Error> {
        let key_set = self.input.key_set();
        if !key_set.public_keys().contains(&public_key) {
            return Err(Error::SigningKeyNotInKeySet(public_key));
        }
        if self.signatures.contains_key(&public_key) {
            return Ok(None);
        }

        let message = secp256k1::Message::from(self.sighash);
        SECP256K1
            .verify_schnorr(&signature, &message, &public_key)
            .map_err(Error::SchnorrSignatureFailedVerification)?;

        let signature = Signature {
            signature,
            sighash_type: TapSighashType::Default,
        };

        self.signatures.insert(public_key, signature);
        if self.signatures.len() < usize::from(key_set.signatures_required()) {
            return Ok(None);
        }

        let signatures = std::mem::take(&mut self.signatures);
        Ok(Some(self.input.construct_witness(&signatures)))
    }
}

/// A struct for constructing a mock transaction that can be signed. This is
/// used as part of the verification process after a new DKG round has been
/// completed.
///
/// The Bitcoin transaction has the following layout:
/// 1. The first input is spending the signers' UTXO.
/// 2. There is only one output which is an OP_RETURN and an amount equal to 0.
#[derive(Debug)]
pub struct UnsignedMockTransaction {
    /// The Bitcoin transaction that needs to be signed.
    tx: Transaction,
    /// The signers' UTXO used as an input to this transaction.
    utxo: SignerUtxo,
}

/// Given a set of requests, create a BTC transaction that can be signed.
///
/// This BTC transaction in this struct has correct amounts but no witness
/// data for its UTXO inputs.
///
/// The Bitcoin transaction has the following layout:
/// 1. The signer input UTXO is the first input.
/// 2. All other inputs are deposit inputs.
/// 3. The signer output UTXO is the first output.
/// 4. The second output is the OP_RETURN data output.
/// 5. All other outputs are withdrawal outputs.
#[derive(Debug)]
pub struct UnsignedTransaction<'a> {
    /// The requests used to construct the transaction.
    pub requests: Requests<'a>,
    /// The BTC transaction that needs to be signed.
    pub tx: Transaction,
    /// The signers' UTXO used as inputs to this transaction.
    pub signer_utxo: SignerBtcState,
    /// The total amount of fees associated with the transaction.
    pub tx_fee: u64,
    /// The total virtual size of the transaction.
    pub tx_vsize: u32,
}

/// A struct containing Taproot-tagged hashes used for computing taproot
/// signature hashes.
#[derive(Debug)]
pub struct SignatureHashes<'a> {
    /// The ID of the transaction that these sighashes are associated with.
    pub txid: Txid,
    /// The outpoint associated with the signers' [`TapSighash`].
    pub signer_outpoint: OutPoint,
    /// The sighash of the signers' input UTXO for the transaction.
    pub signers: TapSighash,
    /// The key set controlling the signer input.
    pub signers_key_set: &'a SignerUtxoKeySet,
    /// Each deposit request is associated with a UTXO input for the peg-in
    /// transaction. This field contains digests/signature hashes that need
    /// Schnorr signatures and the associated deposit request for each hash.
    pub deposits: Vec<(&'a DepositRequest, TapSighash)>,
}

/// A signature hash of a transaction with the associated outpoint.
#[derive(Debug, Copy, Clone)]
pub struct SignatureHash {
    /// The ID of the transaction that these sighashes are associated with.
    pub txid: Txid,
    /// The outpoint associated with the signers' [`TapSighash`].
    pub outpoint: OutPoint,
    /// The sighash of the signers' input UTXO for the transaction.
    pub sighash: TapSighash,
    /// The type of prevout that we are referring to.
    pub prevout_type: TxPrevoutType,
    /// Identifier of the key set locking the output, which determines the
    /// signing scheme for the input.
    pub key_set_id: KeySetId,
}

impl SignatureHashes<'_> {
    /// Get deposit sighashes
    pub fn deposit_sighashes(mut self) -> Vec<SignatureHash> {
        self.deposits.sort_by_key(|(x, _)| x.outpoint);
        self.deposits
            .into_iter()
            .map(|(deposit, sighash)| {
                let key_set_id = match &deposit.signers_public_key {
                    DepositSigningKey::V1(key) => KeySetId::V1(key.into()),
                    DepositSigningKey::V2 { key_set, .. } => KeySetId::V2(key_set.id()),
                };
                SignatureHash {
                    txid: self.txid,
                    outpoint: deposit.outpoint,
                    sighash,
                    prevout_type: TxPrevoutType::Deposit,
                    key_set_id,
                }
            })
            .collect()
    }

    /// Get the signers' sighash
    pub fn signer_sighash(&self) -> SignatureHash {
        SignatureHash {
            txid: self.txid,
            outpoint: self.signer_outpoint,
            sighash: self.signers,
            prevout_type: TxPrevoutType::SignersInput,
            key_set_id: self.signers_key_set.id(),
        }
    }
}

impl UnsignedMockTransaction {
    const AMOUNT: u64 = 0;

    /// Construct an unsigned mock transaction.
    ///
    /// This will use the provided `aggregate_key` to construct
    /// a [`Transaction`] with a single input and output with value 0.
    pub fn new(signer_public_key: XOnlyPublicKey) -> Self {
        let utxo = SignerUtxo {
            outpoint: OutPoint::null(),
            amount: Self::AMOUNT,
            key_set: SignerUtxoKeySet::V1(signer_public_key),
        };

        let tx = Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![utxo.as_tx_input()],
            output: vec![TxOut {
                value: Amount::from_sat(Self::AMOUNT),
                script_pubkey: ScriptBuf::new_op_return([]),
            }],
        };

        Self { tx, utxo }
    }

    /// Gets the sighash for the signers' input UTXO which needs to be signed
    /// before the transaction can be broadcast.
    pub fn compute_sighash(&self) -> Result<TapSighash, Error> {
        let prevouts = [self.utxo.as_tx_output()];
        let mut sighasher = SighashCache::new(&self.tx);

        sighasher
            .taproot_key_spend_signature_hash(0, &Prevouts::All(&prevouts), TapSighashType::All)
            .map_err(Into::into)
    }

    /// Tests if the provided taproot [`Signature`] is valid for spending the
    /// signers' UTXO. This function will return  [`Error::BitcoinConsensus`]
    /// error if the signature fails verification, passing the underlying error
    /// from [`bitcoinconsensus`].
    pub fn verify_signature(&self, signature: &Signature) -> Result<(), Error> {
        // Create a copy of the transaction so that we don't modify the
        // transaction stored in the struct.
        let mut tx = self.tx.clone();

        // Set the witness data on the input from the provided signature.
        tx.input[0].witness = Witness::p2tr_key_spend(signature);

        // Encode the transaction to bytes (needed by the bitcoinconsensus
        // library).
        let mut tx_bytes: Vec<u8> = Vec::new();
        tx.consensus_encode(&mut tx_bytes)
            .map_err(Error::BitcoinIo)?;

        // Get the prevout for the signers' UTXO.
        let prevout = self.utxo.as_tx_output();
        let prevout_script_bytes = prevout.script_pubkey.as_script().as_bytes();

        // Create the bitcoinconsensus UTXO object.
        let prevout_utxo = bitcoinconsensus::Utxo {
            script_pubkey: prevout_script_bytes.as_ptr(),
            script_pubkey_len: prevout_script_bytes.len() as u32,
            value: Self::AMOUNT as i64,
        };

        // We specify the flags to include all pre-taproot and taproot
        // verifications explicitly.
        // https://github.com/rust-bitcoin/rust-bitcoinconsensus/blob/master/src/lib.rs
        let flags = bitcoinconsensus::VERIFY_ALL_PRE_TAPROOT | bitcoinconsensus::VERIFY_TAPROOT;

        // Verify that the transaction updated with the provided signature can
        // successfully spend the signers' UTXO. Note that the amount is not
        // used in the verification process for taproot spends, only the
        // signature.
        bitcoinconsensus::verify_with_flags(
            prevout_script_bytes,
            Self::AMOUNT,
            &tx_bytes,
            Some(&[prevout_utxo]),
            0,
            flags,
        )
        .map_err(Error::BitcoinConsensus)
    }
}

impl<'a> UnsignedTransaction<'a> {
    /// Construct an unsigned transaction.
    ///
    /// This function can fail if the output amounts are greater than the
    /// input amounts or if the [`Requests`] object is empty.
    ///
    /// The returned BTC transaction has the following properties:
    ///   1. The amounts for each output has taken fees into consideration.
    ///   2. The signer input UTXO is the first input.
    ///   3. The signer output UTXO is the first output. The second output
    ///      is the OP_RETURN data output.
    ///   4. Each input needs a signature in the witness data.
    ///   5. There is no witness data for deposit UTXOs.
    pub fn new(requests: Requests<'a>, state: &SignerBtcState) -> Result<Self, Error> {
        // Construct a transaction. This transaction's inputs have witness
        // data with dummy signatures so that our virtual size estimates
        // are accurate. Afterward we remove the witness data.
        let mut unsigned = Self::new_stub(requests, state)?;
        // Now we can reset the witness data, since this is an unsigned
        // transaction.
        unsigned.reset_witness_data();

        Ok(unsigned)
    }

    /// Construct a transaction with stub witness data.
    ///
    /// This function can fail if the output amounts are greater than the
    /// input amounts or if the [`Requests`] object is empty.
    ///
    /// The returned BTC transaction has the following properties:
    ///   1. The amounts for each output has taken fees into consideration.
    ///   2. The signer input UTXO is the first input.
    ///   3. The signer output UTXO is the first output. The second output
    ///      is the OP_RETURN data output.
    ///   4. Each input has a fake signature in the witness data.
    ///   5. All witness data is correctly set, except for the fake
    ///      signatures from (4).
    pub fn new_stub(requests: Requests<'a>, state: &SignerBtcState) -> Result<Self, Error> {
        if requests.is_empty() {
            return Err(Error::BitcoinNoRequests);
        }
        // Construct a transaction base. This transaction's inputs have
        // witness data with dummy signatures so that our virtual size
        // estimates are accurate. Later we will update the fees.
        let mut tx = Self::new_transaction(&requests, state)?;
        // We now compute the total fees for the transaction.
        let tx_vsize: u32 = tx.vsize().try_into().map_err(|_| Error::TypeConversion)?;

        let tx_fee = compute_transaction_fee(tx_vsize as f64, state.fee_rate, state.last_fees);
        // Now adjust the amount for the signers UTXO for the transaction
        // fee.
        Self::adjust_amounts(&mut tx, tx_fee);

        Ok(Self {
            tx,
            requests,
            signer_utxo: state.clone(),
            tx_fee,
            tx_vsize,
        })
    }

    /// Constructs the set of digests that need to be signed before broadcasting
    /// the transaction.
    ///
    /// # Notes
    ///
    /// This function uses the fact certain invariants about this struct are
    /// upheld. They are
    /// 1. The first input to the Transaction in the `tx` field is the signers'
    ///    UTXO.
    /// 2. The other inputs to the Transaction in the `tx` field are ordered
    ///    the same order as DepositRequests in the `requests` field.
    ///
    /// The signers' input is a v1 key-path spend or a v2 script-path spend,
    /// as recorded in its persisted key set.
    pub fn construct_digests(&self) -> Result<SignatureHashes<'_>, Error> {
        let deposit_requests = self.requests.iter().filter_map(RequestRef::as_deposit);
        let deposit_utxos = deposit_requests.clone().map(DepositRequest::as_tx_out);
        // All the transaction's inputs are used to construct the sighash
        // That is eventually signed
        let input_utxos: Vec<TxOut> = std::iter::once(self.signer_utxo.utxo.as_tx_output())
            .chain(deposit_utxos)
            .collect();

        let prevouts = Prevouts::All(input_utxos.as_slice());
        let mut sighasher = SighashCache::new(&self.tx);
        // The signers' UTXO is always the first input in the transaction.
        // Its persisted key set selects the legacy key-spend sighash or the
        // v2 script-spend sighash.
        let signer_sighash = match &self.signer_utxo.utxo.key_set {
            SignerUtxoKeySet::V2(key_set) => {
                let signing_script = key_set.signing_script();
                let leaf_hash = TapLeafHash::from_script(&signing_script, LeafVersion::TapScript);
                sighasher.taproot_script_spend_signature_hash(
                    0,
                    &prevouts,
                    leaf_hash,
                    TapSighashType::Default,
                )?
            }
            SignerUtxoKeySet::V1(_) => {
                sighasher.taproot_key_spend_signature_hash(0, &prevouts, TapSighashType::All)?
            }
        };
        // Each deposit UTXO is spendable by using the script path spend
        // of the taproot address. These UTXO inputs are after the sole
        // signer UTXO input.
        let deposit_sighashes = deposit_requests
            .enumerate()
            .map(|(input_index, deposit)| {
                let index = input_index + 1;
                let script = deposit.deposit_script.as_script();
                let leaf_hash = TapLeafHash::from_script(script, LeafVersion::TapScript);

                let sighash_type = match deposit.signers_public_key {
                    DepositSigningKey::V1(_) => TapSighashType::All,
                    DepositSigningKey::V2 { .. } => TapSighashType::Default,
                };

                sighasher
                    .taproot_script_spend_signature_hash(index, &prevouts, leaf_hash, sighash_type)
                    .map(|sighash| (deposit, sighash))
                    .map_err(Error::from)
            })
            .collect::<Result<_, _>>()?;

        // Combine them all together to get an ordered list of taproot
        // signature hashes.
        Ok(SignatureHashes {
            txid: self.tx.compute_txid(),
            signer_outpoint: self.signer_utxo.utxo.outpoint,
            signers_key_set: &self.signer_utxo.utxo.key_set,
            signers: signer_sighash,
            deposits: deposit_sighashes,
        })
    }

    /// Compute the sum of the input amounts of the transaction
    pub fn input_amounts(&self) -> u64 {
        self.requests
            .iter()
            .filter_map(RequestRef::as_deposit)
            .map(|dep| dep.amount)
            .chain([self.signer_utxo.utxo.amount])
            .sum()
    }

    /// Compute the sum of the output amounts of the transaction.
    pub fn output_amounts(&self) -> u64 {
        self.tx.output.iter().map(|out| out.value.to_sat()).sum()
    }

    /// Construct a "stub" BTC transaction from the given requests.
    ///
    /// The returned BTC transaction is signed with dummy signatures, so it
    /// has the same virtual size as a proper transaction. Note that the
    /// output amounts haven't been adjusted for fees.
    ///
    /// An Err is returned if the amounts withdrawn is greater than the sum
    /// of all the input amounts.
    fn new_transaction(reqs: &Requests, state: &SignerBtcState) -> Result<Transaction, Error> {
        let signer_input = state.utxo.as_tx_input();
        let signer_output_sats = Self::compute_signer_amount(reqs, state)?;
        // Select the output independently of the input key set so that the
        // first sweep at the activation height spends v1 and creates v2.
        let signer_output = match &state.output_key_set {
            SignerUtxoKeySet::V2(key_set) => TxOut {
                value: Amount::from_sat(signer_output_sats),
                script_pubkey: key_set.script_pubkey(),
            },
            SignerUtxoKeySet::V1(public_key) => {
                SignerUtxo::new_tx_output(*public_key, signer_output_sats)
            }
        };

        Ok(Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: std::iter::once(signer_input).chain(reqs.tx_ins()).collect(),
            output: std::iter::once(signer_output)
                .chain(Some(Self::new_op_return_output(reqs, state)?))
                .chain(reqs.tx_outs())
                .collect(),
        })
    }

    /// Create the new SignerUtxo for this transaction.
    pub fn new_signer_utxo(&self) -> SignerUtxo {
        SignerUtxo {
            outpoint: OutPoint {
                txid: self.tx.compute_txid(),
                vout: 0,
            },
            amount: self.tx.output[0].value.to_sat(),
            key_set: self.signer_utxo.output_key_set.clone(),
        }
    }

    /// An OP_RETURN output with (conditionally) encoded withdrawal request IDs.
    ///
    /// The `OP_RETURN` output has a generally-accepted 80 bytes available for
    /// data (it is not constrained by the Bitcoin protocol itself but rather by
    /// the miners' policy). We use this space to encode the withdrawal request
    /// IDs.
    ///
    /// ## Wire Format
    /// The layout of the OP_RETURN output is as follows:
    ///
    /// ```text
    ///  0       2    3                                           X<80
    ///  |-------|----|--------------------------------------------|
    ///    magic   op   [encoded withdrawal IDs (variable-length)]
    /// ```
    ///
    /// In the above layout:
    /// - magic: UTF-8 encoded string indicator (2 bytes)
    /// - op: version byte (1 byte); see [`OpReturnVersion`] for what each
    ///   version means.
    /// - encoded IDs: withdrawal request IDs encoded using idpack (variable
    ///   length, if there are withdrawals serviced by the transaction)
    ///
    /// ## Returns
    /// - `Some(TxOut)`: the resulting OP_RETURN output
    fn new_op_return_output(reqs: &Requests, state: &SignerBtcState) -> Result<TxOut, Error> {
        // Create OP_RETURN data
        let mut data = PushBytesBuf::with_capacity(OP_RETURN_MAX_SIZE);
        data.extend_from_slice(&state.magic_bytes)?;
        data.push(state.op_return_version.to_byte())?;

        // Extract all withdrawal request IDs
        let withdrawal_ids: Vec<u64> = reqs.iter().filter_map(|req| req.withdrawal_id()).collect();

        // If there are any withdrawal ID's, encode them and add them to the
        // OP_RETURN data.
        if !withdrawal_ids.is_empty() {
            let encoded = BitmapSegmenter.package(&withdrawal_ids)?.encode();
            data.extend_from_slice(&encoded)?;
        }

        // Return an error if the data we intend on putting in the OP_RETURN
        // output exceeds the maximum size.
        if data.len() > OP_RETURN_MAX_SIZE {
            return Err(Error::OpReturnSizeLimitExceeded {
                size: data.len(),
                max_size: OP_RETURN_MAX_SIZE,
            });
        }

        // Create OP_RETURN script and output
        let script_pubkey = ScriptBuf::new_op_return(data);
        let txout = TxOut {
            value: Amount::ZERO,
            script_pubkey,
        };

        Ok(txout)
    }

    /// Compute the final amount for the signers' UTXO given the current
    /// UTXO amount and the incoming requests.
    ///
    /// This amount does not take into account fees.
    fn compute_signer_amount(reqs: &Requests, state: &SignerBtcState) -> Result<u64, Error> {
        let amount = reqs
            .iter()
            .fold(state.utxo.amount as i64, |amount, req| match req {
                RequestRef::Deposit(req) => amount + req.amount as i64,
                RequestRef::Withdrawal(req) => amount - req.amount as i64,
            });

        // This should never happen
        if amount < 0 {
            tracing::error!("withdrawal amounts were greater than the input amounts!");
            return Err(Error::InvalidAmount(amount));
        }

        Ok(amount as u64)
    }

    /// Adjust the amounts for each output given the transaction fee.
    ///
    /// The bitcoin mining fees are ultimately paid for by the users during
    /// deposit and withdrawal sweep transactions. These fees are captured
    /// on the sBTC side of things:
    /// * for deposits the minted amount is the deposited amount less any
    ///   fees.
    /// * for withdrawals the user locks the amount spent to the desired
    ///   recipient on plus their max fee.
    ///
    /// Since mining fees come out of the new UTXOs, that means the signers
    /// UTXO appears to pay the fee on chain. Thus, to adjust the output
    /// amounts, for fees we only need to change the amount associated with
    /// the signers' UTXO.
    fn adjust_amounts(tx: &mut Transaction, tx_fee: u64) {
        // The first output is the signer's UTXO and this UTXO pays for all
        // on-chain fees.
        if let Some(utxo_out) = tx.output.first_mut() {
            let signers_amount = utxo_out.value.to_sat().saturating_sub(tx_fee);
            utxo_out.value = Amount::from_sat(signers_amount);
        }
    }

    /// We originally populated the witness with dummy data to get an
    /// accurate estimate of the "virtual size" of the transaction. This
    /// function resets the witness data to be empty.
    pub fn reset_witness_data(&mut self) {
        self.tx
            .input
            .iter_mut()
            .for_each(|tx_in| tx_in.witness = Witness::new());
    }
}

/// A trait where we return all inputs and outputs for a bitcoin
/// transaction.
pub trait BitcoinInputsOutputs {
    /// Return a reference to the transaction
    fn tx_ref(&self) -> &Transaction;

    /// Returns all transaction inputs as a slice.
    fn inputs(&self) -> &[TxIn] {
        &self.tx_ref().input
    }

    /// Returns all transaction outputs as a slice.
    fn outputs(&self) -> &[TxOut] {
        &self.tx_ref().output
    }
}

/// A trait for figuring out the fees assessed to deposit prevouts and
/// withdrawal outputs in a bitcoin transaction.
///
/// This trait and its default implementations include functions for
/// apportioning fees to a bitcoin transaction that has already been
/// confirmed. This implementation is located in this module because the
/// assumptions it makes for how the transaction is organized follows the
/// logic in [`UnsignedTransaction::new`].
pub trait FeeAssessment: BitcoinInputsOutputs {
    /// Assess how much of the bitcoin miner fee should be apportioned to
    /// the input associated with the given `outpoint`.
    ///
    /// # Notes
    ///
    /// The assessment follows the [`FeeAssessmentMethod`] committed to by
    /// the transaction's `OP_RETURN` version.
    ///
    /// This function assumes that this transaction is an sBTC transaction,
    /// which implies that the first input and the first two outputs are
    /// always the signers'.
    ///
    /// The logic for the fee assessment is from
    /// <https://github.com/stacks-sbtc/sbtc/issues/182> or
    /// <https://github.com/stacks-sbtc/sbtc/issues/2144>.
    fn assess_input_fee(
        &self,
        outpoint: &OutPoint,
        tx_fee: Amount,
    ) -> Result<Amount, FeeAssessmentError> {
        // We skip the first input because it is always the signers' input
        // UTXO.
        let input_weight = self
            .inputs()
            .iter()
            .skip(1)
            .find(|tx_in| &tx_in.previous_output == outpoint)
            .ok_or(FeeAssessmentError::InputNotFound)?
            .segwit_weight()
            .to_wu();

        let fee_sats = self.assess_fee(input_weight, tx_fee)?;
        Ok(Amount::from_sat(fee_sats))
    }

    /// Assess how much of the bitcoin miner fee should be apportioned to
    /// the output at the given output index `vout`.
    ///
    /// # Notes
    ///
    /// The assessment follows the [`FeeAssessmentMethod`] committed to by
    /// the transaction's `OP_RETURN` version.
    ///
    /// This function assumes that this transaction is an sBTC transaction,
    /// which implies that the first input and the first two outputs are
    /// always the signers'.
    ///
    /// The logic for the fee assessment is from
    /// <https://github.com/stacks-sbtc/sbtc/issues/182> or
    /// <https://github.com/stacks-sbtc/sbtc/issues/2144> depending on the
    /// version encoded in the OP_RETURN.
    fn assess_output_fee(&self, vout: usize, tx_fee: Amount) -> Result<Amount, FeeAssessmentError> {
        // We skip the first two outputs because they always belong to the
        // signers.
        if vout < 2 {
            return Err(FeeAssessmentError::InvalidOutputIndex);
        }
        let output_weight = self
            .outputs()
            .get(vout)
            .ok_or(FeeAssessmentError::InvalidOutputIndex)?
            .weight()
            .to_wu();

        self.assess_fee(output_weight, tx_fee).map(Amount::from_sat)
    }

    /// Computes the total weight of the inputs and the outputs, excluding
    /// the ones related to the signers.
    fn request_weight(&self) -> Weight {
        // We skip the first input and first two outputs because those are
        // always the signers' UTXO input and outputs.
        self.inputs()
            .iter()
            .skip(1)
            .map(|x| x.segwit_weight())
            .chain(self.outputs().iter().skip(2).map(TxOut::weight))
            .sum()
    }

    /// Return a request's assessed share of the transaction fee.
    fn assess_fee(&self, item_weight: u64, tx_fee: Amount) -> Result<u64, FeeAssessmentError> {
        let version =
            OpReturnVersion::from_tx(self.tx_ref()).ok_or(FeeAssessmentError::InvalidOpReturn)?;
        let fee = match version.fee_assessment_method() {
            FeeAssessmentMethod::Proportional => {
                // The Weight::to_wu function just returns the inner weight
                // units as an u64, so this is really just the weight.
                let total_request_weight = self.request_weight().to_wu();
                // This computation follows the logic laid out in
                // <https://github.com/stacks-network/sbtc/issues/182>.
                (item_weight * tx_fee.to_sat()).div_ceil(total_request_weight)
            }
            FeeAssessmentMethod::Even => {
                // SAFETY: The usize-to-u64 casts are lossless on every
                // target we build for, and saturating_add cannot overflow,
                // so neither needs a bound on the transaction's size.
                let deposits = self.inputs().len().saturating_sub(1) as u64;
                let withdrawals = self.outputs().len().saturating_sub(2) as u64;
                let request_count = deposits.saturating_add(withdrawals);
                // A request must exist if the caller found its input or
                // output, but we take the max here just in case.
                tx_fee.to_sat().div_ceil(request_count.max(1))
            }
        };
        Ok(fee)
    }
}

impl<T: BitcoinInputsOutputs> FeeAssessment for T {}

/// The reason a request's share of a sweep fee could not be assessed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FeeAssessmentError {
    /// The transaction does not contain the requested deposit input.
    InputNotFound,
    /// The index does not identify a withdrawal output in the transaction.
    InvalidOutputIndex,
    /// The detailed transaction information does not include its miner fee.
    MissingTransactionFee,
    /// The sweep OP_RETURN is missing, malformed, or uses an unsupported
    /// version.
    InvalidOpReturn,
}

impl BitcoinInputsOutputs for Transaction {
    fn tx_ref(&self) -> &Transaction {
        self
    }
}

impl BitcoinInputsOutputs for UnsignedTransaction<'_> {
    fn tx_ref(&self) -> &Transaction {
        &self.tx
    }
}

impl BitcoinInputsOutputs for BitcoinTxInfo {
    fn tx_ref(&self) -> &Transaction {
        &self.tx
    }
}

impl BitcoinTxInfo {
    /// Assess how much of the bitcoin miner fee should be apportioned to
    /// the input associated with the given `outpoint`.
    pub fn assess_input_fee(&self, outpoint: &OutPoint) -> Result<Amount, FeeAssessmentError> {
        let fee = self.fee.ok_or(FeeAssessmentError::MissingTransactionFee)?;
        FeeAssessment::assess_input_fee(self, outpoint, fee)
    }
    /// Assess how much of the bitcoin miner fee should be apportioned to
    /// the output at the given output index `vout`.
    pub fn assess_output_fee(&self, vout: usize) -> Result<Amount, FeeAssessmentError> {
        let fee = self.fee.ok_or(FeeAssessmentError::MissingTransactionFee)?;
        FeeAssessment::assess_output_fee(self, vout, fee)
    }
}

/// An output used as an input into a transaction, a previous output.
#[derive(Copy, Clone, Debug)]
pub struct PrevoutRef<'a> {
    /// The amount locked but the output
    pub amount: Amount,
    /// The `scriptPubKey` locking the output
    pub script_pubkey: &'a ScriptBuf,
    /// The ID of the transaction that created the output.
    pub txid: &'a Txid,
    /// The index of the output in the transactions outputs.
    pub output_index: u32,
}

/// A trait for deconstructing a bitcoin transaction related to the signers
/// into its inputs and outputs.
pub trait TxDeconstructor: BitcoinInputsOutputs {
    /// Returns a prevout given the input index.
    ///
    /// This function must return `Some(_)` for each `index` where
    /// `self.inputs().get(index)` returns `Some(_)`, and must be `None`
    /// otherwise.
    fn prevout(&self, index: usize) -> Option<PrevoutRef<'_>>;

    /// Return all inputs in this transaction if it is an sBTC transaction.
    ///
    /// This function returns an empty vector if it was not generated by
    /// the signers, where the signers are identified by their
    /// `signer_script_pubkeys`.
    fn to_inputs(&self, signer_script_pubkeys: &HashSet<ScriptBuf>) -> Vec<TxPrevout> {
        // If someone else created this transaction then we are not a party
        // to any of the inputs, so we can exit early.
        if !self.is_signer_created(signer_script_pubkeys) {
            return Vec::new();
        };

        // This is a transaction that the signers have created. It follows
        // a layout described in the description of `UnsignedTransaction`.
        self.inputs()
            .iter()
            .enumerate()
            .filter_map(|(index, _)| match index {
                0 => self.vin_to_prevout(index, TxPrevoutType::SignersInput),
                _ => self.vin_to_prevout(index, TxPrevoutType::Deposit),
            })
            .collect()
    }

    /// Return all outputs in this transaction that are related to the signers
    /// and any relevant withdrawal output.
    fn to_outputs(
        &self,
        signer_script_pubkeys: &HashSet<ScriptBuf>,
    ) -> Result<(Vec<TxOutput>, Vec<WithdrawalTxOutput>), Error> {
        let tx_outputs = self.to_tx_outputs(signer_script_pubkeys);
        let withdrawal_outputs = self.to_withdrawal_outputs(&tx_outputs)?;
        Ok((tx_outputs, withdrawal_outputs))
    }

    /// Return all outputs in this transaction that are related to the
    /// signers.
    ///
    /// This function returns all outputs if the transaction is an
    /// sBTC transaction, and only outputs that the signers can sign for
    /// otherwise.
    fn to_tx_outputs(&self, signer_script_pubkeys: &HashSet<ScriptBuf>) -> Vec<TxOutput> {
        // If the signers did not create this transaction, but the signers
        // control at least one output then the outputs that the signers
        // control are donations. So we scan the outputs and exit early.
        //
        // Note that these cannot be deposits because deposits aren't
        // key-path spendable by the signers.
        if !self.is_signer_created(signer_script_pubkeys) {
            return self
                .outputs()
                .iter()
                .enumerate()
                .filter(|(_, tx_out)| signer_script_pubkeys.contains(&tx_out.script_pubkey))
                .filter_map(|(index, _)| self.vout_to_output(index, TxOutputType::Donation))
                .collect();
        }

        self.outputs()
            .iter()
            .enumerate()
            .filter_map(|(index, _)| match index {
                0 => self.vout_to_output(index, TxOutputType::SignersOutput),
                1 => self.vout_to_output(index, TxOutputType::SignersOpReturn),
                _ => self.vout_to_output(index, TxOutputType::Withdrawal),
            })
            .collect()
    }

    /// Return the withdrawal outputs, matching the tx outputs to the decoded
    /// withdrawal IDs
    fn to_withdrawal_outputs(
        &self,
        tx_outputs: &[TxOutput],
    ) -> Result<Vec<WithdrawalTxOutput>, Error> {
        // If the first output is not a SignersOutput, nothing to do
        match tx_outputs.first() {
            Some(output) if output.output_type == TxOutputType::SignersOutput => (),
            _ => return Ok(Vec::new()),
        }

        // If the second output is not a SignersOpReturn, nothing to do
        let op_return_output = match tx_outputs.get(1) {
            Some(output) if output.output_type == TxOutputType::SignersOpReturn => output,
            _ => return Ok(Vec::new()),
        };

        // If there are no withdrawals, nothing to do
        if tx_outputs.len() == 2 {
            return Ok(Vec::new());
        }

        // SAFETY: we checked that we have at least two outputs in the matches
        let tx_withdrawals_outputs = &tx_outputs[2..];

        // Sanity check: all the other outputs must be withdrawals
        let is_all_withdrawals = tx_withdrawals_outputs
            .iter()
            .all(|out| out.output_type == TxOutputType::Withdrawal);
        if !is_all_withdrawals {
            return Err(Error::SbtcTxMalformed);
        }

        let Some((version, encoded_withdrawal_ids)) =
            OpReturnVersion::from_script(&op_return_output.script_pubkey)
        else {
            return Err(Error::SbtcTxOpReturnFormatError);
        };

        if !version.encodes_withdrawal_ids() {
            return Ok(Vec::new());
        }

        let withdrawal_ids: Vec<_> = Segments::decode(encoded_withdrawal_ids)
            .map_err(Error::IdPackDecode)?
            .values()
            .collect();

        // We checked that the first two outputs are signers output and op
        // return, and that the rest of outputs are withdrawals.
        if withdrawal_ids.len() != tx_outputs.len() - 2 {
            return Err(Error::SbtcTxMalformed);
        }

        Ok(tx_withdrawals_outputs
            .iter()
            .zip(withdrawal_ids)
            .map(|(out, request_id)| WithdrawalTxOutput {
                txid: out.txid,
                output_index: out.output_index,
                request_id,
            })
            .collect())
    }

    /// Take an output index and the known output type and return the
    /// output.
    fn vout_to_output(&self, index: usize, output_type: TxOutputType) -> Option<TxOutput> {
        let tx_out = self.outputs().get(index)?;
        Some(TxOutput {
            txid: self.tx_ref().compute_txid().into(),
            output_index: index as u32,
            script_pubkey: tx_out.script_pubkey.clone().into(),
            amount: tx_out.value.to_sat(),
            output_type,
        })
    }

    /// Take an input index and the known output type and return a prevout.
    fn vin_to_prevout(&self, index: usize, input_type: TxPrevoutType) -> Option<TxPrevout> {
        let prevout = self.prevout(index)?;
        Some(TxPrevout {
            txid: self.tx_ref().compute_txid().into(),
            prevout_txid: BitcoinTxId::from(*prevout.txid),
            prevout_output_index: prevout.output_index,
            script_pubkey: prevout.script_pubkey.clone().into(),
            amount: prevout.amount.to_sat(),
            prevout_type: input_type,
        })
    }

    /// Whether this transaction was created by the signers given the
    /// possible scriptPubKeys.
    ///
    /// If the first input in the transaction is one that the signers
    /// control then we know that the signers created this transaction.
    fn is_signer_created(&self, signer_script_pubkeys: &HashSet<ScriptBuf>) -> bool {
        let Some(signer_input) = self.prevout(0) else {
            return false;
        };

        signer_script_pubkeys.contains(signer_input.script_pubkey)
    }
}

impl TxDeconstructor for BitcoinTxInfo {
    fn prevout(&self, index: usize) -> Option<PrevoutRef<'_>> {
        let vin = self.vin.get(index)?;
        let prevout = vin.prevout.as_ref()?;
        Some(PrevoutRef {
            amount: prevout.value,
            script_pubkey: &prevout.script_pubkey.script,
            txid: vin.txid.as_ref()?,
            output_index: vin.vout?,
        })
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::str::FromStr as _;
    use std::sync::atomic::AtomicU64;

    use super::*;
    use bitcoin::CompressedPublicKey;
    use bitcoin::Txid;
    use bitcoin::hashes::Hash as _;
    use bitcoin::key::TapTweak as _;
    use bitcoin::opcodes::all::OP_RETURN;
    use bitcoin::script::Instruction;
    use clarity::vm::types::PrincipalData;
    use fake::Fake as _;
    use model::SignerVote;
    use more_asserts::assert_ge;
    use more_asserts::assert_gt;
    use proptest::prelude::*;
    use rand::distributions::Distribution as _;
    use rand::distributions::Uniform;
    use rand::rngs::OsRng;
    use sbtc::deposits::DepositScriptInputs;
    use sbtc::deposits::DepositScriptInputsV2;
    use secp256k1::Keypair;
    use secp256k1::SecretKey;
    use stacks_common::types::chainstate::StacksAddress;
    use test_case::test_case;

    use crate::DEFAULT_MAX_DEPOSITS_PER_BITCOIN_TX;
    use crate::MAX_MEMPOOL_PACKAGE_TX_COUNT;
    use crate::context::RollingWithdrawalLimits;
    use crate::storage::model::KeySetVersion;
    use crate::testing;
    use crate::testing::btc::base_signer_transaction;

    /// The base transaction vsize for the expected largest 11-of-15 signer
    /// set.
    const REFERENCE_11_OF_15_BASE_TX_VSIZE: f64 = BASE_TX_VSIZE_WITHOUT_SIGNER_INPUT + 359.0;

    /// The deposit-input vsize for the expected largest 11-of-15 signer
    /// set.
    const REFERENCE_11_OF_15_DEPOSIT_INPUT_VSIZE: u64 = 385;

    /// The maximum virtual size of a transaction package in v-bytes.
    const MEMPOOL_MAX_PACKAGE_SIZE: u32 = 101000;

    const X_ONLY_PUBLIC_KEY1: &str =
        "2e58afe51f9ed8ad3cc7897f634d881fdbe49a81564629ded8156bebd2ffd1af";

    static NEXT_REQUEST_ID: AtomicU64 = AtomicU64::new(0);

    fn generate_x_only_public_key() -> XOnlyPublicKey {
        let secret_key = SecretKey::new(&mut OsRng);
        secret_key.x_only_public_key(SECP256K1).0
    }

    // The is the least non dust amount for withdrawal outputs locked by
    // the generate_address() script, which generates P2WPKH outputs
    static MINIMAL_NON_DUST_AMOUNT_P2WPKH: LazyLock<u64> =
        LazyLock::new(|| generate_address().minimal_non_dust().to_sat());

    fn generate_address() -> ScriptPubKey {
        let secret_key = SecretKey::new(&mut OsRng);
        let pk = CompressedPublicKey(secret_key.public_key(SECP256K1));

        ScriptBuf::new_p2wpkh(&pk.wpubkey_hash()).into()
    }

    fn generate_outpoint(amount: u64, vout: u32) -> OutPoint {
        let sats: u64 = Uniform::new(1, 500_000_000).sample(&mut OsRng);

        let tx = Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: Vec::new(),
            output: vec![
                TxOut {
                    value: Amount::from_sat(sats),
                    script_pubkey: ScriptBuf::new(),
                },
                TxOut {
                    value: Amount::from_sat(amount),
                    script_pubkey: ScriptBuf::new(),
                },
            ],
        };

        OutPoint { txid: tx.compute_txid(), vout }
    }

    fn create_limits_for_deposits_and_max_mintable(
        per_deposit_minimum: u64,
        per_deposit_cap: u64,
        max_mintable_cap: u64,
    ) -> SbtcLimits {
        SbtcLimits::new(
            None,
            Some(Amount::from_sat(per_deposit_minimum)),
            Some(Amount::from_sat(per_deposit_cap)),
            None,
            None,
            None,
            None,
            Some(Amount::from_sat(max_mintable_cap)),
        )
    }

    /// Create a new deposit request depositing from a random public key.
    fn create_deposit(amount: u64, max_fee: u64, signer_bitmap: u128) -> DepositRequest {
        let signers_public_key = generate_x_only_public_key();

        let contract_name = std::iter::repeat_n('a', 128).collect::<String>();
        let principal_str = format!("{}.{contract_name}", StacksAddress::burn_address(false));

        let deposit_inputs = DepositScriptInputs {
            signers_public_key,
            max_fee: 10000,
            recipient: PrincipalData::parse(&principal_str).unwrap(),
        };

        DepositRequest {
            outpoint: generate_outpoint(amount, 1),
            max_fee,
            signer_bitmap: BitArray::new(signer_bitmap.to_le_bytes()),
            input_signers: InputSigners::unconstrained(),
            amount,
            deposit_script: deposit_inputs.deposit_script(),
            reclaim_script_hash: TaprootScriptHash::zeros(),
            signers_public_key: DepositSigningKey::V1(signers_public_key),
        }
    }

    /// Create a new withdrawal request withdrawing to a random address.
    fn create_withdrawal(amount: u64, max_fee: u64, signer_bitmap: u128) -> WithdrawalRequest {
        WithdrawalRequest {
            max_fee,
            signer_bitmap: BitArray::new(signer_bitmap.to_le_bytes()),
            amount,
            script_pubkey: generate_address(),
            txid: fake::Faker.fake_with_rng(&mut OsRng),
            request_id: NEXT_REQUEST_ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
            block_hash: fake::Faker.fake_with_rng(&mut OsRng),
        }
    }

    impl BitcoinTxInfo {
        fn from_tx(tx: Transaction, fee: Amount) -> BitcoinTxInfo {
            BitcoinTxInfo {
                fee: Some(fee),
                tx,
                vin: Vec::new(),
            }
        }
    }

    impl WithdrawalRequest {
        /// Sets the withdrawal id for this request.
        pub fn wid(mut self, id: u64) -> Self {
            self.request_id = id;
            self
        }
    }

    /// This test verifies that our implementation of Bitcoin script
    /// verification using [`bitcoinconsensus`] works as expected. This
    /// functionality is used in the verification of WSTS signing after a new
    /// DKG round has completed.
    #[test]
    fn mock_signer_utxo_signing_and_spending_verification() {
        let secp = secp256k1::Secp256k1::new();

        // Generate a key pair which will serve as the signers' aggregate key.
        let secret_key = SecretKey::new(&mut OsRng);
        let keypair = secp256k1::Keypair::from_secret_key(&secp, &secret_key);
        let tweaked = keypair.tap_tweak(&secp, None);
        let (aggregate_key, _) = keypair.x_only_public_key();

        // Create a new transaction using the aggregate key.
        let unsigned = UnsignedMockTransaction::new(aggregate_key);

        let tapsig = unsigned
            .compute_sighash()
            .expect("failed to compute taproot sighash");

        // Sign the taproot sighash.
        let message = secp256k1::Message::from_digest_slice(tapsig.as_byte_array())
            .expect("Failed to create message");

        // [1] Verify the correct signature, which should succeed.
        let schnorr_sig = secp.sign_schnorr(&message, &tweaked.to_inner());
        let taproot_sig = bitcoin::taproot::Signature {
            signature: schnorr_sig,
            sighash_type: TapSighashType::All,
        };
        unsigned
            .verify_signature(&taproot_sig)
            .expect("signature verification failed");

        // [2] Verify the correct signature, but with a different sighash type,
        // which should fail.
        let taproot_sig = bitcoin::taproot::Signature {
            signature: schnorr_sig,
            sighash_type: TapSighashType::None,
        };
        unsigned
            .verify_signature(&taproot_sig)
            .expect_err("signature verification should have failed");

        // [3] Verify an incorrect signature with the correct sighash type,
        // which should fail. In this case we've created the signature using
        // the untweaked keypair.
        let schnorr_sig = secp.sign_schnorr(&message, &keypair);
        let taproot_sig = bitcoin::taproot::Signature {
            signature: schnorr_sig,
            sighash_type: TapSighashType::All,
        };
        unsigned
            .verify_signature(&taproot_sig)
            .expect_err("signature verification should have failed");

        // [4] Verify an incorrect signature with the correct sighash type, which
        // should fail. In this case we use a completely newly generated keypair.
        let secret_key = SecretKey::new(&mut OsRng);
        let keypair = secp256k1::Keypair::from_secret_key(&secp, &secret_key);
        let schnorr_sig = secp.sign_schnorr(&message, &keypair);
        let taproot_sig = bitcoin::taproot::Signature {
            signature: schnorr_sig,
            sighash_type: TapSighashType::All,
        };
        unsigned
            .verify_signature(&taproot_sig)
            .expect_err("signature verification should have failed");

        // [5] Same as [4], but using its tweaked key.
        let tweaked = keypair.tap_tweak(&secp, None);
        let schnorr_sig = secp.sign_schnorr(&message, &tweaked.to_inner());
        let taproot_sig = bitcoin::taproot::Signature {
            signature: schnorr_sig,
            sighash_type: TapSighashType::All,
        };
        unsigned
            .verify_signature(&taproot_sig)
            .expect_err("signature verification should have failed");
    }

    /// Return keypairs keyed by their x-only public key.
    fn generate_keypairs(count: usize) -> BTreeMap<XOnlyPublicKey, Keypair> {
        (0..count)
            .map(|_| Keypair::new_global(&mut OsRng))
            .map(|keypair| (keypair.x_only_public_key().0, keypair))
            .collect()
    }

    fn sign_sighash(keypair: &Keypair, sighash: TapSighash) -> secp256k1::schnorr::Signature {
        SECP256K1.sign_schnorr_no_aux_rand(&secp256k1::Message::from(sighash), keypair)
    }

    /// Return a transaction whose only input spends `outpoint`.
    fn spending_transaction(outpoint: OutPoint) -> Transaction {
        Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![TxIn {
                previous_output: outpoint,
                script_sig: ScriptBuf::new(),
                sequence: Sequence::ZERO,
                witness: Witness::new(),
            }],
            output: vec![TxOut {
                value: Amount::from_sat(99_000),
                script_pubkey: ScriptBuf::new_op_return([]),
            }],
        }
    }

    /// Return the script-path sighash for spending `prevout` with `script`
    /// as the only input of `tx`.
    fn script_spend_sighash(tx: &Transaction, prevout: &TxOut, script: &ScriptBuf) -> TapSighash {
        let leaf_hash = TapLeafHash::from_script(script, LeafVersion::TapScript);
        SighashCache::new(tx)
            .taproot_script_spend_signature_hash(
                0,
                &Prevouts::All(std::slice::from_ref(prevout)),
                leaf_hash,
                TapSighashType::Default,
            )
            .unwrap()
    }

    /// Check with libbitcoinconsensus that the only input of `tx` validly
    /// spends `prevout`.
    fn verify_spend(tx: &Transaction, prevout: &TxOut) {
        let tx_bytes = bitcoin::consensus::serialize(tx);
        let prevout_script = prevout.script_pubkey.as_bytes();
        let consensus_prevout = bitcoinconsensus::Utxo {
            script_pubkey: prevout_script.as_ptr(),
            script_pubkey_len: prevout_script.len() as u32,
            value: prevout.value.to_sat() as i64,
        };
        bitcoinconsensus::verify_with_flags(
            prevout_script,
            prevout.value.to_sat(),
            &tx_bytes,
            Some(&[consensus_prevout]),
            0,
            bitcoinconsensus::VERIFY_ALL_PRE_TAPROOT | bitcoinconsensus::VERIFY_TAPROOT,
        )
        .expect("the witness must satisfy the prevout's script");
    }

    /// Return a v2 deposit locked by `key_set`.
    fn v2_deposit(key_set: &SignerKeySet) -> DepositRequest {
        v2_deposit_with_max_fee(key_set, 1_000)
    }

    /// Return a v2 deposit locked by `key_set` with the given maximum fee.
    fn v2_deposit_with_max_fee(key_set: &SignerKeySet, max_fee: u64) -> DepositRequest {
        let recipient = PrincipalData::from(StacksAddress::burn_address(false));
        let inputs = DepositScriptInputsV2::new(
            key_set.public_keys().clone(),
            key_set.signatures_required(),
            recipient.clone(),
            max_fee,
        )
        .unwrap();
        let reclaim_script = ScriptBuf::new_op_return([]);
        DepositRequest {
            outpoint: OutPoint::null(),
            max_fee: inputs.max_fee,
            signer_bitmap: BitArray::ZERO,
            input_signers: InputSigners::unconstrained(),
            amount: 100_000,
            deposit_script: inputs.deposit_script(),
            reclaim_script_hash: TaprootScriptHash::from(&reclaim_script),
            signers_public_key: DepositSigningKey::V2 {
                key_set: inputs.signer_key_set,
                recipient: recipient.into(),
            },
        }
    }

    /// Return the collector input for a v2 deposit.
    fn deposit_input(deposit: &DepositRequest) -> V2Input<'_> {
        let DepositSigningKey::V2 { key_set, recipient } = &deposit.signers_public_key else {
            panic!("expected a v2 deposit");
        };
        V2Input::Deposit { deposit, key_set, recipient }
    }

    /// A v2 script-path spend uses each derived key directly. In particular,
    /// the signing keys are not Taproot-tweaked; the output key and control
    /// block carry the tree tweak.
    #[test]
    fn v2_signer_utxo_spend_uses_untweaked_bip340_keys() {
        let keypairs = generate_keypairs(3);
        let key_set = SignerKeySet::new(keypairs.keys().copied(), 2).unwrap();
        let utxo = SignerUtxo {
            outpoint: OutPoint::null(),
            amount: 100_000,
            key_set: SignerUtxoKeySet::V2(key_set.clone()),
        };
        let prevout = utxo.as_tx_output();
        let mut tx = spending_transaction(utxo.outpoint);
        let sighash = script_spend_sighash(&tx, &prevout, &key_set.signing_script());

        let mut collector = SignatureCollector::new(V2Input::SignerUtxo(&key_set), sighash);
        let mut keypairs = keypairs.iter();
        let (key, keypair) = keypairs.next().unwrap();
        let result = collector.add_signature(*key, sign_sighash(keypair, sighash));
        assert!(result.unwrap().is_none());
        let (key, keypair) = keypairs.next().unwrap();
        let result = collector.add_signature(*key, sign_sighash(keypair, sighash));
        tx.input[0].witness = result.unwrap().expect("threshold reached");

        verify_spend(&tx, &prevout);
    }

    /// A v2 deposit spend reveals the deposit-data preimage that the
    /// deposit derives from its max fee and recipient.
    #[test]
    fn v2_deposit_spend_satisfies_the_deposit_script() {
        let keypairs = generate_keypairs(3);
        let key_set = SignerKeySet::new(keypairs.keys().copied(), 2).unwrap();
        let deposit = v2_deposit(&key_set);
        let prevout = deposit.as_tx_out();
        let mut tx = spending_transaction(deposit.outpoint);
        let sighash = script_spend_sighash(&tx, &prevout, &deposit.deposit_script);

        let mut collector = SignatureCollector::new(deposit_input(&deposit), sighash);
        let mut keypairs = keypairs.iter();
        let (key, keypair) = keypairs.next().unwrap();
        let result = collector.add_signature(*key, sign_sighash(keypair, sighash));
        assert!(result.unwrap().is_none());
        let (key, keypair) = keypairs.next().unwrap();
        let result = collector.add_signature(*key, sign_sighash(keypair, sighash));
        tx.input[0].witness = result.unwrap().expect("threshold reached");

        verify_spend(&tx, &prevout);
    }

    /// Sign every input of `unsigned` the way the signers do, set the
    /// witnesses, and check with libbitcoinconsensus that each input
    /// validly spends its prevout given all of the transaction's prevouts.
    ///
    /// The v1 signers' input and v1 deposits are signed by `v1_keypair`,
    /// which stands in for the WSTS aggregate key. v2 inputs are signed by
    /// the last threshold-many keys of their key set, so that the witness
    /// has empty elements for the leading keys.
    fn sign_and_verify_sweep(
        unsigned: &mut UnsignedTransaction,
        v1_keypair: &Keypair,
        v2_keypairs: &BTreeMap<XOnlyPublicKey, Keypair>,
    ) {
        let sign_v2 = |input: V2Input, sighash: TapSighash| -> Witness {
            let key_set = input.key_set().clone();
            let mut collector = SignatureCollector::new(input, sighash);
            key_set
                .public_keys()
                .iter()
                .rev()
                .find_map(|key| {
                    let signature = sign_sighash(&v2_keypairs[key], sighash);
                    collector.add_signature(*key, signature).unwrap()
                })
                .expect("the key set's threshold is reached")
        };
        let sign_v1 = |keypair: &Keypair, sighash: TapSighash| Signature {
            signature: sign_sighash(keypair, sighash),
            sighash_type: TapSighashType::All,
        };

        let sighashes = unsigned.construct_digests().unwrap();
        let signer_witness = match sighashes.signers_key_set {
            SignerUtxoKeySet::V1(_) => {
                let tweaked = v1_keypair.tap_tweak(SECP256K1, None).to_inner();
                Witness::p2tr_key_spend(&sign_v1(&tweaked, sighashes.signers))
            }
            SignerUtxoKeySet::V2(key_set) => {
                sign_v2(V2Input::SignerUtxo(key_set), sighashes.signers)
            }
        };
        let deposit_witnesses = sighashes
            .deposits
            .iter()
            .map(|(deposit, sighash)| match &deposit.signers_public_key {
                DepositSigningKey::V1(_) => {
                    deposit.construct_v1_witness_data(sign_v1(v1_keypair, *sighash))
                }
                DepositSigningKey::V2 { .. } => sign_v2(deposit_input(deposit), *sighash),
            });
        let witnesses: Vec<Witness> = std::iter::once(signer_witness)
            .chain(deposit_witnesses)
            .collect();

        let prevouts: Vec<TxOut> = std::iter::once(unsigned.signer_utxo.utxo.as_tx_output())
            .chain(
                unsigned
                    .requests
                    .iter()
                    .filter_map(RequestRef::as_deposit)
                    .map(DepositRequest::as_tx_out),
            )
            .collect();

        for (tx_in, witness) in unsigned.tx.input.iter_mut().zip(witnesses) {
            tx_in.witness = witness;
        }
        // The fee was computed from the stub witnesses, so the signed
        // transaction must be exactly as large.
        assert_eq!(unsigned.tx.vsize(), unsigned.tx_vsize as usize);

        let tx_bytes = bitcoin::consensus::serialize(&unsigned.tx);
        let consensus_prevouts: Vec<bitcoinconsensus::Utxo> = prevouts
            .iter()
            .map(|prevout| bitcoinconsensus::Utxo {
                script_pubkey: prevout.script_pubkey.as_bytes().as_ptr(),
                script_pubkey_len: prevout.script_pubkey.len() as u32,
                value: prevout.value.to_sat() as i64,
            })
            .collect();
        for (index, prevout) in prevouts.iter().enumerate() {
            bitcoinconsensus::verify_with_flags(
                prevout.script_pubkey.as_bytes(),
                prevout.value.to_sat(),
                &tx_bytes,
                Some(&consensus_prevouts),
                index,
                bitcoinconsensus::VERIFY_ALL_PRE_TAPROOT | bitcoinconsensus::VERIFY_TAPROOT,
            )
            .unwrap_or_else(|error| panic!("input {index} is not validly signed: {error:?}"));
        }
    }

    /// A sweep that spends the signers' UTXO together with a v1 and a v2
    /// deposit is valid under consensus rules, both for the sweep at the
    /// activation height, which spends a v1 signers' UTXO and creates a v2
    /// one, and for a later sweep, which spends a v2 signers' UTXO.
    #[test_case(false; "v1 signers' input to a v2 output")]
    #[test_case(true; "v2 signers' input to a v2 output")]
    fn sweep_with_v1_and_v2_deposits_is_valid(v2_signer_input: bool) {
        let v1_keypair = Keypair::new_global(&mut OsRng);
        let v1_key = v1_keypair.x_only_public_key().0;
        // The production signer set is 11-of-15.
        let v2_keypairs = generate_keypairs(15);
        let key_set = SignerKeySet::new(v2_keypairs.keys().copied(), 11).unwrap();

        let v1_deposit = {
            let inputs = DepositScriptInputs {
                signers_public_key: v1_key,
                max_fee: 100_000,
                recipient: PrincipalData::from(StacksAddress::burn_address(false)),
            };
            DepositRequest {
                outpoint: generate_outpoint(100_000, 0),
                max_fee: inputs.max_fee,
                signer_bitmap: BitArray::ZERO,
                input_signers: InputSigners::unconstrained(),
                amount: 100_000,
                deposit_script: inputs.deposit_script(),
                reclaim_script_hash: TaprootScriptHash::zeros(),
                signers_public_key: DepositSigningKey::V1(v1_key),
            }
        };
        let mut v2_deposit = v2_deposit(&key_set);
        v2_deposit.outpoint = generate_outpoint(v2_deposit.amount, 0);

        let signer_input_key_set = if v2_signer_input {
            SignerUtxoKeySet::V2(key_set.clone())
        } else {
            SignerUtxoKeySet::V1(v1_key)
        };
        let requests = SbtcRequests {
            deposits: vec![v1_deposit, v2_deposit],
            withdrawals: Vec::new(),
            signer_state: SignerBtcState {
                output_key_set: SignerUtxoKeySet::V2(key_set.clone()),
                utxo: SignerUtxo {
                    outpoint: generate_outpoint(550_000_000, 0),
                    amount: 550_000_000,
                    key_set: signer_input_key_set.clone(),
                },
                fee_rate: 1.0,
                last_fees: None,
                op_return_version: OpReturnVersion::V1,
                magic_bytes: [0; 2],
            },
            num_signers: 15,
            signer_utxo_signers: InputSigners::unconstrained(),
            accept_threshold: 11,
            sbtc_limits: SbtcLimits::unlimited(),
            max_deposits_per_bitcoin_tx: DEFAULT_MAX_DEPOSITS_PER_BITCOIN_TX,
        };

        let mut transactions = requests.construct_transactions().unwrap();
        assert_eq!(transactions.len(), 1);
        let mut unsigned = transactions.pop().unwrap();
        assert_eq!(unsigned.tx.input.len(), 3);
        assert_eq!(unsigned.signer_utxo.utxo.key_set, signer_input_key_set);
        assert_eq!(unsigned.tx.output[0].script_pubkey, key_set.script_pubkey());
        assert_eq!(
            unsigned.new_signer_utxo().key_set,
            SignerUtxoKeySet::V2(key_set.clone())
        );

        sign_and_verify_sweep(&mut unsigned, &v1_keypair, &v2_keypairs);
    }

    #[test]
    fn calculate_solo_tx_sizes_for_consts() {
        // For solo deposits
        let mut requests = SbtcRequests {
            deposits: vec![create_deposit(123456, 30_000, 0)],
            withdrawals: Vec::new(),
            signer_state: SignerBtcState {
                output_key_set: SignerUtxoKeySet::V1(generate_x_only_public_key()),
                utxo: SignerUtxo {
                    outpoint: generate_outpoint(550_000_000, 0),
                    amount: 550_000_000,
                    key_set: SignerUtxoKeySet::V1(generate_x_only_public_key()),
                },
                fee_rate: 5.0,
                last_fees: None,
                op_return_version: OpReturnVersion::V1,
                magic_bytes: [0; 2],
            },
            num_signers: 10,
            signer_utxo_signers: InputSigners::unconstrained(),
            accept_threshold: 2,
            sbtc_limits: SbtcLimits::unlimited(),
            max_deposits_per_bitcoin_tx: DEFAULT_MAX_DEPOSITS_PER_BITCOIN_TX,
        };
        let keypair = Keypair::new_global(&mut OsRng);

        let mut transactions = requests.construct_transactions().unwrap();
        assert_eq!(transactions.len(), 1);

        let mut unsigned = transactions.pop().unwrap();
        testing::set_witness_data(&mut unsigned, keypair);

        assert_eq!(
            SOLO_DEPOSIT_TX_VSIZE as usize,
            unsigned.tx.vsize(),
            "solo deposit vsize needs updating"
        );

        // For solo withdrawals. We set the withdrawal ID to be u64::MAX so
        // that the withdrawal ID encoding takes up the maximum amount of
        // space in the OP_RETURN output.
        requests.deposits = Vec::new();
        requests.withdrawals = vec![create_withdrawal(154_321, 40_000, 0).wid(u64::MAX)];

        let mut transactions = requests.construct_transactions().unwrap();
        assert_eq!(transactions.len(), 1);

        let mut unsigned = transactions.pop().unwrap();
        assert_eq!(unsigned.tx.input.len(), 1);
        assert_eq!(unsigned.tx.output.len(), 3);

        // We need to zero out the withdrawal script since this value
        // changes depending on the user.
        unsigned.tx.output.pop();
        testing::set_witness_data(&mut unsigned, keypair);

        assert_eq!(
            BASE_WITHDRAWAL_TX_VSIZE as usize,
            unsigned.tx.vsize(),
            "Base tx vsize needs updating"
        );

        // The same base transaction, without the v1 signers' input.
        let signer_input_vsize = requests.signer_state.utxo.input_vsize();
        more_asserts::assert_le!(
            (BASE_TX_VSIZE_WITHOUT_SIGNER_INPUT + signer_input_vsize as f64
                - BASE_WITHDRAWAL_TX_VSIZE)
                .abs(),
            1.0,
            "Base tx vsize without the signers' input needs updating"
        );
    }

    /// The representative large-input sizes use the production 11-of-15
    /// signer set, the largest expected set closest to a 70% threshold.
    #[test]
    fn representative_v2_input_sizes_use_11_of_15() {
        let public_keys = (0..15).map(|_| generate_x_only_public_key());
        let key_set = SignerKeySet::new(public_keys, 11).unwrap();
        let utxo = SignerUtxo {
            outpoint: OutPoint::null(),
            amount: 0,
            key_set: SignerUtxoKeySet::V2(key_set.clone()),
        };

        assert_eq!(
            BASE_TX_VSIZE_WITHOUT_SIGNER_INPUT + utxo.input_vsize() as f64,
            REFERENCE_11_OF_15_BASE_TX_VSIZE
        );

        let deposit = v2_deposit(&key_set);
        assert_eq!(deposit.vsize(), REFERENCE_11_OF_15_DEPOSIT_INPUT_VSIZE);
    }

    /// The package-size bound still covers every valid signer set even though
    /// fee admission uses the actual key sets in a package.
    #[test]
    fn package_size_bound_covers_absolute_maximum_signer_input() {
        let max_signers = sbtc::MAX_SIGNERS as u16;
        let public_keys = (0..max_signers).map(|_| generate_x_only_public_key());
        let key_set = SignerKeySet::new(public_keys, max_signers).unwrap();
        let utxo = SignerUtxo {
            outpoint: OutPoint::null(),
            amount: 0,
            key_set: SignerUtxoKeySet::V2(key_set),
        };

        let base_tx_vsize = BASE_TX_VSIZE_WITHOUT_SIGNER_INPUT
            + utxo.as_tx_input().segwit_weight().to_wu() as f64 / 4.0;
        assert_eq!(base_tx_vsize, ABSOLUTE_MAX_BASE_TX_VSIZE);
    }

    /// The pre-filter must only accept a request whose max fee covers the
    /// solo sweep the signers will assess, which is larger for a v2
    /// signers' input and a v2 deposit input than the fixed v1 sizes.
    #[test]
    fn v2_fee_prefilter_covers_the_solo_sweep() {
        // The production signer set is 11-of-15.
        let key_set = SignerKeySet::new((0..15).map(|_| generate_x_only_public_key()), 11).unwrap();
        let mut deposit = v2_deposit(&key_set);
        deposit.amount = 10_000_000;
        deposit.max_fee = deposit.amount;
        let fee_rate = 10.0;
        let mut requests = SbtcRequests {
            deposits: vec![deposit],
            withdrawals: Vec::new(),
            signer_state: SignerBtcState {
                output_key_set: SignerUtxoKeySet::V2(key_set.clone()),
                utxo: SignerUtxo {
                    outpoint: generate_outpoint(550_000_000, 0),
                    amount: 550_000_000,
                    key_set: SignerUtxoKeySet::V2(key_set),
                },
                fee_rate,
                last_fees: None,
                op_return_version: OpReturnVersion::V1,
                magic_bytes: [0; 2],
            },
            num_signers: 15,
            signer_utxo_signers: InputSigners::unconstrained(),
            accept_threshold: 11,
            sbtc_limits: SbtcLimits::unlimited(),
            max_deposits_per_bitcoin_tx: DEFAULT_MAX_DEPOSITS_PER_BITCOIN_TX,
        };

        let transaction = requests.construct_transactions().unwrap().pop().unwrap();
        let solo_fee = compute_transaction_fee(transaction.tx_vsize as f64, fee_rate, None);
        // The v1 sizes would have accepted a much smaller max fee.
        assert_gt!(solo_fee, (SOLO_DEPOSIT_TX_VSIZE * fee_rate) as u64);

        requests.deposits[0].max_fee = solo_fee - 1;
        assert!(requests.construct_transactions().unwrap().is_empty());

        // The base size assumes the largest OP_RETURN output, so the filter
        // asks for a little more than the solo sweep needs.
        requests.deposits[0].max_fee = solo_fee + 16 * fee_rate as u64;
        assert_eq!(requests.construct_transactions().unwrap().len(), 1);
    }

    /// Even fee assessment prefilters a request whose possible share exceeds
    /// its maximum fee, despite that request being able to afford its own
    /// solo sweep.
    #[test]
    fn even_fee_assessment_prefilters_request_above_max_fee() {
        let fee_rate = 10.0;
        let signer_public_key = generate_x_only_public_key();
        let deposit_key_set =
            SignerKeySet::new((0..15).map(|_| generate_x_only_public_key()), 11).unwrap();
        let mut deposit = v2_deposit(&deposit_key_set);
        deposit.amount = 10_000_000;
        deposit.max_fee = 100_000;

        let signer_state = SignerBtcState {
            output_key_set: SignerUtxoKeySet::V1(signer_public_key),
            utxo: SignerUtxo {
                outpoint: generate_outpoint(550_000_000, 0),
                amount: 550_000_000,
                key_set: SignerUtxoKeySet::V1(signer_public_key),
            },
            fee_rate,
            last_fees: None,
            op_return_version: OpReturnVersion::V2,
            magic_bytes: *b"T3",
        };
        let mut withdrawal = create_withdrawal(100_000, u64::MAX, 0);
        let preprocessor = RequestPreprocessor {
            sbtc_limits: &SbtcLimits::unlimited(),
            fee_rate,
            last_fees: None,
            signer_input_vsize: signer_state.utxo.input_vsize() as f64,
            max_votes_against: u32::MAX,
            signer_utxo_signers: InputSigners::unconstrained(),
            max_signer_input_vsize: signer_state.utxo.input_vsize() as f64,
            max_request_vsize: deposit.vsize().max(withdrawal.vsize()),
            fee_assessment_method: FeeAssessmentMethod::Proportional,
        };
        withdrawal.max_fee = compute_transaction_fee(
            preprocessor.solo_tx_vsize(withdrawal.vsize()),
            fee_rate,
            None,
        );
        assert_eq!(
            preprocessor
                .preprocess_withdrawals(std::slice::from_ref(&withdrawal))
                .len(),
            1
        );

        // With no larger candidate request, even assessment uses this
        // withdrawal's actual size rather than a protocol-wide maximum.
        let withdrawal_only = SbtcRequests {
            deposits: Vec::new(),
            withdrawals: vec![withdrawal.clone()],
            signer_state: signer_state.clone(),
            num_signers: 15,
            signer_utxo_signers: InputSigners::unconstrained(),
            accept_threshold: 11,
            sbtc_limits: SbtcLimits::unlimited(),
            max_deposits_per_bitcoin_tx: DEFAULT_MAX_DEPOSITS_PER_BITCOIN_TX,
        };
        let transactions = withdrawal_only.construct_transactions().unwrap();
        assert_eq!(transactions.len(), 1);
        assert!(matches!(
            transactions[0].requests[0],
            RequestRef::Withdrawal(_)
        ));

        let even_preprocessor = RequestPreprocessor {
            fee_assessment_method: FeeAssessmentMethod::Even,
            ..preprocessor
        };
        assert!(
            even_preprocessor
                .preprocess_withdrawals(std::slice::from_ref(&withdrawal))
                .is_empty()
        );

        let combined = UnsignedTransaction::new(
            Requests::new(vec![
                RequestRef::Deposit(&deposit),
                RequestRef::Withdrawal(&withdrawal),
            ]),
            &signer_state,
        )
        .unwrap();
        let combined_assessed_fee = combined.tx_fee.div_ceil(2);
        assert_gt!(combined_assessed_fee, withdrawal.max_fee);

        let mut requests = SbtcRequests {
            deposits: vec![deposit],
            withdrawals: vec![withdrawal],
            signer_state,
            num_signers: 15,
            signer_utxo_signers: InputSigners::unconstrained(),
            accept_threshold: 11,
            sbtc_limits: SbtcLimits::unlimited(),
            max_deposits_per_bitcoin_tx: DEFAULT_MAX_DEPOSITS_PER_BITCOIN_TX,
        };
        let transactions = requests.construct_transactions().unwrap();

        assert_eq!(transactions.len(), 1);
        assert_eq!(transactions[0].requests.len(), 1);
        assert!(matches!(
            transactions[0].requests[0],
            RequestRef::Deposit(_)
        ));

        // The bound is computed over the candidates before any request is
        // filtered. Consequently, the larger deposit still sets the bound
        // for the withdrawal even when the deposit itself cannot pay it.
        requests.deposits[0].max_fee = 0;
        assert!(requests.construct_transactions().unwrap().is_empty());
    }

    /// Even fee admission accounts for the signer input created by the first
    /// transaction when the package chains into a larger output key set.
    #[test]
    fn even_fee_assessment_accounts_for_chained_signer_input() {
        let fee_rate = 10.0;
        let signer_public_key = generate_x_only_public_key();
        let current_utxo = SignerUtxo {
            outpoint: generate_outpoint(550_000_000, 0),
            amount: 550_000_000,
            key_set: SignerUtxoKeySet::V1(signer_public_key),
        };
        let mut deposits = vec![
            create_deposit(10_000_000, u64::MAX, 0),
            create_deposit(11_000_000, u64::MAX, 0),
        ];
        let v1_solo_tx_vsize = BASE_TX_VSIZE_WITHOUT_SIGNER_INPUT
            + current_utxo.input_vsize() as f64
            + deposits[0].vsize() as f64;
        let v1_solo_fee = compute_transaction_fee(v1_solo_tx_vsize, fee_rate, None);
        for deposit in &mut deposits {
            deposit.max_fee = v1_solo_fee;
        }

        let output_key_set = SignerUtxoKeySet::V2(
            SignerKeySet::new((0..15).map(|_| generate_x_only_public_key()), 11).unwrap(),
        );
        let mut requests = SbtcRequests {
            deposits,
            withdrawals: Vec::new(),
            signer_state: SignerBtcState {
                utxo: current_utxo,
                fee_rate,
                output_key_set,
                last_fees: None,
                op_return_version: OpReturnVersion::V2,
                magic_bytes: *b"T3",
            },
            num_signers: 15,
            signer_utxo_signers: InputSigners::unconstrained(),
            accept_threshold: 11,
            sbtc_limits: SbtcLimits::unlimited(),
            max_deposits_per_bitcoin_tx: 1,
        };

        assert!(requests.construct_transactions().unwrap().is_empty());

        requests.signer_state.output_key_set = SignerUtxoKeySet::V1(signer_public_key);
        assert_eq!(requests.construct_transactions().unwrap().len(), 2);
    }

    /// How much a generated request in the even-fee package property test
    /// is willing to pay in fees.
    #[derive(Debug, Clone, Copy)]
    enum FeeBudget {
        /// The request pays nothing, so it is always filtered out.
        None,
        /// The request pays more than any even share in the test.
        Generous,
        /// The request pays for a sweep sized for itself, plus the given
        /// number of vbytes at the fee rate. These requests sit between
        /// their own sweep's fee and the even-fee bound, which is where a
        /// wrong bound would admit a request that cannot pay its share.
        Tight(u8),
    }

    impl FeeBudget {
        /// Return a request's max fee, in sats, for a request of the given
        /// virtual size and the given signer state.
        fn max_fee(self, request_vsize: u64, state: &SignerBtcState) -> u64 {
            match self {
                FeeBudget::None => 0,
                FeeBudget::Generous => 100_000,
                FeeBudget::Tight(slack_vsize) => {
                    let own_tx_vsize = BASE_TX_VSIZE_WITHOUT_SIGNER_INPUT
                        + state.utxo.input_vsize() as f64
                        + request_vsize as f64;
                    let slack = (f64::from(slack_vsize) * state.fee_rate) as u64;
                    compute_transaction_fee(own_tx_vsize, state.fee_rate, state.last_fees) + slack
                }
            }
        }
    }

    /// Generate a fee budget, mostly tight ones, since those are the
    /// requests that test the even-fee bound.
    fn fee_budgets() -> impl Strategy<Value = FeeBudget> {
        prop_oneof![
            1 => Just(FeeBudget::None),
            1 => Just(FeeBudget::Generous),
            4 => any::<u8>().prop_map(FeeBudget::Tight),
        ]
    }

    /// Generated inputs for one deposit in the even-fee package property test.
    #[derive(Debug, Clone)]
    struct EvenFeeDepositSpec {
        /// The deposit amount in satoshis.
        amount: u64,
        /// How much the request is willing to pay in fees.
        fee_budget: FeeBudget,
        /// Whether the deposit uses the v2 signing path.
        is_v2: bool,
        /// The signers that voted against the request.
        signer_bitmap: u16,
    }

    impl From<(u64, FeeBudget, bool, u16)> for EvenFeeDepositSpec {
        /// Convert the values produced by the deposit strategy into a named
        /// test input.
        fn from((amount, fee_budget, is_v2, signer_bitmap): (u64, FeeBudget, bool, u16)) -> Self {
            Self {
                amount,
                fee_budget,
                is_v2,
                signer_bitmap,
            }
        }
    }

    impl EvenFeeDepositSpec {
        /// Construct the deposit request described by this generated input,
        /// with a max fee of zero.
        ///
        /// The max fee depends on the signer state, so the test sets it
        /// later.
        fn to_request(&self, signer_key_set: &SignerKeySet) -> DepositRequest {
            let mut deposit = if self.is_v2 {
                v2_deposit_with_max_fee(signer_key_set, 0)
            } else {
                create_deposit(self.amount, 0, u128::from(self.signer_bitmap))
            };
            deposit.outpoint = generate_outpoint(self.amount, 1);
            deposit.amount = self.amount;
            deposit.signer_bitmap = BitArray::new(u128::from(self.signer_bitmap).to_le_bytes());
            deposit
        }
    }

    /// Generated inputs for one withdrawal in the even-fee package property
    /// test.
    #[derive(Debug, Clone)]
    struct EvenFeeWithdrawalSpec {
        /// The withdrawal amount in satoshis.
        amount: u64,
        /// How much the request is willing to pay in fees.
        fee_budget: FeeBudget,
        /// The signers that voted against the request.
        signer_bitmap: u16,
    }

    impl From<(u64, FeeBudget, u16)> for EvenFeeWithdrawalSpec {
        /// Convert the values produced by the withdrawal strategy into a
        /// named test input.
        fn from((amount, fee_budget, signer_bitmap): (u64, FeeBudget, u16)) -> Self {
            Self {
                amount,
                fee_budget,
                signer_bitmap,
            }
        }
    }

    impl EvenFeeWithdrawalSpec {
        /// Construct the withdrawal request described by this generated
        /// input, with a max fee of zero. The test sets the max fee later,
        /// once it knows the signer state.
        fn to_request(&self, request_id: u64) -> WithdrawalRequest {
            create_withdrawal(self.amount, 0, u128::from(self.signer_bitmap)).wid(request_id)
        }
    }

    /// All generated inputs for one run of the even-fee package property.
    #[derive(Debug, Clone)]
    struct EvenFeePackageTestCase {
        /// The generated deposit candidates.
        deposits: Vec<EvenFeeDepositSpec>,
        /// The generated withdrawal candidates.
        withdrawals: Vec<EvenFeeWithdrawalSpec>,
        /// The target fee rate in satoshis per virtual byte.
        fee_rate: u16,
        /// Whether the current signer input uses the v2 signing path.
        current_signer_input_is_v2: bool,
        /// Whether the next signer input uses the v2 signing path.
        next_signer_input_is_v2: bool,
        /// The maximum deposits allowed in one Bitcoin transaction.
        max_deposits_per_bitcoin_tx: u16,
    }

    /// Raw values produced by the combined even-fee package strategy.
    type GeneratedEvenFeePackage = (
        (Vec<EvenFeeDepositSpec>, Vec<EvenFeeWithdrawalSpec>),
        u16,
        (bool, bool),
        u16,
    );

    impl EvenFeePackageTestCase {
        /// Convert the combined strategy output into a named test case.
        fn from_generated(generated: GeneratedEvenFeePackage) -> Self {
            let (
                (deposits, withdrawals),
                fee_rate,
                (current_signer_input_is_v2, next_signer_input_is_v2),
                max_deposits_per_bitcoin_tx,
            ) = generated;
            let mut test_case = Self {
                deposits,
                withdrawals,
                fee_rate,
                current_signer_input_is_v2,
                next_signer_input_is_v2,
                max_deposits_per_bitcoin_tx,
            };
            test_case.ensure_payable_request();
            test_case
        }

        /// Make at least one generated request pass the fee and vote checks so
        /// that the property cannot pass vacuously with an empty package.
        fn ensure_payable_request(&mut self) {
            if let Some(spec) = self.deposits.first_mut() {
                spec.fee_budget = FeeBudget::Generous;
                spec.signer_bitmap = 0;
            } else if let Some(spec) = self.withdrawals.first_mut() {
                spec.fee_budget = FeeBudget::Generous;
                spec.signer_bitmap = 0;
            }
        }
    }

    /// Generate complete, nonempty cases for the even-fee package property.
    fn even_fee_package_test_cases() -> impl Strategy<Value = EvenFeePackageTestCase> {
        let amount_range = 200_000_u64..2_000_000;
        let deposit = (amount_range, fee_budgets(), any::<bool>(), any::<u16>())
            .prop_map(EvenFeeDepositSpec::from);
        let amount_range = 100_000_u64..1_000_000;
        let withdrawal =
            (amount_range, fee_budgets(), any::<u16>()).prop_map(EvenFeeWithdrawalSpec::from);
        let requests = (
            prop::collection::vec(deposit, 0..10),
            prop::collection::vec(withdrawal, 0..10),
        )
            .prop_filter(
                "a package needs at least one request",
                |(deposits, withdrawals)| !deposits.is_empty() || !withdrawals.is_empty(),
            );
        let signer_input_versions = (any::<bool>(), any::<bool>());

        (requests, 1_u16..100, signer_input_versions, 1_u16..=4)
            .prop_map(EvenFeePackageTestCase::from_generated)
    }

    /// Assert that every request in an even-fee transaction can pay the fee
    /// share that validation will assess to it.
    fn assert_even_fee_package_respects_max_fees(transactions: &[UnsignedTransaction<'_>]) {
        for transaction in transactions {
            let transaction_fee = Amount::from_sat(transaction.tx_fee);
            let expected_share = transaction
                .tx_fee
                .div_ceil(transaction.requests.len() as u64);
            let mut withdrawal_vout = 2;

            for request in transaction.requests.iter() {
                let (assessed_fee, max_fee) = match request {
                    RequestRef::Deposit(deposit) => (
                        FeeAssessment::assess_input_fee(
                            transaction,
                            &deposit.outpoint,
                            transaction_fee,
                        )
                        .unwrap()
                        .to_sat(),
                        deposit.max_fee.min(deposit.amount),
                    ),
                    RequestRef::Withdrawal(withdrawal) => {
                        let assessed_fee = FeeAssessment::assess_output_fee(
                            transaction,
                            withdrawal_vout,
                            transaction_fee,
                        )
                        .unwrap()
                        .to_sat();
                        withdrawal_vout += 1;
                        (assessed_fee, withdrawal.max_fee)
                    }
                };

                assert_eq!(assessed_fee, expected_share);
                more_asserts::assert_le!(assessed_fee, max_fee);
            }
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(32))]

        /// Across varying request sets, signer-input versions, package sizes,
        /// and RBF state, every constructed request can pay its even fee share.
        #[test]
        fn even_fee_packages_respect_every_request_max_fee(
            test_case in even_fee_package_test_cases(),
        ) {
            // This annotation helps IDEs that cannot propagate the strategy's
            // value type through the `proptest!` macro.
            let test_case: EvenFeePackageTestCase = test_case;

            let signer_public_key = generate_x_only_public_key();
            let signer_key_set =
                SignerKeySet::new((0..15).map(|_| generate_x_only_public_key()), 11).unwrap();
            let current_key_set = if test_case.current_signer_input_is_v2 {
                SignerUtxoKeySet::V2(signer_key_set.clone())
            } else {
                SignerUtxoKeySet::V1(signer_public_key)
            };
            let output_key_set = if test_case.next_signer_input_is_v2 {
                SignerUtxoKeySet::V2(signer_key_set.clone())
            } else {
                SignerUtxoKeySet::V1(signer_public_key)
            };

            let deposits: Vec<DepositRequest> = test_case
                .deposits
                .iter()
                .map(|spec| spec.to_request(&signer_key_set))
                .collect();
            let withdrawals: Vec<WithdrawalRequest> = test_case
                .withdrawals
                .iter()
                .enumerate()
                .map(|(index, spec)| spec.to_request(index as u64))
                .collect();

            for last_fees in [None, Some(Fees::new_unchecked(10_000, 500))] {
                let signer_state = SignerBtcState {
                    utxo: SignerUtxo {
                        outpoint: generate_outpoint(1_000_000_000, 0),
                        amount: 1_000_000_000,
                        key_set: current_key_set.clone(),
                    },
                    fee_rate: f64::from(test_case.fee_rate),
                    output_key_set: output_key_set.clone(),
                    last_fees,
                    op_return_version: OpReturnVersion::V2,
                    magic_bytes: *b"T3",
                };

                // The max fees depend on the signer state, including the
                // fees of any transaction being replaced.
                let deposits = deposits
                    .iter()
                    .zip(&test_case.deposits)
                    .map(|(deposit, spec)| DepositRequest {
                        max_fee: spec.fee_budget.max_fee(deposit.vsize(), &signer_state),
                        ..deposit.clone()
                    })
                    .collect();
                let withdrawals = withdrawals
                    .iter()
                    .zip(&test_case.withdrawals)
                    .map(|(withdrawal, spec)| WithdrawalRequest {
                        max_fee: spec.fee_budget.max_fee(withdrawal.vsize(), &signer_state),
                        ..withdrawal.clone()
                    })
                    .collect();

                let requests = SbtcRequests {
                    deposits,
                    withdrawals,
                    signer_state,
                    num_signers: 15,
                    signer_utxo_signers: InputSigners::unconstrained(),
                    accept_threshold: 11,
                    sbtc_limits: SbtcLimits::unlimited(),
                    max_deposits_per_bitcoin_tx: test_case.max_deposits_per_bitcoin_tx,
                };

                let transactions = requests.construct_transactions().unwrap();
                prop_assert!(!transactions.is_empty());
                assert_even_fee_package_respects_max_fees(&transactions);
            }
        }
    }

    #[ignore = "this is for generating the MIN_BITCOIN_INPUT_VSIZE constant"]
    #[test]
    fn create_taproot_utxo_min_size() {
        // This generates a UTXO with the same vsize as the signers input
        // or donation. This is smaller than the min deposit vsize.
        let utxo = TxIn {
            previous_output: OutPoint::null(),
            sequence: Sequence::ZERO,
            witness: Witness::p2tr_key_spend(&DUMMY_SIGNATURE),
            script_sig: ScriptBuf::new(),
        };
        println!("Min input vsize: {}", utxo.segwit_weight().to_vbytes_ceil());
    }

    #[test_case(&[true, true, false, true, false, false, false], 3; "case 1")]
    #[test_case(&[true, true, false, false, false, false, false], 2; "case 2")]
    #[test_case(&[false, false, false, false, false, false, false], 0; "case 3")]
    fn test_deposit_votes_against(signer_bitmap: &[bool], expected: u32) {
        let mut bitmap: BitArray<[u8; 16]> = BitArray::ZERO;
        for (index, value) in signer_bitmap.iter().enumerate() {
            bitmap.set(index, *value);
        }

        let deposit = DepositRequest {
            outpoint: OutPoint::null(),
            max_fee: 0,
            signer_bitmap: bitmap,
            input_signers: InputSigners::unconstrained(),
            amount: 100_000,
            deposit_script: ScriptBuf::new(),
            reclaim_script_hash: TaprootScriptHash::zeros(),
            signers_public_key: DepositSigningKey::V1(
                XOnlyPublicKey::from_str(X_ONLY_PUBLIC_KEY1).unwrap(),
            ),
        };

        assert_eq!(deposit.votes().count_ones(), expected);
    }

    /// Return input signers where the given bits mark the signers that
    /// can sign.
    fn input_signers(signer_bitmap: u128, signatures_required: u16) -> InputSigners {
        InputSigners {
            signer_bitmap: BitArray::new(signer_bitmap.to_le_bytes()),
            signatures_required,
        }
    }

    /// Return requests for a 4-of-5 signer set.
    fn five_signer_requests(
        deposits: Vec<DepositRequest>,
        withdrawals: Vec<WithdrawalRequest>,
    ) -> SbtcRequests {
        SbtcRequests {
            deposits,
            withdrawals,
            signer_state: SignerBtcState {
                output_key_set: SignerUtxoKeySet::V1(generate_x_only_public_key()),
                utxo: SignerUtxo {
                    outpoint: generate_outpoint(550_000_000, 0),
                    amount: 550_000_000,
                    key_set: SignerUtxoKeySet::V1(generate_x_only_public_key()),
                },
                fee_rate: 5.0,
                last_fees: None,
                op_return_version: OpReturnVersion::V1,
                magic_bytes: [0; 2],
            },
            num_signers: 5,
            signer_utxo_signers: InputSigners::unconstrained(),
            accept_threshold: 4,
            sbtc_limits: SbtcLimits::unlimited(),
            max_deposits_per_bitcoin_tx: DEFAULT_MAX_DEPOSITS_PER_BITCOIN_TX,
        }
    }

    /// Check that the input signers mark the key set's members by their
    /// position in the signer set.
    #[test_case(KeySetVersion::V1; "v1")]
    #[test_case(KeySetVersion::V2; "v2")]
    fn input_signers_mark_key_set_members(version: KeySetVersion) {
        let signer_set: BTreeSet<PublicKey> = (0..5)
            .map(|_| fake::Faker.fake_with_rng(&mut OsRng))
            .collect();
        // The key set has the signers at sorted positions 0, 2 and 3,
        // plus a signer that is not in the current signer set.
        let outsider: PublicKey = fake::Faker.fake_with_rng(&mut OsRng);
        let members = signer_set
            .iter()
            .enumerate()
            .filter(|(index, _)| [0, 2, 3].contains(index))
            .map(|(_, key)| key)
            .chain([&outsider]);
        let key_set = model::SignerKeySet {
            key_set_id: KeySetId::from(PublicKeyXOnly::from(outsider)),
            version,
            script_pubkey: generate_address(),
            public_keys: members.map(|key| version.member_key(key)).collect(),
            signatures_required: 2,
        };

        let input_signers = InputSigners::new(&key_set, &signer_set);

        assert_eq!(input_signers.signer_bitmap.load_le::<u128>(), 0b01101);
        assert_eq!(input_signers.signatures_required, 2);
    }

    /// Check both sides of the threshold.
    #[test_case(0b0000, 3, true; "no votes against")]
    #[test_case(0b1000, 3, true; "vote against from a non-member")]
    #[test_case(0b0001, 3, false; "vote against from a member")]
    #[test_case(0b0001, 2, true; "vote against from a member, lower threshold")]
    fn input_signers_have_enough_signers(
        votes_against: u128,
        signatures_required: u16,
        expected: bool,
    ) {
        let input_signers = input_signers(0b0111, signatures_required);
        assert_eq!(input_signers.has_enough_signers(votes_against), expected);
    }

    /// Check that we package a deposit locked by a 2-of-3 key set within a
    /// 4-of-5 signer set.
    #[test]
    fn deposits_locked_by_a_smaller_key_set_are_packaged() {
        let mut deposit = create_deposit(123456, 30_000, 0);
        deposit.input_signers = input_signers(0b00111, 2);
        let requests = five_signer_requests(vec![deposit.clone()], Vec::new());

        let transactions = requests.construct_transactions().unwrap();

        assert_eq!(transactions.len(), 1);
        let deposits: Vec<_> = transactions[0]
            .requests
            .iter()
            .filter_map(RequestRef::as_deposit)
            .collect();
        assert_eq!(deposits, vec![&deposit]);
    }

    /// Check that we only put a deposit and a withdrawal in the same
    /// transaction if enough of the deposit's signers accept both. One of
    /// the deposit's three signers votes against the withdrawal.
    #[test_case(2, 1; "two signers are enough")]
    #[test_case(3, 2; "three signers are needed")]
    fn deposits_need_signers_that_accept_the_whole_transaction(
        signatures_required: u16,
        expected_transactions: usize,
    ) {
        let mut deposit = create_deposit(123456, 30_000, 0);
        deposit.input_signers = input_signers(0b00111, signatures_required);
        let withdrawal = create_withdrawal(100_000, 30_000, 0b00001);
        let requests = five_signer_requests(vec![deposit], vec![withdrawal]);

        let transactions = requests.construct_transactions().unwrap();

        assert_eq!(transactions.len(), expected_transactions);
        let num_requests: usize = transactions.iter().map(|tx| tx.requests.len()).sum();
        assert_eq!(num_requests, 2);
    }

    /// Check that we skip a deposit without enough signers and still
    /// package the other requests.
    #[test]
    fn deposits_without_enough_signers_are_not_packaged() {
        let mut deposit = create_deposit(123456, 30_000, 0);
        deposit.input_signers = input_signers(0b00111, 4);
        let withdrawal = create_withdrawal(100_000, 30_000, 0);
        let requests = five_signer_requests(vec![deposit], vec![withdrawal.clone()]);

        let transactions = requests.construct_transactions().unwrap();

        assert_eq!(transactions.len(), 1);
        let packaged: Vec<_> = transactions[0].requests.iter().copied().collect();
        assert_eq!(packaged, vec![RequestRef::Withdrawal(&withdrawal)]);
    }

    /// Check that we split deposits into separate transactions when one
    /// deposit's votes against leave another without enough signers,
    /// whatever their order. Signer 0 votes against the second deposit
    /// and is one of the first deposit's three signers.
    #[test_case(3, false, 2; "first deposit needs signer 0")]
    #[test_case(3, true, 2; "first deposit needs signer 0, reversed")]
    #[test_case(2, false, 1; "first deposit does not need signer 0")]
    #[test_case(2, true, 1; "first deposit does not need signer 0, reversed")]
    fn deposits_with_different_key_sets(
        signatures_required: u16,
        reversed: bool,
        expected_transactions: usize,
    ) {
        let mut first = create_deposit(123456, 30_000, 0);
        first.input_signers = input_signers(0b00111, signatures_required);
        let mut second = create_deposit(123456, 30_000, 0b00001);
        second.input_signers = input_signers(0b11000, 2);
        let mut deposits = vec![first, second];
        if reversed {
            deposits.reverse();
        }
        let requests = five_signer_requests(deposits, Vec::new());

        let transactions = requests.construct_transactions().unwrap();

        assert_eq!(transactions.len(), expected_transactions);
        let num_requests: usize = transactions.iter().map(|tx| tx.requests.len()).sum();
        assert_eq!(num_requests, 2);
    }

    /// Check that deposits locked by the same key set share a transaction
    /// when enough of its signers accept both.
    #[test]
    fn deposits_with_the_same_key_set_share_a_transaction() {
        let mut first = create_deposit(123456, 30_000, 0);
        first.input_signers = input_signers(0b00111, 2);
        let mut second = create_deposit(123456, 30_000, 0b00001);
        second.input_signers = input_signers(0b00111, 2);
        let requests = five_signer_requests(vec![first, second], Vec::new());

        let transactions = requests.construct_transactions().unwrap();

        assert_eq!(transactions.len(), 1);
        assert_eq!(transactions[0].requests.len(), 2);
    }

    /// Check that the preprocessor skips deposits that the packager would
    /// drop, so that they don't count towards the mintable cap. There is
    /// only room to mint one of the two deposits.
    #[test_case(0b00111, 2, 0b11000; "too many votes against")]
    #[test_case(0b00111, 3, 0b00001; "too few signers")]
    fn preprocessor_skips_deposits_that_cannot_be_packaged(
        signer_bitmap: u128,
        signatures_required: u16,
        votes_against: u128,
    ) {
        let mut skipped = create_deposit(100_000, 30_000, votes_against);
        skipped.input_signers = input_signers(signer_bitmap, signatures_required);
        let deposits = [skipped, create_deposit(100_000, 30_000, 0)];
        let limits = create_limits_for_deposits_and_max_mintable(0, 100_000, 100_000);
        let mut preprocessor = RequestPreprocessor::new(&limits, 1.0, None);
        preprocessor.max_votes_against = 1;

        let filtered = preprocessor.filter_deposits(&deposits);

        assert_eq!(filtered, vec![RequestRef::Deposit(&deposits[1])]);
    }

    /// Check that the preprocessor skips withdrawals that the packager
    /// would drop, so that they don't count towards the rolling withdrawal
    /// cap. There is only room for one of the two withdrawals.
    #[test_case(0b11111, 0, 0b00011; "too many votes against")]
    #[test_case(0b00111, 3, 0b00001; "too few signers for the signers' UTXO")]
    fn preprocessor_skips_withdrawals_that_cannot_be_packaged(
        signer_bitmap: u128,
        signatures_required: u16,
        votes_against: u128,
    ) {
        let withdrawals = [
            create_withdrawal(100_000, 30_000, votes_against),
            create_withdrawal(100_000, 30_000, 0),
        ];
        let rolling_limits = RollingWithdrawalLimits {
            blocks: 10,
            cap: 100_000,
            withdrawn_total: 0,
        };
        let limits = SbtcLimits::from_withdrawal_limits(u64::MAX, rolling_limits);
        let mut preprocessor = RequestPreprocessor::new(&limits, 1.0, None);
        preprocessor.max_votes_against = 1;
        preprocessor.signer_utxo_signers = input_signers(signer_bitmap, signatures_required);

        let filtered = preprocessor.preprocess_withdrawals(&withdrawals);

        assert_eq!(filtered, vec![RequestRef::Withdrawal(&withdrawals[1])]);
    }

    /// Check that deposits the packager would drop don't take the place
    /// of other deposits under the per-package deposit limit.
    #[test]
    fn unpackageable_deposits_do_not_crowd_out_other_deposits() {
        // These deposits are locked by a 2-of-3 key set, and the two
        // signers outside of it vote against them, which is more than
        // the 4-of-5 signer set tolerates.
        let mut deposits: Vec<DepositRequest> = (0..MAX_DEPOSITS_PER_BITCOIN_PACKAGE)
            .map(|_| {
                let mut deposit = create_deposit(100_000, 30_000, 0b11000);
                deposit.input_signers = input_signers(0b00111, 2);
                deposit
            })
            .collect();
        let accepted = create_deposit(100_000, 30_000, 0);
        deposits.push(accepted.clone());
        let requests = five_signer_requests(deposits, Vec::new());

        let transactions = requests.construct_transactions().unwrap();

        let packaged: Vec<_> = transactions
            .iter()
            .flat_map(|tx| tx.requests.iter().filter_map(RequestRef::as_deposit))
            .collect();
        assert_eq!(packaged, vec![&accepted]);
    }

    /// Check that we only package a request if enough signers of the
    /// signers' UTXO accept it. The current signer set is 4-of-5, so it
    /// tolerates one vote against, while the signers' UTXO may be locked
    /// by an older key set. A vote against from a signer outside of that
    /// key set only counts towards the current signer set's limit.
    #[test_case(0b11111, 4, 0b00000, 1; "same key set, no votes against")]
    #[test_case(0b11111, 4, 0b00001, 1; "same key set, one vote against")]
    #[test_case(0b11111, 5, 0b00000, 1; "from 5-of-5, no votes against")]
    #[test_case(0b11111, 5, 0b00001, 0; "from 5-of-5, one vote against")]
    #[test_case(0b11111, 3, 0b00011, 0; "from 3-of-5, two votes against")]
    #[test_case(0b11110, 4, 0b00001, 1; "replaced signer, vote against from new member")]
    #[test_case(0b11110, 4, 0b00010, 0; "replaced signer, vote against from old member")]
    #[test_case(0b11100, 3, 0b00011, 0; "two new members, both vote against")]
    fn signer_utxo_needs_signers_that_accept_the_whole_transaction(
        signer_bitmap: u128,
        signatures_required: u16,
        votes_against: u128,
        expected_transactions: usize,
    ) {
        let withdrawal = create_withdrawal(100_000, 30_000, votes_against);
        let mut requests = five_signer_requests(Vec::new(), vec![withdrawal]);
        requests.signer_utxo_signers = input_signers(signer_bitmap, signatures_required);

        let transactions = requests.construct_transactions().unwrap();

        assert_eq!(transactions.len(), expected_transactions);
    }

    /// Check that the votes against all requests in a transaction leave
    /// the signers' UTXO with enough signers.
    ///
    /// The current signer set is 3-of-5, so it tolerates two votes
    /// against in a transaction. The signers' UTXO is locked by a 2-of-3
    /// key set made up of the signers at indices 2, 3 and 4, so it
    /// tolerates one vote against from those signers. Each withdrawal has
    /// one vote against, so each one can be packaged on its own.
    #[test_case(0b00001, 0b00100, 1; "votes against from a new and an old member")]
    #[test_case(0b00100, 0b01000, 2; "votes against from two old members")]
    fn signer_utxo_limits_votes_against_across_requests(
        first_votes_against: u128,
        second_votes_against: u128,
        expected_transactions: usize,
    ) {
        let withdrawals = vec![
            create_withdrawal(100_000, 30_000, first_votes_against),
            create_withdrawal(100_000, 30_000, second_votes_against),
        ];
        let mut requests = five_signer_requests(Vec::new(), withdrawals);
        requests.accept_threshold = 3;
        requests.signer_utxo_signers = input_signers(0b11100, 2);

        let transactions = requests.construct_transactions().unwrap();

        // Both withdrawals get packaged either way, but two votes against
        // from members of the UTXO's key set need separate transactions.
        assert_eq!(transactions.len(), expected_transactions);
        let num_requests: usize = transactions.iter().map(|tx| tx.requests.len()).sum();
        assert_eq!(num_requests, 2);
    }

    /// Some functions call functions that "could" panic. Check that they
    /// don't.
    #[test]
    fn deposit_witness_data_no_error() {
        let deposit = DepositRequest {
            outpoint: OutPoint::null(),
            max_fee: 0,
            signer_bitmap: BitArray::ZERO,
            input_signers: InputSigners::unconstrained(),
            amount: 100_000,
            deposit_script: ScriptBuf::from_bytes(vec![1, 2, 3]),
            reclaim_script_hash: TaprootScriptHash::zeros(),
            signers_public_key: DepositSigningKey::V1(
                XOnlyPublicKey::from_str(X_ONLY_PUBLIC_KEY1).unwrap(),
            ),
        };

        let sig = Signature::from_slice(&[0u8; 64]).unwrap();
        let witness = deposit.construct_v1_witness_data(sig);
        assert!(witness.tapscript().is_some());

        let tx_in = deposit.as_tx_input();

        // The deposits are taproot spend and do not have a script. The
        // actual spend script and input data gets put in the witness data
        assert!(tx_in.script_sig.is_empty());
    }

    #[test]
    fn v2_dummy_witnesses_have_the_same_weight_as_signed_witnesses() {
        let keypairs = generate_keypairs(3);
        let key_set = SignerKeySet::new(keypairs.keys().copied(), 2).unwrap();
        let deposit = v2_deposit(&key_set);
        let utxo = SignerUtxo {
            outpoint: OutPoint::null(),
            amount: 100_000,
            key_set: SignerUtxoKeySet::V2(key_set.clone()),
        };
        let sighash = TapSighash::from_byte_array([1; 32]);

        let cases = [
            (deposit.as_tx_input(), deposit_input(&deposit)),
            (utxo.as_tx_input(), V2Input::SignerUtxo(&key_set)),
        ];
        for (dummy_input, input) in cases {
            let mut collector = SignatureCollector::new(input, sighash);
            let witness = keypairs
                .iter()
                .find_map(|(key, keypair)| {
                    let signature = sign_sighash(keypair, sighash);
                    collector.add_signature(*key, signature).unwrap()
                })
                .expect("threshold reached");

            let mut signed_input = dummy_input.clone();
            signed_input.witness = witness;
            assert_eq!(dummy_input.segwit_weight(), signed_input.segwit_weight());
        }
    }

    /// The collector returns a witness with exactly the threshold of
    /// signatures, on the signature that reaches the threshold. Repeat
    /// signatures from a key do not count towards the threshold.
    #[test]
    fn signature_collector_returns_the_witness_at_the_threshold() {
        let keypairs = generate_keypairs(3);
        let key_set = SignerKeySet::new(keypairs.keys().copied(), 2).unwrap();
        let sighash = TapSighash::from_byte_array([1; 32]);
        let mut collector = SignatureCollector::new(V2Input::SignerUtxo(&key_set), sighash);
        let mut keypairs = keypairs.iter();

        let (key, keypair) = keypairs.next().unwrap();
        let signature = sign_sighash(keypair, sighash);
        assert!(collector.add_signature(*key, signature).unwrap().is_none());
        assert!(collector.add_signature(*key, signature).unwrap().is_none());

        let (key, keypair) = keypairs.next().unwrap();
        let signature = sign_sighash(keypair, sighash);
        let witness = collector.add_signature(*key, signature).unwrap().unwrap();

        let signature_count = witness
            .iter()
            .take(key_set.public_keys().len())
            .filter(|item| !item.is_empty())
            .count();
        assert_eq!(signature_count, usize::from(key_set.signatures_required()));
    }

    /// Signatures from keys outside the key set, or that do not verify
    /// against the sighash, are rejected and do not count towards the
    /// threshold.
    #[test]
    fn signature_collector_rejects_invalid_signatures() {
        let keypairs = generate_keypairs(2);
        let key_set = SignerKeySet::new(keypairs.keys().copied(), 2).unwrap();
        let sighash = TapSighash::from_byte_array([1; 32]);
        let mut collector = SignatureCollector::new(V2Input::SignerUtxo(&key_set), sighash);
        let mut keypairs = keypairs.iter();

        let outsider = Keypair::new_global(&mut OsRng);
        let outsider_key = outsider.x_only_public_key().0;
        let result = collector.add_signature(outsider_key, sign_sighash(&outsider, sighash));
        std::assert_matches!(result, Err(Error::SigningKeyNotInKeySet(key)) if key == outsider_key);

        let (key, keypair) = keypairs.next().unwrap();
        let other_sighash = TapSighash::from_byte_array([2; 32]);
        let result = collector.add_signature(*key, sign_sighash(keypair, other_sighash));
        std::assert_matches!(result, Err(Error::SchnorrSignatureFailedVerification(_)));

        let result = collector.add_signature(*key, sign_sighash(keypair, sighash));
        assert!(result.unwrap().is_none());
    }

    /// The first input and output are related to the signers' UTXO. The
    /// second output is a data output.
    #[test]
    fn the_first_input_and_output_is_signers_second_output_data() {
        let requests = SbtcRequests {
            deposits: vec![create_deposit(123456, 0, 0)],
            withdrawals: vec![create_withdrawal(1000, 0, 0), create_withdrawal(2000, 0, 0)],
            signer_state: SignerBtcState {
                output_key_set: SignerUtxoKeySet::V1(generate_x_only_public_key()),
                utxo: SignerUtxo {
                    outpoint: generate_outpoint(5500, 0),
                    amount: 5500,
                    key_set: SignerUtxoKeySet::V1(generate_x_only_public_key()),
                },
                fee_rate: 0.0,
                last_fees: None,
                op_return_version: OpReturnVersion::V1,
                magic_bytes: [0; 2],
            },
            num_signers: 10,
            signer_utxo_signers: InputSigners::unconstrained(),
            accept_threshold: 0,
            sbtc_limits: SbtcLimits::unlimited(),
            max_deposits_per_bitcoin_tx: DEFAULT_MAX_DEPOSITS_PER_BITCOIN_TX,
        };

        // This should all be in one transaction since there are no votes
        // against any of the requests.
        let mut transactions = requests.construct_transactions().unwrap();
        assert_eq!(transactions.len(), 1);

        let unsigned_tx = transactions.pop().unwrap();
        assert_eq!(unsigned_tx.tx.input.len(), 2);

        // Let's make sure the first input references the UTXO from the
        // signer_state variable.
        let signers_utxo_input = unsigned_tx.tx.input.first().unwrap();
        let old_outpoint = requests.signer_state.utxo.outpoint;
        assert_eq!(signers_utxo_input.previous_output.txid, old_outpoint.txid);
        assert_eq!(signers_utxo_input.previous_output.vout, old_outpoint.vout);

        // There are always two outputs whenever there are requests to
        // service, and we had two withdrawal requests so there should be 4
        // outputs.
        assert_eq!(unsigned_tx.tx.output.len(), 4);

        // The signers' UTXO, the first one, contains the balance of all
        // deposits and withdrawals. It's also a P2TR script.
        let signers_utxo_output = unsigned_tx.tx.output.first().unwrap();
        assert_eq!(
            signers_utxo_output.value.to_sat(),
            5500 + 123456 - 1000 - 2000
        );
        assert!(signers_utxo_output.script_pubkey.is_p2tr());

        // The second output is an OP_RETURN output.
        assert!(unsigned_tx.tx.output[1].script_pubkey.is_op_return());
        // All the other UTXOs are P2WPKH outputs.
        unsigned_tx.tx.output.iter().skip(2).for_each(|output| {
            assert!(output.script_pubkey.is_p2wpkh());
        });

        // The new UTXO should be using the signer public key from the
        // signer state.
        let new_utxo = unsigned_tx.new_signer_utxo();
        assert_eq!(new_utxo.key_set, requests.signer_state.output_key_set);
    }

    /// You cannot create sweep transactions that do not service requests.
    #[test]
    fn no_requests_no_sweep() {
        let public_key = XOnlyPublicKey::from_str(X_ONLY_PUBLIC_KEY1).unwrap();
        let signer_state = SignerBtcState {
            output_key_set: SignerUtxoKeySet::V1(public_key),
            utxo: SignerUtxo {
                outpoint: OutPoint::null(),
                amount: 55,
                key_set: SignerUtxoKeySet::V1(public_key),
            },
            fee_rate: 0.0,
            last_fees: None,
            op_return_version: OpReturnVersion::V1,
            magic_bytes: [0; 2],
        };

        let requests = Requests::new(Vec::new());
        let sweep = UnsignedTransaction::new(requests, &signer_state);
        assert!(sweep.is_err());
    }

    #[test_case(&[]; "no_withdrawal_ids")]
    #[test_case(&[42]; "single_withdrawal_id")]
    #[test_case(&[1, 2, 3, 4, 5]; "multiple_sequential_withdrawal_ids")]
    #[test_case(&[1000, 2000, 3000]; "sparse_withdrawal_ids")]
    #[test_case(&(1..100).map(|i| i * 23).collect::<Vec<u64>>(); "ids_causing_multiple_transactions")]
    fn test_withdrawal_id_packaging(withdrawal_ids: &[u64]) {
        // Setup test environment
        let public_key = XOnlyPublicKey::from_str(X_ONLY_PUBLIC_KEY1).unwrap();
        let withdrawals = withdrawal_ids
            .iter()
            .map(|&id| create_withdrawal(10000, 10000, 0).wid(id))
            .collect::<Vec<_>>();

        let requests = SbtcRequests {
            deposits: vec![create_deposit(100_000, 5_000, 0)],
            withdrawals,
            signer_state: SignerBtcState {
                output_key_set: SignerUtxoKeySet::V1(public_key),
                utxo: SignerUtxo {
                    outpoint: generate_outpoint(500_000_000, 0),
                    amount: 500_000_000,
                    key_set: SignerUtxoKeySet::V1(public_key),
                },
                fee_rate: 1.0,
                last_fees: None,
                op_return_version: OpReturnVersion::V1,
                magic_bytes: *b"ST",
            },
            num_signers: 10,
            signer_utxo_signers: InputSigners::unconstrained(),
            accept_threshold: 8,
            sbtc_limits: SbtcLimits::unlimited(),
            max_deposits_per_bitcoin_tx: DEFAULT_MAX_DEPOSITS_PER_BITCOIN_TX,
        };

        // Generate transactions
        let transactions = requests
            .construct_transactions()
            .expect("failed to construct transactions");

        if BitmapSegmenter.estimate_size(withdrawal_ids).unwrap() > OP_RETURN_AVAILABLE_SIZE {
            // Verify multiple transactions were created
            more_asserts::assert_gt!(
                transactions.len(),
                1,
                "should create multiple transactions for large withdrawal ID set"
            );
        } else {
            // Verify only one transaction was created
            assert_eq!(
                transactions.len(),
                1,
                "should create a single transaction for small withdrawal ID set"
            );
        }

        // Extract all withdrawal IDs that were included across all transactions
        let actual_ids: Vec<u64> = transactions
            .iter()
            .flat_map(|tx| tx.requests.iter().filter_map(|req| req.withdrawal_id()))
            .collect();

        // Sort both lists to compare
        let mut expected_ids = withdrawal_ids.to_vec();
        expected_ids.sort();

        // Verify all withdrawal IDs are included exactly once
        assert_eq!(
            actual_ids, expected_ids,
            "all withdrawal IDs should be included exactly once across transactions"
        );

        // Verify each transaction has an OP_RETURN output with correct format
        for tx in &transactions {
            let expected_ids = tx
                .requests
                .iter()
                .filter_map(|req| req.withdrawal_id())
                .collect::<Vec<u64>>();
            let expected_segments = BitmapSegmenter.package(&expected_ids).unwrap();
            let expected_data = expected_segments.encode();

            let instructions = tx.tx.output[1]
                .script_pubkey
                .as_script()
                .instructions()
                .collect::<Result<Vec<_>, _>>()
                .expect("failed to extract OP_RETURN data");

            let [Instruction::Op(OP_RETURN), Instruction::PushBytes(data)] =
                instructions.as_slice()
            else {
                panic!("second output should be OP_RETURN with data");
            };

            let data = data.as_bytes();

            // Verify the data meets minimum size requirements
            assert_ge!(
                data.len(),
                OP_RETURN_HEADER_SIZE,
                "data should contain at least the header bytes"
            );

            assert_eq!(&data[0..2], b"ST", "magic bytes should be 'ST'");
            assert_eq!(
                data[2],
                OpReturnVersion::V1.to_byte(),
                "version should commit to proportional fee assessment"
            );

            assert_eq!(
                &data[3..],
                expected_data,
                "decoded withdrawal IDs don't match expected values"
            );
        }
    }

    /// Deposit requests add to the signers' UTXO.
    #[test]
    fn deposits_with_low_amount_and_high_max_fee() {
        // The bad deposit
        let deposit_amount = 100;
        let max_fee = 123456;

        let public_key = XOnlyPublicKey::from_str(X_ONLY_PUBLIC_KEY1).unwrap();
        let requests = SbtcRequests {
            deposits: vec![
                create_deposit(deposit_amount, max_fee, 0),
                create_deposit(345678, 345678, 0),
            ],
            withdrawals: Vec::new(),
            signer_state: SignerBtcState {
                output_key_set: SignerUtxoKeySet::V1(public_key),
                utxo: SignerUtxo {
                    outpoint: OutPoint::null(),
                    amount: 55,
                    key_set: SignerUtxoKeySet::V1(public_key),
                },
                fee_rate: 1.0,
                last_fees: None,
                op_return_version: OpReturnVersion::V1,
                magic_bytes: [0; 2],
            },
            num_signers: 10,
            signer_utxo_signers: InputSigners::unconstrained(),
            accept_threshold: 0,
            sbtc_limits: SbtcLimits::unlimited(),
            max_deposits_per_bitcoin_tx: DEFAULT_MAX_DEPOSITS_PER_BITCOIN_TX,
        };

        // This should all be in one transaction since there are no votes
        // against any of the requests.
        let mut transactions = requests.construct_transactions().unwrap();
        assert_eq!(transactions.len(), 1);

        // There should be two outputs, one for the signer and another for
        // the one of the deposits.
        let unsigned_tx = transactions.pop().unwrap();
        assert_eq!(unsigned_tx.tx.output.len(), 2);

        // The input amounts should be the sum of the signer amount and the
        // one deposit amount.
        let signer_amount = requests.signer_state.utxo.amount;
        let input_amount = unsigned_tx.input_amounts();
        assert_eq!(input_amount, signer_amount + 345678)
    }

    /// Deposit requests add to the signers' UTXO.
    #[test]
    fn deposits_increase_signers_utxo_amount() {
        let public_key = XOnlyPublicKey::from_str(X_ONLY_PUBLIC_KEY1).unwrap();
        let requests = SbtcRequests {
            deposits: vec![
                create_deposit(123456, 0, 0),
                create_deposit(789012, 0, 0),
                create_deposit(345678, 0, 0),
            ],
            withdrawals: Vec::new(),
            signer_state: SignerBtcState {
                output_key_set: SignerUtxoKeySet::V1(public_key),
                utxo: SignerUtxo {
                    outpoint: OutPoint::null(),
                    amount: 55,
                    key_set: SignerUtxoKeySet::V1(public_key),
                },
                fee_rate: 0.0,
                last_fees: None,
                op_return_version: OpReturnVersion::V1,
                magic_bytes: [0; 2],
            },
            num_signers: 10,
            signer_utxo_signers: InputSigners::unconstrained(),
            accept_threshold: 0,
            sbtc_limits: SbtcLimits::unlimited(),
            max_deposits_per_bitcoin_tx: DEFAULT_MAX_DEPOSITS_PER_BITCOIN_TX,
        };

        // This should all be in one transaction since there are no votes
        // against any of the requests.
        let mut transactions = requests.construct_transactions().unwrap();
        assert_eq!(transactions.len(), 1);

        // The transaction should have two output corresponding to the
        // signers' UTXO and the OP_RETURN output.
        let unsigned_tx = transactions.pop().unwrap();
        assert_eq!(unsigned_tx.tx.output.len(), 2);

        assert!(unsigned_tx.tx.output[0].script_pubkey.is_p2tr());
        assert!(unsigned_tx.tx.output[1].script_pubkey.is_op_return());

        // The new amount should be the sum of the old amount plus the deposits.
        let new_amount: u64 = unsigned_tx
            .tx
            .output
            .iter()
            .map(|out| out.value.to_sat())
            .sum();
        assert_eq!(new_amount, 55 + 123456 + 789012 + 345678)
    }

    /// Withdrawal requests remove funds from the signers' UTXO.
    #[test]
    fn withdrawals_decrease_signers_utxo_amount() {
        let public_key = XOnlyPublicKey::from_str(X_ONLY_PUBLIC_KEY1).unwrap();
        let requests = SbtcRequests {
            deposits: Vec::new(),
            withdrawals: vec![
                create_withdrawal(1000, 0, 0),
                create_withdrawal(2000, 0, 0),
                create_withdrawal(3000, 0, 0),
            ],
            signer_state: SignerBtcState {
                output_key_set: SignerUtxoKeySet::V1(public_key),
                utxo: SignerUtxo {
                    outpoint: OutPoint::null(),
                    amount: 9500,
                    key_set: SignerUtxoKeySet::V1(public_key),
                },
                fee_rate: 0.0,
                last_fees: None,
                op_return_version: OpReturnVersion::V1,
                magic_bytes: [0; 2],
            },
            num_signers: 10,
            signer_utxo_signers: InputSigners::unconstrained(),
            accept_threshold: 0,
            sbtc_limits: SbtcLimits::unlimited(),
            max_deposits_per_bitcoin_tx: DEFAULT_MAX_DEPOSITS_PER_BITCOIN_TX,
        };

        let mut transactions = requests.construct_transactions().unwrap();
        assert_eq!(transactions.len(), 1);

        let unsigned_tx = transactions.pop().unwrap();
        // We have 3 withdrawals so with the signers output and the
        // OP_RETURN output we have a total of 5 outputs.
        assert_eq!(unsigned_tx.tx.output.len(), 5);

        assert!(unsigned_tx.tx.output[0].script_pubkey.is_p2tr());
        assert!(unsigned_tx.tx.output[1].script_pubkey.is_op_return());

        let signer_utxo = unsigned_tx.tx.output.first().unwrap();
        assert_eq!(signer_utxo.value.to_sat(), 9500 - 1000 - 2000 - 3000);
    }

    /// We chain transactions so that we have a single signer UTXO at the end.
    #[test]
    fn returned_txs_form_a_tx_chain() {
        let public_key = XOnlyPublicKey::from_str(X_ONLY_PUBLIC_KEY1).unwrap();
        let requests = SbtcRequests {
            deposits: vec![
                create_deposit(1234, 0, 1 << 1),
                create_deposit(5678, 0, 1 << 2),
                create_deposit(9012, 0, (1 << 3) | (1 << 4)),
            ],
            withdrawals: vec![
                create_withdrawal(1000, 0, 1 << 5),
                create_withdrawal(2000, 0, 1 << 6),
                create_withdrawal(3000, 0, 1 << 7),
                create_withdrawal(4000, 0, (1 << 8) | (1 << 9)),
            ],
            signer_state: SignerBtcState {
                output_key_set: SignerUtxoKeySet::V1(public_key),
                utxo: SignerUtxo {
                    outpoint: generate_outpoint(300_000, 0),
                    amount: 300_000,
                    key_set: SignerUtxoKeySet::V1(public_key),
                },
                fee_rate: 0.0,
                last_fees: None,
                op_return_version: OpReturnVersion::V2,
                magic_bytes: [0; 2],
            },
            num_signers: 10,
            signer_utxo_signers: InputSigners::unconstrained(),
            accept_threshold: 8,
            sbtc_limits: SbtcLimits::unlimited(),
            max_deposits_per_bitcoin_tx: DEFAULT_MAX_DEPOSITS_PER_BITCOIN_TX,
        };

        let transactions = requests.construct_transactions().unwrap();
        more_asserts::assert_gt!(transactions.len(), 1);
        assert!(transactions.iter().all(|tx| {
            tx.signer_utxo.op_return_version == OpReturnVersion::V2
                && OpReturnVersion::from_tx(&tx.tx) == Some(OpReturnVersion::V2)
        }));

        transactions.windows(2).for_each(|unsigned| {
            let utx0 = &unsigned[0];
            let utx1 = &unsigned[1];

            let previous_output1 = utx1.tx.input[0].previous_output;
            assert_eq!(utx0.tx.compute_txid(), previous_output1.txid);
            assert_eq!(previous_output1.vout, 0);

            assert!(utx0.tx.output[0].script_pubkey.is_p2tr());
            assert!(utx0.tx.output[1].script_pubkey.is_op_return());

            assert!(utx1.tx.output[0].script_pubkey.is_p2tr());
            assert!(utx1.tx.output[1].script_pubkey.is_op_return());
        })
    }

    /// Check that each deposit and withdrawal is included as an input or
    /// deposit in the transaction package.
    #[test]
    fn requests_in_unsigned_transaction_are_in_btc_tx() {
        // The requests in the UnsignedTransaction correspond to
        // inputs and outputs in the transaction
        let public_key = XOnlyPublicKey::from_str(X_ONLY_PUBLIC_KEY1).unwrap();
        let requests = SbtcRequests {
            deposits: vec![
                create_deposit(1234, 0, 1 << 1),
                create_deposit(5678, 0, 1 << 2),
                create_deposit(9012, 0, (1 << 3) | (1 << 4)),
                create_deposit(3456, 0, 1 << 5),
                create_deposit(7890, 0, 0),
            ],
            withdrawals: vec![
                create_withdrawal(1000, 0, 1 << 6),
                create_withdrawal(2000, 0, 1 << 7),
                create_withdrawal(3000, 0, 1 << 8),
                create_withdrawal(4000, 0, (1 << 9) | (1 << 10)),
                create_withdrawal(5000, 0, 0),
                create_withdrawal(6000, 0, 0),
                create_withdrawal(7000, 0, 0),
            ],
            signer_state: SignerBtcState {
                output_key_set: SignerUtxoKeySet::V1(public_key),
                utxo: SignerUtxo {
                    outpoint: generate_outpoint(300_000, 0),
                    amount: 300_000,
                    key_set: SignerUtxoKeySet::V1(public_key),
                },
                fee_rate: 0.0,
                last_fees: None,
                op_return_version: OpReturnVersion::V1,
                magic_bytes: [0; 2],
            },
            num_signers: 10,
            signer_utxo_signers: InputSigners::unconstrained(),
            accept_threshold: 8,
            sbtc_limits: SbtcLimits::unlimited(),
            max_deposits_per_bitcoin_tx: DEFAULT_MAX_DEPOSITS_PER_BITCOIN_TX,
        };

        let transactions = requests.construct_transactions().unwrap();
        more_asserts::assert_gt!(transactions.len(), 1);

        // Create collections of identifiers for each deposit and withdrawal
        // request.
        let mut input_txs: BTreeSet<Txid> =
            requests.deposits.iter().map(|x| x.outpoint.txid).collect();
        let mut output_scripts: BTreeSet<String> = requests
            .withdrawals
            .iter()
            .map(|req| req.script_pubkey.to_hex_string())
            .collect();

        // Now we check that the counts of the withdrawals and deposits
        // line up.
        transactions.iter().for_each(|utx| {
            let num_inputs = utx.tx.input.len();
            let num_outputs = utx.tx.output.len();
            assert_eq!(utx.requests.len() + 3, num_inputs + num_outputs);

            let num_deposits = utx.requests.iter().filter_map(|x| x.as_deposit()).count();
            assert_eq!(utx.tx.input.len(), num_deposits + 1);

            let num_withdrawals = utx
                .requests
                .iter()
                .filter_map(|x| x.as_withdrawal())
                .count();
            assert_eq!(utx.tx.output.len(), num_withdrawals + 2);

            assert!(utx.tx.output[0].script_pubkey.is_p2tr());
            assert!(utx.tx.output[1].script_pubkey.is_op_return());

            // Check that each deposit is referenced exactly once
            // We ship the first one since that is the signers' UTXO
            for tx_in in utx.tx.input.iter().skip(1) {
                assert!(input_txs.remove(&tx_in.previous_output.txid));
            }
            // We skip the first two outputs because they are the signers'
            // new UTXO and the OP_RETURN output.
            for tx_out in utx.tx.output.iter().skip(2) {
                assert!(output_scripts.remove(&tx_out.script_pubkey.to_hex_string()));
            }
        });

        assert!(input_txs.is_empty());
        assert!(output_scripts.is_empty());
    }

    /// Check the following:
    /// * The fees for each transaction is at least as large as the
    ///   fee_rate in the signers' state.
    /// * Each deposit and withdrawal request pays a fee proportional to
    ///   their weight in the transaction.
    /// * The total fees are equal to the number of request times the fee
    ///   per request amount.
    /// * Deposit requests pay fees too, but implicitly by the amounts
    ///   deducted from the signers.
    #[test]
    fn returned_txs_match_fee_rate() {
        // Each deposit and withdrawal has a max fee greater than the current market fee rate
        let public_key = XOnlyPublicKey::from_str(X_ONLY_PUBLIC_KEY1).unwrap();
        // Any old keypair will do here, we need it to construct the
        // witness data of the right size.
        let keypair = Keypair::new_global(&mut OsRng);

        let requests = SbtcRequests {
            deposits: vec![
                create_deposit(12340, 100_000, 1 << 1),
                create_deposit(56780, 100_000, 1 << 2),
                create_deposit(90120, 100_000, (1 << 3) | (1 << 4)),
                create_deposit(34560, 100_000, 1 << 5),
                create_deposit(78900, 100_000, 0),
            ],
            withdrawals: vec![
                create_withdrawal(10000, 100_000, 1 << 6),
                create_withdrawal(20000, 100_000, 1 << 7),
                create_withdrawal(30000, 100_000, 1 << 8),
                create_withdrawal(40000, 100_000, (1 << 9) | (1 << 10)),
                create_withdrawal(50000, 100_000, 0),
                create_withdrawal(60000, 100_000, 0),
                create_withdrawal(70000, 100_000, 0),
            ],
            signer_state: SignerBtcState {
                output_key_set: SignerUtxoKeySet::V1(public_key),
                utxo: SignerUtxo {
                    outpoint: generate_outpoint(300_000, 0),
                    amount: 300_000_000,
                    key_set: SignerUtxoKeySet::V1(public_key),
                },
                fee_rate: 25.0,
                last_fees: None,
                op_return_version: OpReturnVersion::V1,
                magic_bytes: [0; 2],
            },
            num_signers: 10,
            signer_utxo_signers: InputSigners::unconstrained(),
            accept_threshold: 8,
            sbtc_limits: SbtcLimits::unlimited(),
            max_deposits_per_bitcoin_tx: DEFAULT_MAX_DEPOSITS_PER_BITCOIN_TX,
        };

        let mut transactions = requests.construct_transactions().unwrap();
        more_asserts::assert_gt!(transactions.len(), 1);

        transactions.iter_mut().for_each(|utx| {
            // The unsigned transaction has all witness data removed,
            // so it should have a much smaller size than the "signed"
            // version returned from UnsignedTransaction::new_transaction.
            let unsigned_size = utx.tx.vsize();
            testing::set_witness_data(utx, keypair);
            let signed_vsize = utx.tx.vsize();

            more_asserts::assert_lt!(unsigned_size, signed_vsize);

            let output_amounts: u64 = utx.output_amounts();
            let input_amounts: u64 = utx.input_amounts();

            let reqs = utx.requests.iter().filter_map(RequestRef::as_withdrawal);
            for (output, req) in utx.tx.output.iter().skip(2).zip(reqs) {
                // One of the invariants is that the amount spent to the
                // withdrawal recipient is the amount in the withdrawal
                // request. The fees are already paid for separately.
                assert_eq!(req.amount, output.value.to_sat());
            }

            more_asserts::assert_gt!(input_amounts, output_amounts);
            more_asserts::assert_gt!(utx.requests.len(), 0);

            // The final fee rate should still be greater than the market fee rate
            let fee_rate = (input_amounts - output_amounts) as f64 / signed_vsize as f64;
            more_asserts::assert_le!(requests.signer_state.fee_rate, fee_rate);
        });
    }

    #[test]
    fn rbf_txs_have_greater_total_fee() {
        // Each deposit and withdrawal has a max fee greater than the current market fee rate
        let public_key = XOnlyPublicKey::from_str(X_ONLY_PUBLIC_KEY1).unwrap();
        let mut requests = SbtcRequests {
            deposits: vec![
                create_deposit(12340, 100_000, 0),
                create_deposit(56780, 100_000, 0),
                create_deposit(90120, 100_000, 0),
                create_deposit(34560, 100_000, 0),
                create_deposit(78900, 100_000, 0),
            ],
            withdrawals: vec![
                create_withdrawal(10000, 100_000, 0).wid(1),
                create_withdrawal(20000, 100_000, 0).wid(1000),
            ],
            signer_state: SignerBtcState {
                output_key_set: SignerUtxoKeySet::V1(public_key),
                utxo: SignerUtxo {
                    outpoint: generate_outpoint(300_000, 0),
                    amount: 300_000_000,
                    key_set: SignerUtxoKeySet::V1(public_key),
                },
                fee_rate: 25.0,
                last_fees: None,
                op_return_version: OpReturnVersion::V1,
                magic_bytes: [0; 2],
            },
            num_signers: 10,
            signer_utxo_signers: InputSigners::unconstrained(),
            accept_threshold: 8,
            sbtc_limits: SbtcLimits::unlimited(),
            max_deposits_per_bitcoin_tx: DEFAULT_MAX_DEPOSITS_PER_BITCOIN_TX,
        };

        // In the below code, we need to make sure that we take the _first_
        // transaction in each package as that is the one that will be RBF'd.

        let (old_fee_total, old_vsize) = {
            let transactions = requests.construct_transactions().unwrap();
            let utx = transactions.first().unwrap();

            let output_amounts: u64 = utx.output_amounts();
            let input_amounts: u64 = utx.input_amounts();

            more_asserts::assert_gt!(input_amounts, output_amounts);
            let fee_total = input_amounts - output_amounts;
            (fee_total, utx.tx.vsize() as u64)
        };

        requests.signer_state.last_fees = Some(Fees::new(old_fee_total, old_vsize).unwrap());

        let transactions = requests.construct_transactions().unwrap();
        let utx = transactions.first().unwrap();

        let output_amounts: u64 = utx.output_amounts();
        let input_amounts: u64 = utx.input_amounts();

        more_asserts::assert_gt!(input_amounts, output_amounts);
        more_asserts::assert_gt!(input_amounts - output_amounts, old_fee_total);
        more_asserts::assert_gt!(utx.requests.len(), 0);

        // Since there are often both deposits and withdrawal, the
        // following assertion checks that we capture the fees that
        // depositors must pay.
        assert_eq!(input_amounts, output_amounts + utx.tx_fee);

        let state = &requests.signer_state;
        let signed_vsize = UnsignedTransaction::new_transaction(&utx.requests, state)
            .unwrap()
            .vsize();

        // The unsigned transaction has all witness data removed,
        // so it should have a much smaller size than the "signed"
        // version returned from UnsignedTransaction::new_transaction.
        more_asserts::assert_lt!(utx.tx.vsize(), signed_vsize);
        // The final fee rate should still be greater than the market fee rate
        let fee_rate = (input_amounts - output_amounts) as f64 / signed_vsize as f64;
        more_asserts::assert_le!(requests.signer_state.fee_rate, fee_rate);
    }

    #[test_case(2, false; "some deposits, single tx")]
    #[test_case(2, true; "some deposits, multiple txs")]
    #[test_case(0, false; "no deposits, single tx")]
    fn unsigned_tx_digests(num_deposits: usize, multiple_txs: bool) {
        // Each deposit and withdrawal has a max fee greater than the current market fee rate
        let public_key = XOnlyPublicKey::from_str(X_ONLY_PUBLIC_KEY1).unwrap();
        let mut requests = SbtcRequests {
            deposits: std::iter::repeat_with(|| create_deposit(123456, 100_000, 0))
                .take(num_deposits)
                .collect(),
            withdrawals: (0..600)
                .step_by(10)
                .map(|id| create_withdrawal(10_000, 100_000, 0).wid(id))
                .collect(),
            signer_state: SignerBtcState {
                output_key_set: SignerUtxoKeySet::V1(public_key),
                utxo: SignerUtxo {
                    outpoint: generate_outpoint(300_000, 0),
                    amount: 300_000_000,
                    key_set: SignerUtxoKeySet::V1(public_key),
                },
                fee_rate: 25.0,
                last_fees: None,
                op_return_version: OpReturnVersion::V1,
                magic_bytes: [0; 2],
            },
            num_signers: 10,
            signer_utxo_signers: InputSigners::unconstrained(),
            accept_threshold: 8,
            sbtc_limits: SbtcLimits::unlimited(),
            max_deposits_per_bitcoin_tx: DEFAULT_MAX_DEPOSITS_PER_BITCOIN_TX,
        };
        // If multiple_txs is specified, we add a withdrawal that will
        // cause the transaction to be split into two.
        if multiple_txs {
            requests
                .withdrawals
                .push(create_withdrawal(70000, 100_000, 0).wid(650));
        }
        let transactions = requests.construct_transactions().unwrap();
        let expected_tx_count = if multiple_txs { 2 } else { 1 };
        assert_eq!(transactions.len(), expected_tx_count);

        let unsigned = transactions.first().unwrap();
        let sighashes = unsigned.construct_digests().unwrap();

        assert_eq!(sighashes.deposits.len(), num_deposits)
    }

    /// If the signer's UTXO does not have enough to cover the requests
    /// then we return an error.
    #[test]
    fn negative_amounts_give_error() {
        let public_key = XOnlyPublicKey::from_str(X_ONLY_PUBLIC_KEY1).unwrap();
        let requests = SbtcRequests {
            deposits: Vec::new(),
            withdrawals: vec![
                create_withdrawal(1000, 0, 0),
                create_withdrawal(2000, 0, 0),
                create_withdrawal(3000, 0, 0),
            ],
            signer_state: SignerBtcState {
                output_key_set: SignerUtxoKeySet::V1(public_key),
                utxo: SignerUtxo {
                    outpoint: OutPoint::null(),
                    amount: 3000,
                    key_set: SignerUtxoKeySet::V1(public_key),
                },
                fee_rate: 0.0,
                last_fees: None,
                op_return_version: OpReturnVersion::V1,
                magic_bytes: [0; 2],
            },
            num_signers: 10,
            signer_utxo_signers: InputSigners::unconstrained(),
            accept_threshold: 0,
            sbtc_limits: SbtcLimits::unlimited(),
            max_deposits_per_bitcoin_tx: DEFAULT_MAX_DEPOSITS_PER_BITCOIN_TX,
        };

        let transactions = requests.construct_transactions();
        assert!(transactions.is_err());
    }

    #[test_case(3, 2, 2, 1; "Low fee deposits and withdrawals")]
    #[test_case(2, 5, 3, 0; "Low fee deposits and all good withdrawals")]
    #[test_case(2, 0, 3, 2; "All good deposits and low fee withdrawals")]
    #[test_case(6, 0, 3, 0; "All good deposits and withdrawals")]
    fn respecting_withdrawal_request_max_fee(
        good_deposit_count: usize,
        low_fee_deposit_count: usize,
        good_withdrawal_count: usize,
        low_fee_withdrawal_count: usize,
    ) {
        // Each deposit and withdrawal has a max fee greater than the current market fee rate
        let public_key = XOnlyPublicKey::from_str(X_ONLY_PUBLIC_KEY1).unwrap();
        let fee_rate = 10.0;
        let uniform = Uniform::new(200_000, 500_000);

        // Create deposit and withdrawal requests, some with too low of a
        // max fees and some with a good max fee.
        let deposit_low_fee = ((SOLO_DEPOSIT_TX_VSIZE - 1.0) * fee_rate) as u64;
        let low_fee_deposits = std::iter::repeat_with(|| uniform.sample(&mut OsRng))
            .take(low_fee_deposit_count)
            .map(|amount| create_deposit(amount, deposit_low_fee, 0));
        let good_fee_deposits = std::iter::repeat_with(|| uniform.sample(&mut OsRng))
            .take(good_deposit_count)
            .map(|amount| create_deposit(amount, 100_000, 0));

        let withdrawal_low_fee = ((BASE_WITHDRAWAL_TX_VSIZE - 1.0) * fee_rate) as u64;
        let low_fee_withdrawals = std::iter::repeat_with(|| uniform.sample(&mut OsRng))
            .take(low_fee_withdrawal_count)
            .map(|amount| create_withdrawal(amount, withdrawal_low_fee, 0));
        let good_fee_withdrawals = std::iter::repeat_with(|| uniform.sample(&mut OsRng))
            .take(good_withdrawal_count)
            .map(|amount| create_withdrawal(amount, 100_000, 0));

        // Okay now generate the (unsigned) transaction that we will submit.
        let requests = SbtcRequests {
            deposits: good_fee_deposits.chain(low_fee_deposits).collect(),
            withdrawals: good_fee_withdrawals.chain(low_fee_withdrawals).collect(),
            signer_state: SignerBtcState {
                output_key_set: SignerUtxoKeySet::V1(public_key),
                utxo: SignerUtxo {
                    outpoint: generate_outpoint(300_000_000, 0),
                    amount: 300_000_000,
                    key_set: SignerUtxoKeySet::V1(public_key),
                },
                fee_rate,
                last_fees: None,
                op_return_version: OpReturnVersion::V1,
                magic_bytes: [0; 2],
            },
            num_signers: 10,
            signer_utxo_signers: InputSigners::unconstrained(),
            accept_threshold: 8,
            sbtc_limits: SbtcLimits::unlimited(),
            max_deposits_per_bitcoin_tx: DEFAULT_MAX_DEPOSITS_PER_BITCOIN_TX,
        };

        let mut transactions = requests.construct_transactions().unwrap();
        assert_eq!(transactions.len(), 1);

        let unsigned = transactions.pop().unwrap();

        // Okay now how many of the requests were actual used
        let used_deposits = unsigned
            .requests
            .iter()
            .filter_map(RequestRef::as_deposit)
            .count();
        let used_withdrawals = unsigned
            .requests
            .iter()
            .filter_map(RequestRef::as_withdrawal)
            .count();

        assert_eq!(used_deposits, good_deposit_count);
        assert_eq!(used_withdrawals, good_withdrawal_count);

        // The additional 1 is for the signers' UTXO
        assert_eq!(unsigned.tx.input.len(), 1 + good_deposit_count);
        assert_eq!(unsigned.tx.output.len(), 2 + good_withdrawal_count);
    }

    /// Check that the signer bitmap is recoded correctly when going from
    /// the model type to the required type here.
    #[test]
    fn creating_deposit_request_from_model_bitmap_is_right() {
        let signer_votes = [
            SignerVote {
                signer_public_key: fake::Faker.fake_with_rng(&mut OsRng),
                is_accepted: Some(true),
            },
            SignerVote {
                signer_public_key: fake::Faker.fake_with_rng(&mut OsRng),
                is_accepted: Some(false),
            },
            SignerVote {
                signer_public_key: fake::Faker.fake_with_rng(&mut OsRng),
                is_accepted: Some(true),
            },
            SignerVote {
                signer_public_key: fake::Faker.fake_with_rng(&mut OsRng),
                is_accepted: Some(true),
            },
            SignerVote {
                signer_public_key: fake::Faker.fake_with_rng(&mut OsRng),
                is_accepted: None,
            },
        ];
        let votes = SignerVotes::from(signer_votes.to_vec());
        let request: model::DepositRequest = fake::Faker.fake_with_rng(&mut OsRng);
        let deposit_request =
            DepositRequest::from_model(request, votes.clone(), InputSigners::unconstrained())
                .unwrap();

        // One explicit vote against and one implicit vote against.
        assert_eq!(deposit_request.votes().count_ones(), 2);
        // An appropriately named function ...
        votes.iter().enumerate().for_each(|(index, vote)| {
            let vote_against = *deposit_request.signer_bitmap.get(index).unwrap();
            assert_eq!(vote_against, !vote.is_accepted.unwrap_or(false));
        })
    }

    /// Check that the signer bitmap is recoded correctly when going from
    /// the model type to the required type here.
    #[test]
    fn creating_withdrawal_request_from_model_bitmap_is_right() {
        let signer_votes = [
            SignerVote {
                signer_public_key: fake::Faker.fake_with_rng(&mut OsRng),
                is_accepted: Some(true),
            },
            SignerVote {
                signer_public_key: fake::Faker.fake_with_rng(&mut OsRng),
                is_accepted: None,
            },
            SignerVote {
                signer_public_key: fake::Faker.fake_with_rng(&mut OsRng),
                is_accepted: Some(false),
            },
            SignerVote {
                signer_public_key: fake::Faker.fake_with_rng(&mut OsRng),
                is_accepted: Some(true),
            },
            SignerVote {
                signer_public_key: fake::Faker.fake_with_rng(&mut OsRng),
                is_accepted: Some(true),
            },
            SignerVote {
                signer_public_key: fake::Faker.fake_with_rng(&mut OsRng),
                is_accepted: None,
            },
        ];
        let votes = SignerVotes::from(signer_votes.to_vec());
        let request: model::WithdrawalRequest = fake::Faker.fake_with_rng(&mut OsRng);
        let withdrawal_request = WithdrawalRequest::from_model(request, votes.clone());

        // One explicit vote against and one implicit vote against.
        assert_eq!(withdrawal_request.votes().count_ones(), 3);
        // An appropriately named function ...
        votes.iter().enumerate().for_each(|(index, vote)| {
            let vote_against = *withdrawal_request.signer_bitmap.get(index).unwrap();
            assert_eq!(vote_against, !vote.is_accepted.unwrap_or(false));
        })
    }

    #[test]
    fn sole_deposit_gets_entire_fee() {
        let deposit_outpoint = OutPoint::new(Txid::from_byte_array([1; 32]), 0);
        let mut tx = base_signer_transaction();
        let deposit = bitcoin::TxIn {
            previous_output: deposit_outpoint,
            script_sig: ScriptBuf::new(),
            sequence: bitcoin::Sequence::ZERO,
            witness: bitcoin::Witness::new(),
        };
        tx.input.push(deposit);

        let fee = Amount::from_sat(500_000);

        let tx_info = BitcoinTxInfo::from_tx(tx, fee);
        let assessed_fee = tx_info.assess_input_fee(&deposit_outpoint).unwrap();
        assert_eq!(assessed_fee, fee);
    }

    #[test]
    fn sole_withdrawal_gets_entire_fee() {
        let mut tx = base_signer_transaction();
        let locking_script = ScriptBuf::new_op_return([0; 10]);
        // This represents the signers' new UTXO.
        let withdrawal = bitcoin::TxOut {
            value: Amount::from_sat(250_000),
            script_pubkey: ScriptBuf::new_p2sh(&locking_script.script_hash()),
        };
        tx.output.push(withdrawal);
        let fee = Amount::from_sat(500_000);

        let tx_info = BitcoinTxInfo::from_tx(tx, fee);
        let assessed_fee = tx_info.assess_output_fee(2).unwrap();
        assert_eq!(assessed_fee, fee);
    }

    /// Reserved, missing, and out-of-range request locations report the
    /// appropriate assessment failure.
    #[test]
    fn invalid_request_locations_return_typed_errors() {
        let tx = base_signer_transaction();
        let fee = Amount::from_sat(500_000);

        let tx_info = BitcoinTxInfo::from_tx(tx, fee);
        assert_eq!(
            tx_info.assess_output_fee(0),
            Err(FeeAssessmentError::InvalidOutputIndex)
        );
        assert_eq!(
            tx_info.assess_output_fee(1),
            Err(FeeAssessmentError::InvalidOutputIndex)
        );
        assert_eq!(
            tx_info.assess_output_fee(2),
            Err(FeeAssessmentError::InvalidOutputIndex)
        );
        // Since we always skip the first input, and
        // `base_signer_transaction()` only adds one input, the search for
        // the given input when `assess_input_fee` executes will always
        // fail, simulating that the specified outpoint wasn't found.
        assert_eq!(
            tx_info.assess_input_fee(&OutPoint::null()),
            Err(FeeAssessmentError::InputNotFound)
        );
    }

    /// Detailed transaction information without a miner fee reports that the
    /// fee is unavailable before assessing a request.
    #[test]
    fn missing_transaction_fee_returns_a_typed_error() {
        let mut tx_info = BitcoinTxInfo::from_tx(base_signer_transaction(), Amount::ZERO);
        tx_info.fee = None;

        assert_eq!(
            tx_info.assess_input_fee(&OutPoint::null()),
            Err(FeeAssessmentError::MissingTransactionFee)
        );
        assert_eq!(
            tx_info.assess_output_fee(2),
            Err(FeeAssessmentError::MissingTransactionFee)
        );
    }

    #[test]
    fn two_deposits_same_weight_split_the_fee() {
        // These deposit inputs are essentially identical by weight. Since
        // they are the only requests serviced by this transaction, they
        // will have equal weight.
        let deposit_outpoint1 = OutPoint::new(Txid::from_byte_array([1; 32]), 0);
        let deposit_outpoint2 = OutPoint::new(Txid::from_byte_array([2; 32]), 0);

        let mut tx = base_signer_transaction();
        let deposit1 = bitcoin::TxIn {
            previous_output: deposit_outpoint1,
            script_sig: ScriptBuf::new(),
            sequence: bitcoin::Sequence::ZERO,
            witness: bitcoin::Witness::new(),
        };
        let deposit2 = bitcoin::TxIn {
            previous_output: deposit_outpoint2,
            script_sig: ScriptBuf::new(),
            sequence: bitcoin::Sequence::ZERO,
            witness: bitcoin::Witness::new(),
        };
        tx.input.push(deposit1);
        tx.input.push(deposit2);

        let fee = Amount::from_sat(500_000);

        let tx_info = BitcoinTxInfo::from_tx(tx, fee);
        let assessed_fee1 = tx_info.assess_input_fee(&deposit_outpoint1).unwrap();
        assert_eq!(assessed_fee1, fee / 2);

        let assessed_fee2 = tx_info.assess_input_fee(&deposit_outpoint2).unwrap();
        assert_eq!(assessed_fee2, fee / 2);
    }

    #[test]
    fn two_withdrawals_same_weight_split_the_fee() {
        let mut tx = base_signer_transaction();
        let locking_script = ScriptBuf::new_op_return([0; 10]);
        let withdrawal = bitcoin::TxOut {
            value: Amount::from_sat(250_000),
            script_pubkey: ScriptBuf::new_p2sh(&locking_script.script_hash()),
        };
        tx.output.push(withdrawal.clone());
        tx.output.push(withdrawal);
        let fee = Amount::from_sat(500_000);

        let tx_info = BitcoinTxInfo::from_tx(tx, fee);
        let assessed_fee1 = tx_info.assess_output_fee(2).unwrap();
        assert_eq!(assessed_fee1, fee / 2);

        let assessed_fee2 = tx_info.assess_output_fee(3).unwrap();
        assert_eq!(assessed_fee2, fee / 2);
    }

    #[test_case(500_000; "fee 500_000")]
    #[test_case(123_456; "fee 123_456")]
    #[test_case(1_234_567; "fee 1_234_567")]
    #[test_case(10_007; "fee 10_007")]
    fn one_deposit_two_withdrawals_fees_add(fee_sats: u64) {
        // We're just testing that a "regular" bitcoin transaction,
        // servicing a deposit and two withdrawals, will assess the fees in
        // a normal way. Here we test that the fee is
        let deposit_outpoint = OutPoint::new(Txid::from_byte_array([1; 32]), 0);

        let mut tx = base_signer_transaction();
        let deposit = bitcoin::TxIn {
            previous_output: deposit_outpoint,
            script_sig: ScriptBuf::new(),
            sequence: bitcoin::Sequence::ZERO,
            witness: bitcoin::Witness::new(),
        };
        tx.input.push(deposit);

        let locking_script = ScriptBuf::new_op_return([0; 10]);
        let withdrawal = bitcoin::TxOut {
            value: Amount::from_sat(250_000),
            script_pubkey: ScriptBuf::new_p2sh(&locking_script.script_hash()),
        };
        tx.output.push(withdrawal.clone());
        tx.output.push(withdrawal);

        let fee = Amount::from_sat(fee_sats);

        let tx_info = BitcoinTxInfo::from_tx(tx, fee);
        let input_assessed_fee = tx_info.assess_input_fee(&deposit_outpoint).unwrap();
        let output1_assessed_fee = tx_info.assess_output_fee(2).unwrap();
        let output2_assessed_fee = tx_info.assess_output_fee(3).unwrap();

        assert!(input_assessed_fee > Amount::ZERO);
        assert!(output1_assessed_fee > Amount::ZERO);
        assert!(output2_assessed_fee > Amount::ZERO);

        let combined_fee = input_assessed_fee + output1_assessed_fee + output2_assessed_fee;

        assert!(combined_fee >= fee);
        // Their fees, in sats, should not add up to more than `fee +
        // number-of-requests`.
        assert!(combined_fee <= (fee + Amount::from_sat(3u64)));
    }

    /// The OP_RETURN version commits to the fee rule used by later
    /// accounting.
    ///
    /// In this test we create two transactions, both with the same request
    /// inputs and outputs but different op return versions. We then check
    /// that the fee assessments for the transaction with v2 OP_RETURN
    /// version are the same for each request, and that this assessment is
    /// different from the proportional assessment.
    #[test]
    fn op_return_version_commits_to_fee_assessment() {
        let deposit_outpoint = OutPoint::new(Txid::from_byte_array([1; 32]), 0);
        let mut tx1 = base_signer_transaction();
        tx1.input.push(TxIn {
            previous_output: deposit_outpoint,
            ..Default::default()
        });
        let locking_script = ScriptBuf::new_op_return([0; 10]);
        let withdrawal = TxOut {
            value: Amount::from_sat(250_000),
            script_pubkey: ScriptBuf::new_p2sh(&locking_script.script_hash()),
        };
        tx1.output.extend([withdrawal.clone(), withdrawal]);

        let fee = Amount::from_sat(10_007);
        let mut tx2 = tx1.clone();

        let even_op_return = [b'T', b'3', OpReturnVersion::V2.to_byte()];
        let proportional_op_return = [b'T', b'3', OpReturnVersion::V1.to_byte()];

        tx1.output[1].script_pubkey = ScriptBuf::new_op_return(even_op_return);
        let even_tx_info = BitcoinTxInfo::from_tx(tx1, fee);
        let even_input_fee = even_tx_info.assess_input_fee(&deposit_outpoint).unwrap();
        let even_output_fee = even_tx_info.assess_output_fee(2).unwrap();

        tx2.output[1].script_pubkey = ScriptBuf::new_op_return(proportional_op_return);
        let proportional_tx_info = BitcoinTxInfo::from_tx(tx2, fee);
        let proportional_fee = proportional_tx_info
            .assess_input_fee(&deposit_outpoint)
            .unwrap();

        assert_ne!(proportional_fee, even_input_fee);
        assert_eq!(even_input_fee.to_sat(), fee.to_sat().div_ceil(3));
        assert_eq!(even_output_fee, even_input_fee);
    }

    /// Malformed OP_RETURN layouts that must not parse to a version.
    #[derive(Debug, Clone, Copy)]
    enum MalformedOpReturn {
        /// The transaction has no OP_RETURN output.
        MissingOutput,
        /// The second output does not begin with OP_RETURN.
        MissingOpReturn,
        /// OP_RETURN is not followed by pushed data.
        MissingData,
        /// The pushed data does not contain a version byte.
        MissingVersion,
        /// The pushed data contains an unsupported version byte.
        UnsupportedVersion,
        /// The script contains an instruction after the data push.
        ExtraInstruction,
    }

    /// Malformed or unsupported sweep OP_RETURN data has no version, so
    /// fee assessment reports it as invalid.
    #[test_case(MalformedOpReturn::MissingOutput; "missing output")]
    #[test_case(MalformedOpReturn::MissingOpReturn; "missing OP_RETURN")]
    #[test_case(MalformedOpReturn::MissingData; "missing data push")]
    #[test_case(MalformedOpReturn::MissingVersion; "missing version")]
    #[test_case(MalformedOpReturn::UnsupportedVersion; "unsupported version")]
    #[test_case(MalformedOpReturn::ExtraInstruction; "extra instruction")]
    fn malformed_op_return_has_no_version(malformed: MalformedOpReturn) {
        let mut tx = base_signer_transaction();

        match malformed {
            MalformedOpReturn::MissingOutput => tx.output.truncate(1),
            MalformedOpReturn::MissingOpReturn => {
                tx.output[1].script_pubkey = ScriptBuf::new();
            }
            MalformedOpReturn::MissingData => {
                tx.output[1].script_pubkey =
                    ScriptBuf::builder().push_opcode(OP_RETURN).into_script();
            }
            MalformedOpReturn::MissingVersion => {
                tx.output[1].script_pubkey = ScriptBuf::new_op_return(*b"T3");
            }
            MalformedOpReturn::UnsupportedVersion => {
                tx.output[1].script_pubkey = ScriptBuf::new_op_return(*b"T3\x03");
            }
            MalformedOpReturn::ExtraInstruction => {
                tx.output[1].script_pubkey = ScriptBuf::builder()
                    .push_opcode(OP_RETURN)
                    .push_slice([b'T', b'3', OpReturnVersion::V2.to_byte()])
                    .push_int(1)
                    .into_script();
            }
        }

        assert_eq!(OpReturnVersion::from_tx(&tx), None);

        // Give the transaction a deposit so that fee assessment gets as
        // far as reading the version. We add an input rather than an
        // output so that the outputs stay as each case set them up.
        let deposit_outpoint = OutPoint::new(Txid::from_byte_array([1; 32]), 0);
        tx.input.push(TxIn {
            previous_output: deposit_outpoint,
            ..Default::default()
        });
        assert_eq!(
            tx.assess_input_fee(&deposit_outpoint, Amount::from_sat(1_000)),
            Err(FeeAssessmentError::InvalidOpReturn)
        );
    }

    #[test_case(0, true; "deposit amounts over the dust limit accepted")]
    #[test_case(-1, false; "deposit amounts under the dust limit rejected")]
    fn deposit_requests_respect_dust_limits(amount_offset: i64, is_included: bool) {
        let mut req = create_deposit(0, 10_000, 0);
        let outpoint = req.outpoint;
        let public_key = XOnlyPublicKey::from_str(X_ONLY_PUBLIC_KEY1).unwrap();

        // We use a fee rate of 1 to simplify the computation. The
        // filtering done here uses a heuristic where we take the maximum
        // fee that the user could pay, and subtract that amount from the
        // deposit amount. The maximum fee that a user could pay is the fee
        // for a sweep of only this deposit, so with a fee rate of 1 we
        // should filter the request if the deposit amount is less than
        // that transaction's vsize plus DEPOSIT_DUST_LIMIT.
        let utxo = SignerUtxo {
            outpoint: generate_outpoint(300_000, 0),
            amount: 300_000_000,
            key_set: SignerUtxoKeySet::V1(public_key),
        };
        // This is the preprocessor that construct_transactions uses.
        let preprocessor = RequestPreprocessor {
            sbtc_limits: &SbtcLimits::unlimited(),
            fee_rate: 1.0,
            last_fees: None,
            signer_input_vsize: utxo.input_vsize() as f64,
            max_votes_against: u32::MAX,
            signer_utxo_signers: InputSigners::unconstrained(),
            max_signer_input_vsize: utxo.input_vsize() as f64,
            max_request_vsize: req.vsize(),
            fee_assessment_method: FeeAssessmentMethod::Proportional,
        };
        let solo_tx_vsize = preprocessor.solo_tx_vsize(req.vsize());
        let amount = DEPOSIT_DUST_LIMIT as i64 + solo_tx_vsize.ceil() as i64 + amount_offset;
        req.amount = amount as u64;

        let requests = SbtcRequests {
            deposits: vec![create_deposit(2500000, 100000, 0), req],
            withdrawals: vec![],
            signer_state: SignerBtcState {
                output_key_set: SignerUtxoKeySet::V1(public_key),
                utxo,
                fee_rate: 1.0,
                last_fees: None,
                op_return_version: OpReturnVersion::V1,
                magic_bytes: [0; 2],
            },
            num_signers: 11,
            signer_utxo_signers: InputSigners::unconstrained(),
            accept_threshold: 6,
            sbtc_limits: SbtcLimits::unlimited(),
            max_deposits_per_bitcoin_tx: DEFAULT_MAX_DEPOSITS_PER_BITCOIN_TX,
        };

        // Let's construct the unsigned transaction and check to see if we
        // include it in the deposit requests in the transaction.
        let tx = requests.construct_transactions().unwrap().pop().unwrap();
        let request_is_included = tx
            .requests
            .iter()
            .filter_map(RequestRef::as_deposit)
            .any(|req| req.outpoint == outpoint);

        assert_eq!(request_is_included, is_included);
    }

    #[test]
    fn construct_transactions_limits_transaction_count() {
        // With 30 deposits and 30 withdrawals each with one nonoverlapping
        // vote against, we should generate 60 distinct transactions since
        // each transaction can tolerate a max of one vote against. But we
        // should cap the number of transactions returned to
        // MAX_MEMPOOL_PACKAGE_TX_COUNT.
        let deposits: Vec<DepositRequest> = (0..30)
            .map(|shift| create_deposit(10_000, 10_000, 1 << shift))
            .collect();
        let withdrawals: Vec<WithdrawalRequest> = (0..30)
            .map(|shift| create_withdrawal(10_000, 10_000, 1 << (shift + 30)))
            .collect();

        let requests = SbtcRequests {
            deposits,
            withdrawals,
            signer_state: SignerBtcState {
                output_key_set: SignerUtxoKeySet::V1(generate_x_only_public_key()),
                utxo: SignerUtxo {
                    outpoint: OutPoint::null(),
                    amount: 1000000,
                    key_set: SignerUtxoKeySet::V1(generate_x_only_public_key()),
                },
                fee_rate: 1.0,
                last_fees: None,
                op_return_version: OpReturnVersion::V1,
                magic_bytes: [0; 2],
            },
            accept_threshold: 127,
            num_signers: 128,
            signer_utxo_signers: InputSigners::unconstrained(),
            sbtc_limits: SbtcLimits::unlimited(),
            max_deposits_per_bitcoin_tx: DEFAULT_MAX_DEPOSITS_PER_BITCOIN_TX,
        };

        let transactions = requests.construct_transactions().unwrap();
        assert_eq!(transactions.len(), MAX_MEMPOOL_PACKAGE_TX_COUNT as usize);
        let total_size: u32 = transactions.iter().map(|tx| tx.tx_vsize).sum();
        more_asserts::assert_le!(total_size, MEMPOOL_MAX_PACKAGE_SIZE);
    }

    #[test]
    fn construct_transactions_limits_package_withdrawals() {
        const NUM_WITHDRAWALS: usize = MAX_WITHDRAWALS_PER_BITCOIN_PACKAGE + 20;
        // Listed newest first, to check that the oldest ones are kept.
        let withdrawals: Vec<WithdrawalRequest> = (0..NUM_WITHDRAWALS as u64)
            .rev()
            .map(|id| create_withdrawal(1_000, 10_000, 0).wid(id))
            .collect();

        let requests = SbtcRequests {
            deposits: Vec::new(),
            withdrawals,
            signer_state: SignerBtcState {
                output_key_set: SignerUtxoKeySet::V1(generate_x_only_public_key()),
                utxo: SignerUtxo {
                    outpoint: OutPoint::null(),
                    amount: 100000000,
                    key_set: SignerUtxoKeySet::V1(generate_x_only_public_key()),
                },
                fee_rate: 1.0,
                last_fees: None,
                op_return_version: OpReturnVersion::V1,
                magic_bytes: [0; 2],
            },
            accept_threshold: 10,
            num_signers: 14,
            signer_utxo_signers: InputSigners::unconstrained(),
            sbtc_limits: SbtcLimits::unlimited(),
            max_deposits_per_bitcoin_tx: DEFAULT_MAX_DEPOSITS_PER_BITCOIN_TX,
        };

        let transactions = requests.construct_transactions().unwrap();
        let mut request_ids: Vec<u64> = transactions
            .iter()
            .flat_map(|transaction| transaction.requests.iter())
            .filter_map(RequestRef::as_withdrawal)
            .map(|withdrawal| withdrawal.request_id)
            .collect();
        request_ids.sort();

        let expected: Vec<u64> = (0..MAX_WITHDRAWALS_PER_BITCOIN_PACKAGE as u64).collect();
        assert_eq!(request_ids, expected);
    }

    #[test]
    fn construct_transactions_limits_package_vsize() {
        const NUM_DEPOSITS: usize = MAX_DEPOSITS_PER_BITCOIN_PACKAGE + 1;
        // We set the signer bitmap to 3, so that each deposit is
        // interpreted as having two votes against (two bits are one in the
        // binary representation of 3). These deposits are all eligible, so
        // this also checks that transaction construction enforces the
        // package-wide deposit limit.
        let deposits: Vec<DepositRequest> =
            std::iter::repeat_with(|| create_deposit(10_000, 10_000, 3))
                .take(NUM_DEPOSITS)
                .collect();
        // The withdrawal cap keeps all but MAX_WITHDRAWALS_PER_BITCOIN_PACKAGE
        // of these out, so the package stays well under the vsize limit.
        // The votes against make the packager build several transactions.
        const MAX_WITHDRAWALS: usize = 4000;
        let withdrawals: Vec<WithdrawalRequest> = (0..MAX_WITHDRAWALS)
            .map(|id| create_withdrawal(1_000, 10_000, 1 << (id % 14)).wid(id as u64))
            .collect();

        let requests = SbtcRequests {
            deposits,
            withdrawals,
            signer_state: SignerBtcState {
                output_key_set: SignerUtxoKeySet::V1(generate_x_only_public_key()),
                utxo: SignerUtxo {
                    outpoint: OutPoint::null(),
                    amount: 100000000,
                    key_set: SignerUtxoKeySet::V1(generate_x_only_public_key()),
                },
                fee_rate: 1.0,
                last_fees: None,
                op_return_version: OpReturnVersion::V1,
                magic_bytes: [0; 2],
            },
            accept_threshold: 10,
            num_signers: 14,
            signer_utxo_signers: InputSigners::unconstrained(),
            sbtc_limits: SbtcLimits::unlimited(),
            max_deposits_per_bitcoin_tx: DEFAULT_MAX_DEPOSITS_PER_BITCOIN_TX,
        };

        let mut transactions = requests.construct_transactions().unwrap();
        more_asserts::assert_le!(transactions.len(), MAX_MEMPOOL_PACKAGE_TX_COUNT as usize);
        let deposit_count = transactions
            .iter()
            .flat_map(|transaction| transaction.requests.iter())
            .filter_map(RequestRef::as_deposit)
            .count();
        assert_eq!(deposit_count, MAX_DEPOSITS_PER_BITCOIN_PACKAGE);

        // Now for the actual check of this test.
        let total_vsize: u32 = transactions.iter().map(|tx| tx.tx_vsize).sum();
        more_asserts::assert_le!(total_vsize, MEMPOOL_MAX_PACKAGE_SIZE);

        // Some withdrawal requests were excluded by the cap, and others
        // were included.
        let num_requests = transactions
            .iter()
            .map(|tx| tx.requests.len())
            .sum::<usize>();
        more_asserts::assert_gt!(num_requests, NUM_DEPOSITS);
        more_asserts::assert_lt!(num_requests, MAX_WITHDRAWALS);

        // As a sanity check, we sign each transaction input to get "full"
        // transactions. We then make sure that we are below the limit and
        // that our earlier total_vsize value is accurate.
        let keypair = secp256k1::Keypair::new_global(&mut OsRng);
        let package_vsize = transactions
            .iter_mut()
            .map(|unsigned| {
                testing::set_witness_data(unsigned, keypair);
                unsigned.tx.vsize() as u32
            })
            .sum::<u32>();

        assert_eq!(package_vsize, total_vsize);
    }

    #[test_case(0, 1, true; "total is zero")]
    #[test_case(100, 1, true; "total is one hundred")]
    #[test_case(f64::exp2(f64::MANTISSA_DIGITS as f64) as u64, 1, false; "total is max f64 lossless integer")]
    #[test_case(Amount::MAX_MONEY.to_sat() + 1, 1, false; "total is over max money")]
    #[test_case(Amount::MAX_MONEY.to_sat(), 1, true; "total is max money")]
    #[test_case(Amount::MAX_MONEY.to_sat() - 1, 1, true; "total is just below max money")]
    #[test_case(100, MAX_BITCOIN_BLOCK_VSIZE, true; "max bitcoin block vsize")]
    #[test_case(100, 0, false; "vsize is zero")]
    #[test_case(100, MAX_BITCOIN_BLOCK_VSIZE + 1, false; "vsize is over max bitcoin block vsize")]
    fn test_fees_creation(total: u64, vsize: u64, is_ok: bool) {
        let fees = Fees::new(total, vsize);
        assert_eq!(fees.is_ok(), is_ok);
    }

    /// Return the smallest amount that a deposit from [`create_deposit`]
    /// can have and stay above the dust limit after paying for a sweep of
    /// only that deposit at a fee rate of 1 sat/vbyte.
    fn solo_deposit_dust_threshold() -> u64 {
        let limits = SbtcLimits::unlimited();
        let deposit_vsize = create_deposit(0, 0, 0).vsize();
        let solo_tx_vsize =
            RequestPreprocessor::new(&limits, 1.0, None).solo_tx_vsize(deposit_vsize);
        DEPOSIT_DUST_LIMIT + solo_tx_vsize.ceil() as u64
    }

    #[test_case(
        &[create_deposit(solo_deposit_dust_threshold(), 10_000, 0)],
        &create_limits_for_deposits_and_max_mintable(0, 20_000, 100_000),
        1.0,
        1, solo_deposit_dust_threshold(); "deposit_amounts_over_the_dust_limit_accepted")]
    #[test_case(
        &[create_deposit(solo_deposit_dust_threshold() - 1, 10_000, 0)],
        &create_limits_for_deposits_and_max_mintable(0, 20_000, 100_000),
        1.0,
        0, 0; "should_reject_deposits_under_dust_limit")]
    #[test_case(
        &[
            create_deposit(10_000, 1_000, 0),
            create_deposit(11_000, 100, 0),
            create_deposit(12_000, 2_000, 0),
            create_deposit(13_000, 0, 0),
        ],
        &create_limits_for_deposits_and_max_mintable(0, 20_000, 100_000),
        1.0,
        2, 22_000; "should_accept_all_deposits_above_or_equal_min_fee")]
    #[test_case(
        &[
            create_deposit(10_000, 10_000, 0),
            create_deposit(10_000, 10_000, 0),
            create_deposit(10_000, 10_000, 0),
            create_deposit(10_000, 10_000, 0),
            create_deposit(10_000, 10_000, 0),
        ],
        &create_limits_for_deposits_and_max_mintable(0, 10_000, 30_000),
        1.0,
        3, 30_000; "should_accept_deposits_until_max_mintable_reached")]
    #[test_case(
        &[
            create_deposit(10_000, 10_000, 0),
            create_deposit(10_000, 10_000, 0),
        ],
        &create_limits_for_deposits_and_max_mintable(0, 10_000, 15_000),
        1.0,
        1, 10_000; "should_accept_all_deposits_when_under_max_mintable")]
    #[test_case(
        &[create_deposit(10_000, 10_000, 0),],
        &create_limits_for_deposits_and_max_mintable(0, 0, 0),
        1.0,
        0, 0; "should_handle_empty_deposit_list")]
    #[test_case(
        &[
            create_deposit(10_000, 0, 0),
            create_deposit(11_000, 10_000, 0),
            create_deposit(9_000, 10_000, 0),
        ],
        &create_limits_for_deposits_and_max_mintable(0, 10_000, 10_000),
        1.0,
        1, 9_000; "should_skip_invalid_fee_and_accept_valid_deposits")]
    #[test_case(
        &[
            create_deposit(10_001, 10_000, 0),
        ],
        &create_limits_for_deposits_and_max_mintable(0, 10_001, 10_000),
        1.0,
        0, 0; "should_reject_single_deposit_exceeding_max_mintable")]
    #[test_case(
        &[
            create_deposit(10_000, 10_000, 0),
        ],
        &create_limits_for_deposits_and_max_mintable(0, 8_000, 10_000),
        1.0,
        0, 0; "should_reject_single_deposit_exceeding_per_deposit_cap")]
    #[test_case(
        &[
            create_deposit(5_000, 2_000, 0),
            create_deposit(15_000, 2_000, 0),
        ],
        &create_limits_for_deposits_and_max_mintable(10_000, 20_000, 30_000),
        1.0,
        1, 15_000; "should_reject_deposits_below_per_deposit_minimum")]
    #[test_case(
        &[
            create_deposit(10_000, 10_000, 0), // accepted
            create_deposit(DEPOSIT_DUST_LIMIT + 999, 10_000, 0), // rejected (1 below dust limit) min_fee is 1_000
            create_deposit(9_000, 10_000, 0),  // rejected (below per_deposit_minimum)
            create_deposit(21_000, 10_000, 0), // rejected (above per_deposit_cap)
            create_deposit(20_000, 10_000, 0), // accepted
            create_deposit(20_000, 10_000, 0), // rejected (above max_mintable)
            create_deposit(5_000, 500, 0),     // rejected (below minimum_fee)
        ],
        &create_limits_for_deposits_and_max_mintable(10_000, 20_000, 40_000),
        1.0,
        2, 30_000; "should_respect_all_limits")]
    fn test_deposit_filter_filters_deposits_over_limits(
        deposits: &[DepositRequest],
        sbtc_limits: &SbtcLimits,
        fee_rate: f64,
        num_accepted_deposits: usize,
        accepted_amount: u64,
    ) {
        let filter = RequestPreprocessor::new(sbtc_limits, fee_rate, None);

        let deposits = filter.filter_deposits(deposits);
        // Each deposit and withdrawal has a max fee greater than the current market fee rate
        // let txs = requests.construct_transactions().unwrap();
        let total_amount: u64 = deposits
            .iter()
            .map(|req| req.as_deposit().unwrap().amount)
            .sum();

        assert_eq!(deposits.len(), num_accepted_deposits);
        assert_eq!(total_amount, accepted_amount);
    }

    struct WithdrawalLimitTestCase {
        /// The withdrawal requests under consideration.
        withdrawals: Vec<WithdrawalRequest>,
        /// The maximum amount that can be withdrawn in a single withdrawal
        /// request.
        per_withdrawal_cap: u64,
        /// The rolling withdrawal limits that are being applied to withdrawals.
        rolling_limits: RollingWithdrawalLimits,
        /// The prevailing fee-rate.
        fee_rate: f64,
        /// The expected number of non-filtered withdrawal requests.
        num_accepted_withdrawals: usize,
        /// The expected sum of the withdrawal amounts after filtering.
        accepted_amount: u64,
    }

    #[test_case(WithdrawalLimitTestCase {
        withdrawals: vec![
            create_withdrawal(10_000, 10_000, 0), // accepted
            create_withdrawal(20_001, 10_000, 0), // rejected (above per_withdrawal_cap)
            create_withdrawal(20_000, 10_000, 0), // accepted
            create_withdrawal(5_000, 500, 0),     // rejected (max-fee is too low)
            create_withdrawal(8_000, 10_000, 0),  // accepted
            create_withdrawal(10_000, 10_000, 0), // rejected (above rolling cap)
            create_withdrawal(1_000, 10_000, 0),  // accepted
        ],
        per_withdrawal_cap: 20_000,
        rolling_limits: RollingWithdrawalLimits { blocks: 0, cap: 40_000, withdrawn_total: 0 },
        fee_rate: 10.0,
        num_accepted_withdrawals: 4,
        accepted_amount: 39_000,
    }; "should respect all limits")]
    #[test_case(WithdrawalLimitTestCase {
        withdrawals: vec![create_withdrawal(10_000, 10_000, 0)],
        per_withdrawal_cap: 10_000,
        rolling_limits: RollingWithdrawalLimits { blocks: 0, cap: 10_000, withdrawn_total: 0 },
        fee_rate: 10.0,
        num_accepted_withdrawals: 1,
        accepted_amount: 10_000,
    }; "regular withdrawal within limits v1")]
    #[test_case(WithdrawalLimitTestCase {
        withdrawals: vec![create_withdrawal(9_999, 10_000, 0)],
        per_withdrawal_cap: 10_000,
        rolling_limits: RollingWithdrawalLimits { blocks: 0, cap: 10_000, withdrawn_total: 1 },
        fee_rate: 10.0,
        num_accepted_withdrawals: 1,
        accepted_amount: 9_999,
    }; "regular withdrawal within limits v2")]
    #[test_case(WithdrawalLimitTestCase {
        withdrawals: vec![create_withdrawal(10_000, 10_000, 0)],
        per_withdrawal_cap: 10_000,
        rolling_limits: RollingWithdrawalLimits { blocks: 0, cap: 10_000, withdrawn_total: 1 },
        fee_rate: 10.0,
        num_accepted_withdrawals: 0,
        accepted_amount: 0,
    }; "regular withdrawal just outside of limits")]
    #[test_case(WithdrawalLimitTestCase {
        withdrawals: vec![create_withdrawal(10_000, 10_000, 0)],
        per_withdrawal_cap: 9_999,
        rolling_limits: RollingWithdrawalLimits { blocks: 0, cap: 10_000, withdrawn_total: 0 },
        fee_rate: 10.0,
        num_accepted_withdrawals: 0,
        accepted_amount: 0,
    }; "over the per withdrawal cap gets filtered")]
    #[test_case(WithdrawalLimitTestCase {
        withdrawals: vec![
            create_withdrawal(10_000, 10_000, 0), // rejected
            create_withdrawal(20_001, 10_000, 0), // rejected
            create_withdrawal(20_000, 10_000, 0), // rejected
            create_withdrawal(5_000, 500, 0),     // rejected
            create_withdrawal(8_000, 10_000, 0),  // rejected
            create_withdrawal(10_000, 10_000, 0), // rejected
            create_withdrawal(1_000, 10_000, 0),  // rejected
        ],
        per_withdrawal_cap: Amount::MAX_MONEY.to_sat(),
        rolling_limits: RollingWithdrawalLimits::fully_constrained(0),
        fee_rate: 1.0,
        num_accepted_withdrawals: 0,
        accepted_amount: 0,
    }; "zero for rolling withdrawals filters everything")]
    #[test_case(WithdrawalLimitTestCase {
        withdrawals: vec![
            create_withdrawal(10_000, 10_000, 0), // rejected
            create_withdrawal(20_001, 10_000, 0), // rejected
            create_withdrawal(20_000, 10_000, 0), // rejected
            create_withdrawal(5_000, 10_000, 0),  // rejected
            create_withdrawal(8_000, 10_000, 0),  // rejected
            create_withdrawal(10_000, 10_000, 0), // rejected
            create_withdrawal(1_000, 10_000, 0),  // rejected
            create_withdrawal(*MINIMAL_NON_DUST_AMOUNT_P2WPKH, 10_000, 0), // rejected
        ],
        per_withdrawal_cap: 0,
        rolling_limits: RollingWithdrawalLimits::unlimited(0),
        fee_rate: 1.0,
        num_accepted_withdrawals: 0,
        accepted_amount: 0,
    }; "zero per withdrawal cap rolling withdrawals filters everything")]
    #[test_case(WithdrawalLimitTestCase {
        withdrawals: vec![create_withdrawal(*MINIMAL_NON_DUST_AMOUNT_P2WPKH - 1, 10_000, 0)],
        per_withdrawal_cap: u64::MAX,
        rolling_limits: RollingWithdrawalLimits::unlimited(0),
        fee_rate: 1.0,
        num_accepted_withdrawals: 0,
        accepted_amount: 0,
    }; "amounts below the dust limit are filtered")]
    #[test_case(WithdrawalLimitTestCase {
        withdrawals: vec![
            create_withdrawal(10_000, 10_000, 0), // accepted
            create_withdrawal(20_001, 10_000, 0), // accepted
            create_withdrawal(20_000, 10_000, 0), // accepted
            create_withdrawal(5_000, 500, 0),     // rejected (max-fee is too low)
            create_withdrawal(8_000, 10_000, 0),  // accepted
            create_withdrawal(10_000, 10_000, 0), // accepted
            create_withdrawal(1_000, 10_000, 0),  // accepted
            create_withdrawal(*MINIMAL_NON_DUST_AMOUNT_P2WPKH, 10_000, 0), // accepted
        ],
        per_withdrawal_cap: u64::MAX,
        rolling_limits: RollingWithdrawalLimits::unlimited(0),
        fee_rate: 10.0,
        num_accepted_withdrawals: 7,
        accepted_amount: 69_001 + *MINIMAL_NON_DUST_AMOUNT_P2WPKH,
    }; "unlimited withdrawal caps only applies max-fee filtering")]
    fn test_withdrawal_request_filtering(case: WithdrawalLimitTestCase) {
        let limits =
            SbtcLimits::from_withdrawal_limits(case.per_withdrawal_cap, case.rolling_limits);
        let preprocessor = RequestPreprocessor::new(&limits, case.fee_rate, None);

        let withdrawals = preprocessor.preprocess_withdrawals(&case.withdrawals);
        let total_amount: u64 = withdrawals
            .iter()
            .map(|req| req.as_withdrawal().unwrap().amount)
            .sum();

        assert_eq!(withdrawals.len(), case.num_accepted_withdrawals);
        assert_eq!(total_amount, case.accepted_amount);
        assert!(withdrawals.is_sorted())
    }

    #[derive(Default)]
    struct TestTxOut {
        pub tx_outputs: Vec<TxOutput>,
    }

    impl TestTxOut {
        pub fn tx(&self) -> bitcoin::Transaction {
            Transaction {
                version: Version::TWO,
                lock_time: LockTime::ZERO,
                input: Vec::new(),
                output: Vec::new(),
            }
        }

        pub fn tx_info(&self) -> BitcoinTxInfo {
            BitcoinTxInfo {
                fee: Some(Amount::from_sat(1000)),
                tx: Transaction {
                    version: Version::TWO,
                    lock_time: LockTime::ZERO,
                    input: Vec::new(),
                    output: Vec::new(),
                },
                vin: Vec::new(),
            }
        }
        pub fn output(&mut self, output_type: TxOutputType) -> &mut Self {
            let tx = self.tx();
            self.tx_outputs.push(TxOutput {
                txid: tx.compute_txid().into(),
                output_index: self.tx_outputs.len() as u32,
                script_pubkey: ScriptPubKey::from_bytes(vec![]),
                amount: 0,
                output_type,
            });
            self
        }
        pub fn op_return(&mut self, script: ScriptBuf) -> &mut Self {
            let tx = self.tx();
            self.tx_outputs.push(TxOutput {
                txid: tx.compute_txid().into(),
                output_index: self.tx_outputs.len() as u32,
                script_pubkey: script.into(),
                amount: 0,
                output_type: TxOutputType::SignersOpReturn,
            });
            self
        }
    }

    #[test_case(&TestTxOut::default(); "no outputs")]
    #[test_case(&TestTxOut::default()
        .output(TxOutputType::SignersOutput)
    ; "one output")]
    #[test_case(&TestTxOut::default()
        .output(TxOutputType::SignersOutput)
        .output(TxOutputType::SignersOpReturn)
    ; "no withdrawals")]
    #[test_case(&TestTxOut::default()
        .output(TxOutputType::SignersOpReturn)
        .output(TxOutputType::SignersOutput)
        .output(TxOutputType::Withdrawal)
    ; "swapped")]
    #[test_case(&TestTxOut::default()
        .output(TxOutputType::Donation)
        .output(TxOutputType::SignersOpReturn)
        .output(TxOutputType::Withdrawal)
    ; "wrong first")]
    #[test_case(&TestTxOut::default()
        .output(TxOutputType::SignersOutput)
        .output(TxOutputType::Donation)
        .output(TxOutputType::Withdrawal)
    ; "wrong second")]
    #[test_case(&TestTxOut::default()
        .output(TxOutputType::SignersOutput)
        .op_return(ScriptBuf::new_op_return({
            let mut pb = PushBytesBuf::new();
            pb.extend_from_slice(&[0, 0, 0]).unwrap();
            pb
        }))
        .output(TxOutputType::Withdrawal)
    ; "version 0")]
    fn test_to_withdrawal_outputs_no_outputs(tx: &TestTxOut) {
        let tx_info = tx.tx_info();
        let withdrawal_outs = tx_info.to_withdrawal_outputs(&tx.tx_outputs).unwrap();
        assert!(withdrawal_outs.is_empty());
    }

    #[test_case(&TestTxOut::default()
        .output(TxOutputType::SignersOutput)
        .output(TxOutputType::SignersOpReturn)
        .output(TxOutputType::Withdrawal)
        .output(TxOutputType::Donation)
    ; "not all withdrawals")]
    #[test_case(&TestTxOut::default()
        .output(TxOutputType::SignersOutput)
        .op_return(ScriptBuf::new_op_return({
            let mut pb = PushBytesBuf::new();
            pb.extend_from_slice(&[0, 0, 1]).unwrap();
            // no withdrawals encoded
            pb
        }))
        .output(TxOutputType::Withdrawal)
    ; "mismatched outputs")]
    fn test_to_withdrawal_outputs_malformed_tx(tx: &TestTxOut) {
        let tx_info = tx.tx_info();
        let withdrawal_outs = tx_info.to_withdrawal_outputs(&tx.tx_outputs).unwrap_err();
        assert!(matches!(withdrawal_outs, Error::SbtcTxMalformed));
    }

    #[test_case(&TestTxOut::default()
        .output(TxOutputType::SignersOutput)
        .op_return(ScriptBuf::new())
        .output(TxOutputType::Withdrawal)
    ; "wrong opreturn")]
    #[test_case(&TestTxOut::default()
        .output(TxOutputType::SignersOutput)
        .op_return(ScriptBuf::new_op_return({
            let mut pb = PushBytesBuf::new();
            pb.extend_from_slice(&[0, 0]).unwrap();
            pb
        }))
        .output(TxOutputType::Withdrawal)
    ; "short pushbytes")]
    #[test_case(&TestTxOut::default()
        .output(TxOutputType::SignersOutput)
        .op_return(ScriptBuf::new_op_return({
            let mut pb = PushBytesBuf::new();
            pb.extend_from_slice(&[0, 0, 42]).unwrap();
            pb
        }))
        .output(TxOutputType::Withdrawal)
    ; "wrong version")]
    fn test_to_withdrawal_outputs_malformed_opreturn(tx: &TestTxOut) {
        let tx_info = tx.tx_info();
        let withdrawal_outs = tx_info.to_withdrawal_outputs(&tx.tx_outputs).unwrap_err();
        assert!(matches!(withdrawal_outs, Error::SbtcTxOpReturnFormatError));
    }

    #[test_case(OpReturnVersion::V1; "proportional fees")]
    #[test_case(OpReturnVersion::V2; "even fees")]
    fn test_to_withdrawal_outputs_happy_path(version: OpReturnVersion) {
        let mut pb = PushBytesBuf::new();
        pb.extend_from_slice(&[0, 0, version.to_byte()]).unwrap();
        pb.extend_from_slice(&BitmapSegmenter.package(&[42, 51]).unwrap().encode())
            .unwrap();

        let mut tx = TestTxOut::default();
        tx.output(TxOutputType::SignersOutput)
            .op_return(ScriptBuf::new_op_return(pb))
            .output(TxOutputType::Withdrawal)
            .output(TxOutputType::Withdrawal);

        let tx_info = tx.tx_info();
        let withdrawal_outs = tx_info.to_withdrawal_outputs(&tx.tx_outputs).unwrap();

        let expected = vec![
            WithdrawalTxOutput {
                txid: tx_info.compute_txid().into(),
                output_index: 2,
                request_id: 42,
            },
            WithdrawalTxOutput {
                txid: tx_info.compute_txid().into(),
                output_index: 3,
                request_id: 51,
            },
        ];
        assert_eq!(withdrawal_outs, expected);
    }
}
