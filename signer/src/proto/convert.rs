//! Conversion functions from a protobuf type to regular type and vice
//! versa.
//!
//! Converting to a protobuf type must be infallible, while converting from
//! a protobuf type can be fallible.
//!

use std::collections::BTreeSet;

use bitcoin::OutPoint;
use bitcoin::hashes::Hash as _;
use clarity::codec::StacksMessageCodec as _;
use clarity::vm::types::PrincipalData;
use secp256k1::ecdsa::RecoverableSignature;
use stacks_common::types::chainstate::StacksAddress;

use crate::bitcoin::utxo::Fees;
use crate::bitcoin::validation::TxRequestIds;
use crate::codec;
use crate::ecdsa::Signed;
use crate::error::Error;
use crate::keys::PublicKey;
use crate::message::BitcoinPreSignAck;
use crate::message::BitcoinPreSignRequest;
use crate::message::BitcoinSignatureRequest;
use crate::message::BitcoinSignatureResponse;
use crate::message::Payload;
use crate::message::RotationReadiness;
use crate::message::SignerDepositDecision;
use crate::message::SignerMessage;
use crate::message::SignerWithdrawalDecision;
use crate::message::StacksTransactionSignRequest;
use crate::message::StacksTransactionSignature;
use crate::proto;
use crate::stacks::contracts::AcceptWithdrawalV1;
use crate::stacks::contracts::CompleteDepositV1;
use crate::stacks::contracts::ContractCall;
use crate::stacks::contracts::RejectWithdrawalV1;
use crate::stacks::contracts::RotateKeysV1;
use crate::stacks::contracts::SmartContract;
use crate::stacks::contracts::StacksTx;
use crate::stacks::contracts::StxTransferV1;
use crate::storage::model::BitcoinBlockHash;
use crate::storage::model::BitcoinTxId;
use crate::storage::model::QualifiedRequestId;
use crate::storage::model::RegistryKey;
use crate::storage::model::StacksBlockHash;
use crate::storage::model::StacksPrincipal;
use crate::storage::model::StacksTxId;

/// This trait is to make it easy to handle fields of protobuf structs that
/// are `None`, when they should be `Some(_)`.
trait RequiredField: Sized {
    type Inner;
    fn required(self) -> Result<Self::Inner, Error>;
}

impl<T> RequiredField for Option<T> {
    type Inner = T;
    fn required(self) -> Result<Self::Inner, Error> {
        self.ok_or(Error::RequiredProtobufFieldMissing)
    }
}

impl From<[u8; 32]> for proto::Uint256 {
    fn from(value: [u8; 32]) -> Self {
        let mut part0 = [0u8; 8];
        let mut part1 = [0u8; 8];
        let mut part2 = [0u8; 8];
        let mut part3 = [0u8; 8];

        part0.copy_from_slice(&value[..8]);
        part1.copy_from_slice(&value[8..16]);
        part2.copy_from_slice(&value[16..24]);
        part3.copy_from_slice(&value[24..32]);

        proto::Uint256 {
            bits_part0: u64::from_le_bytes(part0),
            bits_part1: u64::from_le_bytes(part1),
            bits_part2: u64::from_le_bytes(part2),
            bits_part3: u64::from_le_bytes(part3),
        }
    }
}

impl From<proto::Uint256> for [u8; 32] {
    fn from(value: proto::Uint256) -> Self {
        let mut bytes = [0u8; 32];

        bytes[..8].copy_from_slice(&value.bits_part0.to_le_bytes());
        bytes[8..16].copy_from_slice(&value.bits_part1.to_le_bytes());
        bytes[16..24].copy_from_slice(&value.bits_part2.to_le_bytes());
        bytes[24..32].copy_from_slice(&value.bits_part3.to_le_bytes());
        bytes
    }
}

impl From<PublicKey> for proto::PublicKey {
    fn from(value: PublicKey) -> Self {
        let (x_only, parity) = value.x_only_public_key();
        proto::PublicKey {
            x_only_public_key: Some(proto::Uint256::from(x_only.serialize())),
            parity_is_odd: parity == secp256k1::Parity::Odd,
        }
    }
}

impl TryFrom<proto::PublicKey> for PublicKey {
    type Error = Error;
    fn try_from(value: proto::PublicKey) -> Result<Self, Self::Error> {
        let x_only: [u8; 32] = value.x_only_public_key.required()?.into();
        let pk = secp256k1::XOnlyPublicKey::from_slice(&x_only).map_err(Error::InvalidPublicKey)?;
        let parity = if value.parity_is_odd {
            secp256k1::Parity::Odd
        } else {
            secp256k1::Parity::Even
        };
        let public_key = secp256k1::PublicKey::from_x_only_public_key(pk, parity);
        Ok(Self::from(public_key))
    }
}

impl From<RecoverableSignature> for proto::RecoverableSignature {
    fn from(value: RecoverableSignature) -> Self {
        let mut lower_bits = [0; 32];
        let mut upper_bits = [0; 32];

        let (recovery_id, bytes) = value.serialize_compact();

        lower_bits.copy_from_slice(&bytes[..32]);
        upper_bits.copy_from_slice(&bytes[32..]);

        Self {
            lower_bits: Some(proto::Uint256::from(lower_bits)),
            upper_bits: Some(proto::Uint256::from(upper_bits)),
            recovery_id: recovery_id.to_i32(),
        }
    }
}

impl TryFrom<proto::RecoverableSignature> for RecoverableSignature {
    type Error = Error;
    fn try_from(value: proto::RecoverableSignature) -> Result<Self, Self::Error> {
        let mut data = [0; 64];

        let lower_bits: [u8; 32] = value.lower_bits.required()?.into();
        let upper_bits: [u8; 32] = value.upper_bits.required()?.into();

        data[..32].copy_from_slice(&lower_bits);
        data[32..].copy_from_slice(&upper_bits);

        let recovery_id = secp256k1::ecdsa::RecoveryId::from_i32(value.recovery_id)
            .map_err(Error::InvalidPublicKey)?;

        RecoverableSignature::from_compact(&data, recovery_id)
            .map_err(Error::InvalidRecoverableSignatureBytes)
    }
}

impl From<secp256k1::ecdsa::Signature> for proto::EcdsaSignature {
    fn from(value: secp256k1::ecdsa::Signature) -> Self {
        let mut lower_bits = [0; 32];
        let mut upper_bits = [0; 32];

        let bytes = value.serialize_compact();

        lower_bits.copy_from_slice(&bytes[..32]);
        upper_bits.copy_from_slice(&bytes[32..]);

        Self {
            lower_bits: Some(proto::Uint256::from(lower_bits)),
            upper_bits: Some(proto::Uint256::from(upper_bits)),
        }
    }
}

impl TryFrom<proto::EcdsaSignature> for secp256k1::ecdsa::Signature {
    type Error = Error;
    fn try_from(value: proto::EcdsaSignature) -> Result<Self, Self::Error> {
        let mut data = [0; 64];

        let lower_bits: [u8; 32] = value.lower_bits.required()?.into();
        let upper_bits: [u8; 32] = value.upper_bits.required()?.into();

        data[..32].copy_from_slice(&lower_bits);
        data[32..].copy_from_slice(&upper_bits);

        secp256k1::ecdsa::Signature::from_compact(&data).map_err(Error::InvalidEcdsaSignatureBytes)
    }
}

impl From<BitcoinTxId> for proto::BitcoinTxid {
    fn from(value: BitcoinTxId) -> Self {
        proto::BitcoinTxid {
            txid: Some(proto::Uint256::from(value.into_bytes())),
        }
    }
}

impl TryFrom<proto::BitcoinTxid> for BitcoinTxId {
    type Error = Error;
    fn try_from(value: proto::BitcoinTxid) -> Result<Self, Self::Error> {
        let bytes: [u8; 32] = value.txid.required()?.into();
        Ok(BitcoinTxId::from(bytes))
    }
}

impl From<BitcoinBlockHash> for proto::BitcoinBlockHash {
    fn from(value: BitcoinBlockHash) -> Self {
        proto::BitcoinBlockHash {
            block_hash: Some(proto::Uint256::from(value.into_bytes())),
        }
    }
}

impl TryFrom<proto::BitcoinBlockHash> for BitcoinBlockHash {
    type Error = Error;
    fn try_from(value: proto::BitcoinBlockHash) -> Result<Self, Self::Error> {
        let bytes: [u8; 32] = value.block_hash.required()?.into();
        Ok(BitcoinBlockHash::from(bytes))
    }
}

impl From<bitcoin::OutPoint> for proto::OutPoint {
    fn from(value: bitcoin::OutPoint) -> Self {
        proto::OutPoint {
            txid: Some(proto::BitcoinTxid::from(BitcoinTxId::from(value.txid))),
            vout: value.vout,
        }
    }
}

impl TryFrom<proto::OutPoint> for bitcoin::OutPoint {
    type Error = Error;
    fn try_from(value: proto::OutPoint) -> Result<Self, Self::Error> {
        let txid: BitcoinTxId = value.txid.required()?.try_into()?;

        Ok(bitcoin::OutPoint {
            txid: txid.into(),
            vout: value.vout,
        })
    }
}

impl From<StacksTxId> for proto::StacksTxid {
    fn from(value: StacksTxId) -> Self {
        proto::StacksTxid {
            txid: Some(proto::Uint256::from(value.into_bytes())),
        }
    }
}

impl TryFrom<proto::StacksTxid> for StacksTxId {
    type Error = Error;
    fn try_from(value: proto::StacksTxid) -> Result<Self, Self::Error> {
        let bytes: [u8; 32] = value.txid.required()?.into();
        Ok(StacksTxId::from(bytes))
    }
}

impl From<StacksBlockHash> for proto::StacksBlockId {
    fn from(value: StacksBlockHash) -> Self {
        proto::StacksBlockId {
            block_id: Some(proto::Uint256::from(value.into_bytes())),
        }
    }
}

impl TryFrom<proto::StacksBlockId> for StacksBlockHash {
    type Error = Error;
    fn try_from(value: proto::StacksBlockId) -> Result<Self, Self::Error> {
        let bytes: [u8; 32] = value.block_id.required()?.into();
        Ok(StacksBlockHash::from(bytes))
    }
}

impl From<StacksAddress> for proto::StacksAddress {
    fn from(value: StacksAddress) -> Self {
        proto::StacksAddress {
            address: value.serialize_to_vec(),
        }
    }
}

impl TryFrom<proto::StacksAddress> for StacksAddress {
    type Error = Error;
    fn try_from(value: proto::StacksAddress) -> Result<Self, Self::Error> {
        let fd = &mut value.address.as_slice();
        StacksAddress::consensus_deserialize(fd).map_err(Error::StacksCodec)
    }
}

impl From<StacksPrincipal> for proto::StacksPrincipal {
    fn from(value: StacksPrincipal) -> Self {
        proto::StacksPrincipal { data: value.serialize_to_vec() }
    }
}

impl TryFrom<proto::StacksPrincipal> for StacksPrincipal {
    type Error = Error;
    fn try_from(value: proto::StacksPrincipal) -> Result<Self, Self::Error> {
        let fd = &mut value.data.as_slice();

        PrincipalData::consensus_deserialize(fd)
            .map(StacksPrincipal::from)
            .map_err(Error::StacksCodec)
    }
}

impl From<SignerDepositDecision> for proto::SignerDepositDecision {
    fn from(value: SignerDepositDecision) -> Self {
        proto::SignerDepositDecision {
            outpoint: Some(proto::OutPoint {
                txid: Some(BitcoinTxId::from(value.txid).into()),
                vout: value.output_index,
            }),
            can_accept: value.can_accept,
            can_sign: value.can_sign,
        }
    }
}

impl TryFrom<proto::SignerDepositDecision> for SignerDepositDecision {
    type Error = Error;
    fn try_from(value: proto::SignerDepositDecision) -> Result<Self, Self::Error> {
        let outpoint: bitcoin::OutPoint = value.outpoint.required()?.try_into()?;
        Ok(SignerDepositDecision {
            txid: outpoint.txid,
            output_index: outpoint.vout,
            can_accept: value.can_accept,
            can_sign: value.can_sign,
        })
    }
}

impl From<SignerWithdrawalDecision> for proto::SignerWithdrawalDecision {
    fn from(value: SignerWithdrawalDecision) -> Self {
        proto::SignerWithdrawalDecision {
            request_id: value.request_id,
            block_id: Some(value.block_hash.into()),
            accepted: value.accepted,
            txid: Some(value.txid.into()),
        }
    }
}

impl TryFrom<proto::SignerWithdrawalDecision> for SignerWithdrawalDecision {
    type Error = Error;
    fn try_from(value: proto::SignerWithdrawalDecision) -> Result<Self, Self::Error> {
        Ok(SignerWithdrawalDecision {
            request_id: value.request_id,
            block_hash: StacksBlockHash::try_from(value.block_id.required()?)?,
            accepted: value.accepted,
            txid: value.txid.required()?.try_into()?,
        })
    }
}

impl From<CompleteDepositV1> for proto::CompleteDeposit {
    fn from(value: CompleteDepositV1) -> Self {
        proto::CompleteDeposit {
            outpoint: Some(value.outpoint.into()),
            amount: value.amount,
            recipient: Some(StacksPrincipal::from(value.recipient).into()),
            deployer: Some(value.deployer.into()),
            sweep_txid: Some(value.sweep_txid.into()),
            sweep_block_hash: Some(value.sweep_block_hash.into()),
            sweep_block_height: *value.sweep_block_height,
        }
    }
}

impl TryFrom<proto::CompleteDeposit> for CompleteDepositV1 {
    type Error = Error;
    fn try_from(value: proto::CompleteDeposit) -> Result<Self, Self::Error> {
        Ok(CompleteDepositV1 {
            outpoint: value.outpoint.required()?.try_into()?,
            amount: value.amount,
            recipient: StacksPrincipal::try_from(value.recipient.required()?)?.into(),
            deployer: value.deployer.required()?.try_into()?,
            sweep_txid: value.sweep_txid.required()?.try_into()?,
            sweep_block_hash: value.sweep_block_hash.required()?.try_into()?,
            sweep_block_height: value.sweep_block_height.into(),
        })
    }
}

impl From<AcceptWithdrawalV1> for proto::AcceptWithdrawal {
    fn from(value: AcceptWithdrawalV1) -> Self {
        proto::AcceptWithdrawal {
            id: Some(value.id.into()),
            outpoint: Some(value.outpoint.into()),
            tx_fee: value.tx_fee,
            signer_bitmap: Vec::new(),
            deployer: Some(value.deployer.into()),
            sweep_block_hash: Some(value.sweep_block_hash.into()),
            sweep_block_height: *value.sweep_block_height,
        }
    }
}

impl TryFrom<proto::AcceptWithdrawal> for AcceptWithdrawalV1 {
    type Error = Error;
    fn try_from(value: proto::AcceptWithdrawal) -> Result<Self, Self::Error> {
        Ok(AcceptWithdrawalV1 {
            id: value.id.required()?.try_into()?,
            outpoint: value.outpoint.required()?.try_into()?,
            tx_fee: value.tx_fee,
            signer_bitmap: 0,
            deployer: value.deployer.required()?.try_into()?,
            sweep_block_hash: value.sweep_block_hash.required()?.try_into()?,
            sweep_block_height: value.sweep_block_height.into(),
        })
    }
}

impl From<RejectWithdrawalV1> for proto::RejectWithdrawal {
    fn from(value: RejectWithdrawalV1) -> Self {
        proto::RejectWithdrawal {
            id: Some(value.id.into()),
            signer_bitmap: Vec::new(),
            deployer: Some(value.deployer.into()),
        }
    }
}

impl TryFrom<proto::RejectWithdrawal> for RejectWithdrawalV1 {
    type Error = Error;
    fn try_from(value: proto::RejectWithdrawal) -> Result<Self, Self::Error> {
        Ok(RejectWithdrawalV1 {
            id: value.id.required()?.try_into()?,
            signer_bitmap: 0,
            deployer: value.deployer.required()?.try_into()?,
        })
    }
}

impl From<RotateKeysV1> for proto::RotateKeys {
    fn from(value: RotateKeysV1) -> Self {
        let (aggregate_key, bitcoin_block_hash) = match value.aggregate_key {
            RegistryKey::V1(public_key) => (Some(public_key.into()), None),
            RegistryKey::V2(block_hash) => (None, Some(block_hash.into())),
        };
        proto::RotateKeys {
            new_keys: value.new_keys.into_iter().map(|v| v.into()).collect(),
            aggregate_key,
            deployer: Some(value.deployer.into()),
            signatures_required: value.signatures_required.into(),
            bitcoin_block_hash,
        }
    }
}

impl TryFrom<proto::RotateKeys> for RotateKeysV1 {
    type Error = Error;
    fn try_from(value: proto::RotateKeys) -> Result<Self, Self::Error> {
        Ok(RotateKeysV1 {
            new_keys: value
                .new_keys
                .into_iter()
                .map(|v| v.try_into())
                .collect::<Result<BTreeSet<_>, Error>>()?,
            aggregate_key: match (value.aggregate_key, value.bitcoin_block_hash) {
                (Some(public_key), None) => RegistryKey::V1(public_key.try_into()?),
                (None, Some(block_hash)) => RegistryKey::V2(block_hash.try_into()?),
                _ => return Err(Error::TypeConversion),
            },
            deployer: value.deployer.required()?.try_into()?,
            signatures_required: value
                .signatures_required
                .try_into()
                .map_err(|_| Error::TypeConversion)?,
        })
    }
}

impl From<StxTransferV1> for proto::StxTransfer {
    fn from(value: StxTransferV1) -> Self {
        proto::StxTransfer {
            origin: Some(value.origin.into()),
            recipient: Some(value.recipient.into()),
            amount: value.amount,
        }
    }
}

impl TryFrom<proto::StxTransfer> for StxTransferV1 {
    type Error = Error;
    fn try_from(value: proto::StxTransfer) -> Result<Self, Self::Error> {
        Ok(StxTransferV1 {
            origin: value.origin.required()?.try_into()?,
            recipient: value.recipient.required()?.try_into()?,
            amount: value.amount,
        })
    }
}

impl From<SmartContract> for proto::SmartContract {
    fn from(value: SmartContract) -> Self {
        match value {
            SmartContract::SbtcRegistry => proto::SmartContract::SbtcRegistry,
            SmartContract::SbtcToken => proto::SmartContract::SbtcToken,
            SmartContract::SbtcDeposit => proto::SmartContract::SbtcDeposit,
            SmartContract::SbtcWithdrawal => proto::SmartContract::SbtcWithdrawal,
            SmartContract::SbtcBootstrapSigners => proto::SmartContract::SbtcBootstrap,
        }
    }
}

impl TryFrom<proto::SmartContract> for SmartContract {
    type Error = Error;
    fn try_from(value: proto::SmartContract) -> Result<Self, Self::Error> {
        Ok(match value {
            proto::SmartContract::SbtcRegistry => SmartContract::SbtcRegistry,
            proto::SmartContract::SbtcToken => SmartContract::SbtcToken,
            proto::SmartContract::SbtcDeposit => SmartContract::SbtcDeposit,
            proto::SmartContract::SbtcWithdrawal => SmartContract::SbtcWithdrawal,
            proto::SmartContract::SbtcBootstrap => SmartContract::SbtcBootstrapSigners,
            proto::SmartContract::Unspecified => return Err(Error::TypeConversion),
        })
    }
}

impl From<StacksTransactionSignRequest> for proto::StacksTransactionSignRequest {
    fn from(value: StacksTransactionSignRequest) -> Self {
        let contract_tx = match value.contract_tx {
            StacksTx::ContractCall(contract_call) => match contract_call {
                ContractCall::CompleteDepositV1(inner) => {
                    proto::stacks_transaction_sign_request::ContractTx::CompleteDeposit(
                        (*inner).into(),
                    )
                }
                ContractCall::AcceptWithdrawalV1(inner) => {
                    proto::stacks_transaction_sign_request::ContractTx::AcceptWithdrawal(
                        (*inner).into(),
                    )
                }
                ContractCall::RejectWithdrawalV1(inner) => {
                    proto::stacks_transaction_sign_request::ContractTx::RejectWithdrawal(
                        (*inner).into(),
                    )
                }
                ContractCall::RotateKeysV1(inner) => {
                    proto::stacks_transaction_sign_request::ContractTx::RotateKeys((*inner).into())
                }
            },
            StacksTx::SmartContract(inner) => {
                proto::stacks_transaction_sign_request::ContractTx::SmartContract(
                    proto::SmartContract::from(inner).into(),
                )
            }
            StacksTx::StxTransfer(inner) => {
                proto::stacks_transaction_sign_request::ContractTx::StxTransfer(inner.into())
            }
        };
        proto::StacksTransactionSignRequest {
            nonce: value.nonce,
            tx_fee: value.tx_fee,
            txid: Some(value.txid.into()),
            contract_tx: Some(contract_tx),
        }
    }
}

impl TryFrom<proto::StacksTransactionSignRequest> for StacksTransactionSignRequest {
    type Error = Error;
    fn try_from(value: proto::StacksTransactionSignRequest) -> Result<Self, Self::Error> {
        let contract_tx = match value.contract_tx.required()? {
            proto::ContractTx::CompleteDeposit(inner) => {
                StacksTx::ContractCall(ContractCall::CompleteDepositV1(Box::new(inner.try_into()?)))
            }
            proto::ContractTx::AcceptWithdrawal(inner) => StacksTx::ContractCall(
                ContractCall::AcceptWithdrawalV1(Box::new(inner.try_into()?)),
            ),
            proto::ContractTx::RejectWithdrawal(inner) => StacksTx::ContractCall(
                ContractCall::RejectWithdrawalV1(Box::new(inner.try_into()?)),
            ),
            proto::ContractTx::RotateKeys(inner) => {
                StacksTx::ContractCall(ContractCall::RotateKeysV1(Box::new(inner.try_into()?)))
            }
            proto::ContractTx::SmartContract(inner) => StacksTx::SmartContract(
                proto::SmartContract::try_from(inner)
                    .map_err(|_| Error::TypeConversion)?
                    .try_into()?,
            ),
            proto::ContractTx::StxTransfer(inner) => StacksTx::StxTransfer(inner.try_into()?),
        };
        Ok(StacksTransactionSignRequest {
            nonce: value.nonce,
            tx_fee: value.tx_fee,
            txid: StacksTxId::try_from(value.txid.required()?)?,
            contract_tx,
        })
    }
}

impl From<StacksTransactionSignature> for proto::StacksTransactionSignature {
    fn from(value: StacksTransactionSignature) -> Self {
        proto::StacksTransactionSignature {
            txid: Some(value.txid.into()),
            signature: Some(value.signature.into()),
        }
    }
}

impl TryFrom<proto::StacksTransactionSignature> for StacksTransactionSignature {
    type Error = Error;
    fn try_from(value: proto::StacksTransactionSignature) -> Result<Self, Self::Error> {
        Ok(StacksTransactionSignature {
            txid: StacksTxId::try_from(value.txid.required()?)?,
            signature: value.signature.required()?.try_into()?,
        })
    }
}

impl From<QualifiedRequestId> for proto::QualifiedRequestId {
    fn from(value: QualifiedRequestId) -> Self {
        proto::QualifiedRequestId {
            request_id: value.request_id,
            txid: Some(value.txid.into()),
            block_hash: Some(value.block_hash.into()),
        }
    }
}

impl TryFrom<proto::QualifiedRequestId> for QualifiedRequestId {
    type Error = Error;
    fn try_from(value: proto::QualifiedRequestId) -> Result<Self, Self::Error> {
        Ok(QualifiedRequestId {
            request_id: value.request_id,
            txid: StacksTxId::try_from(value.txid.required()?)?,
            block_hash: value.block_hash.required()?.try_into()?,
        })
    }
}

impl From<TxRequestIds> for proto::TxRequestIds {
    fn from(value: TxRequestIds) -> Self {
        proto::TxRequestIds {
            deposits: value
                .deposits
                .into_iter()
                .map(proto::OutPoint::from)
                .collect(),
            withdrawals: value.withdrawals.into_iter().map(|v| v.into()).collect(),
        }
    }
}

impl TryFrom<proto::TxRequestIds> for TxRequestIds {
    type Error = Error;
    fn try_from(value: proto::TxRequestIds) -> Result<Self, Self::Error> {
        Ok(TxRequestIds {
            deposits: value
                .deposits
                .into_iter()
                .map(OutPoint::try_from)
                .collect::<Result<Vec<_>, _>>()?,
            withdrawals: value
                .withdrawals
                .into_iter()
                .map(QualifiedRequestId::try_from)
                .collect::<Result<Vec<_>, _>>()?,
        })
    }
}

#[cfg(any(test, feature = "testing"))]
impl TryFrom<proto::Fees> for Fees {
    type Error = Error;
    fn try_from(proto::Fees { total, rate }: proto::Fees) -> Result<Self, Self::Error> {
        let vsize = (total as f64 / rate).round();

        if vsize <= 0.0 || vsize > crate::MAX_BITCOIN_BLOCK_VSIZE as f64 || vsize.is_nan() {
            return Err(Error::InvalidProtobufLastFee { total, rate });
        }

        Fees::new(total, vsize as u64)
    }
}

impl From<Fees> for proto::Fees {
    fn from(value: Fees) -> Self {
        proto::Fees {
            total: value.total,
            rate: value.rate(),
        }
    }
}

impl From<BitcoinPreSignRequest> for proto::BitcoinPreSignRequest {
    fn from(value: BitcoinPreSignRequest) -> Self {
        proto::BitcoinPreSignRequest {
            request_package: value
                .request_package
                .into_iter()
                .map(|v| v.into())
                .collect(),
            fee_rate: value.fee_rate,
            // We compute the last fees ourselves. In the next release,
            // there will be no need to require the sender include them.
            last_fees: value.last_fees,
        }
    }
}

impl TryFrom<proto::BitcoinPreSignRequest> for BitcoinPreSignRequest {
    type Error = Error;
    fn try_from(value: proto::BitcoinPreSignRequest) -> Result<Self, Self::Error> {
        Ok(BitcoinPreSignRequest {
            request_package: value
                .request_package
                .into_iter()
                .map(|v| v.try_into())
                .collect::<Result<Vec<_>, _>>()?,
            fee_rate: value.fee_rate,
            // We compute the last fees ourselves. In the next release,
            // there will be no need to require the sender include them,
            // and we can then remove this field.
            last_fees: value.last_fees,
        })
    }
}

impl From<BitcoinPreSignAck> for proto::BitcoinPreSignAck {
    fn from(_: BitcoinPreSignAck) -> Self {
        proto::BitcoinPreSignAck {}
    }
}

impl From<proto::BitcoinPreSignAck> for BitcoinPreSignAck {
    fn from(_: proto::BitcoinPreSignAck) -> Self {
        BitcoinPreSignAck {}
    }
}

impl From<secp256k1::schnorr::Signature> for proto::SchnorrSignature {
    fn from(value: secp256k1::schnorr::Signature) -> Self {
        let bytes = value.as_ref();
        let mut lower = [0; 32];
        let mut upper = [0; 32];
        lower.copy_from_slice(&bytes[..32]);
        upper.copy_from_slice(&bytes[32..]);
        Self {
            lower_bits: Some(proto::Uint256::from(lower)),
            upper_bits: Some(proto::Uint256::from(upper)),
        }
    }
}

impl TryFrom<proto::SchnorrSignature> for secp256k1::schnorr::Signature {
    type Error = Error;

    fn try_from(value: proto::SchnorrSignature) -> Result<Self, Self::Error> {
        let lower: [u8; 32] = value.lower_bits.required()?.into();
        let upper: [u8; 32] = value.upper_bits.required()?.into();
        let mut bytes = [0; 64];
        bytes[..32].copy_from_slice(&lower);
        bytes[32..].copy_from_slice(&upper);
        secp256k1::schnorr::Signature::from_slice(&bytes)
            .map_err(Error::InvalidSchnorrSignatureBytes)
    }
}

impl From<BitcoinSignatureRequest> for proto::BitcoinSignatureRequest {
    fn from(value: BitcoinSignatureRequest) -> Self {
        Self {
            sighash: Some(proto::Uint256::from(value.sighash.to_byte_array())),
        }
    }
}

impl TryFrom<proto::BitcoinSignatureRequest> for BitcoinSignatureRequest {
    type Error = Error;

    fn try_from(value: proto::BitcoinSignatureRequest) -> Result<Self, Self::Error> {
        let bytes: [u8; 32] = value.sighash.required()?.into();
        Ok(Self {
            sighash: bitcoin::TapSighash::from_byte_array(bytes).into(),
        })
    }
}

impl From<BitcoinSignatureResponse> for proto::BitcoinSignatureResponse {
    fn from(value: BitcoinSignatureResponse) -> Self {
        Self {
            sighash: Some(proto::Uint256::from(value.sighash.to_byte_array())),
            signature: Some(value.signature.into()),
        }
    }
}

impl TryFrom<proto::BitcoinSignatureResponse> for BitcoinSignatureResponse {
    type Error = Error;

    fn try_from(value: proto::BitcoinSignatureResponse) -> Result<Self, Self::Error> {
        let bytes: [u8; 32] = value.sighash.required()?.into();
        Ok(Self {
            sighash: bitcoin::TapSighash::from_byte_array(bytes).into(),
            signature: value.signature.required()?.try_into()?,
        })
    }
}

impl From<RotationReadiness> for proto::RotationReadiness {
    fn from(value: RotationReadiness) -> Self {
        Self {
            key_set_id: Some(value.key_set_id.to_bytes().into()),
            chain_tip_height: *value.chain_tip_height,
        }
    }
}

impl TryFrom<proto::RotationReadiness> for RotationReadiness {
    type Error = Error;

    fn try_from(value: proto::RotationReadiness) -> Result<Self, Self::Error> {
        let key_set_id: [u8; 32] = value.key_set_id.required()?.into();
        Ok(Self {
            key_set_id: key_set_id.into(),
            chain_tip_height: value.chain_tip_height.into(),
        })
    }
}

impl From<SignerMessage> for proto::SignerMessage {
    fn from(value: SignerMessage) -> Self {
        proto::SignerMessage {
            bitcoin_chain_tip: Some(value.bitcoin_chain_tip.into()),
            payload: Some(value.payload.into()),
        }
    }
}

impl TryFrom<proto::SignerMessage> for SignerMessage {
    type Error = Error;
    fn try_from(value: proto::SignerMessage) -> Result<Self, Self::Error> {
        Ok(SignerMessage {
            bitcoin_chain_tip: value.bitcoin_chain_tip.required()?.try_into()?,
            payload: value.payload.required()?.try_into()?,
        })
    }
}

impl From<Payload> for proto::Payload {
    fn from(value: Payload) -> Self {
        match value {
            Payload::SignerDepositDecision(inner) => {
                proto::signer_message::Payload::SignerDepositDecision(inner.into())
            }
            Payload::SignerWithdrawalDecision(inner) => {
                proto::signer_message::Payload::SignerWithdrawalDecision(inner.into())
            }
            Payload::StacksTransactionSignRequest(inner) => {
                proto::signer_message::Payload::StacksTransactionSignRequest(inner.into())
            }
            Payload::StacksTransactionSignature(inner) => {
                proto::signer_message::Payload::StacksTransactionSignature(inner.into())
            }
            Payload::BitcoinPreSignRequest(inner) => {
                proto::signer_message::Payload::BitcoinPreSignRequest(inner.into())
            }
            Payload::BitcoinPreSignAck(inner) => {
                proto::signer_message::Payload::BitcoinPreSignAck(inner.into())
            }
            Payload::BitcoinSignatureRequest(inner) => {
                proto::signer_message::Payload::BitcoinSignatureRequest(inner.into())
            }
            Payload::BitcoinSignatureResponse(inner) => {
                proto::signer_message::Payload::BitcoinSignatureResponse(inner.into())
            }
            Payload::RotationReadiness(inner) => {
                proto::signer_message::Payload::RotationReadiness(inner.into())
            }
        }
    }
}

impl TryFrom<proto::Payload> for Payload {
    type Error = Error;
    fn try_from(value: proto::Payload) -> Result<Self, Self::Error> {
        let payload = match value {
            proto::signer_message::Payload::SignerDepositDecision(inner) => {
                Payload::SignerDepositDecision(inner.try_into()?)
            }
            proto::signer_message::Payload::SignerWithdrawalDecision(inner) => {
                Payload::SignerWithdrawalDecision(inner.try_into()?)
            }
            proto::signer_message::Payload::StacksTransactionSignRequest(inner) => {
                Payload::StacksTransactionSignRequest(inner.try_into()?)
            }
            proto::signer_message::Payload::StacksTransactionSignature(inner) => {
                Payload::StacksTransactionSignature(inner.try_into()?)
            }
            proto::signer_message::Payload::BitcoinPreSignRequest(inner) => {
                Payload::BitcoinPreSignRequest(inner.try_into()?)
            }
            proto::signer_message::Payload::BitcoinPreSignAck(inner) => {
                Payload::BitcoinPreSignAck(inner.into())
            }
            proto::signer_message::Payload::BitcoinSignatureRequest(inner) => {
                Payload::BitcoinSignatureRequest(inner.try_into()?)
            }
            proto::signer_message::Payload::BitcoinSignatureResponse(inner) => {
                Payload::BitcoinSignatureResponse(inner.try_into()?)
            }
            proto::signer_message::Payload::RotationReadiness(inner) => {
                Payload::RotationReadiness(inner.try_into()?)
            }
        };
        Ok(payload)
    }
}

impl From<Signed<SignerMessage>> for proto::Signed {
    fn from(value: Signed<SignerMessage>) -> Self {
        proto::Signed {
            signature: Some(value.signature.into()),
            signer_public_key: Some(value.signer_public_key.into()),
            signer_message: Some(value.inner.into()),
        }
    }
}

impl TryFrom<proto::Signed> for Signed<SignerMessage> {
    type Error = Error;
    fn try_from(value: proto::Signed) -> Result<Self, Self::Error> {
        let inner: SignerMessage = value.signer_message.required()?.try_into()?;
        Ok(Signed {
            inner,
            signature: value.signature.required()?.try_into()?,
            signer_public_key: value.signer_public_key.required()?.try_into()?,
        })
    }
}

impl codec::ProtoSerializable for SignerMessage {
    type Message = proto::SignerMessage;

    fn type_tag(&self) -> &'static str {
        match &self.payload {
            Payload::SignerDepositDecision(_) => "SBTC_SIGNER_DEPOSIT_DECISION",
            Payload::SignerWithdrawalDecision(_) => "SBTC_SIGNER_WITHDRAWAL_DECISION",
            Payload::StacksTransactionSignRequest(_) => "SBTC_STACKS_TRANSACTION_SIGN_REQUEST",
            Payload::StacksTransactionSignature(_) => "SBTC_STACKS_TRANSACTION_SIGNATURE",
            Payload::BitcoinPreSignRequest(_) => "SBTC_BITCOIN_PRE_SIGN_REQUEST",
            Payload::BitcoinPreSignAck(_) => "SBTC_BITCOIN_PRE_SIGN_ACK",
            Payload::BitcoinSignatureRequest(_) => "SBTC_BITCOIN_SIGNATURE_REQUEST",
            Payload::BitcoinSignatureResponse(_) => "SBTC_BITCOIN_SIGNATURE_RESPONSE",
            Payload::RotationReadiness(_) => "SBTC_ROTATION_READINESS",
        }
    }
}

impl codec::ProtoSerializable for Signed<SignerMessage> {
    type Message = proto::Signed;

    fn type_tag(&self) -> &'static str {
        self.inner.type_tag()
    }
}

#[cfg(test)]
mod tests {
    use crate::testing::dummy::Unit;

    use super::*;

    use std::marker::PhantomData;

    use fake::Dummy;
    use fake::Fake as _;
    use fake::Faker;
    use prost::Message as _;
    use rand::rngs::OsRng;
    use test_case::test_case;

    /// The relevant fields from `StacksTransactionSignRequest` before its
    /// aggregate key was removed.
    #[derive(Clone, PartialEq, prost::Message)]
    struct LegacyStacksTransactionSignRequest {
        /// The aggregate key produced by DKG.
        #[prost(message, optional, tag = "1")]
        aggregate_key: Option<proto::PublicKey>,
        /// The transaction nonce.
        #[prost(uint64, tag = "2")]
        nonce: u64,
    }

    /// The [`proto::SignerMessage`] payload that carried WSTS messages. The
    /// contents of the WSTS message do not matter here, so we use bytes,
    /// which have the same encoding as an embedded message.
    #[derive(Clone, PartialEq, prost::Message)]
    struct LegacyWstsSignerMessage {
        /// The bitcoin chain tip of the sender.
        #[prost(message, optional, tag = "1")]
        bitcoin_chain_tip: Option<proto::BitcoinBlockHash>,
        /// The WSTS message.
        #[prost(bytes = "vec", tag = "8")]
        wsts_message: Vec<u8>,
    }

    /// Signers that run an older version can still send WSTS messages. We
    /// no longer have a payload for them, so they do not convert into a
    /// [`SignerMessage`].
    #[test]
    fn legacy_wsts_message_is_an_error() {
        let bitcoin_chain_tip = Faker.fake_with_rng::<BitcoinBlockHash, _>(&mut OsRng);
        let legacy = LegacyWstsSignerMessage {
            bitcoin_chain_tip: Some(bitcoin_chain_tip.into()),
            wsts_message: vec![1; 32],
        };

        let message = proto::SignerMessage::decode(legacy.encode_to_vec().as_slice()).unwrap();
        assert_eq!(message.bitcoin_chain_tip, legacy.bitcoin_chain_tip);
        assert_eq!(message.payload, None);

        let error = SignerMessage::try_from(message).unwrap_err();
        std::assert_matches!(error, Error::RequiredProtobufFieldMissing);
    }

    #[test]
    fn conversion_between_bytes_and_uint256() {
        let number = proto::Uint256 {
            bits_part0: Faker.fake_with_rng(&mut OsRng),
            bits_part1: Faker.fake_with_rng(&mut OsRng),
            bits_part2: Faker.fake_with_rng(&mut OsRng),
            bits_part3: Faker.fake_with_rng(&mut OsRng),
        };

        let bytes = <[u8; 32]>::from(number);
        let round_trip_number = proto::Uint256::from(bytes);
        assert_eq!(round_trip_number, number);
    }

    #[test]
    fn stacks_transaction_sign_request_ignores_legacy_aggregate_key() {
        let legacy = LegacyStacksTransactionSignRequest {
            aggregate_key: Some(Faker.fake_with_rng::<PublicKey, _>(&mut OsRng).into()),
            nonce: 42,
        };

        let current =
            proto::StacksTransactionSignRequest::decode(legacy.encode_to_vec().as_slice()).unwrap();
        assert_eq!(current.nonce, legacy.nonce);

        let legacy =
            LegacyStacksTransactionSignRequest::decode(current.encode_to_vec().as_slice()).unwrap();
        std::assert_matches!(legacy.aggregate_key, None);
    }

    #[test]
    fn stx_transfer_sign_request_round_trips() {
        let request = StacksTransactionSignRequest {
            contract_tx: Faker.fake_with_rng::<StxTransferV1, _>(&mut OsRng).into(),
            ..Faker.fake_with_rng(&mut OsRng)
        };
        let proto = proto::StacksTransactionSignRequest::from(request.clone());
        let round_trip = StacksTransactionSignRequest::try_from(proto).unwrap();
        assert_eq!(round_trip, request);
    }

    #[test_case(PhantomData::<([u8; 32], proto::Uint256)>; "Uint256")]
    #[test_case(PhantomData::<(PublicKey, proto::PublicKey)>; "PublicKey")]
    #[test_case(PhantomData::<(BitcoinTxId, proto::BitcoinTxid)>; "BitcoinTxId")]
    #[test_case(PhantomData::<(BitcoinBlockHash, proto::BitcoinBlockHash)>; "BitcoinBlockHash")]
    #[test_case(PhantomData::<(StacksTxId, proto::StacksTxid)>; "StacksTxId")]
    #[test_case(PhantomData::<(StacksBlockHash, proto::StacksBlockId)>; "StacksBlockHash")]
    #[test_case(PhantomData::<(StacksPrincipal, proto::StacksPrincipal)>; "StacksPrincipal")]
    #[test_case(PhantomData::<(SignerDepositDecision, proto::SignerDepositDecision)>; "SignerDepositDecision")]
    #[test_case(PhantomData::<(SignerWithdrawalDecision, proto::SignerWithdrawalDecision)>; "SignerWithdrawalDecision")]
    #[test_case(PhantomData::<(StacksTransactionSignature, proto::StacksTransactionSignature)>; "StacksTransactionSignature")]
    #[test_case(PhantomData::<(CompleteDepositV1, proto::CompleteDeposit)>; "CompleteDeposit")]
    #[test_case(PhantomData::<(AcceptWithdrawalV1, proto::AcceptWithdrawal)>; "AcceptWithdrawal")]
    #[test_case(PhantomData::<(RejectWithdrawalV1, proto::RejectWithdrawal)>; "RejectWithdrawal")]
    #[test_case(PhantomData::<(RotateKeysV1, proto::RotateKeys)>; "RotateKeys")]
    #[test_case(PhantomData::<(SmartContract, proto::SmartContract)>; "SmartContract")]
    #[test_case(PhantomData::<(StxTransferV1, proto::StxTransfer)>; "StxTransfer")]
    #[test_case(PhantomData::<(Payload, proto::Payload)>; "Payload")]
    #[test_case(PhantomData::<(StacksTransactionSignRequest, proto::StacksTransactionSignRequest)>; "StacksTransactionSignRequest")]
    #[test_case(PhantomData::<(SignerMessage, proto::SignerMessage)>; "SignerMessage")]
    #[test_case(PhantomData::<(Signed<SignerMessage>, proto::Signed)>; "Signed")]
    #[test_case(PhantomData::<(QualifiedRequestId, proto::QualifiedRequestId)>; "QualifiedRequestId")]
    #[test_case(PhantomData::<(TxRequestIds, proto::TxRequestIds)>; "TxRequestIds")]
    #[test_case(PhantomData::<(Fees, proto::Fees)>; "Fees")]
    #[test_case(PhantomData::<(BitcoinPreSignRequest, proto::BitcoinPreSignRequest)>; "BitcoinPreSignRequest")]
    #[test_case(PhantomData::<(BitcoinPreSignAck, proto::BitcoinPreSignAck)>; "BitcoinPreSignAck")]
    #[test_case(PhantomData::<(RotationReadiness, proto::RotationReadiness)>; "RotationReadiness")]
    #[test_case(PhantomData::<(BitcoinSignatureRequest, proto::BitcoinSignatureRequest)>; "BitcoinSignatureRequest")]
    #[test_case(PhantomData::<(BitcoinSignatureResponse, proto::BitcoinSignatureResponse)>; "BitcoinSignatureResponse")]
    fn convert_protobuf_type<T, U, E>(_: PhantomData<(T, U)>)
    where
        // `.unwrap()` requires that `E` implement `std::fmt::Debug` and
        // `assert_eq!` requires `PartialEq + std::fmt::Debug`.
        T: Dummy<Faker> + TryFrom<U, Error = E> + Clone + PartialEq + std::fmt::Debug,
        U: From<T>,
        E: std::fmt::Debug,
    {
        // TODO: proptest
        for _ in 0..25 {
            // The type T originates from a signer. Let's create a random
            // instance of one.
            let original: T = Faker.fake_with_rng(&mut OsRng);
            // The type U is a protobuf type. Before sending it to other
            // signers, we convert our internal type into it's protobuf
            // counterpart. We can always infallibly create U from T.
            let proto_original = U::from(original.clone());

            // Some other signer receives an instance of U. This could be a
            // malicious actor or a modified version of the signer binary
            // where they made some mistake, so converting back to T can fail.
            let original_from_proto = T::try_from(proto_original).unwrap();
            // In this case, we know U was created from T correctly, so we
            // should be able to convert back without issues.
            assert_eq!(original, original_from_proto);
        }
    }

    /// This test is identical to [`convert_protobuf_types`] tests above,
    /// except we cannot implement Dummy<Faker> on these types.
    #[test_case(PhantomData::<(bitcoin::OutPoint, proto::OutPoint)>; "OutPoint")]
    #[test_case(PhantomData::<(RecoverableSignature, proto::RecoverableSignature)>; "RecoverableSignature")]
    #[test_case(PhantomData::<(secp256k1::ecdsa::Signature, proto::EcdsaSignature)>; "EcdsaSignature")]
    #[test_case(PhantomData::<(StacksAddress, proto::StacksAddress)>; "StacksAddress")]
    fn convert_protobuf_type2<T, U, E>(_: PhantomData<(T, U)>)
    where
        T: Dummy<Unit> + TryFrom<U, Error = E> + Clone + PartialEq + std::fmt::Debug,
        U: From<T>,
        E: std::fmt::Debug,
    {
        // TODO: proptest
        for _ in 0..10 {
            let original: T = Unit.fake_with_rng(&mut OsRng);
            let proto_original = U::from(original.clone());

            let original_from_proto = T::try_from(proto_original).unwrap();
            assert_eq!(original, original_from_proto);
        }
    }
}
