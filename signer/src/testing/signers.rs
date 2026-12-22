//! Test utilities for generating signer sets.

use std::collections::BTreeMap;
use std::collections::BTreeSet;

use fake::Fake as _;
use fake::Faker;
use sbtc::SignerKeySet;
use sbtc::deposits::DepositScriptInputsV2;

use crate::keys::PrivateKey;
use crate::keys::PublicKey;
use crate::keys::SignerScriptPubKey as _;
use crate::storage::model;

/// Signer info
#[derive(Debug, Clone)]
pub struct SignerInfo {
    /// Private key of the signer
    pub signer_private_key: PrivateKey,
    /// Public keys of all signers in the signer set
    pub signer_public_keys: BTreeSet<PublicKey>,
}

/// Generate a set of public keys for a group of signers
pub fn generate_signer_set_public_keys<R>(rng: &mut R, num_signers: usize) -> Vec<PublicKey>
where
    R: rand::RngCore + rand::CryptoRng,
{
    // Generate the signer set. Each SignerInfo object returned from the
    // `generate_signer_info` function the public keys of
    // other signers, so we take one of them and get the signing set from
    // that one.
    let mut signer_set: Vec<PublicKey> = generate_signer_info(rng, num_signers)
        .into_iter()
        .take(1)
        .flat_map(|signer_info| signer_info.signer_public_keys.into_iter())
        .collect();

    signer_set.sort();
    signer_set
}

/// Generate a new signer set
pub fn generate_signer_info<Rng: rand::RngCore + rand::CryptoRng>(
    rng: &mut Rng,
    num_signers: usize,
) -> Vec<SignerInfo> {
    let signer_keys: BTreeMap<_, _> = (0..num_signers)
        .map(|_| {
            let private = PrivateKey::new(rng);
            let public = PublicKey::from_private_key(&private);

            (public, private)
        })
        .collect();

    let signer_public_keys: BTreeSet<_> = signer_keys.keys().cloned().collect();

    signer_keys
        .into_values()
        .map(|signer_private_key| SignerInfo {
            signer_private_key,
            signer_public_keys: signer_public_keys.clone(),
        })
        .collect()
}

/// Return the public key of each of the given signers.
pub fn signer_keys(signers: &[SignerInfo]) -> Vec<PublicKey> {
    signers
        .iter()
        .map(|signer| PublicKey::from_private_key(&signer.signer_private_key))
        .collect()
}

/// Return the v2 key set derived from the given signers' public keys.
pub fn v2_key_set(signer_public_keys: &[PublicKey], signatures_required: u16) -> SignerKeySet {
    let public_keys = signer_public_keys.iter().copied();
    SignerKeySet::derive(public_keys.map(PublicKey::into), signatures_required).unwrap()
}

/// Return a v1 key set of the given signers, as we stored them after a
/// successful WSTS DKG run with the given aggregate key.
///
/// The signers cannot sign for inputs that are locked by a v1 key set, but
/// their databases still have them.
pub fn v1_key_set(
    aggregate_key: PublicKey,
    signer_public_keys: &[PublicKey],
    signatures_required: u16,
) -> model::SignerKeySet {
    let version = model::KeySetVersion::V1;
    model::SignerKeySet {
        key_set_id: model::KeySetId::V1(aggregate_key.into()),
        version,
        script_pubkey: aggregate_key.signers_script_pubkey().into(),
        public_keys: signer_public_keys
            .iter()
            .map(|key| version.member_key(key))
            .collect(),
        signatures_required,
    }
}

/// Generate a random deposit request with a deposit script that is locked
/// by the given v2 key set.
pub fn v2_deposit_request<R>(rng: &mut R, key_set: &SignerKeySet) -> model::DepositRequest
where
    R: rand::Rng,
{
    let mut request: model::DepositRequest = Faker.fake_with_rng(rng);
    let inputs = DepositScriptInputsV2 {
        signer_key_set: key_set.clone(),
        recipient: request.recipient.clone().into(),
        max_fee: request.max_fee,
    };
    request.spend_script = inputs.deposit_script().to_bytes();
    request.key_set_id = key_set.id().into();
    request
}
