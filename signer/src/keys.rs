//! This module contains the `PublicKey` and `PrivateKey` types used
//! throughout this crate. These types allow for easy conversion between
//! the various crypto libraries and crates used here: rust-secp256k1,
//! stacks-common, and libp2p.

use std::ops::Deref;
use std::str::FromStr;

use bitcoin::ScriptBuf;
use secp256k1::SECP256K1;
use serde::Deserialize;
use serde::Serialize;

use crate::error::Error;

/// The public key type for the secp256k1 elliptic curve.
#[derive(Copy, Clone, PartialOrd, Ord, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct PublicKey(secp256k1::PublicKey);

/// Custom implementation to debug-fmt the `PublicKey` newtype as
/// `PublicKey(SERIALIZED_COMPRESSED)` instead of
/// `PublicKey(PublicKey(SERIALIZED_UNCOMPRESSED))`.
impl core::fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "PublicKey({})", self.0)
    }
}

impl Deref for PublicKey {
    type Target = secp256k1::PublicKey;
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl From<&secp256k1::PublicKey> for PublicKey {
    fn from(value: &secp256k1::PublicKey) -> Self {
        Self(*value)
    }
}

impl From<secp256k1::PublicKey> for PublicKey {
    fn from(value: secp256k1::PublicKey) -> Self {
        Self(value)
    }
}

impl From<&PublicKey> for secp256k1::PublicKey {
    fn from(value: &PublicKey) -> Self {
        value.0
    }
}

impl From<PublicKey> for secp256k1::PublicKey {
    fn from(value: PublicKey) -> Self {
        value.0
    }
}

impl From<&PublicKey> for secp256k1::XOnlyPublicKey {
    fn from(value: &PublicKey) -> Self {
        value.0.x_only_public_key().0
    }
}

impl From<PublicKey> for secp256k1::XOnlyPublicKey {
    fn from(value: PublicKey) -> Self {
        value.0.x_only_public_key().0
    }
}

/// Under the hood stacks-common wraps the rust-secp256k1 types, so these
/// implementations should always map correctly.
impl From<&PublicKey> for stacks_common::util::secp256k1::Secp256k1PublicKey {
    fn from(value: &PublicKey) -> Self {
        Self::from_slice(&value.0.serialize())
            .expect("BUG: rust-secp256k1 types should map to their stacks secp256k1 type")
    }
}

impl From<PublicKey> for stacks_common::util::secp256k1::Secp256k1PublicKey {
    fn from(value: PublicKey) -> Self {
        Self::from(&value)
    }
}

impl From<&stacks_common::util::secp256k1::Secp256k1PublicKey> for PublicKey {
    fn from(value: &stacks_common::util::secp256k1::Secp256k1PublicKey) -> Self {
        let key = secp256k1::PublicKey::from_slice(&value.to_bytes_compressed())
            .expect("BUG: stacks secp256k1 type should map to the rust-secp256k1 types");
        Self(key)
    }
}

impl From<PublicKey> for libp2p::identity::PeerId {
    fn from(value: PublicKey) -> Self {
        let key = libp2p_identity::secp256k1::PublicKey::try_from_bytes(&value.0.serialize())
            .expect("BUG: rust-secp256k1 public keys should map to libp2p public keys");
        libp2p::identity::PeerId::from_public_key(&key.into())
    }
}

impl PublicKey {
    /// Creates a public key directly from a slice.
    pub fn from_slice(data: &[u8]) -> Result<Self, Error> {
        secp256k1::PublicKey::from_slice(data)
            .map(Self)
            .map_err(Error::InvalidPublicKey)
    }

    /// Serializes the key as a byte-encoded pair of values in compressed
    /// form. In compressed form the y-coordinate is represented by only a
    /// single bit, as x determines it up to one bit.
    pub fn serialize(&self) -> [u8; 33] {
        self.0.serialize()
    }

    /// Creates a new public key from a [`Private`] and the global
    /// [`SECP256K1`] context.
    pub fn from_private_key(key: &PrivateKey) -> Self {
        Self(secp256k1::PublicKey::from_secret_key_global(&key.0))
    }

    /// Combine many keys into one aggregate key
    pub fn combine_keys<'a, I>(keys: I) -> Result<Self, Error>
    where
        I: IntoIterator<Item = &'a PublicKey>,
    {
        let keys: Vec<&secp256k1::PublicKey> = keys.into_iter().map(|key| &key.0).collect();
        secp256k1::PublicKey::combine_keys(&keys)
            .map(Self)
            .map_err(Error::InvalidAggregateKey)
    }
}

impl std::fmt::Display for PublicKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(f)
    }
}

/// The x-coordinate of a public key for the secp256k1 elliptic curve. It
/// is used for verification of Taproot signatures and serialized according
/// to BIP-340.
#[derive(Copy, Clone, Debug, PartialOrd, Ord, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct PublicKeyXOnly(secp256k1::XOnlyPublicKey);

impl From<&PublicKeyXOnly> for secp256k1::XOnlyPublicKey {
    fn from(value: &PublicKeyXOnly) -> Self {
        value.0
    }
}

impl From<PublicKeyXOnly> for secp256k1::XOnlyPublicKey {
    fn from(value: PublicKeyXOnly) -> Self {
        value.0
    }
}

impl From<&secp256k1::XOnlyPublicKey> for PublicKeyXOnly {
    fn from(value: &secp256k1::XOnlyPublicKey) -> Self {
        Self(*value)
    }
}

impl From<secp256k1::XOnlyPublicKey> for PublicKeyXOnly {
    fn from(value: secp256k1::XOnlyPublicKey) -> Self {
        Self(value)
    }
}

impl From<PublicKey> for PublicKeyXOnly {
    fn from(value: PublicKey) -> Self {
        Self(secp256k1::XOnlyPublicKey::from(value))
    }
}

impl From<(secp256k1::XOnlyPublicKey, secp256k1::Parity)> for PublicKeyXOnly {
    fn from(value: (bitcoin::XOnlyPublicKey, secp256k1::Parity)) -> Self {
        Self(value.0)
    }
}

impl From<&PublicKey> for PublicKeyXOnly {
    fn from(value: &PublicKey) -> Self {
        Self(secp256k1::XOnlyPublicKey::from(value))
    }
}

impl std::fmt::Display for PublicKeyXOnly {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(f)
    }
}

impl PublicKeyXOnly {
    /// Creates a public key directly from a slice.
    pub fn from_slice(data: &[u8]) -> Result<Self, Error> {
        secp256k1::XOnlyPublicKey::from_slice(data)
            .map(Self)
            .map_err(Error::InvalidXOnlyPublicKey)
    }

    /// Serializes the key as a byte-encoded pair of values in compressed
    /// form.
    pub fn serialize(&self) -> [u8; 32] {
        self.0.serialize()
    }
}

/// A private key type for the secp256k1 elliptic curve.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(transparent)]
pub struct PrivateKey(secp256k1::SecretKey);

impl FromStr for PrivateKey {
    type Err = Error;

    /// Attempts to parse a [`PrivateKey`] from the hex representation of a
    /// secp256k1 private key.
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let data = hex::decode(s).map_err(Error::DecodeHexBytes)?;
        PrivateKey::from_slice(&data)
    }
}

impl From<secp256k1::SecretKey> for PrivateKey {
    fn from(value: secp256k1::SecretKey) -> Self {
        Self(value)
    }
}

impl From<PrivateKey> for secp256k1::SecretKey {
    fn from(value: PrivateKey) -> Self {
        value.0
    }
}

impl From<PrivateKey> for libp2p::identity::Keypair {
    fn from(value: PrivateKey) -> Self {
        let secret = libp2p::identity::secp256k1::SecretKey::try_from_bytes(value.0.secret_bytes())
            .expect("BUG: secp256k1::SecretKey should be valid");
        libp2p::identity::secp256k1::Keypair::from(secret).into()
    }
}

impl PrivateKey {
    /// Create a new one
    pub fn new<R: rand::Rng + ?Sized>(rng: &mut R) -> Self {
        Self(secp256k1::SecretKey::new(rng))
    }
    /// Creates a private key directly from a slice.
    pub fn from_slice(data: &[u8]) -> Result<Self, Error> {
        if data.len() != 32 {
            return Err(Error::InvalidPrivateKeyLength(data.len()));
        }

        secp256k1::SecretKey::from_slice(data)
            .map(Self)
            .map_err(Error::InvalidPrivateKey)
    }

    /// Returns the secret key as a byte array.
    pub fn to_bytes(&self) -> [u8; 32] {
        self.0.secret_bytes()
    }

    /// Constructs an ECDSA signature for `message` using the global
    /// [`SECP256K1`] context and returns it in "low S" form.
    pub fn sign_ecdsa(&self, msg: &secp256k1::Message) -> secp256k1::ecdsa::Signature {
        let mut sig = SECP256K1.sign_ecdsa(msg, &self.0);
        sig.normalize_s();
        sig
    }

    /// Constructs a recoverable ECDSA signature for `message` using the
    /// global [`SECP256K1`] context.
    pub fn sign_ecdsa_recoverable(
        &self,
        msg: &secp256k1::Message,
    ) -> secp256k1::ecdsa::RecoverableSignature {
        SECP256K1.sign_ecdsa_recoverable(msg, &self.0)
    }
}

/// This trait is used to provide a unifying interface for converting
/// different public key types to the `scriptPubKey` associated with the
/// signers. We represent the `scriptPubkey` using rust-bitcoin's ScriptBuf
/// type.
pub trait SignerScriptPubKey: Sized {
    /// Convert this type to the `scriptPubkey` used by the signers to lock
    /// their UTXO.
    fn signers_script_pubkey(&self) -> ScriptBuf;
}

impl SignerScriptPubKey for PublicKey {
    fn signers_script_pubkey(&self) -> ScriptBuf {
        secp256k1::XOnlyPublicKey::from(self).signers_script_pubkey()
    }
}

impl SignerScriptPubKey for secp256k1::XOnlyPublicKey {
    fn signers_script_pubkey(&self) -> ScriptBuf {
        ScriptBuf::new_p2tr(SECP256K1, *self, None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use rand::rngs::OsRng;
    use secp256k1::Parity;
    use secp256k1::SecretKey;
    use stacks_common::util::secp256k1::Secp256k1PrivateKey;
    use stacks_common::util::secp256k1::Secp256k1PublicKey;

    use test_case::test_case;

    struct Key<T>(T);

    impl Key<Secp256k1PublicKey> {
        fn new() -> Self {
            // Under the hood this uses a rand::thread_rng() for randomness.
            let private_key = Secp256k1PrivateKey::random();
            Key(Secp256k1PublicKey::from_private(&private_key))
        }
    }

    impl Key<secp256k1::PublicKey> {
        fn new<R: rand::Rng + ?Sized>(rng: &mut R) -> Self {
            let sk = SecretKey::new(rng);
            Key(secp256k1::PublicKey::from_secret_key_global(&sk))
        }
    }

    #[test]
    fn invalid_private_key_length_returns_appropriate_error() {
        // Double-check that 32-bytes works first.
        let bytes = [1; 32];
        let _ =
            PrivateKey::from_slice(&bytes).expect("BUG: 32 bytes should be a valid private key");

        // Test underflow
        assert!(matches!(
            PrivateKey::from_slice(&[0; 31]),
            Err(Error::InvalidPrivateKeyLength(31))
        ));

        // Test overflow
        let bytes = [0; 33];
        assert!(matches!(
            PrivateKey::from_slice(&bytes),
            Err(Error::InvalidPrivateKeyLength(33))
        ));
    }

    /// Zero has the right length, but it is not a valid private key.
    #[test]
    fn zero_is_an_invalid_private_key() {
        let error = PrivateKey::from_slice(&[0; 32]).unwrap_err();
        std::assert_matches!(error, Error::InvalidPrivateKey(_));
    }

    #[test_case(Key::<secp256k1::PublicKey>::new(&mut OsRng); "from a rust-secp256k1 PublicKey")]
    #[test_case(Key::<Secp256k1PublicKey>::new(); "from a stacks-common Secp256k1PublicKey")]
    fn public_key_conversions_is_isomorphism<T>(source_key: Key<T>)
    where
        T: for<'a> From<&'a PublicKey> + PartialEq + std::fmt::Debug,
        PublicKey: for<'a> From<&'a T>,
    {
        let pubkey = PublicKey::from(&source_key.0);
        let invert_pubkey = T::from(&pubkey);

        assert_eq!(invert_pubkey, source_key.0);
        assert_eq!(PublicKey::from(&invert_pubkey), pubkey);
    }

    #[test]
    fn stacks_common_public_key_compressed() {
        let public_key = PublicKey::from_private_key(&PrivateKey::new(&mut OsRng));
        let key = stacks_common::util::secp256k1::Secp256k1PublicKey::from(&public_key);
        assert!(key.compressed())
    }

    // If we have a XOnlyPublicKey and a PublicKey that represent the same
    // x-coordinate on the curve, then the associated signer
    // `scriptPubKey`s must match.
    #[test]
    fn x_only_key_and_secp256k1_pubkey_same_script() {
        let secret_key = SecretKey::new(&mut OsRng);
        let x_part = secret_key.x_only_public_key(SECP256K1).0;
        // It doesn't matter what the parity bit is.
        let pk = secp256k1::PublicKey::from_x_only_public_key(x_part, Parity::Even);
        let public_key = PublicKey(pk);

        assert_eq!(
            public_key.signers_script_pubkey(),
            x_part.signers_script_pubkey()
        );
    }
}
