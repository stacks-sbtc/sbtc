//! Module for signer state

use std::collections::BTreeSet;
use std::collections::HashMap;
use std::collections::HashSet;
use std::sync::{
    RwLock,
    atomic::{AtomicBool, AtomicU64, Ordering},
};

use bitcoin::Amount;
use libp2p::PeerId;

use crate::keys::PublicKey;
use crate::stacks::api::SignerSetInfo;
use crate::storage::model::BitcoinBlockHash;
use crate::storage::model::BitcoinBlockHeight;
use crate::storage::model::BitcoinBlockRef;
use crate::storage::model::StacksBlockRef;

/// A struct for holding internal signer state. This struct is served by
/// the [`SignerContext`] and can be used to cache global state instead of
/// fetching it via I/O for frequently accessed information.
#[derive(Debug)]
pub struct SignerState {
    current_signer_set: SignerSet,
    current_limits: RwLock<SbtcLimits>,
    registry_signing_set_info: RwLock<Option<SignerSetInfo>>,
    sbtc_contracts_deployed: AtomicBool,
    sbtc_bitcoin_start_height: AtomicU64,
    is_sbtc_bitcoin_start_height_set: AtomicBool,
    // Whether the block observer has written the key set of the signer
    // set in the sbtc-registry to the database since this process
    // started.
    registry_key_set_written: AtomicBool,
    // The current bitcoin chain tip. This gets updated at the end of the
    // block observer's duties when it observes a new bitcoin block.
    bitcoin_chain_tip: RwLock<Option<BitcoinBlockRef>>,
    // The current stacks chain tip according to stacks-core. This gets
    // updated in the block observer when it fetches new stacks blocks.
    stacks_chain_tip: RwLock<Option<StacksBlockRef>>,
    // The exclusive upper bound for final withdrawal-request burn-view
    // heights. None makes withdrawal requests ineligible for sweeps.
    withdrawal_finality_height: RwLock<Option<BitcoinBlockHeight>>,
    // The configured v2 signer set and threshold identifier.
    configured_key_set_id: Option<sbtc::KeySetId>,
    // Each peer's latest readiness announcement, for any key set.
    rotation_readiness: RwLock<HashMap<PublicKey, ReadinessAnnouncement>>,
}

/// A peer's latest readiness announcement.
#[derive(Debug, Clone, Copy)]
struct ReadinessAnnouncement {
    /// The announcement's Bitcoin tip, at the height the peer claims.
    chain_tip: BitcoinBlockRef,
    /// The key set the peer announced.
    key_set_id: sbtc::KeySetId,
}

impl SignerState {
    /// Get the set of signers that this signer is currently configured to
    /// communicate with in the p2p network.
    pub fn current_signer_set(&self) -> &SignerSet {
        &self.current_signer_set
    }

    /// Set the set of signers that this signer is allow us to communicate
    /// with.
    #[cfg(any(test, feature = "testing"))]
    pub fn update_current_signer_set(&self, public_keys: BTreeSet<PublicKey>) {
        self.current_signer_set.replace_signers(public_keys);
    }

    /// Replace the current signer set info with the given input.
    pub fn update_registry_signer_set_info(&self, info: SignerSetInfo) {
        self.registry_signing_set_info
            .write()
            .expect("BUG: Failed to acquire write lock of signer set info")
            .replace(info);
    }

    /// Return the signer set info that is currently stored in the smart
    /// contract.
    #[allow(clippy::unwrap_in_result)]
    pub fn registry_signer_set_info(&self) -> Option<SignerSetInfo> {
        self.registry_signing_set_info
            .read()
            .expect("BUG: Failed to acquire read lock of signer set info")
            .to_owned()
    }

    /// Get the current bitcoin chain tip.
    #[allow(clippy::unwrap_in_result)]
    pub fn bitcoin_chain_tip(&self) -> Option<BitcoinBlockRef> {
        self.bitcoin_chain_tip
            .read()
            .expect("BUG: Failed to acquire read lock")
            .to_owned()
    }

    /// Set the current bitcoin chain tip.
    pub fn set_bitcoin_chain_tip(&self, chain_tip: BitcoinBlockRef) {
        self.bitcoin_chain_tip
            .write()
            .expect("BUG: Failed to acquire write lock")
            .replace(chain_tip);
    }

    /// Return the identifier of the v2 signer key set in our config.
    pub fn configured_key_set_id(&self) -> Option<sbtc::KeySetId> {
        self.configured_key_set_id
    }

    /// Set the configured v2 key set identifier during context creation.
    pub fn set_configured_key_set_id(&mut self, key_set_id: sbtc::KeySetId) {
        self.configured_key_set_id = Some(key_set_id);
    }

    /// Store `sender`'s readiness announcement if its claimed height is
    /// greater than the stored one's.
    ///
    /// Announcements for other key sets are stored too, so their height
    /// rejects a replayed older one for ours. At the same height, the first
    /// announcement received is kept.
    pub fn record_rotation_readiness(
        &self,
        sender: PublicKey,
        chain_tip: BitcoinBlockRef,
        key_set_id: sbtc::KeySetId,
    ) {
        let mut announcements = self
            .rotation_readiness
            .write()
            .expect("BUG: Failed to acquire write lock");

        let is_newer = announcements
            .get(&sender)
            .is_none_or(|stored| stored.chain_tip.block_height < chain_tip.block_height);

        if is_newer {
            announcements.insert(sender, ReadinessAnnouncement { chain_tip, key_set_id });
        }
    }

    /// Return the number of peers whose latest announcement names our key
    /// set at each Bitcoin block hash.
    pub fn rotation_readiness_tips(&self) -> HashMap<BitcoinBlockHash, usize> {
        let announcements = self
            .rotation_readiness
            .read()
            .expect("BUG: Failed to acquire read lock");

        let mut tips = HashMap::new();
        let for_our_key_set = announcements
            .values()
            .filter(|a| self.configured_key_set_id == Some(a.key_set_id));

        for announcement in for_our_key_set {
            *tips.entry(announcement.chain_tip.block_hash).or_default() += 1;
        }
        tips
    }

    /// Get the current stacks chain tip.
    #[allow(clippy::unwrap_in_result)]
    pub fn stacks_chain_tip(&self) -> Option<StacksBlockRef> {
        self.stacks_chain_tip
            .read()
            .expect("BUG: Failed to acquire read lock")
            .to_owned()
    }

    /// Set the current stacks chain tip.
    pub fn set_stacks_chain_tip(&self, chain_tip: StacksBlockRef) {
        self.stacks_chain_tip
            .write()
            .expect("BUG: Failed to acquire write lock")
            .replace(chain_tip);
    }

    /// Return the exclusive upper bound for final withdrawal-request
    /// burn-view heights. `None` means withdrawal finality is unavailable.
    #[allow(clippy::unwrap_in_result)]
    pub fn withdrawal_finality_height(&self) -> Option<BitcoinBlockHeight> {
        *self
            .withdrawal_finality_height
            .read()
            .expect("BUG: Failed to acquire read lock of withdrawal finality")
    }

    /// Cache the exclusive upper bound for final withdrawal-request
    /// burn-view heights. `None` makes withdrawal requests ineligible for
    /// sweeps.
    pub fn set_withdrawal_finality_height(&self, height: Option<BitcoinBlockHeight>) {
        let mut current_height = self
            .withdrawal_finality_height
            .write()
            .expect("BUG: Failed to acquire write lock of withdrawal finality");
        *current_height = height;
    }

    /// Get the current sBTC limits.
    pub fn get_current_limits(&self) -> SbtcLimits {
        // We should never fail to acquire a lock from the RwLock so that it panics.
        self.current_limits
            .read()
            .expect("BUG: Failed to acquire read lock")
            .clone()
    }

    /// Update the current sBTC limits.
    pub fn update_current_limits(&self, new_limits: SbtcLimits) {
        // We should never fail to acquire a lock from the RwLock so that it panics.
        let mut limits = self
            .current_limits
            .write()
            .expect("BUG: Failed to acquire write lock");
        *limits = new_limits;
    }

    /// Returns true if sbtc smart contracts are deployed
    pub fn sbtc_contracts_deployed(&self) -> bool {
        self.sbtc_contracts_deployed.load(Ordering::SeqCst)
    }

    /// Set the sbtc smart contracts deployed flag
    pub fn set_sbtc_contracts_deployed(&self) {
        self.sbtc_contracts_deployed.store(true, Ordering::SeqCst);
    }

    /// Get the sbtc start height
    pub fn get_sbtc_bitcoin_start_height(&self) -> BitcoinBlockHeight {
        self.sbtc_bitcoin_start_height.load(Ordering::SeqCst).into()
    }

    /// Set the sbtc start height
    pub fn set_sbtc_bitcoin_start_height(&self, height: BitcoinBlockHeight) {
        self.is_sbtc_bitcoin_start_height_set
            .store(true, Ordering::SeqCst);
        self.sbtc_bitcoin_start_height
            .store(*height, Ordering::SeqCst);
    }

    /// Return whether the sbtc start height has been set.
    pub fn is_sbtc_bitcoin_start_height_set(&self) -> bool {
        self.is_sbtc_bitcoin_start_height_set.load(Ordering::SeqCst)
    }

    /// Return whether the key set of the signer set in the sbtc-registry
    /// has been written to the database since this process started.
    pub fn registry_key_set_written(&self) -> bool {
        self.registry_key_set_written.load(Ordering::SeqCst)
    }

    /// Record that the key set of the signer set in the sbtc-registry has
    /// been written to the database.
    pub fn set_registry_key_set_written(&self) {
        self.registry_key_set_written.store(true, Ordering::SeqCst);
    }
}

impl Default for SignerState {
    fn default() -> Self {
        Self {
            current_signer_set: Default::default(),
            current_limits: RwLock::new(SbtcLimits::zero()),
            registry_signing_set_info: RwLock::new(None),
            sbtc_contracts_deployed: Default::default(),
            sbtc_bitcoin_start_height: Default::default(),
            is_sbtc_bitcoin_start_height_set: Default::default(),
            registry_key_set_written: Default::default(),
            // The block hash here is often used as the parent block hash
            // of the genesis block on bitcoin.
            bitcoin_chain_tip: RwLock::new(None),
            stacks_chain_tip: RwLock::new(None),
            withdrawal_finality_height: RwLock::new(None),
            configured_key_set_id: None,
            rotation_readiness: RwLock::new(HashMap::new()),
        }
    }
}

/// Represents the current sBTC limits.
#[derive(Debug, Clone, PartialEq)]
pub struct SbtcLimits {
    /// Represents the total cap for all pegged-in BTC/sBTC.
    total_cap: Option<Amount>,
    /// Represents the minimum amount of BTC allowed to be pegged-in per transaction.
    per_deposit_minimum: Option<Amount>,
    /// Represents the maximum amount of BTC allowed to be pegged-in per transaction.
    per_deposit_cap: Option<Amount>,
    /// Represents the maximum amount of sBTC allowed to be pegged-out per transaction.
    per_withdrawal_cap: Option<Amount>,
    /// Represents the number of blocks that define the rolling withdrawal window.
    rolling_withdrawal_blocks: Option<u16>,
    /// Represents the maximum total sBTC that can be withdrawn within the rolling withdrawal window.
    rolling_withdrawal_cap: Option<u64>,
    /// Represents the sum of all withdrawals over the rolling withdrawal
    /// window.
    withdrawn_total: Option<u64>,
    /// Represents the maximum amount of sBTC that can currently be minted.
    max_mintable_cap: Option<Amount>,
}

/// A struct containing the two parameters that define the rolling
/// withdrawal limits.
#[derive(Debug, Copy, Clone, PartialEq)]
pub struct RollingWithdrawalLimits {
    /// Represents the number of blocks that define the rolling withdrawal
    /// window.
    pub blocks: u16,
    /// Represents the maximum total sBTC that can be withdrawn within the
    /// rolling withdrawal window.
    pub cap: u64,
    /// Represents the sum of all withdrawals over the rolling withdrawal
    /// window.
    pub withdrawn_total: u64,
}

impl RollingWithdrawalLimits {
    /// Create a new one where the caps imply no withdrawals are allowed.
    pub fn fully_constrained(withdrawn_total: u64) -> Self {
        RollingWithdrawalLimits {
            blocks: 0,
            cap: 0,
            withdrawn_total,
        }
    }

    /// Create a new one where the caps imply all withdrawals are allowed.
    pub fn unlimited(withdrawn_total: u64) -> Self {
        RollingWithdrawalLimits {
            blocks: 0,
            cap: u64::MAX,
            withdrawn_total,
        }
    }
}

impl std::fmt::Display for SbtcLimits {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "[total cap: {:?}, per-deposit min: {:?}, per-deposit cap: {:?}, per-withdrawal cap: {:?}, max-mintable cap: {:?}, rolling-withdrawal blocks: {:?}, rolling-withdrawal cap: {:?}]",
            self.total_cap,
            self.per_deposit_minimum,
            self.per_deposit_cap,
            self.per_withdrawal_cap,
            self.max_mintable_cap,
            self.rolling_withdrawal_blocks,
            self.rolling_withdrawal_cap
        )
    }
}

impl SbtcLimits {
    /// Create a new `SbtcLimits` object.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        total_cap: Option<Amount>,
        per_deposit_minimum: Option<Amount>,
        per_deposit_cap: Option<Amount>,
        per_withdrawal_cap: Option<Amount>,
        rolling_withdrawal_blocks: Option<u16>,
        rolling_withdrawal_cap: Option<u64>,
        withdrawn_total: Option<u64>,
        max_mintable_cap: Option<Amount>,
    ) -> Self {
        Self {
            total_cap,
            per_deposit_minimum,
            per_deposit_cap,
            per_withdrawal_cap,
            rolling_withdrawal_blocks,
            rolling_withdrawal_cap,
            withdrawn_total,
            max_mintable_cap,
        }
    }

    /// Create a new `SbtcLimits` object with limits set to zero (fully constraining)
    pub fn zero() -> Self {
        Self {
            total_cap: Some(Amount::ZERO),
            per_deposit_minimum: Some(Amount::MAX_MONEY),
            per_deposit_cap: Some(Amount::ZERO),
            per_withdrawal_cap: Some(Amount::ZERO),
            rolling_withdrawal_blocks: Some(0),
            rolling_withdrawal_cap: Some(0),
            withdrawn_total: Some(u64::MAX),
            max_mintable_cap: Some(Amount::ZERO),
        }
    }

    /// Get the total cap for all pegged-in BTC/sBTC.
    pub fn total_cap(&self) -> Amount {
        self.total_cap.unwrap_or(Amount::MAX_MONEY)
    }

    /// Check if total cap is set
    pub fn total_cap_exists(&self) -> bool {
        self.total_cap.is_some()
    }

    /// Get the minimum amount of BTC allowed to be pegged-in per transaction.
    pub fn per_deposit_minimum(&self) -> Amount {
        self.per_deposit_minimum.unwrap_or(Amount::ZERO)
    }

    /// Get the maximum amount of BTC allowed to be pegged-in per transaction.
    pub fn per_deposit_cap(&self) -> Amount {
        self.per_deposit_cap.unwrap_or(Amount::MAX_MONEY)
    }

    /// Get the maximum amount of sBTC allowed to be pegged-out per transaction.
    pub fn per_withdrawal_cap(&self) -> Amount {
        self.per_withdrawal_cap.unwrap_or(Amount::MAX_MONEY)
    }

    /// Get the maximum amount of sBTC that can currently be minted.
    pub fn max_mintable_cap(&self) -> Amount {
        self.max_mintable_cap.unwrap_or(Amount::MAX_MONEY)
    }

    /// Get the rolling withdrawal limits.
    pub fn rolling_withdrawal_limits(&self) -> RollingWithdrawalLimits {
        let withdrawn_total = self.withdrawn_total.unwrap_or(0);
        match (self.rolling_withdrawal_blocks, self.rolling_withdrawal_cap) {
            // Use explicitly set limits
            (Some(blocks), Some(cap)) => RollingWithdrawalLimits { blocks, cap, withdrawn_total },
            // If we did not get any limits back from the API, then we
            // assume that they are intentionally set to disable limits.
            (None, None) => RollingWithdrawalLimits::unlimited(withdrawn_total),
            // If one of these limits is missing and not the other, then
            // things are in a bad state. Assume that they set to zero.
            _ => {
                tracing::warn!("rolling withdrawal limits are partially set; setting them to zero");
                RollingWithdrawalLimits::fully_constrained(withdrawn_total)
            }
        }
    }
}

#[cfg(any(test, feature = "testing"))]
impl SbtcLimits {
    /// Create a new `SbtcLimits` object without any limits
    pub fn unlimited() -> Self {
        Self {
            total_cap: Some(Amount::MAX_MONEY),
            per_deposit_minimum: Some(Amount::ZERO),
            per_deposit_cap: Some(Amount::MAX_MONEY),
            per_withdrawal_cap: Some(Amount::MAX_MONEY),
            rolling_withdrawal_blocks: Some(0),
            rolling_withdrawal_cap: Some(u64::MAX),
            max_mintable_cap: Some(Amount::MAX_MONEY),
            withdrawn_total: Some(0),
        }
    }

    /// Create a new Self with only the given deposit minimum and maximums
    /// set.
    pub fn new_per_deposit(min: u64, max: u64) -> Self {
        Self {
            total_cap: None,
            per_deposit_minimum: Some(Amount::from_sat(min)),
            per_deposit_cap: Some(Amount::from_sat(max)),
            per_withdrawal_cap: None,
            rolling_withdrawal_blocks: None,
            rolling_withdrawal_cap: None,
            max_mintable_cap: None,
            withdrawn_total: None,
        }
    }

    /// Create a new Self with only the given withdrawal maximum set.
    pub fn new_per_withdrawal(max: u64) -> Self {
        Self {
            total_cap: None,
            per_deposit_minimum: None,
            per_deposit_cap: None,
            per_withdrawal_cap: Some(Amount::from_sat(max)),
            rolling_withdrawal_blocks: None,
            rolling_withdrawal_cap: None,
            max_mintable_cap: None,
            withdrawn_total: None,
        }
    }

    /// Create a new Self with the given withdrawal limits set.
    pub fn from_withdrawal_limits(per_request_cap: u64, rolling: RollingWithdrawalLimits) -> Self {
        Self {
            total_cap: None,
            per_deposit_minimum: None,
            per_deposit_cap: None,
            per_withdrawal_cap: Some(Amount::from_sat(per_request_cap)),
            rolling_withdrawal_blocks: Some(rolling.blocks),
            rolling_withdrawal_cap: Some(rolling.cap),
            max_mintable_cap: None,
            withdrawn_total: Some(rolling.withdrawn_total),
        }
    }
}

/// Represents a signer in the current signer set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signer {
    public_key: PublicKey,
    peer_id: PeerId,
}

// We want to hash on the signer's public key.
impl std::hash::Hash for Signer {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.public_key.hash(state);
    }
}

// We implement Borrow so that we don't need to reconstruct a full `Signer`
// object (which involves hashing) when we look up a signer in the set.
impl std::borrow::Borrow<PublicKey> for Signer {
    fn borrow(&self) -> &PublicKey {
        &self.public_key
    }
}

impl Signer {
    /// Create a new signer from a public key.
    pub fn new(public_key: PublicKey) -> Self {
        Self {
            public_key,
            peer_id: public_key.into(),
        }
    }

    /// Gets the public key of the signer.
    pub fn public_key(&self) -> &PublicKey {
        &self.public_key
    }

    /// Gets the LibP2P peer ID of the signer.
    pub fn peer_id(&self) -> &PeerId {
        &self.peer_id
    }
}

/// A struct for holding the set of signers that are currently part of the
/// active signing set.
#[derive(Debug, Default)]
pub struct SignerSet {
    signers: RwLock<HashSet<Signer>>,
    peer_ids: RwLock<HashSet<PeerId>>,
}

/// NOTE: We should never fail to acquire a lock from the RwLock so that it panics.
/// If we do, then things have gone very wrong.
impl SignerSet {
    /// Add a signer (public key) to the known active signer set.
    pub fn add_signer(&self, signer: PublicKey) {
        // Create a new signer object.
        let signer = Signer::new(signer);

        // Insert the peer ID into the set.
        #[allow(clippy::expect_used)]
        self.peer_ids
            .write()
            .expect("BUG: Failed to acquire write lock")
            .insert(signer.peer_id);

        // Insert the signer into the set.
        #[allow(clippy::expect_used)]
        self.signers
            .write()
            .expect("BUG: Failed to acquire write lock")
            .insert(signer);
    }

    /// Replace the current signer set with the given set of public keys.
    pub fn replace_signers(&self, public_keys: BTreeSet<PublicKey>) {
        let inner_signer_set = self.get_signers();

        // Get a guard for the peer IDs.
        #[allow(clippy::expect_used)]
        let mut inner_peer_ids = self
            .peer_ids
            .write()
            .expect("BUG: Failed to acquire write lock");

        // Get a guard for the Signer objects the signer into the set.
        #[allow(clippy::expect_used)]
        let mut inner_public_keys = self
            .signers
            .write()
            .expect("BUG: Failed to acquire write lock");

        // Remove the old signer set
        for signer in inner_signer_set {
            inner_peer_ids.remove(signer.peer_id());
            inner_public_keys.remove(signer.public_key());
        }

        // Add the new signer set
        for public_key in public_keys {
            let signer = Signer::new(public_key);
            inner_peer_ids.insert(signer.peer_id);
            inner_public_keys.insert(signer);
        }
    }

    /// Remove a signer (public key) from the known active signer set.
    pub fn remove_signer(&self, signer: &PublicKey) {
        if self.is_signer(signer) {
            let peer_id: PeerId = (*signer).into();
            #[allow(clippy::expect_used)]
            self.peer_ids
                .write()
                .expect("BUG: Failed to acquire write lock")
                .remove(&peer_id);

            #[allow(clippy::expect_used)]
            self.signers
                .write()
                .expect("BUG: Failed to acquire write lock")
                .remove(signer);
        }
    }

    /// Returns the current set of public keys for the known active signers.
    pub fn get_signers(&self) -> Vec<Signer> {
        #[allow(clippy::expect_used)]
        self.signers
            .read()
            .expect("BUG: Failed to acquire read lock")
            .iter()
            .cloned()
            .collect()
    }

    /// Returns whether or not the given public key is a known signer in the
    /// active set.
    pub fn is_signer(&self, signer: &PublicKey) -> bool {
        #[allow(clippy::expect_used)]
        self.signers
            .read()
            .expect("BUG: Failed to acquire read lock")
            .contains(signer)
    }

    /// Returns whether or not the given peer ID is a known signer in the
    /// active set.
    pub fn is_allowed_peer(&self, peer_id: &PeerId) -> bool {
        #[allow(clippy::expect_used)]
        self.peer_ids
            .read()
            .expect("BUG: Failed to acquire read lock")
            .contains(peer_id)
    }

    /// Gets the number of signers in the current signer set.
    pub fn num_signers(&self) -> usize {
        #[allow(clippy::expect_used)]
        self.signers
            .read()
            .expect("BUG: Failed to acquire read lock")
            .len()
    }

    /// Gets the signer public key for the given peer ID, returning `None` if
    /// the peer ID is not in the signer set or otherwise unknown.
    #[allow(clippy::unwrap_in_result)]
    pub fn get_pubkey_for_peer(&self, peer_id: &PeerId) -> Option<PublicKey> {
        #[allow(clippy::expect_used)]
        self.signers
            .read()
            .expect("BUG: Failed to acquire read lock")
            .iter()
            .find(|signer| signer.peer_id() == peer_id)
            .map(|signer| *signer.public_key())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::rngs::OsRng;

    use crate::keys::PrivateKey;

    use fake::Fake as _;

    #[test]
    fn test_signer_set() {
        let signer_set = SignerSet::default();
        let public_key = PublicKey::from_private_key(&PrivateKey::new(&mut OsRng));

        assert!(!signer_set.is_signer(&public_key));
        signer_set.add_signer(public_key);
        assert!(signer_set.is_signer(&public_key));
        signer_set.remove_signer(&public_key);
        assert!(!signer_set.is_signer(&public_key));
    }

    #[test]
    fn test_is_allowed_peer() {
        let signer_set = SignerSet::default();
        let public_key = PublicKey::from_private_key(&PrivateKey::new(&mut OsRng));

        assert!(!signer_set.is_allowed_peer(&public_key.into()));
        signer_set.add_signer(public_key);
        assert!(signer_set.is_allowed_peer(&public_key.into()));
        signer_set.remove_signer(&public_key);
        assert!(!signer_set.is_allowed_peer(&public_key.into()));
    }

    #[test]
    fn withdrawal_finality_height_is_optional() {
        let state = SignerState::default();
        let height = BitcoinBlockHeight::from(42u64);

        assert_eq!(state.withdrawal_finality_height(), None);

        state.set_withdrawal_finality_height(Some(height));

        assert_eq!(state.withdrawal_finality_height(), Some(height));

        state.set_withdrawal_finality_height(None);

        assert_eq!(state.withdrawal_finality_height(), None);
    }

    /// Build a state with a configured key set.
    fn readiness_state<R: rand::Rng>(rng: &mut R) -> (SignerState, sbtc::KeySetId) {
        let mut state = SignerState::default();
        let key_set_id: [u8; 32] = fake::Faker.fake_with_rng(rng);
        state.set_configured_key_set_id(key_set_id.into());
        (state, key_set_id.into())
    }

    /// Return a random key set identifier.
    fn other_key_set_id<R: rand::Rng>(rng: &mut R) -> sbtc::KeySetId {
        use fake::Fake as _;

        let other: [u8; 32] = fake::Faker.fake_with_rng(rng);
        other.into()
    }

    /// An announcement at a greater claimed height replaces the stored one.
    /// One for another key set makes the sender unready, and a relayed
    /// older announcement for our key set cannot undo that.
    #[test]
    fn readiness_keeps_the_latest_announcement() {
        let mut rng = crate::testing::get_rng();
        let member: PublicKey = fake::Faker.fake_with_rng(&mut rng);
        let (state, key_set_id) = readiness_state(&mut rng);
        let tips: Vec<BitcoinBlockRef> = (100..103_u64)
            .map(|height| BitcoinBlockRef {
                block_hash: fake::Faker.fake_with_rng(&mut rng),
                block_height: height.into(),
            })
            .collect();

        state.record_rotation_readiness(member, tips[0], key_set_id);
        assert_eq!(
            state.rotation_readiness_tips(),
            HashMap::from([(tips[0].block_hash, 1)])
        );

        state.record_rotation_readiness(member, tips[1], key_set_id);
        assert_eq!(
            state.rotation_readiness_tips(),
            HashMap::from([(tips[1].block_hash, 1)])
        );

        let other = other_key_set_id(&mut rng);
        state.record_rotation_readiness(member, tips[2], other);
        assert!(state.rotation_readiness_tips().is_empty());

        state.record_rotation_readiness(member, tips[1], key_set_id);
        assert!(state.rotation_readiness_tips().is_empty());
    }

    /// Peers whose latest messages share a block are counted together.
    #[test]
    fn readiness_tips_count_peers_per_block() {
        let mut rng = crate::testing::get_rng();
        let (state, key_set_id) = readiness_state(&mut rng);
        let shared_tip: BitcoinBlockRef = fake::Faker.fake_with_rng(&mut rng);
        let other_tip: BitcoinBlockRef = fake::Faker.fake_with_rng(&mut rng);

        for _ in 0..3 {
            let member: PublicKey = fake::Faker.fake_with_rng(&mut rng);
            state.record_rotation_readiness(member, shared_tip, key_set_id);
        }
        let member: PublicKey = fake::Faker.fake_with_rng(&mut rng);
        state.record_rotation_readiness(member, other_tip, key_set_id);

        let expected = HashMap::from([(shared_tip.block_hash, 3), (other_tip.block_hash, 1)]);
        assert_eq!(state.rotation_readiness_tips(), expected);
    }

    /// A lower or equal claimed height cannot replace a stored
    /// announcement.
    #[test_case::test_case(true, false; "older announcement for our key set")]
    #[test_case::test_case(false, false; "older announcement for another key set")]
    #[test_case::test_case(true, true; "same height announcement for our key set")]
    #[test_case::test_case(false, true; "same height announcement for another key set")]
    fn readiness_ignores_announcements_no_higher_than_the_latest(
        is_for_our_key_set: bool,
        is_same_height: bool,
    ) {
        let mut rng = crate::testing::get_rng();
        let member: PublicKey = fake::Faker.fake_with_rng(&mut rng);
        let (state, key_set_id) = readiness_state(&mut rng);
        let chain_tip = BitcoinBlockRef {
            block_hash: fake::Faker.fake_with_rng(&mut rng),
            block_height: 100_u64.into(),
        };
        let stale_height = if is_same_height { 100_u64 } else { 99 };
        let stale_tip = BitcoinBlockRef {
            block_hash: fake::Faker.fake_with_rng(&mut rng),
            block_height: stale_height.into(),
        };

        state.record_rotation_readiness(member, chain_tip, key_set_id);
        let stale_key_set_id = if is_for_our_key_set {
            key_set_id
        } else {
            other_key_set_id(&mut rng)
        };
        state.record_rotation_readiness(member, stale_tip, stale_key_set_id);
        assert_eq!(
            state.rotation_readiness_tips(),
            HashMap::from([(chain_tip.block_hash, 1)])
        );
    }
}
