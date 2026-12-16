//! Configuration management for the signer
use config::Config;
use config::ConfigError;
use config::Environment;
use config::File;
use libp2p::Multiaddr;
use libp2p::multiaddr::Protocol;
use serde::Deserialize;
use stacks_common::types::chainstate::StacksAddress;
use std::collections::BTreeSet;
use std::num::NonZeroU16;
use std::num::NonZeroU32;
use std::num::NonZeroU64;
use std::path::Path;
use url::Url;

use sbtc::SignerKeySet;

use crate::DEFAULT_MAX_DEPOSITS_PER_BITCOIN_TX;
use crate::bitcoin::op_return::OpReturnVersion;
use crate::config::error::SignerConfigError;
use crate::config::serialization::duration_milliseconds_deserializer;
use crate::config::serialization::duration_seconds_deserializer;
use crate::config::serialization::p2p_multiaddr_deserializer_vec;
use crate::config::serialization::parse_stacks_address;
use crate::config::serialization::private_key_deserializer;
use crate::config::serialization::url_deserializer_single;
use crate::config::serialization::url_deserializer_vec;
use crate::context::NodeNetwork;
use crate::error::Error;
use crate::keys::PrivateKey;
use crate::keys::PublicKey;
use crate::network::libp2p::MultiaddrExt as _;
use crate::stacks::api::StacksChainId;
use crate::stacks::wallet::SignerWallet;
use crate::storage::model::BitcoinBlockHeight;

mod error;
mod serialization;

/// Maximum configurable delay (in seconds) before processing new Bitcoin blocks.
pub const MAX_BITCOIN_PROCESSING_DELAY_SECONDS: u64 = 300;

/// Maximum configurable delay (in seconds) before processing new SBTC requests.
pub const MAX_REQUESTS_PROCESSING_DELAY_SECONDS: u64 = 300;

/// Maximum configurable interval (in seconds) for polling Bitcoin chain tips.
/// This cannot be too large otherwise signers risk becoming out-of-sync with
/// other signers, and in the role of signer potentially falling outside of the
/// coordinator's timeouts.
pub const MAX_BITCOIN_CHAIN_TIP_POLLING_INTERVAL_SECONDS: u64 = 10;

/// The default maximum number of deposit requests the signer lists from
/// Emily for each deposit status. The signer lists pending and accepted
/// deposits, so it lists at most twice this many in total.
pub const DEFAULT_EMILY_MAX_DEPOSITS_PER_STATUS: NonZeroU32 = NonZeroU32::new(10_000).unwrap();

/// The default mainnet activation height for v2 signer UTXOs.
///
/// This block height corresponds to around 2026-10-20 15:00 UTC.
const DEFAULT_MAINNET_V2_SIGNING_BLOCK_HEIGHT: BitcoinBlockHeight =
    BitcoinBlockHeight::new(972_295);

/// The default testnet activation height for v2 signer UTXOs.
const DEFAULT_TESTNET_V2_SIGNING_BLOCK_HEIGHT: BitcoinBlockHeight = BitcoinBlockHeight::new(245);

/// The default mainnet Bitcoin height at which DKG is disabled.
///
/// This is the mainnet activation height of Stacks epoch 4.1.
const DEFAULT_MAINNET_DKG_DISABLE_BLOCK_HEIGHT: BitcoinBlockHeight =
    BitcoinBlockHeight::new(979_500);

/// The default testnet Bitcoin height at which DKG is disabled.
const DEFAULT_TESTNET_DKG_DISABLE_BLOCK_HEIGHT: BitcoinBlockHeight =
    BitcoinBlockHeight::new(u64::MAX);

/// The default mainnet activation height for even fee assessment.
const DEFAULT_MAINNET_EVEN_FEES_BLOCK_HEIGHT: BitcoinBlockHeight = BitcoinBlockHeight::new(980_570);

/// The default testnet activation height for even fee assessment.
const DEFAULT_TESTNET_EVEN_FEES_BLOCK_HEIGHT: BitcoinBlockHeight =
    BitcoinBlockHeight::new(u64::MAX);

/// Trait for validating configuration values.
trait Validatable {
    /// Validate the configuration values.
    fn validate(&self, cfg: &Settings) -> Result<(), ConfigError>;
}

/// Top-level configuration for the signer
#[derive(Deserialize, Clone, Debug)]
pub struct Settings {
    /// Blocklist client specific config
    pub blocklist_client: Option<BlocklistClientConfig>,
    /// Signer-specific configuration
    pub signer: SignerConfig,
    /// Bitcoin core configuration
    pub bitcoin: BitcoinConfig,
    /// Stacks configuration
    pub stacks: StacksConfig,
    /// Emily client configuration
    pub emily: EmilyClientConfig,
}

/// Configuration used for the [`BitcoinCoreClient`](sbtc::rpc::BitcoinCoreClient).
#[derive(Deserialize, Clone, Debug)]
pub struct BitcoinConfig {
    /// Bitcoin RPC endpoints.
    #[serde(deserialize_with = "url_deserializer_vec")]
    pub rpc_endpoints: Vec<Url>,

    /// The number of seconds to wait between polling for new canonical block
    /// hashes (`getbestblockhash`).
    #[serde(deserialize_with = "duration_seconds_deserializer")]
    pub chain_tip_polling_interval: std::time::Duration,

    /// The maximum amount of time that the signer will wait for a response
    /// for any RPC requests to the nodes configured in the `rpc_endpoints`
    /// field.
    #[serde(deserialize_with = "duration_seconds_deserializer")]
    pub timeout: std::time::Duration,

    /// An optional fallback fee rate in sats/vbyte to use when the
    /// initial fee rate is too high to construct any transaction package.
    /// When set, this value is used directly as the retry fee rate.
    /// When `None`, the signer estimates a lower fee rate by targeting a longer
    /// confirmation window.
    pub fallback_fee: Option<f64>,
}

impl Validatable for BitcoinConfig {
    fn validate(&self, _: &Settings) -> Result<(), ConfigError> {
        // At least one endpoint must be provided.
        if self.rpc_endpoints.is_empty() {
            return Err(ConfigError::Message(
                "[bitcoin.rpc_endpoints] At least one Bitcoin RPC endpoint must be provided"
                    .to_string(),
            ));
        }

        // All durations should be non-zero
        let zero = std::time::Duration::ZERO;
        if self.timeout == zero {
            return Err(ConfigError::Message(
                SignerConfigError::ZeroDurationForbidden("bitcoin_timeout").to_string(),
            ));
        }

        // Validate each endpoint configuration.
        for endpoint in &self.rpc_endpoints {
            if !["http", "https"].contains(&endpoint.scheme()) {
                return Err(ConfigError::Message(
                    "[bitcoin.rpc_endpoints] Invalid URL scheme: must be HTTP or HTTPS".to_string(),
                ));
            }

            if endpoint.host_str().is_none() {
                return Err(ConfigError::Message(
                    "[bitcoin.rpc_endpoints] Invalid URL: host is required".to_string(),
                ));
            }
        }

        if self.chain_tip_polling_interval.as_secs()
            > MAX_BITCOIN_CHAIN_TIP_POLLING_INTERVAL_SECONDS
        {
            return Err(ConfigError::Message(
                "[bitcoin.chain_tip_polling_interval] Maximum polling interval exceeded"
                    .to_string(),
            ));
        }

        if let Some(fee) = self.fallback_fee
            && (fee <= 0.0 || !fee.is_normal())
        {
            return Err(ConfigError::Message(
                "[bitcoin.fallback_fee] Must be a positive normal number".to_string(),
            ));
        }

        Ok(())
    }
}

/// Signer network configuration
#[derive(Deserialize, Clone, Debug)]
pub struct P2PNetworkConfig {
    /// List of seeds for the P2P network. If empty then the signer will
    /// only use peers discovered via StackerDB.
    #[serde(deserialize_with = "p2p_multiaddr_deserializer_vec")]
    pub seeds: Vec<Multiaddr>,
    /// The local network interface(s) to listen on. If empty, then
    /// the signer will use [`DEFAULT_NETWORK_HOST`]:[`DEFAULT_NETWORK_PORT] as
    /// the default and listen on both TCP and QUIC protocols.
    #[serde(deserialize_with = "p2p_multiaddr_deserializer_vec")]
    pub listen_on: Vec<Multiaddr>,
    /// Optionally specifies the public endpoints of the signer. If empty, the
    /// signer will attempt to use peers in the network to discover its own
    /// public endpoint(s).
    #[serde(deserialize_with = "p2p_multiaddr_deserializer_vec")]
    pub public_endpoints: Vec<Multiaddr>,
    /// Enable mDNS discovery for the P2P network. This is useful for local
    /// testing and development.
    #[serde(default)]
    pub enable_mdns: bool,
}

impl P2PNetworkConfig {
    /// Returns whether QUIC is used in the P2P network configuration, i.e. if
    /// any of the seeds or listen_on addresses use the QUIC protocol.
    pub fn is_quic_used(&self) -> bool {
        self.listen_on
            .iter()
            .chain(self.seeds.iter())
            .any(|addr| addr.is_quic())
    }
}

impl Validatable for P2PNetworkConfig {
    fn validate(&self, _: &Settings) -> Result<(), ConfigError> {
        // Validate that any public endpoints use protocols that are currently
        // used in the listen_on addresses.
        let listen_on_protocols = self
            .listen_on
            .iter()
            .filter_map(|addr| addr.get_transport_protocol())
            .collect::<Vec<_>>();

        for public_endpoint in &self.public_endpoints {
            if let Some(public_protocol) = public_endpoint.get_transport_protocol() {
                let is_valid = listen_on_protocols.iter().any(|listen_protocol| {
                    match (&public_protocol, listen_protocol) {
                        (Protocol::Tcp(_), Protocol::Tcp(_)) => true, // Port-agnostic comparison for TCP
                        (Protocol::QuicV1, Protocol::QuicV1) => true,
                        _ => false,
                    }
                });

                if !is_valid {
                    return Err(ConfigError::Message(
                        SignerConfigError::P2PPublicEndpointProtocolMismatch(
                            public_endpoint.clone(),
                        )
                        .to_string(),
                    ));
                }
            }
        }

        Ok(())
    }
}

/// Blocklist client specific config
#[derive(Deserialize, Clone, Debug)]
pub struct BlocklistClientConfig {
    /// the url for the blocklist client
    #[serde(deserialize_with = "url_deserializer_single")]
    pub endpoint: Url,

    /// The delay, in milliseconds, for the second retry after a blocklist
    /// client failure
    #[serde(
        default = "BlocklistClientConfig::retry_delay_default",
        deserialize_with = "duration_milliseconds_deserializer"
    )]
    pub retry_delay: std::time::Duration,
}

impl BlocklistClientConfig {
    fn retry_delay_default() -> std::time::Duration {
        std::time::Duration::from_secs(1)
    }
}
/// Emily API configuration.
#[derive(Deserialize, Clone, Debug)]
pub struct EmilyClientConfig {
    /// Emily API endpoints.
    #[serde(deserialize_with = "url_deserializer_vec")]
    pub endpoints: Vec<Url>,
    /// Pagination timeout in seconds.
    #[serde(deserialize_with = "duration_seconds_deserializer")]
    pub pagination_timeout: std::time::Duration,
    /// The max time waiting for an HTTP response from Emily.
    #[serde(deserialize_with = "duration_seconds_deserializer")]
    pub timeout: std::time::Duration,
    /// The maximum number of deposit requests to list from Emily per
    /// status. Default to [`DEFAULT_EMILY_MAX_DEPOSITS_PER_STATUS`].
    pub max_deposits_per_status: NonZeroU32,
}

impl Validatable for EmilyClientConfig {
    fn validate(&self, _: &Settings) -> Result<(), ConfigError> {
        // At least one endpoint must be provided.
        if self.endpoints.is_empty() {
            return Err(ConfigError::Message(
                "[emily_client] At least one Emily API endpoint must be provided".to_string(),
            ));
        }

        // All durations should be non-zero
        let zero = std::time::Duration::ZERO;
        if self.timeout == zero {
            return Err(ConfigError::Message(
                SignerConfigError::ZeroDurationForbidden("emily::timeout").to_string(),
            ));
        }
        if self.pagination_timeout == zero {
            return Err(ConfigError::Message(
                SignerConfigError::ZeroDurationForbidden("emily::pagination_timeout").to_string(),
            ));
        }

        // Validate each endpoint configuration.
        for endpoint in &self.endpoints {
            if !["http", "https"].contains(&endpoint.scheme()) {
                return Err(ConfigError::Message(
                    "[emily_client.endpoints] Invalid URL scheme: must be HTTP or HTTPS"
                        .to_string(),
                ));
            }

            if endpoint.host_str().is_none() {
                return Err(ConfigError::Message(
                    "[emily_client.endpoints] Invalid URL: host is required".to_string(),
                ));
            }
        }

        Ok(())
    }
}

/// Signer-specific configuration
#[derive(Deserialize, Clone, Debug)]
pub struct SignerConfig {
    /// Activation height for v2 signer UTXOs.
    #[serde(default)]
    pub v2_signing_block_height: Option<BitcoinBlockHeight>,
    /// Bitcoin chain-tip height at which newly proposed sweeps split
    /// transaction fees evenly across requests. If omitted, the compiled
    /// default for the configured network is used.
    #[serde(default)]
    pub even_fees_block_height: Option<BitcoinBlockHeight>,
    /// Bitcoin height at which DKG is disabled and rotate-keys calls
    /// switch to the v2 registry-key encoding. This must be greater than
    /// or equal to the effective v2 signing block height.
    #[serde(default)]
    pub dkg_disable_block_height: Option<BitcoinBlockHeight>,
    /// The private key of the signer
    #[serde(deserialize_with = "private_key_deserializer")]
    pub private_key: PrivateKey,
    /// P2P network configuration
    pub p2p: P2PNetworkConfig,
    /// Event observer server configuration
    pub event_observer: EventObserverConfig,
    /// The address of the deployer of the sBTC smart contracts.
    #[serde(deserialize_with = "parse_stacks_address")]
    pub deployer: StacksAddress,
    /// The postgres database endpoint
    #[serde(deserialize_with = "url_deserializer_single")]
    pub db_endpoint: Url,
    /// The scrape endpoint for exporting metrics for Prometheus.
    pub prometheus_exporter_endpoint: Option<std::net::SocketAddr>,
    /// The public keys of the signer sit during the bootstrapping phase of
    /// the signers.
    pub bootstrap_signing_set: BTreeSet<PublicKey>,
    /// The number of signatures required for the signers' bootstrapped
    /// multi-sig wallet on Stacks.
    pub bootstrap_signatures_required: u16,
    /// The number of seconds the coordinator will wait
    /// before processing a new Bitcoin block
    /// (allowing the request decisions to propagate to the others signers)
    #[serde(deserialize_with = "duration_seconds_deserializer")]
    pub bitcoin_processing_delay: std::time::Duration,
    /// The number of seconds the request decider will wait
    /// before processing the new sbtc requests
    /// (allowing the bitcoin block to propagate to the others signers)
    #[serde(deserialize_with = "duration_seconds_deserializer")]
    pub requests_processing_delay: std::time::Duration,
    /// How many bitcoin blocks back from the chain tip the signer will
    /// look for requests.
    pub context_window: u16,
    /// How many bitcoin blocks back from the chain tip the signer will
    /// look for deposit decisions to retry to propagate.
    pub deposit_decisions_retry_window: u16,
    /// How many bitcoin blocks back from the chain tip the signer will
    /// look for withdrawal decisions to retry to propagate.
    pub withdrawal_decisions_retry_window: u16,
    /// The maximum duration of a signing round before the coordinator will
    /// time out and return an error.
    #[serde(deserialize_with = "duration_seconds_deserializer")]
    pub signer_round_max_duration: std::time::Duration,
    /// The maximum duration of a pre-sign request before the coordinator will
    /// time out and start sending the requests to the signers.
    #[serde(deserialize_with = "duration_seconds_deserializer")]
    pub bitcoin_presign_request_max_duration: std::time::Duration,
    /// The maximum duration of distributed key generation before the
    /// coordinator will time out and return an error.
    #[serde(deserialize_with = "duration_seconds_deserializer")]
    pub dkg_max_duration: std::time::Duration,
    /// The amount of time, in seconds, the signer should pause for after
    /// receiving a DKG begin message before relaying to give the other
    /// signers time to catch up.
    pub dkg_begin_pause: Option<u64>,
    /// The minimum bitcoin block height for which the sbtc signers will
    /// backfill bitcoin blocks to.
    pub sbtc_bitcoin_start_height: Option<BitcoinBlockHeight>,
    /// The maximum number of deposit inputs that will be included in a
    /// single bitcoin transaction. Transactions must be constructed within
    /// a tenure of a bitcoin block, and higher values here imply lower
    /// likelihood of signing all inputs before the next bitcoin block
    /// arrives. The default here is controlled by the
    /// [`MAX_DEPOSITS_PER_BITCOIN_TX`] constant
    pub max_deposits_per_bitcoin_tx: NonZeroU16,
    /// Configures a DKG re-run Bitcoin block height. If this is set and DKG has
    /// already been run, the coordinator will attempt to re-run DKG after this
    /// block height is met if there are no non-failed shares created after that
    /// height. If DKG has never been run, this configuration has no effect.
    pub dkg_min_bitcoin_block_height: Option<BitcoinBlockHeight>,
    /// The number of bitcoin blocks after a DKG start where we attempt to
    /// verify the shares. After this many blocks, we mark the shares as failed.
    pub dkg_verification_window: u16,
    /// The maximum stacks fee in microSTX that the signer will accept for any stacks transaction.
    pub stacks_fees_max_ustx: NonZeroU64,
    /// The aggregate key constructed during the signers' first DKG. It was
    /// used to lock the first UTXO created by the signers.
    pub bootstrap_aggregate_key: Option<PublicKey>,
}

impl Validatable for SignerConfig {
    fn validate(&self, cfg: &Settings) -> Result<(), ConfigError> {
        self.p2p.validate(cfg)?;

        if !self.bootstrap_signing_set.contains(&self.public_key()) {
            let err = SignerConfigError::MissingPubkeyInBootstrapSignerSet;
            return Err(ConfigError::Message(err.to_string()));
        }

        if self.bootstrap_signing_set.len() > sbtc::MAX_SIGNERS {
            let err = SignerConfigError::TooManySigners(self.bootstrap_signing_set.len());
            return Err(ConfigError::Message(err.to_string()));
        }

        let v2_signing_block_height = self.v2_signing_block_height();
        let dkg_disable_block_height = self.dkg_disable_block_height();
        if dkg_disable_block_height < v2_signing_block_height {
            let err = SignerConfigError::DkgDisableHeightBeforeV2Signing {
                dkg_disable_block_height: *dkg_disable_block_height,
                v2_signing_block_height: *v2_signing_block_height,
            };
            return Err(ConfigError::Message(err.to_string()));
        }

        // At least perform a simple check to see if the database endpoint is
        // valid for the supported database drivers. We only support PostgreSQL
        // for now. The rest of the URI we delegate to the database driver for
        // validation (which will fail fast on startup).
        if !["postgres", "postgresql"].contains(&self.db_endpoint.scheme()) {
            let err =
                SignerConfigError::UnsupportedDatabaseDriver(self.db_endpoint.scheme().to_string());
            return Err(ConfigError::Message(err.to_string()));
        }

        // The requirement here is that the bootstrap wallet in the config
        // is a valid wallet, and all of those checks are done by the
        // `SignerWallet::load_boostrap_wallet` function. The chain ID here
        // only serves key/threshold validation.
        if let Err(err) = SignerWallet::load_boostrap_wallet(self, StacksChainId::TESTNET) {
            return Err(ConfigError::Message(err.to_string()));
        }

        let delay_secs = cfg.signer.bitcoin_processing_delay.as_secs();
        if delay_secs > MAX_BITCOIN_PROCESSING_DELAY_SECONDS {
            return Err(ConfigError::Message(
                SignerConfigError::InvalidBitcoinProcessingDelay(
                    MAX_BITCOIN_PROCESSING_DELAY_SECONDS,
                    delay_secs,
                )
                .to_string(),
            ));
        }

        let delay_secs = cfg.signer.requests_processing_delay.as_secs();
        if delay_secs > MAX_REQUESTS_PROCESSING_DELAY_SECONDS {
            return Err(ConfigError::Message(
                SignerConfigError::InvalidRequestsProcessingDelay(
                    MAX_REQUESTS_PROCESSING_DELAY_SECONDS,
                    delay_secs,
                )
                .to_string(),
            ));
        }

        // All durations should be non-zero
        let zero = std::time::Duration::ZERO;
        if cfg.signer.dkg_max_duration == zero {
            return Err(ConfigError::Message(
                SignerConfigError::ZeroDurationForbidden("dkg_max_duration").to_string(),
            ));
        }
        if cfg.signer.bitcoin_presign_request_max_duration == zero {
            return Err(ConfigError::Message(
                SignerConfigError::ZeroDurationForbidden("bitcoin_presign_request_max_duration")
                    .to_string(),
            ));
        }
        if cfg.signer.signer_round_max_duration == zero {
            return Err(ConfigError::Message(
                SignerConfigError::ZeroDurationForbidden("signer_round_max_duration").to_string(),
            ));
        }
        // db_endpoint note: we don't validate the host because we will never
        // get here; the URL deserializer will fail if the host is empty.
        Ok(())
    }
}

impl SignerConfig {
    /// Return the public key of the signer.
    pub fn public_key(&self) -> PublicKey {
        PublicKey::from_private_key(&self.private_key)
    }

    /// Return the Bitcoin height at which signer outputs switch to v2.
    pub fn v2_signing_block_height(&self) -> BitcoinBlockHeight {
        let default = if self.deployer.is_mainnet() {
            DEFAULT_MAINNET_V2_SIGNING_BLOCK_HEIGHT
        } else {
            DEFAULT_TESTNET_V2_SIGNING_BLOCK_HEIGHT
        };
        self.v2_signing_block_height.unwrap_or(default)
    }

    /// Return whether newly-created signer outputs should use v2.
    pub fn is_v2_signing_active(&self, block_height: BitcoinBlockHeight) -> bool {
        block_height >= self.v2_signing_block_height()
    }

    /// Return the pre-sign chain-tip height at which request fees are split
    /// evenly.
    pub fn even_fees_block_height(&self) -> BitcoinBlockHeight {
        let default = if self.deployer.is_mainnet() {
            DEFAULT_MAINNET_EVEN_FEES_BLOCK_HEIGHT
        } else {
            DEFAULT_TESTNET_EVEN_FEES_BLOCK_HEIGHT
        };
        self.even_fees_block_height.unwrap_or(default)
    }

    /// Return the `OP_RETURN` version for sweeps proposed on top of a
    /// Bitcoin chain tip at the given height.
    pub fn op_return_version(&self, chain_tip_height: BitcoinBlockHeight) -> OpReturnVersion {
        if chain_tip_height >= self.even_fees_block_height() {
            OpReturnVersion::V2
        } else {
            OpReturnVersion::V1
        }
    }

    /// Return the Bitcoin height at which DKG is disabled.
    pub fn dkg_disable_block_height(&self) -> BitcoinBlockHeight {
        let default = if self.deployer.is_mainnet() {
            DEFAULT_MAINNET_DKG_DISABLE_BLOCK_HEIGHT
        } else {
            DEFAULT_TESTNET_DKG_DISABLE_BLOCK_HEIGHT
        };
        self.dkg_disable_block_height.unwrap_or(default)
    }

    /// Return whether DKG is disabled at the given Bitcoin block height.
    pub fn is_dkg_disabled(&self, block_height: BitcoinBlockHeight) -> bool {
        block_height >= self.dkg_disable_block_height()
    }

    /// Derive the configured v2 signer key set.
    pub fn v2_signer_key_set(&self) -> Result<SignerKeySet, Error> {
        let public_keys = self.bootstrap_signing_set.iter().map(Into::into);
        let signatures_required = self.bootstrap_signatures_required;

        SignerKeySet::derive(public_keys, signatures_required).map_err(Into::into)
    }
}

/// Configuration for the Stacks event observer server (hosted within the signer).
#[derive(Debug, Clone, Deserialize)]
pub struct EventObserverConfig {
    /// The address and port to bind the server to.
    pub bind: std::net::SocketAddr,
}

impl Settings {
    /// Initializing the global config first with default values and then with
    /// provided/overwritten environment variables. The explicit separator with
    /// double underscores is needed to correctly parse the nested config structure.
    ///
    /// The environment variables are prefixed with `SIGNER_` and the nested
    /// fields are separated with double underscores. For example, the path
    /// `signer.p2p.listen_on` is parsed as following:
    ///
    /// ```text
    /// SIGNER_SIGNER__P2P__LISTEN_ON
    /// ^^^^^^ ^^^^^^  ^^^  ^^^^^^^^^
    ///    │  ^  │   ^^ │ ^^   │  ^
    ///    │  │  │   │  │ │    │  └ The underscore in the `listen_on` field
    ///    │  │  │   │  │ │    └ The `listen_on` field of the `p2p` object
    ///    │  │  │   │  │ └ separator("__")
    ///    │  │  │   │  └ The `p2p` field of the `signer` object
    ///    │  │  │   └ separator("__")
    ///    │  │  └ The `signer` field of the root object (`Settings`)
    ///    │  └ prefix_separator("_")
    ///    └ with_prefix("SIGNER")
    /// ```
    pub fn new(config_path: Option<impl AsRef<Path>>) -> Result<Self, ConfigError> {
        // To properly parse lists from both environment and config files while
        // using a custom deserializer, we need to specify the list separator,
        // enable try_parsing and specify the keys which should be parsed as lists.
        // If the keys aren't specified, the deserializer will try to parse all
        // Strings as lists which will result in an error.
        let env = Environment::with_prefix("SIGNER")
            .separator("__")
            .list_separator(",")
            .try_parsing(true)
            .with_list_parse_key("signer.bootstrap_signing_set")
            .with_list_parse_key("signer.p2p.seeds")
            .with_list_parse_key("signer.p2p.listen_on")
            .with_list_parse_key("signer.p2p.public_endpoints")
            .with_list_parse_key("bitcoin.rpc_endpoints")
            .with_list_parse_key("stacks.endpoints")
            .with_list_parse_key("emily.endpoints")
            .prefix_separator("_");

        let mut cfg_builder = Config::builder();

        // TODO: We can reduce this to a more reasonable number, like 500,
        // after https://github.com/stacks-network/sbtc/issues/1004 gets
        // done.
        cfg_builder = cfg_builder.set_default("signer.context_window", 1000)?;
        cfg_builder = cfg_builder.set_default("signer.deposit_decisions_retry_window", 3)?;
        cfg_builder = cfg_builder.set_default("signer.withdrawal_decisions_retry_window", 3)?;
        cfg_builder = cfg_builder.set_default("signer.dkg_max_duration", 120)?;
        cfg_builder = cfg_builder.set_default("signer.bitcoin_presign_request_max_duration", 30)?;
        cfg_builder = cfg_builder.set_default("signer.signer_round_max_duration", 30)?;
        cfg_builder = cfg_builder.set_default(
            "signer.max_deposits_per_bitcoin_tx",
            DEFAULT_MAX_DEPOSITS_PER_BITCOIN_TX,
        )?;
        cfg_builder = cfg_builder.set_default("emily.pagination_timeout", 10)?;
        cfg_builder = cfg_builder.set_default("emily.timeout", 10)?;
        cfg_builder = cfg_builder.set_default(
            "emily.max_deposits_per_status",
            DEFAULT_EMILY_MAX_DEPOSITS_PER_STATUS.get(),
        )?;
        cfg_builder = cfg_builder.set_default("signer.dkg_verification_window", 10)?;
        cfg_builder = cfg_builder.set_default("signer.stacks_fees_max_ustx", 1_500_000)?;
        cfg_builder = cfg_builder.set_default("bitcoin.chain_tip_polling_interval", 5)?;
        cfg_builder = cfg_builder.set_default("bitcoin.timeout", 10)?;

        if let Some(path) = config_path {
            cfg_builder = cfg_builder.add_source(File::from(path.as_ref()));
        }
        cfg_builder = cfg_builder.add_source(env);

        let cfg = cfg_builder.build()?;

        let settings: Settings = cfg.try_deserialize()?;

        settings.validate()?;

        Ok(settings)
    }

    /// Validate settings that depend on the network reported by the nodes.
    /// Called when the node network identity is first discovered.
    pub fn validate_network(&self, network: &NodeNetwork) -> Result<(), ConfigError> {
        // A test Stacks network on Bitcoin mainnet is allowed for
        // testing, but Stacks mainnet never runs on another Bitcoin
        // network.
        if network.is_stacks_mainnet() && !network.is_bitcoin_mainnet() {
            let err =
                SignerConfigError::StacksMainnetRequiresBitcoinMainnet(network.bitcoin_network);
            return Err(ConfigError::Message(err.to_string()));
        }

        if self.signer.deployer.is_mainnet() != network.is_stacks_mainnet() {
            return Err(ConfigError::Message(
                SignerConfigError::NetworkDeployerMismatch.to_string(),
            ));
        }

        if network.is_bitcoin_mainnet() && self.signer.p2p.seeds.is_empty() {
            return Err(ConfigError::Message(
                SignerConfigError::P2PSeedPeerRequired.to_string(),
            ));
        }
        Ok(())
    }

    /// Perform validation on the configuration.
    fn validate(&self) -> Result<(), ConfigError> {
        self.bitcoin.validate(self)?;
        self.signer.validate(self)?;
        self.stacks.validate(self)?;
        self.emily.validate(self)?;

        Ok(())
    }
}

/// Settings associated with the stacks node that this signer uses for information
#[derive(Debug, Clone, serde::Deserialize)]
pub struct StacksConfig {
    /// The endpoint to use when making requests to a stacks node.
    #[serde(deserialize_with = "url_deserializer_vec")]
    pub endpoints: Vec<url::Url>,
}

impl Validatable for StacksConfig {
    fn validate(&self, _: &Settings) -> Result<(), ConfigError> {
        if self.endpoints.is_empty() {
            return Err(ConfigError::Message(
                "[stacks] Endpoints cannot be empty".to_string(),
            ));
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;
    use std::str::FromStr as _;
    use std::time::Duration;

    use assert_matches::assert_matches;
    use more_asserts::assert_lt;
    use tempfile;
    use toml_edit::DocumentMut;

    use crate::config::serialization::try_parse_p2p_multiaddr;
    use crate::error::Error;
    use crate::testing::clear_env;
    use crate::testing::get_rng;
    use crate::testing::set_var;

    use fake::Fake as _;
    use fake::Faker;

    use super::*;
    use test_case::test_case;

    /// Helper function to quickly create a URL from a string in tests.
    fn url(s: &str) -> url::Url {
        s.parse().unwrap()
    }

    fn multiaddr(s: &str) -> Multiaddr {
        try_parse_p2p_multiaddr(s).unwrap()
    }

    /// This test checks that the default configuration values are loaded
    /// correctly from the default.toml file. The Stacks settings are excluded
    /// as they are covered by the [`default_config_toml_loads_with_environment`]
    /// test.
    // !! NOTE: This test needs to be updated if the default values in the
    // !! default.toml file are changed.
    #[test]
    fn default_config_toml_loads() {
        clear_env();

        let settings = Settings::new_from_default_config()
            .expect("Failed create settings from default config");
        assert!(settings.blocklist_client.is_none());

        assert_eq!(
            settings.signer.private_key,
            PrivateKey::from_str(
                "41634762d89dfa09133a4a8e9c1378d0161d29cd0a9433b51f1e3d32947a73dc"
            )
            .unwrap()
        );

        assert_eq!(settings.signer.p2p.seeds, vec![]);
        assert_eq!(
            settings.signer.p2p.listen_on,
            vec![
                multiaddr("tcp://0.0.0.0:4122"),
                multiaddr("quic-v1://0.0.0.0:4122")
            ]
        );

        assert_eq!(
            settings.bitcoin.rpc_endpoints,
            vec![url("http://devnet:devnet@127.0.0.1:18443")]
        );
        assert_eq!(settings.bitcoin.rpc_endpoints[0].username(), "devnet");
        assert_eq!(settings.bitcoin.rpc_endpoints[0].password(), Some("devnet"));
        assert_eq!(
            settings.bitcoin.chain_tip_polling_interval,
            Duration::from_secs(5)
        );
        assert_eq!(settings.bitcoin.timeout.as_secs(), 10);
        assert_eq!(settings.bitcoin.fallback_fee, None);
        assert_eq!(
            settings.signer.event_observer.bind,
            "0.0.0.0:8801".parse::<SocketAddr>().unwrap()
        );
        assert_eq!(
            settings.signer.max_deposits_per_bitcoin_tx,
            NonZeroU16::new(DEFAULT_MAX_DEPOSITS_PER_BITCOIN_TX).unwrap()
        );
        assert!(!settings.signer.bootstrap_signing_set.is_empty());
        assert!(settings.signer.dkg_begin_pause.is_none());
        assert_eq!(
            settings.signer.sbtc_bitcoin_start_height,
            Some(101u64.into())
        );
        assert_eq!(settings.signer.bootstrap_signatures_required, 2);
        assert_eq!(settings.signer.context_window, 1000);
        assert_eq!(settings.signer.deposit_decisions_retry_window, 3);
        assert_eq!(settings.signer.withdrawal_decisions_retry_window, 3);
        assert!(settings.signer.prometheus_exporter_endpoint.is_none());
        assert_eq!(
            settings.signer.bitcoin_presign_request_max_duration,
            Duration::from_secs(30)
        );
        assert_eq!(
            settings.signer.signer_round_max_duration,
            Duration::from_secs(30)
        );
        assert_eq!(settings.signer.dkg_max_duration, Duration::from_secs(120));
        assert_eq!(settings.signer.dkg_verification_window, 10);
        assert_eq!(settings.signer.dkg_min_bitcoin_block_height, None);
        assert_eq!(
            settings.signer.even_fees_block_height(),
            DEFAULT_TESTNET_EVEN_FEES_BLOCK_HEIGHT
        );
        assert_eq!(
            settings.signer.dkg_disable_block_height(),
            DEFAULT_TESTNET_DKG_DISABLE_BLOCK_HEIGHT
        );
        assert_eq!(settings.emily.pagination_timeout, Duration::from_secs(10));
        assert_eq!(settings.emily.timeout, Duration::from_secs(10));
        assert_eq!(
            settings.emily.max_deposits_per_status,
            DEFAULT_EMILY_MAX_DEPOSITS_PER_STATUS
        );
    }

    #[test]
    fn default_config_toml_loads_with_signer_environment() {
        clear_env();

        set_var("SIGNER_SIGNER__CONTEXT_WINDOW", "600");
        set_var("SIGNER_SIGNER__BITCOIN_PRESIGN_REQUEST_MAX_DURATION", "60");
        set_var("SIGNER_SIGNER__SIGNER_ROUND_MAX_DURATION", "70");
        set_var("SIGNER_SIGNER__DKG_MAX_DURATION", "80");

        let settings = Settings::new_from_default_config().unwrap();

        assert_eq!(settings.signer.context_window, 600);
        assert_eq!(
            settings.signer.bitcoin_presign_request_max_duration,
            Duration::from_secs(60)
        );
        assert_eq!(
            settings.signer.signer_round_max_duration,
            Duration::from_secs(70)
        );
        assert_eq!(settings.signer.dkg_max_duration, Duration::from_secs(80));
    }

    #[test]
    fn default_config_toml_loads_signer_p2p_config_with_environment() {
        clear_env();

        set_var(
            "SIGNER_SIGNER__P2P__SEEDS",
            "tcp://seed-1:4122,tcp://seed-2:4122",
        );
        set_var("SIGNER_SIGNER__P2P__LISTEN_ON", "tcp://1.2.3.4:1234");

        let settings = Settings::new_from_default_config().unwrap();

        assert_eq!(
            settings.signer.p2p.seeds,
            vec![
                multiaddr("tcp://seed-1:4122"),
                multiaddr("tcp://seed-2:4122")
            ]
        );
        assert_eq!(
            settings.signer.p2p.listen_on,
            vec![multiaddr("tcp://1.2.3.4:1234")]
        );
    }

    #[test]
    fn default_config_toml_loads_bitcoin_config_with_environment() {
        clear_env();

        set_var(
            "SIGNER_BITCOIN__RPC_ENDPOINTS",
            "http://user:pass@localhost:1234,http://foo:bar@localhost:5678",
        );
        set_var("SIGNER_BITCOIN__CHAIN_TIP_POLLING_INTERVAL", "10");

        let settings = Settings::new_from_default_config().unwrap();

        assert_eq!(settings.bitcoin.rpc_endpoints.len(), 2);
        assert!(
            settings
                .bitcoin
                .rpc_endpoints
                .contains(&url("http://user:pass@localhost:1234"))
        );
        assert!(
            settings
                .bitcoin
                .rpc_endpoints
                .contains(&url("http://foo:bar@localhost:5678"))
        );
        assert_eq!(
            settings.bitcoin.chain_tip_polling_interval,
            Duration::from_secs(10)
        );
    }

    #[test]
    fn default_config_toml_loads_signer_private_key_config_with_environment() {
        clear_env();

        let new = "9bfecf16c9c12792589dd2b843f850d5b89b81a04f8ab91c083bdf6709fbefee01";
        set_var("SIGNER_SIGNER__PRIVATE_KEY", new);

        let settings = Settings::new_from_default_config().unwrap();

        assert_eq!(
            settings.signer.private_key,
            PrivateKey::from_str(&new[..64]).unwrap()
        );
    }

    #[test]
    fn config_errors_if_bitcoin_polling_interval_exceeds_max() {
        clear_env();

        let interval_secs = (MAX_BITCOIN_CHAIN_TIP_POLLING_INTERVAL_SECONDS + 1).to_string();
        set_var("SIGNER_BITCOIN__CHAIN_TIP_POLLING_INTERVAL", interval_secs);

        assert_matches!(
            Settings::new_from_default_config(),
            Err(ConfigError::Message(msg)) if msg.contains("polling interval exceeded")
        );
    }

    // TODO: Re-enable this test once we have a decision on how to handle deserialization
    // of a Vec<Url> with empty strings.
    // #[test]
    // fn config_errors_if_no_bitcoin_rpc_endpoints() {
    //     clear_env();
    //     set_var("SIGNER_BITCOIN__RPC_ENDPOINTS", "");

    //     assert_matches!(
    //         Settings::new_from_default_config(),
    //         Err(ConfigError::Message(msg)) if msg.contains("At least one Bitcoin RPC endpoint must be provided")
    //     );
    // }

    #[test]
    fn config_bails_if_pubkey_of_this_signer_not_in_bootstrap_signer_set() {
        clear_env();

        let new = "a1a6fcf2de80dcde3e0e4251eae8c69adf57b88613b2dcb79332cc325fa439bd";
        set_var("SIGNER_SIGNER__PRIVATE_KEY", new);

        let error = Settings::new_from_default_config().unwrap_err();

        match error {
            ConfigError::Message(msg) => {
                assert_eq!(
                    msg,
                    "Bootstrap signer set must contain pubkey of this signer".to_string()
                );
            }
            _ => {
                panic!("Expected ConfigError::Message, got: {error:#?}");
            }
        }
    }

    #[test]
    fn default_config_toml_loads_max_deposits_per_bitcoin_tx() {
        clear_env();

        let settings = Settings::new_from_default_config().unwrap();
        assert_eq!(
            settings.signer.max_deposits_per_bitcoin_tx.get(),
            DEFAULT_MAX_DEPOSITS_PER_BITCOIN_TX
        );

        let value = "42";
        let expected_value: NonZeroU16 = value.parse().unwrap();
        // Let's make sure that this test is meaningful but checking that
        // the `value` and the default are different.
        assert_ne!(DEFAULT_MAX_DEPOSITS_PER_BITCOIN_TX, expected_value.get());

        set_var("SIGNER_SIGNER__MAX_DEPOSITS_PER_BITCOIN_TX", value);

        let settings = Settings::new_from_default_config().unwrap();
        assert_eq!(settings.signer.max_deposits_per_bitcoin_tx, expected_value);

        set_var("SIGNER_SIGNER__MAX_DEPOSITS_PER_BITCOIN_TX", "0");
        assert!(Settings::new_from_default_config().is_err());
    }

    #[test]
    fn default_config_toml_loads_dkg_min_bitcoin_block_height() {
        clear_env();

        let settings = Settings::new_from_default_config().unwrap();
        assert_eq!(settings.signer.dkg_min_bitcoin_block_height, None);

        set_var("SIGNER_SIGNER__DKG_MIN_BITCOIN_BLOCK_HEIGHT", "42");
        let settings = Settings::new_from_default_config().unwrap();
        assert_eq!(
            settings.signer.dkg_min_bitcoin_block_height,
            Some(42u64.into())
        );
    }

    /// The even-fees block height selects the OP_RETURN version at the
    /// boundary.
    #[test_case(99, OpReturnVersion::V1; "before the boundary")]
    #[test_case(100, OpReturnVersion::V2; "at the boundary")]
    #[test_case(101, OpReturnVersion::V2; "after the boundary")]
    fn op_return_version_at_chain_tip_height(chain_tip_height: u64, expected: OpReturnVersion) {
        clear_env();
        let mut settings = Settings::new_from_default_config().unwrap();
        settings.signer.even_fees_block_height = Some(100_u64.into());

        let actual = settings.signer.op_return_version(chain_tip_height.into());
        assert_eq!(actual, expected);
    }

    /// The even-fees block height can be configured independently
    /// through the signer environment.
    #[test]
    fn default_config_toml_loads_even_fees_block_height() {
        clear_env();

        set_var("SIGNER_SIGNER__EVEN_FEES_BLOCK_HEIGHT", "42");
        let settings = Settings::new_from_default_config().unwrap();
        assert_eq!(settings.signer.even_fees_block_height(), 42_u64.into());
        assert_ne!(
            settings.signer.even_fees_block_height(),
            settings.signer.v2_signing_block_height()
        );
    }

    #[test]
    fn default_config_toml_loads_dkg_verification_window() {
        clear_env();

        let settings = Settings::new_from_default_config().unwrap();
        assert_eq!(settings.signer.dkg_verification_window, 10);

        set_var("SIGNER_SIGNER__DKG_VERIFICATION_WINDOW", "42");
        let settings = Settings::new_from_default_config().unwrap();
        assert_eq!(settings.signer.dkg_verification_window, 42);
    }

    #[test]
    fn loading_bootstrap_aggregate_key() {
        clear_env();

        let settings = Settings::new_from_default_config().unwrap();
        assert!(settings.signer.bootstrap_aggregate_key.is_none());

        let public_key_str = "03A9B4E455FABECF0E8CF423DD519A6EA5968CF365F4E65C4FEAB5589DA1F84895";
        let public_key_bytes = hex::decode(public_key_str).unwrap();
        let expected_public_key = PublicKey::from_slice(&public_key_bytes).unwrap();

        set_var("SIGNER_SIGNER__BOOTSTRAP_AGGREGATE_KEY", public_key_str);
        let settings = Settings::new_from_default_config().unwrap();
        assert_eq!(
            settings.signer.bootstrap_aggregate_key,
            Some(expected_public_key)
        );
    }

    #[test]
    fn sbtc_bitcoin_start_height() {
        clear_env();

        set_var("SIGNER_SIGNER__SBTC_BITCOIN_START_HEIGHT", "12345");

        let settings = Settings::new_from_default_config().unwrap();
        let height = settings.signer.sbtc_bitcoin_start_height.unwrap();

        assert_eq!(height, 12345u64.into());
    }

    #[test]
    fn sbtc_bitcoin_timeout() {
        clear_env();

        set_var("SIGNER_BITCOIN__TIMEOUT", "12345");

        let settings = Settings::new_from_default_config().unwrap();
        let timeout = settings.bitcoin.timeout.as_secs();

        assert_eq!(timeout, 12345);
    }

    #[test]
    fn default_config_toml_loads_bitcoin_fallback_fee() {
        clear_env();

        let settings = Settings::new_from_default_config().unwrap();
        assert_eq!(settings.bitcoin.fallback_fee, None);

        set_var("SIGNER_BITCOIN__FALLBACK_FEE", "42.123");
        let settings = Settings::new_from_default_config().unwrap();

        let fallback_fee = settings.bitcoin.fallback_fee.expect("missing fallback_fee");
        assert_lt!((fallback_fee - 42.123).abs(), 1e-10);
    }

    #[test_case::test_case("mainnet", ""; "mainnet, empty")]
    #[test_case::test_case("mainnet", "42"; "mainnet, 42")]
    #[test_case::test_case("testnet", ""; "testnet, empty")]
    #[test_case::test_case("testnet", "42"; "testnet, 42")]
    #[test_case::test_case("regtest", ""; "regtest, empty")]
    #[test_case::test_case("regtest", "42"; "regtest, 42")]
    fn bitcoin_fallback_fee_in_network(network: &str, fallback_fee: &str) {
        clear_env();

        if !fallback_fee.is_empty() {
            set_var("SIGNER_BITCOIN__FALLBACK_FEE", fallback_fee);
        }

        // Mainnet requires at least one seed peer.
        set_var("SIGNER_SIGNER__P2P__SEEDS", "tcp://seed-1:4122");
        // The deployer address must match the network type
        let address = StacksAddress::burn_address(network == "mainnet");
        set_var("SIGNER_SIGNER__DEPLOYER", address.to_string());

        let settings = Settings::new_from_default_config().unwrap();
        let network = crate::context::NodeNetwork {
            stacks_chain_id: if network == "mainnet" {
                StacksChainId::MAINNET
            } else {
                StacksChainId::TESTNET
            },
            bitcoin_network: match network {
                "mainnet" => bitcoin::Network::Bitcoin,
                "testnet" => bitcoin::Network::Testnet,
                _ => bitcoin::Network::Regtest,
            },
        };
        settings
            .validate_network(&network)
            .expect("should be valid");
    }

    #[test_case::test_case("-0.1"; "-0.1")]
    #[test_case::test_case("nan"; "nan")]
    #[test_case::test_case("inf"; "inf")]
    #[test_case::test_case("-inf"; "-inf")]
    #[test_case::test_case("0"; "0")]
    fn bitcoin_fallback_fee_bad_number(fee: &str) {
        clear_env();

        set_var("SIGNER_BITCOIN__FALLBACK_FEE", fee);
        let settings = Settings::new_from_default_config();

        assert_matches!(settings, Err(ConfigError::Message(m)) if m.contains("fallback_fee") && m.contains("number"));
    }

    #[test]
    fn emily_with_environment() {
        clear_env();

        set_var("SIGNER_EMILY__PAGINATION_TIMEOUT", "12345");
        set_var("SIGNER_EMILY__TIMEOUT", "300");
        set_var("SIGNER_EMILY__MAX_DEPOSITS_PER_STATUS", "500");

        let settings = Settings::new_from_default_config().unwrap();
        let timeout = settings.emily.timeout.as_secs();
        let pagination_timeout = settings.emily.pagination_timeout.as_secs();
        let max_deposits_per_status = settings.emily.max_deposits_per_status.get();

        assert_eq!(timeout, 300);
        assert_eq!(pagination_timeout, 12345);
        assert_eq!(max_deposits_per_status, 500);
    }

    /// The signer must list at least one deposit request per status from
    /// Emily, so zero is not a valid cap.
    #[test]
    fn error_on_zero_emily_max_deposits_per_status() {
        clear_env();
        set_var("SIGNER_EMILY__MAX_DEPOSITS_PER_STATUS", "0");
        let err = Settings::new_from_default_config().unwrap_err();
        assert!(err.to_string().contains("expected a nonzero u32"), "{err}");
    }

    #[test]
    fn error_on_zero_emily_timeouts() {
        clear_env();
        set_var("SIGNER_EMILY__PAGINATION_TIMEOUT", "0");
        set_var("SIGNER_EMILY__TIMEOUT", "300");
        let err = Settings::new_from_default_config().unwrap_err();
        if let ConfigError::Message(msg) = err {
            assert_eq!(
                msg,
                "Duration for emily::pagination_timeout must be nonzero".to_string()
            );
        } else {
            panic!("Wrong error variant");
        }

        clear_env();
        set_var("SIGNER_EMILY__PAGINATION_TIMEOUT", "300");
        set_var("SIGNER_EMILY__TIMEOUT", "0");
        let err = Settings::new_from_default_config().unwrap_err();
        if let ConfigError::Message(msg) = err {
            assert_eq!(
                msg,
                "Duration for emily::timeout must be nonzero".to_string()
            );
        } else {
            panic!("Wrong error variant");
        }
    }

    #[test]
    fn prometheus_exporter_endpoint_with_environment() {
        clear_env();

        set_var("SIGNER_SIGNER__PROMETHEUS_EXPORTER_ENDPOINT", "[::]:9851");

        let settings = Settings::new_from_default_config().unwrap();
        let endpoint = settings.signer.prometheus_exporter_endpoint.unwrap();

        assert!(endpoint.ip().is_unspecified());
        assert!(endpoint.is_ipv6());
        assert_eq!(endpoint.port(), 9851);

        set_var(
            "SIGNER_SIGNER__PROMETHEUS_EXPORTER_ENDPOINT",
            "0.0.0.0:9852",
        );

        let settings = Settings::new_from_default_config().unwrap();
        let endpoint = settings.signer.prometheus_exporter_endpoint.unwrap();

        assert!(endpoint.ip().is_unspecified());
        assert!(endpoint.is_ipv4());
        assert_eq!(endpoint.port(), 9852);
    }

    #[test]
    fn default_config_toml_loads_with_environment() {
        clear_env();

        // The default toml used here specifies http://127.0.0.1:20443
        // as the stacks node endpoint.
        let settings = Settings::new_from_default_config().unwrap();
        let host = settings.stacks.endpoints[0].host();
        let ip: std::net::Ipv4Addr = "127.0.0.1".parse().unwrap();
        assert_eq!(host, Some(url::Host::Ipv4(ip)));
        assert_eq!(settings.stacks.endpoints[0].port(), Some(20443));

        set_var(
            "SIGNER_STACKS__ENDPOINTS",
            "http://whatever:1234,http://whateva:4321",
        );

        let settings = Settings::new_from_default_config().unwrap();
        let host = settings.stacks.endpoints[0].host();
        assert_eq!(host, Some(url::Host::Domain("whatever")));
        assert_eq!(settings.stacks.endpoints[0].port(), Some(1234));
        let host = settings.stacks.endpoints[1].host();
        assert_eq!(host, Some(url::Host::Domain("whateva")));
        assert_eq!(settings.stacks.endpoints[1].port(), Some(4321));

        set_var("SIGNER_STACKS__ENDPOINTS", "http://127.0.0.1:5678");

        let settings = Settings::new_from_default_config().unwrap();
        let ip: std::net::Ipv4Addr = "127.0.0.1".parse().unwrap();
        assert_eq!(
            settings.stacks.endpoints[0].host(),
            Some(url::Host::Ipv4(ip))
        );
        assert_eq!(settings.stacks.endpoints[0].port(), Some(5678));

        set_var("SIGNER_STACKS__ENDPOINTS", "http://[::1]:9101");

        let settings = Settings::new_from_default_config().unwrap();
        let ip: std::net::Ipv6Addr = "::1".parse().unwrap();
        assert_eq!(
            settings.stacks.endpoints[0].host(),
            Some(url::Host::Ipv6(ip))
        );
        assert_eq!(settings.stacks.endpoints[0].port(), Some(9101));

        let delay = 42;
        set_var("SIGNER_SIGNER__BITCOIN_PROCESSING_DELAY", delay.to_string());

        let settings = Settings::new_from_default_config().unwrap();
        assert_eq!(
            settings.signer.bitcoin_processing_delay,
            std::time::Duration::from_secs(delay),
        );

        let delay = 42;
        set_var(
            "SIGNER_SIGNER__REQUESTS_PROCESSING_DELAY",
            delay.to_string(),
        );

        let settings = Settings::new_from_default_config().unwrap();
        assert_eq!(
            settings.signer.requests_processing_delay,
            std::time::Duration::from_secs(delay),
        );
    }

    #[test]
    fn unprovided_optional_parameters_in_signer_config_set_to_default() {
        // In case there are some envs which provide values for this optional parameters,
        // this test will actually test nothing, so we need to reset them.
        clear_env();

        let config_file = format!("{}.toml", crate::testing::DEFAULT_CONFIG_PATH.unwrap());
        let config_str = std::fs::read_to_string(config_file).unwrap();
        let mut config_toml = config_str.parse::<DocumentMut>().unwrap();

        let mut remove_parameter = |config_name: &str, parameter: &str| {
            config_toml
                .get_mut(config_name)
                .unwrap()
                .as_table_mut()
                .unwrap()
                .remove(parameter);
        };
        remove_parameter("signer", "context_window");
        remove_parameter("signer", "deposit_decisions_retry_window");
        remove_parameter("signer", "withdrawal_decisions_retry_window");
        remove_parameter("signer", "signer_round_max_duration");
        remove_parameter("signer", "bitcoin_presign_request_max_duration");
        remove_parameter("signer", "dkg_max_duration");
        remove_parameter("signer", "max_deposits_per_bitcoin_tx");

        remove_parameter("bitcoin", "timeout");

        remove_parameter("emily", "pagination_timeout");
        remove_parameter("emily", "timeout");
        remove_parameter("emily", "max_deposits_per_status");

        let new_config = tempfile::Builder::new().suffix(".toml").tempfile().unwrap();

        std::fs::write(new_config.path(), config_toml.to_string()).unwrap();

        let settings = Settings::new(Some(&new_config.path())).unwrap();

        assert_eq!(settings.signer.context_window, 1000);
        assert_eq!(settings.signer.deposit_decisions_retry_window, 3);
        assert_eq!(settings.signer.withdrawal_decisions_retry_window, 3);
        assert_eq!(
            settings.signer.bitcoin_presign_request_max_duration,
            Duration::from_secs(30)
        );
        assert_eq!(
            settings.signer.signer_round_max_duration,
            Duration::from_secs(30)
        );
        assert_eq!(settings.signer.dkg_max_duration, Duration::from_secs(120));

        assert_eq!(settings.emily.pagination_timeout, Duration::from_secs(10));

        assert_eq!(settings.bitcoin.timeout.as_secs(), 10);
        assert_eq!(settings.emily.timeout, Duration::from_secs(10));
        assert_eq!(
            settings.emily.max_deposits_per_status,
            DEFAULT_EMILY_MAX_DEPOSITS_PER_STATUS
        );
    }

    #[test]
    fn stacks_fees_max_ustx_can_be_loaded_from_environment() {
        clear_env();
        let expected_stacks_fees_max_ustx = NonZeroU64::new(1234).unwrap();
        set_var(
            "SIGNER_SIGNER__STACKS_FEES_MAX_USTX",
            format!("{expected_stacks_fees_max_ustx}"),
        );
        assert_eq!(
            Settings::new_from_default_config()
                .unwrap()
                .signer
                .stacks_fees_max_ustx,
            expected_stacks_fees_max_ustx,
        );
    }

    #[test_case("dkg_max_duration" ; "dkg_max_duration")]
    #[test_case("bitcoin_presign_request_max_duration" ; "bitcoin_presign_request_max_duration")]
    #[test_case("signer_round_max_duration" ; "signer_round_max_duration")]
    #[test_case("stacks_fees_max_ustx" ; "stacks_fees_max_ustx")]
    fn zero_values_for_nonzero_fields_fail_in_signer_config(field: &str) {
        clear_env();

        set_var(format!("SIGNER_SIGNER__{}", field.to_uppercase()), "0");

        Settings::new_from_default_config().expect_err("value for must be non zero");
    }

    #[test]
    fn blocklist_client_endpoint() {
        clear_env();

        let endpoint = "http://127.0.0.1:12345";
        set_var("SIGNER_BLOCKLIST_CLIENT__ENDPOINT", endpoint);
        let settings = Settings::new_from_default_config().unwrap();

        let actual_endpoint = settings.blocklist_client.unwrap().endpoint;
        assert_eq!(actual_endpoint, url::Url::parse(endpoint).unwrap());
    }

    #[test]
    fn invalid_private_key_length_returns_correct_error() {
        clear_env();

        set_var("SIGNER_SIGNER__PRIVATE_KEY", "1234");

        let settings = Settings::new_from_default_config();
        assert!(settings.is_err());
        assert!(matches!(
            settings.unwrap_err(),
            ConfigError::Message(msg) if msg == SignerConfigError::InvalidStacksPrivateKeyLength(4).to_string()
        ));
    }

    #[test]
    fn too_many_signers_returns_correct_error() {
        let mut rng = get_rng();
        clear_env();

        // We need have self public key in the bootstrap set to not fail with different reason
        let self_key = "035249137286c077ccee65ecc43e724b9b9e5a588e3d7f51e3b62f9624c2a49e46";

        let keys = (0..16)
            .map(|_| Faker.fake_with_rng(&mut rng))
            .map(|key: PublicKey| key.to_string())
            .chain(std::iter::once(self_key.to_string()))
            .collect::<Vec<_>>()
            .join(",");

        set_var("SIGNER_SIGNER__BOOTSTRAP_SIGNING_SET", keys);

        let settings = Settings::new_from_default_config();
        assert!(settings.is_err());
        assert!(matches!(
            settings.unwrap_err(),
            ConfigError::Message(msg) if msg == SignerConfigError::TooManySigners(17).to_string()
        ));
    }

    #[test]
    fn dkg_disable_height_cannot_precede_v2_signing_height() {
        clear_env();
        let mut settings = Settings::new_from_default_config().unwrap();
        settings.signer.v2_signing_block_height = Some(300_u64.into());
        settings.signer.dkg_disable_block_height = Some(299_u64.into());

        std::assert_matches!(
            settings.validate().unwrap_err(),
            ConfigError::Message(msg)
                if msg == SignerConfigError::DkgDisableHeightBeforeV2Signing {
                    dkg_disable_block_height: 299,
                    v2_signing_block_height: 300,
                }
                .to_string()
        );
    }

    #[test]
    fn dkg_disable_height_can_equal_v2_signing_height() {
        clear_env();
        let mut settings = Settings::new_from_default_config().unwrap();
        settings.signer.v2_signing_block_height = Some(300_u64.into());
        settings.signer.dkg_disable_block_height = Some(300_u64.into());

        settings.validate().unwrap();
        assert_eq!(
            settings.signer.dkg_disable_block_height(),
            BitcoinBlockHeight::from(300_u64)
        );
    }

    #[test]
    fn mainnet_uses_configured_activation_heights() {
        clear_env();
        let mut settings = Settings::new_from_default_config().unwrap();
        settings.signer.deployer = StacksAddress::burn_address(true);
        settings.signer.v2_signing_block_height = Some(300_u64.into());
        settings.signer.even_fees_block_height = Some(350_u64.into());
        settings.signer.dkg_disable_block_height = Some(400_u64.into());

        assert_eq!(
            settings.signer.v2_signing_block_height(),
            BitcoinBlockHeight::from(300_u64)
        );
        assert_eq!(
            settings.signer.even_fees_block_height(),
            BitcoinBlockHeight::from(350_u64)
        );
        assert_eq!(
            settings.signer.dkg_disable_block_height(),
            BitcoinBlockHeight::from(400_u64)
        );
    }

    #[test]
    fn mainnet_uses_compiled_activation_defaults_when_unconfigured() {
        clear_env();
        let mut settings = Settings::new_from_default_config().unwrap();
        settings.signer.deployer = StacksAddress::burn_address(true);

        assert_eq!(
            settings.signer.v2_signing_block_height(),
            DEFAULT_MAINNET_V2_SIGNING_BLOCK_HEIGHT
        );
        assert_eq!(
            settings.signer.even_fees_block_height(),
            DEFAULT_MAINNET_EVEN_FEES_BLOCK_HEIGHT
        );
        assert_eq!(
            settings.signer.dkg_disable_block_height(),
            DEFAULT_MAINNET_DKG_DISABLE_BLOCK_HEIGHT
        );
    }

    #[test]
    fn bootstrap_signing_set_of_16_signers_is_not_an_error() {
        let mut rng = get_rng();
        clear_env();

        // We need have self public key in the bootstrap set to not fail with different reason
        let self_key = "035249137286c077ccee65ecc43e724b9b9e5a588e3d7f51e3b62f9624c2a49e46";

        let keys = (0..15)
            .map(|_| Faker.fake_with_rng(&mut rng))
            .map(|key: PublicKey| key.to_string())
            .chain(std::iter::once(self_key.to_string()))
            .collect::<Vec<_>>();

        assert_eq!(keys.len(), sbtc::MAX_SIGNERS);
        let keys = keys.join(",");

        set_var("SIGNER_SIGNER__BOOTSTRAP_SIGNING_SET", keys);

        let settings = Settings::new_from_default_config();
        assert!(settings.is_ok());
    }

    #[test]
    fn invalid_bitcoin_processing_delay_returns_correct_error() {
        clear_env();

        let delay = MAX_BITCOIN_PROCESSING_DELAY_SECONDS + 1;
        set_var("SIGNER_SIGNER__BITCOIN_PROCESSING_DELAY", delay.to_string());

        let settings = Settings::new_from_default_config();
        assert!(settings.is_err());
        assert!(matches!(
            settings.unwrap_err(),
            ConfigError::Message(msg) if msg == SignerConfigError::InvalidBitcoinProcessingDelay(MAX_BITCOIN_PROCESSING_DELAY_SECONDS, delay).to_string()
        ));
    }

    #[test]
    fn invalid_requests_processing_delay_returns_correct_error() {
        clear_env();

        let delay = MAX_REQUESTS_PROCESSING_DELAY_SECONDS + 1;
        set_var(
            "SIGNER_SIGNER__REQUESTS_PROCESSING_DELAY",
            delay.to_string(),
        );

        let settings = Settings::new_from_default_config();
        assert!(settings.is_err());
        assert!(matches!(
            settings.unwrap_err(),
            ConfigError::Message(msg) if msg == SignerConfigError::InvalidRequestsProcessingDelay(MAX_REQUESTS_PROCESSING_DELAY_SECONDS, delay).to_string()
        ));
    }

    #[test]
    fn invalid_private_key_compression_byte_marker_returns_correct_error() {
        clear_env();

        set_var(
            "SIGNER_SIGNER__PRIVATE_KEY",
            "a1a6fcf2de80dcde3e0e4251eae8c69adf57b88613b2dcb79332cc325fa439bd02",
        );
        let settings = Settings::new_from_default_config();
        assert!(settings.is_err());
        assert!(matches!(
            settings.unwrap_err(),
            ConfigError::Message(msg) if msg == SignerConfigError::InvalidStacksPrivateKeyCompressionByte("02".to_string()).to_string()
        ));
    }

    #[test]
    fn valid_33_byte_private_key_works() {
        clear_env();

        let privkey = "a1a6fcf2de80dcde3e0e4251eae8c69adf57b88613b2dcb79332cc325fa439bd01";

        set_var("SIGNER_SIGNER__PRIVATE_KEY", privkey);

        let privkey = PrivateKey::from_str(&privkey[..64]).unwrap();
        let pubkey = PublicKey::from_private_key(&privkey);

        set_var("SIGNER_SIGNER__BOOTSTRAP_SIGNING_SET", pubkey.to_string());
        set_var("SIGNER_SIGNER__BOOTSTRAP_SIGNATURES_REQUIRED", "1");

        let settings = Settings::new_from_default_config();
        assert!(settings.is_ok());
    }

    #[test]
    fn invalid_private_key_hex_returns_correct_error() {
        clear_env();

        set_var(
            "SIGNER_SIGNER__PRIVATE_KEY",
            "zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz",
        );
        let hex_err = hex::decode("zz").unwrap_err();

        let settings = Settings::new_from_default_config();
        assert!(matches!(
            settings.unwrap_err(),
            ConfigError::Message(msg) if msg == Error::DecodeHexBytes(hex_err).to_string()
        ));
    }

    #[test]
    fn dkg_pause_env_variables_work() {
        clear_env();

        set_var("SIGNER_SIGNER__DKG_BEGIN_PAUSE", "1234");
        let config = Settings::new_from_default_config().unwrap();
        assert_eq!(config.signer.dkg_begin_pause, Some(1234));
    }

    #[test]
    fn invalid_p2p_uri_scheme_returns_correct_error() {
        clear_env();

        set_var("SIGNER_SIGNER__P2P__SEEDS", "http://seed-1:4122");
        assert!(matches!(
            Settings::new_from_default_config(),
            Err(ConfigError::Message(msg)) if msg == SignerConfigError::InvalidP2PScheme("http".to_string()).to_string()
        ))
    }

    #[test]
    fn missing_p2p_uri_port_returns_correct_error() {
        clear_env();

        set_var("SIGNER_SIGNER__P2P__SEEDS", "tcp://seed-1");
        assert!(matches!(
            Settings::new_from_default_config(),
            Err(ConfigError::Message(msg)) if msg == SignerConfigError::P2PPortRequired.to_string()
        ))
    }

    #[test]
    fn missing_p2p_uri_host_returns_correct_error() {
        clear_env();

        set_var("SIGNER_SIGNER__P2P__SEEDS", "tcp://:4122");
        assert!(matches!(
            Settings::new_from_default_config(),
            Err(ConfigError::Message(msg)) if msg == SignerConfigError::InvalidP2PUri(url::ParseError::EmptyHost).to_string()
        ))
    }

    #[test]
    fn p2p_uri_with_username_returns_correct_error() {
        clear_env();

        set_var("SIGNER_SIGNER__P2P__SEEDS", "tcp://user:@localhost:4122");
        assert!(matches!(
            Settings::new_from_default_config(),
            Err(ConfigError::Message(msg)) if msg == SignerConfigError::P2PUsernameNotSupported("user".to_string()).to_string()
        ))
    }

    #[test]
    fn p2p_uri_with_password_returns_correct_error() {
        clear_env();

        set_var("SIGNER_SIGNER__P2P__SEEDS", "tcp://:pass@localhost:4122");
        assert!(matches!(
            Settings::new_from_default_config(),
            Err(ConfigError::Message(msg)) if msg == SignerConfigError::P2PPasswordNotSupported("pass".to_string()).to_string()
        ))
    }

    #[test]
    fn p2p_uri_with_query_string_returns_correct_error() {
        clear_env();

        set_var("SIGNER_SIGNER__P2P__SEEDS", "tcp://localhost:4122?foo=bar");
        assert!(matches!(
            Settings::new_from_default_config(),
            Err(ConfigError::Message(msg)) if msg == SignerConfigError::P2PQueryStringsNotSupported("foo=bar".to_string()).to_string()
        ))
    }

    #[test]
    fn p2p_uri_with_path_returns_correct_error() {
        clear_env();

        set_var("SIGNER_SIGNER__P2P__SEEDS", "tcp://localhost:4122/hello");
        assert!(matches!(
            Settings::new_from_default_config(),
            Err(ConfigError::Message(msg)) if msg == SignerConfigError::P2PPathsNotSupported("/hello".to_string()).to_string()
        ))
    }

    #[test]
    fn p2p_ip4_uri_works() {
        use libp2p::multiaddr::Protocol;

        clear_env();

        set_var("SIGNER_SIGNER__P2P__LISTEN_ON", "tcp://0.0.0.0:4122");
        let settings = Settings::new_from_default_config().expect("failed to load default config");

        let actual = settings
            .signer
            .p2p
            .listen_on
            .first()
            .expect("listen_on is empty");
        let expected = Multiaddr::empty()
            .with(Protocol::Ip4(
                "0.0.0.0".parse().expect("failed to parse ipaddr"),
            ))
            .with(Protocol::Tcp(4122));

        assert_eq!(*actual, expected);
    }

    #[test]
    fn p2p_ip6_uri_works() {
        use libp2p::multiaddr::Protocol;

        clear_env();

        set_var("SIGNER_SIGNER__P2P__LISTEN_ON", "tcp://[ff06::c3]:4122");
        let settings = Settings::new_from_default_config().expect("failed to load default config");

        let actual = settings
            .signer
            .p2p
            .listen_on
            .first()
            .expect("listen_on is empty");
        let expected = Multiaddr::empty()
            .with(Protocol::Ip6(
                "ff06::c3".parse().expect("failed to parse ipaddr"),
            ))
            .with(Protocol::Tcp(4122));

        assert_eq!(*actual, expected);
    }

    #[test]
    fn p2p_public_endpoint_transport_protocols_must_match_listen_on() {
        clear_env();

        set_var("SIGNER_SIGNER__P2P__LISTEN_ON", "tcp://127.0.0.1:4122");
        set_var(
            "SIGNER_SIGNER__P2P__PUBLIC_ENDPOINTS",
            "tcp://127.0.0.1:4122",
        );
        let result = Settings::new_from_default_config();
        assert!(result.is_ok());

        set_var("SIGNER_SIGNER__P2P__LISTEN_ON", "tcp://127.0.0.1:4122");
        set_var(
            "SIGNER_SIGNER__P2P__PUBLIC_ENDPOINTS",
            "quic-v1://127.0.0.1:4122",
        );
        let result = Settings::new_from_default_config();
        assert!(matches!(
            result,
            Err(ConfigError::Message(msg)) if msg == SignerConfigError::P2PPublicEndpointProtocolMismatch("/ip4/127.0.0.1/udp/4122/quic-v1".parse().unwrap()).to_string()
        ));

        set_var(
            "SIGNER_SIGNER__P2P__LISTEN_ON",
            "tcp://127.0.0.1:4122,quic-v1://127.0.0.1:4122",
        );
        set_var(
            "SIGNER_SIGNER__P2P__PUBLIC_ENDPOINTS",
            "quic-v1://127.0.0.1:4122",
        );
        let result = Settings::new_from_default_config();
        assert!(result.is_ok());
    }

    #[test]
    fn p2p_memory_transport_cannot_be_used() {
        clear_env();

        set_var("SIGNER_SIGNER__P2P__LISTEN_ON", "memory://localhost:123");
        let result = Settings::new_from_default_config();
        assert!(matches!(
            result,
            Err(ConfigError::Message(msg)) if msg == SignerConfigError::InvalidP2PScheme("memory".into()).to_string()
        ))
    }

    #[test_case::test_case(bitcoin::Network::Bitcoin, false; "mainnet requires seeds")]
    #[test_case::test_case(bitcoin::Network::Testnet, true; "testnet permits no seeds")]
    #[test_case::test_case(bitcoin::Network::Testnet4, true; "testnet4 permits no seeds")]
    #[test_case::test_case(bitcoin::Network::Signet, true; "signet permits no seeds")]
    #[test_case::test_case(bitcoin::Network::Regtest, true; "regtest permits no seeds")]
    fn discovered_network_seed_requirement(bitcoin_network: bitcoin::Network, valid: bool) {
        clear_env();
        let is_mainnet = bitcoin_network == bitcoin::Network::Bitcoin;
        set_var(
            "SIGNER_SIGNER__DEPLOYER",
            StacksAddress::burn_address(is_mainnet).to_string(),
        );
        let settings = Settings::new_from_default_config().unwrap();
        assert!(settings.signer.p2p.seeds.is_empty());

        let network = crate::context::NodeNetwork {
            stacks_chain_id: if is_mainnet {
                StacksChainId::MAINNET
            } else {
                StacksChainId::TESTNET
            },
            bitcoin_network,
        };
        let result = settings.validate_network(&network);
        if valid {
            result.expect("this network permits no seeds");
        } else {
            std::assert_matches!(result, Err(ConfigError::Message(message)) if message == SignerConfigError::P2PSeedPeerRequired.to_string());
        }
    }

    #[test_case::test_case(true, true; "mainnet matches")]
    #[test_case::test_case(false, false; "testnet matches")]
    #[test_case::test_case(true, false; "mainnet mismatch")]
    #[test_case::test_case(false, true; "testnet mismatch")]
    fn network_matches_deployer(node_mainnet: bool, deployer_mainnet: bool) {
        clear_env();
        set_var(
            "SIGNER_SIGNER__DEPLOYER",
            StacksAddress::burn_address(deployer_mainnet).to_string(),
        );
        set_var("SIGNER_SIGNER__P2P__SEEDS", "tcp://localhost:4122");
        let settings = Settings::new_from_default_config().unwrap();
        let network = if node_mainnet {
            crate::context::NodeNetwork {
                stacks_chain_id: StacksChainId::MAINNET,
                bitcoin_network: bitcoin::Network::Bitcoin,
            }
        } else {
            crate::context::NodeNetwork {
                stacks_chain_id: StacksChainId::TESTNET,
                bitcoin_network: bitcoin::Network::Regtest,
            }
        };

        let result = settings.validate_network(&network);
        if node_mainnet == deployer_mainnet {
            result.expect("the deployer matches the node network");
        } else {
            std::assert_matches!(result, Err(ConfigError::Message(message)) if message == SignerConfigError::NetworkDeployerMismatch.to_string());
        }
    }

    #[test_case::test_case(StacksChainId::MAINNET, bitcoin::Network::Bitcoin, true; "mainnet on mainnet")]
    #[test_case::test_case(StacksChainId::TESTNET, bitcoin::Network::Regtest, true; "testnet on regtest")]
    #[test_case::test_case(StacksChainId::TESTNET, bitcoin::Network::Testnet4, true; "testnet on testnet4")]
    #[test_case::test_case(StacksChainId::new(0x8000_1234), bitcoin::Network::Regtest, true; "custom chain on regtest")]
    #[test_case::test_case(StacksChainId::MAINNET, bitcoin::Network::Regtest, false; "mainnet on regtest")]
    #[test_case::test_case(StacksChainId::MAINNET, bitcoin::Network::Testnet4, false; "mainnet on testnet4")]
    #[test_case::test_case(StacksChainId::TESTNET, bitcoin::Network::Bitcoin, true; "testnet on mainnet")]
    fn stacks_mainnet_requires_bitcoin_mainnet(
        stacks_chain_id: StacksChainId,
        bitcoin_network: bitcoin::Network,
        valid: bool,
    ) {
        clear_env();
        set_var(
            "SIGNER_SIGNER__DEPLOYER",
            StacksAddress::burn_address(stacks_chain_id.is_mainnet()).to_string(),
        );
        set_var("SIGNER_SIGNER__P2P__SEEDS", "tcp://localhost:4122");
        let settings = Settings::new_from_default_config().unwrap();
        let network = crate::context::NodeNetwork {
            stacks_chain_id,
            bitcoin_network,
        };

        let result = settings.validate_network(&network);
        if valid {
            result.expect("the Stacks network may run on this Bitcoin network");
        } else {
            let expected = SignerConfigError::StacksMainnetRequiresBitcoinMainnet(bitcoin_network);
            std::assert_matches!(result, Err(ConfigError::Message(message)) if message == expected.to_string());
        }
    }

    #[test]
    fn bootstrap_wallet_signatures_required() {
        clear_env();

        let signatures_required = 3;
        set_var(
            "SIGNER_SIGNER__BOOTSTRAP_SIGNATURES_REQUIRED",
            signatures_required.to_string(),
        );
        let settings = Settings::new_from_default_config().unwrap();

        assert_eq!(
            settings.signer.bootstrap_signatures_required,
            signatures_required
        );
    }

    #[test]
    fn bootstrap_wallet_signer_set() {
        clear_env();

        let keys = "035249137286c077ccee65ecc43e724b9b9e5a588e3d7f51e3b62f9624c2a49e46,031a4d9f4903da97498945a4e01a5023a1d53bc96ad670bfe03adf8a06c52e6380";
        set_var("SIGNER_SIGNER__BOOTSTRAP_SIGNING_SET", keys);
        let settings = Settings::new_from_default_config().unwrap();
        let public_keys = keys
            .split(",")
            .flat_map(secp256k1::PublicKey::from_str)
            .map(PublicKey::from)
            .collect();

        assert_eq!(settings.signer.bootstrap_signing_set, public_keys);
    }

    #[test]
    fn bad_bootstrap_wallet_signer_set() {
        clear_env();

        let keys = "031a4d9f4903da97498945a4e01a5023a1d53bc96ad670bfe03adf8a06c52e6380";
        let signatures_required = 3;
        set_var("SIGNER_SIGNER__BOOTSTRAP_SIGNING_SET", keys);
        set_var(
            "SIGNER_SIGNER__BOOTSTRAP_SIGNATURES_REQUIRED",
            signatures_required.to_string(),
        );
        assert!(Settings::new_from_default_config().is_err());
    }

    #[test]
    fn db_endpoint_postgresql_works() {
        clear_env();

        let driver = "postgresql";
        let endpoint = format!("{driver}://user:pass@localhost:1234/abc123");

        set_var("SIGNER_SIGNER__DB_ENDPOINT", &endpoint);
        let settings = Settings::new_from_default_config().unwrap();
        assert_eq!(url(&endpoint), settings.signer.db_endpoint);
    }

    #[test]
    fn db_endpoint_invalid_driver_returns_correct_error() {
        clear_env();

        let driver = "somedb";
        let endpoint = format!("{driver}://user:pass@localhost:1234/abc123");

        set_var("SIGNER_SIGNER__DB_ENDPOINT", &endpoint);
        let settings = Settings::new_from_default_config();
        assert!(settings.is_err());
        assert!(matches!(
            settings.unwrap_err(),
            ConfigError::Message(msg) if msg == SignerConfigError::UnsupportedDatabaseDriver(driver.to_string()).to_string()
        ));
    }
}
