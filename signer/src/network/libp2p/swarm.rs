use std::hash::{DefaultHasher, Hash as _, Hasher as _};
use std::sync::Arc;
use std::time::Duration;

use libp2p::core::muxing::StreamMuxerBox;
use libp2p::core::upgrade::Version;
use libp2p::identity::Keypair;
use libp2p::kad::store::MemoryStore;
use libp2p::swarm::ConnectionCounters;
use libp2p::swarm::NetworkBehaviour;
use libp2p::swarm::behaviour::toggle::Toggle;
use libp2p::swarm::dial_opts::DialOpts;
use libp2p::{
    Multiaddr, PeerId, Swarm, Transport as _, autonat, connection_limits, gossipsub, identify, kad,
    mdns, noise, ping, quic, tcp, yamux,
};
use tokio::sync::Mutex;

use super::errors::SignerSwarmError;

use super::gatekeeper;
use super::{bootstrap, event_loop};
use crate::GOSSIPSUB_MAX_CONTROL_MESSAGE_SIZE;
use crate::GOSSIPSUB_MAX_GOSSIP_MESSAGE_IDS;
use crate::GOSSIPSUB_MAX_TRANSMIT_SIZE;
use crate::context::Context;
use crate::context::SignerState;
use crate::keys::PrivateKey;

/// This is how many seconds the P2P swarm will wait before attempting to
/// bootstrap (i.e. connect to other peers). Three seconds is a sane default
/// value, giving the swarm a few seconds to start up and bind listener(s)
/// before proceeding.
const INITIAL_BOOTSTRAP_DELAY_SECS: u64 = 3;

/// The maximum number of substreams _per connection_. This is used to limit
/// the number of concurrent substreams that can be opened on a single
/// connection. The general assumption at the time of writing is:
/// * GossipSub: 1 bidirectional stream per connection
/// * Kademlia: 1-3 streams during active lookups, each query can use its own stream
/// * AutoNAT: 2 streams (one for client, one for server operations)
/// * Identify: 1 stream for peer identification
/// * Ping: 1 stream for keepalive pings
const MAX_SUBSTREAMS_PER_CONNECTION: usize = 20;

/// The maximum time to wait for a connection negotiation to complete. This is
/// used to prevent potentially malicious peers from being able to hold a
/// connection in a pending state for all too long, preventing legitimate peers
/// from connecting. The timeout is set to 10 seconds, which should be sufficient
/// for most use cases. If a connection cannot be established within this time,
/// the connection will be closed and the dialing peer will be notified. This
/// timeout is applied to both inbound and outbound connections.
const NEGOTIATION_TIMEOUT_SECS: u64 = 10;

/// Queue deadline for our publishes and relays. One dropped relay disconnects the peer.
const GOSSIPSUB_QUEUE_DURATION_SECS: u64 = 5;

/// Define the behaviors of the [`SignerSwarm`] libp2p network.
///
/// The derive macro composes each behavior's `handle_established_*` call
/// in declaration order and bailing on a returned `Err`, so gatekeepers
/// should appear before any behavior that records per-connection state.
#[derive(NetworkBehaviour)]
pub struct SignerBehavior {
    /// The gatekeeper behavior that rejects non-signer peers during the
    /// connection upgrade phase.
    pub gatekeeper: gatekeeper::Behavior,
    /// The connection limits behavior that enforces numeric slot limits.
    pub connection_limits: connection_limits::Behaviour,
    pub gossipsub: gossipsub::Behaviour<InlineKeyOnly>,
    mdns: Toggle<mdns::tokio::Behaviour>,
    pub kademlia: Toggle<kad::Behaviour<MemoryStore>>,
    ping: ping::Behaviour,
    pub identify: identify::Behaviour,
    pub autonat_client: Toggle<autonat::v2::client::Behaviour>,
    pub autonat_server: Toggle<autonat::v2::server::Behaviour>,
    pub bootstrap: bootstrap::Behavior,
}

pub struct SignerSwarmConfig {
    pub enable_mdns: bool,
    pub enable_kademlia: bool,
    pub enable_autonat: bool,
    pub initial_bootstrap_delay: Duration,
    pub seed_addresses: Vec<Multiaddr>,
    pub known_peers: Vec<(PeerId, Multiaddr)>,
    pub num_signers: u16,
    pub max_transmit_size: usize,
    /// This should be the same signer state from the context, so that
    /// updates that happen to the signer set are observed here.
    pub signer_state: Arc<SignerState>,
}

impl SignerBehavior {
    pub fn new(keypair: Keypair, config: SignerSwarmConfig) -> Result<Self, SignerSwarmError> {
        let local_peer_id = keypair.public().to_peer_id();

        let mdns = if config.enable_mdns {
            Some(
                mdns::tokio::Behaviour::new(mdns::Config::default(), local_peer_id)
                    .map_err(|e| SignerSwarmError::LibP2P(Box::new(e)))?,
            )
        } else {
            None
        }
        .into();

        let kademlia = match config.enable_kademlia {
            true => Some(Self::kademlia(local_peer_id)),
            false => None,
        }
        .into();

        let (autonat_client, autonat_server) = if config.enable_autonat {
            let client = autonat::v2::client::Behaviour::default();
            let server = autonat::v2::server::Behaviour::default();
            (Some(client).into(), Some(server).into())
        } else {
            (None.into(), None.into())
        };

        let identify = identify::Behaviour::new(identify::Config::new(
            identify::PUSH_PROTOCOL_NAME.to_string(),
            keypair.public(),
        ));

        let bootstrap_config = bootstrap::Config::new(local_peer_id)
            .with_initial_delay(config.initial_bootstrap_delay)
            .add_seed_addresses(config.seed_addresses)
            .add_known_peers(config.known_peers);
        let bootstrap = bootstrap::Behavior::new(bootstrap_config);

        Ok(Self {
            gatekeeper: gatekeeper::Behavior::new(config.signer_state),
            gossipsub: Self::gossipsub(&keypair, config.max_transmit_size)?,
            mdns,
            kademlia,
            ping: Default::default(),
            identify,
            autonat_client,
            autonat_server,
            bootstrap,
            connection_limits: Self::connection_limits(config.num_signers),
        })
    }

    fn connection_limits(num_signers_in: u16) -> connection_limits::Behaviour {
        // The number of signers is the number of signers in the set, minus one
        // for the local signer. This is used to calculate the connection limits.
        // Note: We use `max(2)` here to ensure that we always have limits
        // that support at least two signers.
        let num_signers = num_signers_in.saturating_sub(1).max(2) as u32;

        // Allow `num_signers` * 3 connections to be established at once. This
        // allows room for one incoming/outgoing connection to each signer, plus
        // one additional connection per signer as a buffer for protocols such
        // as autonat.
        let max_established = num_signers.saturating_mul(3);

        // Allow `num_signers` * 2 _incoming_ connections to be established at
        // once. This allows room for one incoming connection from each signer,
        // plus one additional connection per signer as a buffer for protocols
        // such as autonat.
        let max_established_incoming = num_signers.saturating_mul(2);

        // Allow for one incoming, one outgoing and one additional connection per
        // peer.
        let max_established_per_peer = 3;

        // Allow for `num_signers` _incoming_ connections to be pending at once.
        // This is conservative, but realistic as we wouldn't expect each signer
        // to be attempting to open multiple connections to us simultaneously,
        // even during bootstrapping.
        let max_pending_incoming = num_signers;

        // Allow for `num_signers` _outgoing_ connections to be pending at once.
        // This is conservative, but realistic as we wouldn't expect to be dialing
        // more than `num_signers` signers at once, even during bootstrapping.
        let max_pending_outgoing = num_signers;

        let limits = connection_limits::ConnectionLimits::default()
            .with_max_established(Some(max_established))
            .with_max_established_incoming(Some(max_established_incoming))
            .with_max_established_per_peer(Some(max_established_per_peer))
            .with_max_pending_incoming(Some(max_pending_incoming))
            .with_max_pending_outgoing(Some(max_pending_outgoing));

        connection_limits::Behaviour::new(limits)
    }

    /// Create a new gossipsub behavior.
    fn gossipsub(
        keypair: &Keypair,
        max_transmit_size: usize,
    ) -> Result<gossipsub::Behaviour<InlineKeyOnly>, SignerSwarmError> {
        let message_id_fn = |message: &gossipsub::Message| {
            let mut hasher = DefaultHasher::new();
            message.data.hash(&mut hasher);
            gossipsub::MessageId::from(hasher.finish().to_string())
        };

        // Relay only messages the event loop accepts.
        let gossipsub_config = gossipsub::ConfigBuilder::default()
            .heartbeat_interval(Duration::from_secs(1)) // Default is 1 second
            .validation_mode(gossipsub::ValidationMode::Strict)
            .validate_messages()
            .publish_queue_duration(Duration::from_secs(GOSSIPSUB_QUEUE_DURATION_SECS))
            .forward_queue_duration(Duration::from_secs(GOSSIPSUB_QUEUE_DURATION_SECS))
            .max_transmit_size(max_transmit_size)
            .max_control_message_size(GOSSIPSUB_MAX_CONTROL_MESSAGE_SIZE)
            .max_control_messages_sent(GOSSIPSUB_MAX_GOSSIP_MESSAGE_IDS)
            .message_id_fn(message_id_fn)
            .build()
            .map_err(|e| SignerSwarmError::LibP2P(Box::new(e)))?;

        gossipsub::Behaviour::new_with_transform(
            gossipsub::MessageAuthenticity::Signed(keypair.clone()),
            gossipsub_config,
            InlineKeyOnly,
        )
        .map_err(SignerSwarmError::LibP2PMessage)
    }

    /// Create a new kademlia behavior.
    fn kademlia(peer_id: PeerId) -> kad::Behaviour<MemoryStore> {
        let config = kad::Config::new(kad::PROTOCOL_NAME)
            .disjoint_query_paths(true)
            .to_owned();

        let mut kademlia = kad::Behaviour::with_config(peer_id, MemoryStore::new(peer_id), config);
        kademlia.set_mode(Some(kad::Mode::Server));
        kademlia
    }
}

/// Drops messages with a `key` field. Signers never set it, and a peer could
/// pad it to bloat relayed frames.
#[derive(Debug, Default, Clone, Copy)]
pub struct InlineKeyOnly;

impl gossipsub::DataTransform for InlineKeyOnly {
    fn inbound_transform(
        &self,
        raw_message: gossipsub::RawMessage,
    ) -> Result<gossipsub::Message, std::io::Error> {
        if raw_message.key.is_some() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "gossipsub message has a key field",
            ));
        }

        Ok(gossipsub::Message {
            source: raw_message.source,
            data: raw_message.data,
            sequence_number: raw_message.sequence_number,
            topic: raw_message.topic,
        })
    }

    fn outbound_transform(
        &self,
        _topic: &gossipsub::TopicHash,
        data: Vec<u8>,
    ) -> Result<Vec<u8>, std::io::Error> {
        Ok(data)
    }
}

/// Builder for the [`SignerSwarm`] libp2p network.
pub struct SignerSwarmBuilder {
    private_key: PrivateKey,
    listen_on: Vec<Multiaddr>,
    seed_addrs: Vec<Multiaddr>,
    known_peers: Vec<(PeerId, Multiaddr)>,
    external_addresses: Vec<Multiaddr>,
    enable_mdns: bool,
    enable_kademlia: bool,
    enable_autonat: bool,
    enable_quic_transport: bool,
    enable_memory_transport: bool,
    initial_bootstrap_delay: Duration,
    num_signers: u16,
    max_transmit_size: usize,
    signer_state: Arc<SignerState>,
}

impl<C: Context> From<&C> for SignerSwarmBuilder {
    fn from(ctx: &C) -> Self {
        let config = ctx.config();
        let state = ctx.state();
        // Limit the number of signers to the maximum number of signer
        // pubkeys we can support. Note that this value is used as a base
        // value for swarm connection limit calculations.
        let num_signers = state
            .current_signer_set()
            .num_signers()
            .try_into()
            .unwrap_or(crate::MAX_KEYS);

        let me = Self {
            private_key: config.signer.private_key,
            listen_on: Vec::new(),
            seed_addrs: Vec::new(),
            known_peers: Vec::new(),
            external_addresses: Vec::new(),
            enable_mdns: config.signer.p2p.enable_mdns,
            enable_kademlia: true,
            enable_autonat: true,
            enable_quic_transport: config.signer.p2p.is_quic_used(),
            enable_memory_transport: false,
            initial_bootstrap_delay: Duration::from_secs(INITIAL_BOOTSTRAP_DELAY_SECS),
            num_signers,
            max_transmit_size: GOSSIPSUB_MAX_TRANSMIT_SIZE,
            signer_state: state.clone(),
        };

        me.add_listen_endpoints(&config.signer.p2p.listen_on)
            .add_seed_addrs(&config.signer.p2p.seeds)
            .add_external_addresses(&config.signer.p2p.public_endpoints)
    }
}

impl SignerSwarmBuilder {
    /// Create a new [`SignerSwarmBuilder`] with the given private key.
    ///
    /// By default the swarm is wired to a fresh, empty [`SignerState`], whose
    /// signer set is empty and so rejects every peer.
    #[cfg(any(test, feature = "testing"))]
    pub fn new(private_key: &PrivateKey) -> Self {
        Self {
            private_key: *private_key,
            listen_on: Vec::new(),
            seed_addrs: Vec::new(),
            known_peers: Vec::new(),
            external_addresses: Vec::new(),
            enable_mdns: false,
            enable_kademlia: true,
            enable_autonat: true,
            enable_quic_transport: false,
            enable_memory_transport: false,
            initial_bootstrap_delay: Duration::ZERO,
            num_signers: crate::MAX_KEYS,
            max_transmit_size: GOSSIPSUB_MAX_TRANSMIT_SIZE,
            signer_state: Arc::new(SignerState::default()),
        }
    }

    /// Wires the swarm to the shared [`SignerState`]. Any peer not in the
    /// set is rejected during the connection-upgrade phase.
    pub fn with_signer_state(mut self, signer_state: Arc<SignerState>) -> Self {
        self.signer_state = signer_state;
        self
    }

    /// Sets whether or not this swarm should use mdns.
    pub fn enable_mdns(mut self, use_mdns: bool) -> Self {
        self.enable_mdns = use_mdns;
        self
    }

    /// Sets whether or not this swarm should use kademlia for peer
    /// discovery/DHT.
    pub fn enable_kademlia(mut self, use_kademlia: bool) -> Self {
        self.enable_kademlia = use_kademlia;
        self
    }

    /// Sets whether or not this swarm should use autonat for NAT detection and
    /// external address discovery.
    pub fn enable_autonat(mut self, use_autonat: bool) -> Self {
        self.enable_autonat = use_autonat;
        self
    }

    /// Sets whether or not this swarm should use the QUIC transport.
    pub fn enable_quic_transport(mut self, enable: bool) -> Self {
        self.enable_quic_transport = enable;
        self
    }

    /// Sets the number of signers in the signer set. This is used as a base
    /// value for connection limits calculations.
    pub fn with_num_signers(mut self, num_signers: u16) -> Self {
        self.num_signers = num_signers;
        self
    }

    /// Sets whether or not this swarm should use the memory transport.
    pub fn enable_memory_transport(mut self, enable: bool) -> Self {
        self.enable_memory_transport = enable;
        self
    }

    /// Add a listen endpoint to the builder.
    pub fn add_listen_endpoint(mut self, addr: Multiaddr) -> Self {
        if !self.listen_on.contains(&addr) {
            self.listen_on.push(addr);
        }
        self
    }

    /// Add multiple listen endpoints to the builder.
    pub fn add_listen_endpoints(mut self, addrs: &[Multiaddr]) -> Self {
        for addr in addrs {
            if !self.listen_on.contains(addr) {
                self.listen_on.push(addr.clone());
            }
        }
        self
    }

    /// Add a seed address to the builder.
    pub fn add_seed_addr(mut self, addr: Multiaddr) -> Self {
        if !self.seed_addrs.contains(&addr) {
            self.seed_addrs.push(addr);
        }
        self
    }

    /// Add multiple seed addresses to the builder.
    pub fn add_seed_addrs(mut self, addrs: &[Multiaddr]) -> Self {
        for addr in addrs {
            if !self.seed_addrs.contains(addr) {
                self.seed_addrs.push(addr.clone());
            }
        }
        self
    }

    /// Add known peers to the builder.
    pub fn add_known_peers(mut self, peers: &[(PeerId, Multiaddr)]) -> Self {
        for (peer_id, addr) in peers {
            if !self.known_peers.contains(&(*peer_id, addr.clone())) {
                self.known_peers.push((*peer_id, addr.clone()));
            }
        }
        self
    }

    /// Add an external address to the builder.
    pub fn add_external_address(mut self, addr: Multiaddr) -> Self {
        if !self.external_addresses.contains(&addr) {
            self.external_addresses.push(addr);
        }
        self
    }

    /// Add multiple external addresses to the builder.
    pub fn add_external_addresses(mut self, addrs: &[Multiaddr]) -> Self {
        for addr in addrs {
            if !self.external_addresses.contains(addr) {
                self.external_addresses.push(addr.clone());
            }
        }
        self
    }

    /// Set the initial bootstrap delay.
    pub fn with_initial_bootstrap_delay(mut self, delay: Duration) -> Self {
        self.initial_bootstrap_delay = delay;
        self
    }

    /// Set the maximum transmit size for gossipsub messages.
    #[cfg(any(test, feature = "testing"))]
    pub fn with_max_transmit_size(mut self, max_transmit_size: usize) -> Self {
        self.max_transmit_size = max_transmit_size;
        self
    }

    /// Build the [`SignerSwarm`], consuming the builder.
    pub fn build(self) -> Result<SignerSwarm, SignerSwarmError> {
        let keypair: Keypair = self.private_key.into();
        let behavior_config = SignerSwarmConfig {
            enable_mdns: self.enable_mdns,
            enable_kademlia: self.enable_kademlia,
            enable_autonat: self.enable_autonat,
            initial_bootstrap_delay: self.initial_bootstrap_delay,
            seed_addresses: self.seed_addrs,
            known_peers: self.known_peers,
            num_signers: self.num_signers,
            max_transmit_size: self.max_transmit_size,
            signer_state: self.signer_state,
        };
        let behavior = SignerBehavior::new(keypair.clone(), behavior_config)?;

        // Noise (encryption) configuration.
        let noise =
            noise::Config::new(&keypair).map_err(|e| SignerSwarmError::LibP2P(Box::new(e)))?;

        // Yamux (muxer) configuration.
        let mut yamux = yamux::Config::default();
        yamux.set_max_num_streams(MAX_SUBSTREAMS_PER_CONNECTION);

        // TCP transport configuration.
        let tcp_config = tcp::Config::default().nodelay(true);

        // General swarm options
        let swarm_config = libp2p::swarm::Config::with_tokio_executor();

        // Start building the transport with the TCP transport, which should always
        // be enabled.
        let mut transport = tcp::tokio::Transport::new(tcp_config)
            .upgrade(Version::V1)
            .authenticate(noise.clone())
            .multiplex(yamux.clone())
            // Apply timeouts to the setup and protocol upgrade process to
            // prevent potential malicious peers from keeping connections open.
            .inbound_timeout(Duration::from_secs(NEGOTIATION_TIMEOUT_SECS))
            .outbound_timeout(Duration::from_secs(NEGOTIATION_TIMEOUT_SECS))
            .boxed();

        // If QUIC transport is enabled, add it to the transport.
        if self.enable_quic_transport {
            let config = quic::Config::new(&keypair);
            let quic_transport = quic::tokio::Transport::new(config)
                .map(|(peer_id, muxer), _| (peer_id, StreamMuxerBox::new(muxer)))
                .boxed();
            transport = transport
                .or_transport(quic_transport)
                .map(|either, _| either.into_inner())
                .boxed();
        }

        // If memory transport is enabled, add it to the transport.
        if self.enable_memory_transport {
            let memory_transport = libp2p::core::transport::MemoryTransport::default()
                .upgrade(Version::V1)
                .authenticate(noise.clone())
                .multiplex(yamux.clone())
                .boxed();
            transport = transport
                .or_transport(memory_transport)
                .map(|either, _| either.into_inner())
                .boxed();
        }

        // Add the DNS transport to the transport.
        transport = libp2p::dns::tokio::Transport::system(transport)
            .map_err(|e| SignerSwarmError::LibP2P(Box::new(e)))?
            .boxed();

        // Create the swarm.
        let swarm = Swarm::new(
            transport,
            behavior,
            keypair.public().to_peer_id(),
            swarm_config,
        );

        Ok(SignerSwarm {
            keypair,
            swarm: Arc::new(Mutex::new(swarm)),
            listen_addrs: self.listen_on,
            external_addresses: self.external_addresses,
        })
    }
}

#[derive(Clone)]
pub struct SignerSwarm {
    keypair: Keypair,
    swarm: Arc<Mutex<Swarm<SignerBehavior>>>,
    listen_addrs: Vec<Multiaddr>,
    external_addresses: Vec<Multiaddr>,
}

impl SignerSwarm {
    /// Get the local peer ID of the signer.
    pub fn local_peer_id(&self) -> PeerId {
        PeerId::from_public_key(&self.keypair.public())
    }

    /// Get the current listen addresses of the swarm.
    pub async fn listen_addrs(&self) -> Vec<Multiaddr> {
        self.swarm.lock().await.listeners().cloned().collect()
    }

    /// Dials the given address.
    pub async fn dial(&self, addr: Multiaddr) -> Result<(), SignerSwarmError> {
        self.swarm
            .lock()
            .await
            .dial(DialOpts::unknown_peer_id().address(addr).build())
            .map_err(|e| SignerSwarmError::LibP2P(Box::new(e)))
    }

    /// Start the [`SignerSwarm`] and run the event loop. This function will block until the
    /// swarm is stopped (either by receiving a shutdown signal or an unrecoverable error).
    pub async fn start(&mut self, ctx: &impl Context) -> Result<(), SignerSwarmError> {
        // Separate scope to ensure that the lock is released before the event loop is run.
        {
            let mut swarm = self.swarm.lock().await;
            tracing::info!(local_peer_id = %swarm.local_peer_id(), "starting signer swarm");

            // Start listening on the listen addresses.
            for addr in self.listen_addrs.iter() {
                swarm.listen_on(addr.clone()).map_err(|error| {
                    tracing::error!(address = %addr, %error, "failed to listen on address");
                    SignerSwarmError::LibP2P(Box::new(error))
                })?;
            }

            for addr in self.external_addresses.iter() {
                swarm.add_external_address(addr.clone());
            }
        }

        // Run the event loop, blocking until its completion.
        event_loop::run(ctx, Arc::clone(&self.swarm)).await;

        Ok(())
    }

    /// Get the current number of established connections maintained by the swarm.
    pub async fn connection_counters(&self) -> ConnectionCounters {
        self.swarm
            .lock()
            .await
            .network_info()
            .connection_counters()
            .clone()
    }
}

#[cfg(test)]
mod tests {
    use fake::Fake as _;
    use futures::StreamExt as _;
    use libp2p::gossipsub::DataTransform as _;
    use libp2p::gossipsub::Message as GossipsubMessage;
    use libp2p::swarm::SwarmEvent;
    use prost::Message as _;
    use rand::Rng as _;
    use rand::RngCore as _;
    use test_case::test_case;
    use tokio::time::error::Elapsed;

    use crate::GOSSIPSUB_MAX_RELAY_DATA_SIZE;
    use crate::GOSSIPSUB_READ_BUFFER_SLACK;
    use crate::GOSSIPSUB_RELAY_FRAME_OVERHEAD;
    use crate::bitcoin::packaging::MAX_PRESIGN_REQUEST_SIZE;
    use crate::bitcoin::packaging::compute_optimal_packages;
    use crate::bitcoin::utxo::InputSigners;
    use crate::bitcoin::utxo::WithdrawalRequest;
    use crate::bitcoin::validation::TxRequestIds;
    use crate::context::{P2PEvent, SignerEvent, SignerSignal};
    use crate::ecdsa::SignEcdsa as _;
    use crate::keys::PrivateKey;
    use crate::keys::PublicKey;
    use crate::message::{BitcoinPreSignRequest, Payload, SignerMessage};
    use crate::network::libp2p::TOPIC;
    use crate::network::{MessageTransfer as _, Msg, P2PNetwork};
    use crate::proto;
    use crate::storage::DbRead as _;
    use crate::storage::model::BitcoinBlockHash;
    use crate::storage::model::QualifiedRequestId;
    use crate::storage::model::ScriptPubKey;
    use crate::testing::{context::*, get_rng, network::MultiaddrExt as _};

    use super::*;

    const MULTIADDR_NOT_SUPPORTED: &str = "Multiaddr is not supported";

    #[tokio::test]
    async fn test_signer_swarm_builder() {
        let addr: Multiaddr = "/ip4/127.0.0.1/tcp/0".parse().unwrap();
        let private_key = PrivateKey::new(&mut rand::thread_rng());
        let keypair: Keypair = private_key.into();
        let builder = SignerSwarmBuilder::new(&private_key)
            .add_listen_endpoint(addr.clone())
            .add_seed_addr(addr.clone());
        let swarm = builder.build().unwrap();

        assert!(swarm.listen_addrs.contains(&addr));
        assert_eq!(
            swarm.swarm.lock().await.local_peer_id(),
            &PeerId::from_public_key(&keypair.public())
        );
    }

    #[tokio::test]
    async fn swarm_shuts_down_on_shutdown_signal() {
        let private_key = PrivateKey::new(&mut rand::thread_rng());
        let builder = SignerSwarmBuilder::new(&private_key);
        let mut swarm = builder.build().unwrap();

        let ctx = TestContext::builder()
            .with_in_memory_storage()
            .with_mocked_clients()
            .build();

        let term = ctx.get_termination_handle();

        let timeout = tokio::time::timeout(Duration::from_secs(10), async {
            let swarm_task = tokio::spawn(async move {
                swarm.start(&ctx).await.unwrap();
            });

            // A small pause to ensure that the swarm's event loop has started
            // and that it is awaiting the shutdown signal.
            tokio::time::sleep(Duration::from_millis(10)).await;

            // Send a termination signal.
            term.signal_shutdown();

            // Wait for the swarm to shut down.
            swarm_task.await.unwrap();
        });

        match timeout.await {
            Ok(_) => (),
            Err(_) => panic!("Swarm did not shut down within the timeout"),
        }
    }

    #[tokio::test]
    async fn swarm_with_memory_transport() {
        let rng = &mut get_rng();
        let private_key = PrivateKey::new(&mut rand::thread_rng());
        let builder = SignerSwarmBuilder::new(&private_key);
        let mut swarm = builder
            .enable_memory_transport(true)
            .add_listen_endpoint(Multiaddr::random_memory(rng))
            .build()
            .unwrap();

        let ctx = TestContext::default_mocked();
        let term = ctx.get_termination_handle();

        let handle = tokio::spawn(async move { swarm.start(&ctx).await });

        tokio::time::sleep(Duration::from_millis(10)).await;
        term.signal_shutdown();

        handle
            .await
            .expect("Task failed")
            .expect("Swarm failed to start");
    }

    #[tokio::test]
    async fn swarm_with_memory_transport_disabled() {
        let rng = &mut get_rng();
        let private_key = PrivateKey::new(&mut rand::thread_rng());
        let builder = SignerSwarmBuilder::new(&private_key);
        let mut swarm = builder
            .enable_memory_transport(false)
            .add_listen_endpoint(Multiaddr::random_memory(rng))
            .build()
            .unwrap();

        let ctx = TestContext::default_mocked();
        let term = ctx.get_termination_handle();

        let handle = tokio::spawn(async move { swarm.start(&ctx).await });

        tokio::time::sleep(Duration::from_millis(10)).await;
        term.signal_shutdown();

        let result = handle.await.unwrap().unwrap_err();
        assert!(result.to_string().contains(MULTIADDR_NOT_SUPPORTED));
    }

    /// Note: This test will create an actual listening socket on the system on
    /// an OS-provided port.
    #[tokio::test]
    async fn swarm_with_tcp_transport() {
        let private_key = PrivateKey::new(&mut rand::thread_rng());
        let builder = SignerSwarmBuilder::new(&private_key);
        let mut swarm = builder
            .add_listen_endpoint("/ip4/127.0.0.1/tcp/0".parse().unwrap())
            .build()
            .unwrap();

        let ctx = TestContext::default_mocked();
        let term = ctx.get_termination_handle();

        let handle = tokio::spawn(async move { swarm.start(&ctx).await });

        tokio::time::sleep(Duration::from_millis(10)).await;
        term.signal_shutdown();

        handle
            .await
            .expect("Task failed")
            .expect("Swarm failed to start");
    }

    /// Note: This test will create an actual listening socket on the system on
    /// an OS-provided port.
    #[tokio::test]
    async fn swarm_with_quic_transport() {
        let private_key = PrivateKey::new(&mut rand::thread_rng());
        let builder = SignerSwarmBuilder::new(&private_key);
        let mut swarm = builder
            .enable_quic_transport(true)
            .add_listen_endpoint("/ip4/127.0.0.1/udp/0/quic-v1".parse().unwrap())
            .build()
            .unwrap();

        let ctx = TestContext::default_mocked();
        let term = ctx.get_termination_handle();

        let handle = tokio::spawn(async move { swarm.start(&ctx).await });

        tokio::time::sleep(Duration::from_millis(10)).await;
        term.signal_shutdown();

        handle
            .await
            .expect("Task failed")
            .expect("Swarm failed to start");
    }

    #[tokio::test]
    async fn swarm_with_quic_transport_disabled() {
        let private_key = PrivateKey::new(&mut rand::thread_rng());
        let builder = SignerSwarmBuilder::new(&private_key);
        let mut swarm = builder
            .enable_quic_transport(false)
            .add_listen_endpoint("/ip4/127.0.0.1/udp/0/quic-v1".parse().unwrap())
            .build()
            .unwrap();

        let ctx = TestContext::default_mocked();
        let term = ctx.get_termination_handle();

        let handle = tokio::spawn(async move { swarm.start(&ctx).await });

        tokio::time::sleep(Duration::from_millis(10)).await;
        term.signal_shutdown();

        let result = handle.await.unwrap().unwrap_err();
        assert!(result.to_string().contains(MULTIADDR_NOT_SUPPORTED));
    }

    #[test_log::test(tokio::test)]
    async fn libp2p_swarm_stores_peer_connections() {
        let mut rng = get_rng();
        let swarm1_addr = Multiaddr::memory(rng.next_u64());
        let swarm2_addr = Multiaddr::memory(rng.next_u64());

        // PeerId = 16Uiu2HAm46BSFWYYWzMjhTRDRwXHpDWpQ32iu93nzDwd1F4Tt256
        let key1 = PrivateKey::from_slice(
            hex::decode("ab0893ecf683dc188c3fb219dd6489dc304bb5babb8151a41245a70e60cb7258")
                .unwrap()
                .as_slice(),
        )
        .unwrap();
        let key1_pub = PublicKey::from_private_key(&key1);

        // PeerId = 16Uiu2HAkuyB8ECXxACm8hzQj4vZ2iWrYMF3xcKNf1oJJ1NuQEMvQ
        let key2 = PrivateKey::from_slice(
            hex::decode("0dd4077c8bcec09c803f9ba23a0f5b56eba75769b2d1b96a33b579dbbe5055ce")
                .unwrap()
                .as_slice(),
        )
        .unwrap();
        let key2_pub = PublicKey::from_private_key(&key2);

        // Create two contexts with different keys but in same signer set.
        let context1 = TestContext::builder()
            .with_in_memory_storage()
            .with_mocked_clients()
            .with_private_key(key1)
            .build();
        let context2 = TestContext::builder()
            .with_in_memory_storage()
            .with_mocked_clients()
            .with_private_key(key2)
            .build();

        // Add each key to the other's signer set so they can connect.
        context1.state().current_signer_set().add_signer(key2_pub);
        context2.state().current_signer_set().add_signer(key1_pub);

        let term1 = context1.get_termination_handle();
        let term2 = context2.get_termination_handle();

        let swarm1 = SignerSwarmBuilder::new(&key1)
            .enable_mdns(false)
            .enable_kademlia(false)
            .enable_autonat(false)
            .enable_memory_transport(true)
            .with_initial_bootstrap_delay(Duration::MAX) // We manually dial below
            .add_listen_endpoint(swarm1_addr.clone())
            .with_signer_state(context1.state().clone())
            .build()
            .expect("Failed to build swarm 1");

        let swarm2 = SignerSwarmBuilder::new(&key2)
            .enable_mdns(false)
            .enable_kademlia(false)
            .enable_autonat(false)
            .enable_memory_transport(true)
            .with_initial_bootstrap_delay(Duration::MAX) // We manually dial below
            .add_listen_endpoint(swarm2_addr.clone())
            .with_signer_state(context2.state().clone())
            .build()
            .expect("Failed to build swarm 2");

        // For timestamp assertion later
        let utc_now = time::OffsetDateTime::now_utc();

        // Start the two swarms.
        let mut swarm1_clone = swarm1.clone();
        let context1_clone = context1.clone();
        tokio::spawn(async move {
            swarm1_clone.start(&context1_clone).await.unwrap();
        });

        let mut swarm2_clone = swarm2.clone();
        let context2_clone = context2.clone();
        tokio::spawn(async move {
            swarm2_clone.start(&context2_clone).await.unwrap();
        });

        // Wait for the swarms to start.
        tokio::time::sleep(tokio::time::Duration::from_millis(100)).await;

        swarm1.dial(swarm2_addr.clone()).await.unwrap();
        swarm2.dial(swarm1_addr.clone()).await.unwrap();

        tokio::time::sleep(tokio::time::Duration::from_millis(100)).await;

        // Get the peers stored in context 1 after connection
        let p2p_peers_1a = context1.get_storage().get_p2p_peers().await.unwrap();
        let p2p_peers_2a = context2.get_storage().get_p2p_peers().await.unwrap();

        // Verify that context 1 has the peer from context 2.
        assert_eq!(p2p_peers_1a.len(), 1);
        assert_eq!(*p2p_peers_1a[0].peer_id, key2_pub.into());
        assert_eq!(p2p_peers_1a[0].public_key, key2_pub);
        assert_eq!(*p2p_peers_1a[0].address, swarm2_addr.clone());
        assert!(*p2p_peers_1a[0].last_dialed_at - utc_now < time::Duration::seconds(5));

        // Verify that context 2 has the peer from context 1.
        assert_eq!(p2p_peers_2a.len(), 1);
        assert_eq!(*p2p_peers_2a[0].peer_id, key1_pub.into());
        assert_eq!(p2p_peers_2a[0].public_key, key1_pub);
        assert_eq!(*p2p_peers_2a[0].address, swarm1_addr.clone());
        assert!(*p2p_peers_2a[0].last_dialed_at - utc_now < time::Duration::seconds(5));

        // Trigger shutdown
        term1.signal_shutdown();
        term2.signal_shutdown();
    }

    #[test_log::test(tokio::test)]
    async fn libp2p_swarm_bootstraps_with_known_peers() {
        let rng = &mut get_rng();
        let swarm1_addr = Multiaddr::random_memory(rng);
        let swarm2_addr = Multiaddr::random_memory(rng);

        // PeerId = 16Uiu2HAm46BSFWYYWzMjhTRDRwXHpDWpQ32iu93nzDwd1F4Tt256
        let key1 = PrivateKey::from_slice(
            hex::decode("ab0893ecf683dc188c3fb219dd6489dc304bb5babb8151a41245a70e60cb7258")
                .unwrap()
                .as_slice(),
        )
        .unwrap();
        let key1_pub = PublicKey::from_private_key(&key1);

        // PeerId = 16Uiu2HAkuyB8ECXxACm8hzQj4vZ2iWrYMF3xcKNf1oJJ1NuQEMvQ
        let key2 = PrivateKey::from_slice(
            hex::decode("0dd4077c8bcec09c803f9ba23a0f5b56eba75769b2d1b96a33b579dbbe5055ce")
                .unwrap()
                .as_slice(),
        )
        .unwrap();
        let key2_pub = PublicKey::from_private_key(&key2);

        // Create two contexts with different keys but in same signer set.
        let context1 = TestContext::builder()
            .with_in_memory_storage()
            .with_mocked_clients()
            .with_private_key(key1)
            .build();

        let context2 = TestContext::builder()
            .with_in_memory_storage()
            .with_mocked_clients()
            .with_private_key(key2)
            .build();

        // Add each key to the other's signer set so they can connect.
        context1.state().current_signer_set().add_signer(key2_pub);
        context2.state().current_signer_set().add_signer(key1_pub);

        // Create the swarms. Swarm 1 will bootstrap to swarm 2 via known peers.
        let swarm1 = SignerSwarmBuilder::new(&key1)
            .enable_mdns(false)
            .enable_kademlia(false)
            .enable_autonat(false)
            .enable_memory_transport(true)
            .with_initial_bootstrap_delay(Duration::ZERO) // Connect immediately
            .add_known_peers(&[(key2_pub.into(), swarm2_addr.clone())])
            .add_listen_endpoint(swarm1_addr.clone())
            .with_signer_state(context1.state().clone())
            .build()
            .expect("Failed to build swarm 1");
        let swarm2 = SignerSwarmBuilder::new(&key2)
            .enable_mdns(false)
            .enable_kademlia(false)
            .enable_autonat(false)
            .enable_memory_transport(true)
            .with_initial_bootstrap_delay(Duration::MAX) // Let swarm1 bootstrap
            .add_listen_endpoint(swarm2_addr.clone())
            .with_signer_state(context2.state().clone())
            .build()
            .expect("Failed to build swarm 2");

        // For timestamp assertion later
        let utc_now = time::OffsetDateTime::now_utc();

        // Start the two swarms (swarm 2 first as swarm 1 will bootstrap to it).
        let mut swarm2_clone = swarm2.clone();
        let context2_clone = context2.clone();
        tokio::spawn(async move {
            swarm2_clone.start(&context2_clone).await.unwrap();
        });
        tokio::time::sleep(tokio::time::Duration::from_millis(100)).await; // Quick pause to ensure swarm2 is ready
        let mut swarm1_clone = swarm1.clone();
        let context1_clone = context1.clone();
        tokio::spawn(async move {
            swarm1_clone.start(&context1_clone).await.unwrap();
        });

        // Wait for the swarms to start.
        tokio::time::sleep(tokio::time::Duration::from_millis(100)).await;

        // Get the peers stored in context 1 after bootstrapping
        let p2p_peers_1a = context1.get_storage().get_p2p_peers().await.unwrap();

        // Verify that context 1 has the peer from signer 2. We only only validate
        // context 1's stored signers because signer 1 is the dialer (incoming connections
        // do not update stored known peers due to the risk of ephemeral ports/NAT).
        assert_eq!(p2p_peers_1a.len(), 1);
        assert_eq!(*p2p_peers_1a[0].peer_id, key2_pub.into());
        assert_eq!(p2p_peers_1a[0].public_key, key2_pub);
        assert_eq!(*p2p_peers_1a[0].address, swarm2_addr);
        assert!(*p2p_peers_1a[0].last_dialed_at - utc_now < time::Duration::seconds(5));

        // Verify that context 2 has no peers stored, as it was not the dialer
        let p2p_peers_2a = context2.get_storage().get_p2p_peers().await.unwrap();
        assert!(p2p_peers_2a.is_empty());
    }

    /// A pair of connected `Swarm<SignerBehavior>` instances for testing
    /// gossipsub publish/receive without the full `SignerSwarm` event loop.
    struct ConnectedSwarm {
        publisher: Swarm<SignerBehavior>,
        subscriber: Swarm<SignerBehavior>,
    }

    impl ConnectedSwarm {
        /// Build two `Swarm<SignerBehavior>`s connected over in-memory
        /// transport with the given `max_transmit_size` for each.
        async fn new<R: rand::Rng + ?Sized>(
            publisher_max_transmit_size: usize,
            subscriber_max_transmit_size: usize,
            rng: &mut R,
        ) -> Self {
            // Build two SignerSwarms via the builder, with memory transport and
            // all discovery protocols disabled so the test is self-contained.
            let key1 = PrivateKey::new(rng);
            let key2 = PrivateKey::new(rng);
            let pub_key = PublicKey::from_private_key(&key1);
            let sub_key = PublicKey::from_private_key(&key2);

            // Each side's shared state allows only the other peer. The swarm's
            // allow-list gate reads the signer set from this handle.
            let pub_state = Arc::new(SignerState::default());
            pub_state.current_signer_set().add_signer(sub_key);
            let sub_state = Arc::new(SignerState::default());
            sub_state.current_signer_set().add_signer(pub_key);

            // Use random memory addresses to avoid conflicts when other
            // tests are running in parallel.
            let pub_addr = Multiaddr::random_memory(rng);
            let sub_addr = Multiaddr::random_memory(rng);

            // The publisher's max_transmit_size gates whether publish()
            // accepts or rejects the data.
            let publisher = SignerSwarmBuilder::new(&key1)
                .enable_mdns(false)
                .enable_kademlia(false)
                .enable_autonat(false)
                .enable_memory_transport(true)
                .with_initial_bootstrap_delay(Duration::MAX)
                .with_max_transmit_size(publisher_max_transmit_size)
                .add_listen_endpoint(pub_addr.clone())
                .with_signer_state(pub_state)
                .build()
                .unwrap();

            // The subscriber will reject messages that are too large.
            let subscriber = SignerSwarmBuilder::new(&key2)
                .enable_mdns(false)
                .enable_kademlia(false)
                .enable_autonat(false)
                .enable_memory_transport(true)
                .with_initial_bootstrap_delay(Duration::MAX)
                .with_max_transmit_size(subscriber_max_transmit_size)
                .add_listen_endpoint(sub_addr.clone())
                .with_signer_state(sub_state)
                .build()
                .unwrap();

            // Unwrap the inner Swarm<SignerBehavior> from each SignerSwarm. We
            // will drive them directly without using SignerSwarm::start() and
            // the event loop.
            let mut publisher = Arc::into_inner(publisher.swarm).unwrap().into_inner();
            let mut subscriber = Arc::into_inner(subscriber.swarm).unwrap().into_inner();

            // Listen and subscribe to the gossipsub topic.
            publisher.listen_on(pub_addr.clone()).unwrap();
            subscriber.listen_on(sub_addr.clone()).unwrap();
            publisher
                .behaviour_mut()
                .gossipsub
                .subscribe(&TOPIC)
                .unwrap();
            subscriber
                .behaviour_mut()
                .gossipsub
                .subscribe(&TOPIC)
                .unwrap();

            // Connect them: subscriber dials publisher.
            subscriber
                .dial(DialOpts::unknown_peer_id().address(pub_addr).build())
                .unwrap();

            // Drive both swarms until the gossipsub mesh forms. The mesh
            // requires at least one heartbeat interval for GRAFT.
            let deadline = tokio::time::Instant::now() + Duration::from_secs(1);
            while tokio::time::Instant::now() < deadline {
                tokio::select! {
                    _ = publisher.next() => {}
                    _ = subscriber.next() => {}
                    _ = tokio::time::sleep(Duration::from_millis(50)) => {}
                }
            }

            ConnectedSwarm { publisher, subscriber }
        }

        /// Publish `data` to the gossipsub topic on the publisher swarm.
        async fn publish(&mut self, data: Vec<u8>) -> Result<(), gossipsub::PublishError> {
            self.publisher
                .behaviour_mut()
                .gossipsub
                .publish(TOPIC.hash(), data)
                .map(|_| ())
        }

        /// Poll both swarms until the subscriber receives a gossipsub
        /// message or `timeout` elapses.
        async fn subscriber_receive(
            &mut self,
            timeout: Duration,
        ) -> Result<GossipsubMessage, Elapsed> {
            tokio::time::timeout(timeout, async {
                loop {
                    tokio::select! {
                        event = self.subscriber.next() => {
                            if let Some(SwarmEvent::Behaviour(
                                SignerBehaviorEvent::Gossipsub(
                                    gossipsub::Event::Message { message, .. },
                                ),
                            )) = event {
                                return message;
                            }
                        }
                        // Keep driving the publisher so heartbeats / acks flow.
                        _ = self.publisher.next() => {}
                    }
                }
            })
            .await
        }
    }

    /// Build a `Signed<SignerMessage>` whose encoded size is between
    /// [`MAX_PRESIGN_REQUEST_SIZE`] and [`GOSSIPSUB_MAX_TRANSMIT_SIZE`].
    ///
    /// The inner `BitcoinPreSignRequest` is filled with withdrawal
    /// requests via [`compute_optimal_packages`] so that its
    /// `request_package` is near `MAX_PRESIGN_REQUEST_SIZE`.
    fn construct_large_signer_message<R>(rng: &mut R) -> proto::Signed
    where
        R: rand::Rng,
    {
        let script_pubkey = fake::Faker.fake_with_rng::<ScriptPubKey, _>(rng);
        // We use withdrawals here because the packager will construct
        // fewer transactions (bags), which means the size estimate will be
        // more accurate.
        let withdrawals: Vec<WithdrawalRequest> = (0..2000)
            .map(|request_id| WithdrawalRequest {
                request_id,
                txid: fake::Faker.fake_with_rng(rng),
                block_hash: fake::Faker.fake_with_rng(rng),
                amount: 50_000,
                max_fee: 10_000,
                script_pubkey: script_pubkey.clone(),
                signer_bitmap: bitvec::array::BitArray::ZERO,
            })
            .collect();

        let items: Vec<crate::bitcoin::utxo::RequestRef> = withdrawals
            .iter()
            .map(crate::bitcoin::utxo::RequestRef::Withdrawal)
            .collect();

        let max_votes_against = 3;
        let max_needs_signature = crate::DEFAULT_MAX_DEPOSITS_PER_BITCOIN_TX;
        let bags = compute_optimal_packages(
            items,
            max_votes_against,
            max_needs_signature,
            InputSigners::unconstrained(),
        );
        let request_package: Vec<TxRequestIds> = bags
            .map(|bag| TxRequestIds::from(&crate::bitcoin::utxo::Requests::new(bag)))
            .collect();

        let packager_presign = BitcoinPreSignRequest {
            request_package: request_package.clone(),
            fee_rate: 0.0,
            last_fees: None,
        };
        let packager_presign_size =
            proto::BitcoinPreSignRequest::from(packager_presign).encoded_len();

        // The packager should make sure that the serialized size of
        // BitcoinPreSignRequest.request_package is less than or equal to
        // MAX_PRESIGN_REQUEST_SIZE.
        more_asserts::assert_le!(packager_presign_size, MAX_PRESIGN_REQUEST_SIZE);

        let presign = BitcoinPreSignRequest {
            request_package,
            fee_rate: 25.1234567,
            last_fees: Some(proto::Fees {
                total: u64::MAX,
                rate: 25.1234567,
            }),
        };

        let signed = SignerMessage {
            bitcoin_chain_tip: BitcoinBlockHash::from([0xff; 32]),
            payload: Payload::BitcoinPreSignRequest(presign),
        }
        .sign_ecdsa(&PrivateKey::new(rng));

        let signed_proto = proto::Signed::from(signed);
        let data_len = signed_proto.encoded_len();

        // The full Signed<SignerMessage> is larger than
        // MAX_PRESIGN_REQUEST_SIZE because of the wrapper overhead, but
        // must still fit within GOSSIPSUB_MAX_TRANSMIT_SIZE, even when the
        // receiver's read buffer also holds the start of the next RPC.
        more_asserts::assert_le!(MAX_PRESIGN_REQUEST_SIZE, data_len);
        more_asserts::assert_lt!(
            data_len + GOSSIPSUB_READ_BUFFER_SLACK,
            GOSSIPSUB_MAX_TRANSMIT_SIZE
        );

        signed_proto
    }

    /// Verify that libp2p gossipsub won't publish a message that is above
    /// the max_transmit_size.
    #[tokio::test]
    async fn libp2p_gossipsub_wont_publish_large_messages() {
        let mut rng = get_rng();
        let signed_message = construct_large_signer_message(&mut rng);

        let data: Vec<u8> = signed_message.encode_to_vec();
        let max_transmit_size = data.len() - 1;

        let mut connected_swarm =
            ConnectedSwarm::new(max_transmit_size, GOSSIPSUB_MAX_TRANSMIT_SIZE, &mut rng).await;

        // We know that the message is too large for the max_transmit_size
        // so this should fail.
        let result = connected_swarm.publish(data).await;

        let Err(gossipsub::PublishError::MessageTooLarge) = result else {
            panic!("expected MaxMessageSizeExceeded error");
        };
    }

    /// Verify that the subscriber's codec rejects a message when its
    /// `max_transmit_size` is too small for the full gossipsub RPC frame.
    #[tokio::test]
    async fn network_peers_wont_accept_large_messages() {
        let mut rng = get_rng();
        let signed_message = construct_large_signer_message(&mut rng);
        let data: Vec<u8> = signed_message.encode_to_vec();
        let message_size = data.len();

        let mut connected_swarm = ConnectedSwarm::new(message_size, message_size, &mut rng).await;

        // Only our message size is checked on publish in libp2p gossipsub,
        // not the full gossipsub protobuf message size.
        connected_swarm.publish(data).await.unwrap();

        // The subscriber will reject the message because it checks the
        // full gossipsub protobuf message size, which is larger than our
        // message_size that we set as the subscriber's `max_transmit_size`.
        connected_swarm
            .subscriber_receive(Duration::from_secs(3))
            .await
            .unwrap_err();
    }

    /// Verify that a near-maximum-size `Signed<SignerMessage>` is
    /// successfully broadcast and received by libp2p gossipsub.
    ///
    /// This test builds two `Swarm<SignerBehavior>` instances and connects
    /// them over in-memory transport. It then constructs a
    /// near-maximum-size `Signed<SignerMessage>` containing a large
    /// `BitcoinPreSignRequest`, publishes it from one swarm, and verifies
    /// that the other receives it when both the publisher and subscriber
    /// have their `max_transmit_size` set to GOSSIPSUB_MAX_TRANSMIT_SIZE.
    #[tokio::test]
    async fn signer_messages_respect_gossipsub_transmit_limits() {
        let mut rng = get_rng();

        let max_transmit_size = GOSSIPSUB_MAX_TRANSMIT_SIZE;
        let mut connected_swarm =
            ConnectedSwarm::new(max_transmit_size, max_transmit_size, &mut rng).await;

        let signed_message = construct_large_signer_message(&mut rng);

        let data: Vec<u8> = signed_message.encode_to_vec();
        connected_swarm.publish(data).await.unwrap();

        // Wait for the subscriber to receive the message. If the message
        // were too large, the subscriber would reject it and the message
        // would be dropped, causing the receive call to time out.
        let receive_timeout = Duration::from_secs(3);
        let message = connected_swarm
            .subscriber_receive(receive_timeout)
            .await
            .unwrap();

        assert_eq!(message.data, signed_message.encode_to_vec());
    }

    /// Check that near-maximum-size `Signed<SignerMessage>`s are received
    /// when other RPCs follow them closely on the same stream.
    #[tokio::test]
    async fn large_signer_messages_followed_by_others_are_received() {
        let mut rng = get_rng();

        let max_transmit_size = GOSSIPSUB_MAX_TRANSMIT_SIZE;
        let mut connected_swarm =
            ConnectedSwarm::new(max_transmit_size, max_transmit_size, &mut rng).await;

        let large = construct_large_signer_message(&mut rng).encode_to_vec();
        let mut expected = Vec::new();
        for i in 0..10u8 {
            let mut large = large.clone();
            *large.last_mut().unwrap() = i;
            let mut next = vec![0u8; 4096];
            rng.fill_bytes(&mut next);
            connected_swarm.publish(large.clone()).await.unwrap();
            connected_swarm.publish(next.clone()).await.unwrap();
            expected.push(large);
            expected.push(next);
        }

        let mut received = 0;
        while let Ok(message) = connected_swarm
            .subscriber_receive(Duration::from_secs(3))
            .await
        {
            assert!(expected.contains(&message.data));
            received += 1;
        }
        assert_eq!(received, expected.len());
    }

    /// A copy of the parts of libp2p-gossipsub's `RPC` protobuf message
    /// that carry IHAVE and IWANT lists, with the same field numbers.
    ///
    /// Source (libp2p-gossipsub 0.50.1):
    /// <https://github.com/libp2p/rust-libp2p/blob/f2244686b3ad217d6cb62e5703e6d7fa90e20d99/protocols/gossipsub/src/generated/rpc.proto#L5-L52>
    #[derive(Clone, PartialEq, prost::Message)]
    struct GossipsubRpc {
        /// The control messages in the RPC.
        #[prost(message, optional, tag = "3")]
        control: Option<GossipsubControlMessage>,
    }

    /// A copy of libp2p-gossipsub's `ControlMessage`, without the GRAFT,
    /// PRUNE, IDONTWANT and extension fields.
    #[derive(Clone, PartialEq, prost::Message)]
    struct GossipsubControlMessage {
        /// The IHAVE messages.
        #[prost(message, repeated, tag = "1")]
        ihave: Vec<GossipsubControlIHave>,
        /// The IWANT messages.
        #[prost(message, repeated, tag = "2")]
        iwant: Vec<GossipsubControlIWant>,
    }

    /// A copy of libp2p-gossipsub's `ControlIHave`.
    #[derive(Clone, PartialEq, prost::Message)]
    struct GossipsubControlIHave {
        /// The topic that the message IDs were published on.
        #[prost(string, optional, tag = "1")]
        topic_id: Option<String>,
        /// The IDs of the messages the sender has.
        #[prost(bytes = "vec", repeated, tag = "2")]
        message_ids: Vec<Vec<u8>>,
    }

    /// A copy of libp2p-gossipsub's `ControlIWant`.
    #[derive(Clone, PartialEq, prost::Message)]
    struct GossipsubControlIWant {
        /// The IDs of the messages the sender wants.
        #[prost(bytes = "vec", repeated, tag = "1")]
        message_ids: Vec<Vec<u8>>,
    }

    /// The kind of message ID list in a gossipsub control message.
    enum GossipList {
        /// An IHAVE message, which also carries the topic.
        IHave,
        /// An IWANT message.
        IWant,
    }

    /// Check that an IHAVE or IWANT RPC with GOSSIPSUB_MAX_GOSSIP_MESSAGE_IDS
    /// of the longest message IDs that our `message_id_fn` can produce
    /// stays within the control message limit and the frame limit that
    /// receivers enforce, even when the receiver's read buffer also holds
    /// a full 8 KiB read of the next RPC, and that the library default of
    /// 5,000 IDs does not.
    ///
    /// libp2p-gossipsub sends each IHAVE and each IWANT in its own RPC, so
    /// we check them one at a time.
    #[test_case(GossipList::IHave, GOSSIPSUB_MAX_GOSSIP_MESSAGE_IDS, true; "ihave at our cap fits")]
    #[test_case(GossipList::IWant, GOSSIPSUB_MAX_GOSSIP_MESSAGE_IDS, true; "iwant at our cap fits")]
    #[test_case(GossipList::IHave, 5000, false; "ihave at the library default does not fit")]
    #[test_case(GossipList::IWant, 5000, false; "iwant at the library default does not fit")]
    fn gossip_message_id_cap_fits_receiver_limits(
        list: GossipList,
        num_message_ids: usize,
        expected_to_fit: bool,
    ) {
        // Our message IDs are the decimal string of a u64, and u64::MAX
        // has the most digits.
        let longest_message_id = u64::MAX.to_string().into_bytes();
        assert_eq!(longest_message_id.len(), 20);

        let message_ids = vec![longest_message_id; num_message_ids];
        let control = match list {
            GossipList::IHave => GossipsubControlMessage {
                ihave: vec![GossipsubControlIHave {
                    topic_id: Some(TOPIC.hash().into_string()),
                    message_ids,
                }],
                iwant: Vec::new(),
            },
            GossipList::IWant => GossipsubControlMessage {
                ihave: Vec::new(),
                iwant: vec![GossipsubControlIWant { message_ids }],
            },
        };
        let rpc = GossipsubRpc { control: Some(control) };

        // The RPC only has the control field, so its encoded length is
        // the control size that receivers compare with
        // `max_control_message_size`. The frame adds a varint length
        // prefix. libp2p-gossipsub 0.50.1 compares the whole read buffer
        // with `max_transmit_size`, and the buffer can also hold up to
        // one 8 KiB read of the next RPC.
        let control_size = rpc.encoded_len();
        let frame_size = rpc.encode_length_delimited_to_vec().len();
        let read_buffer_size = frame_size + GOSSIPSUB_READ_BUFFER_SLACK;
        let fits = control_size <= GOSSIPSUB_MAX_CONTROL_MESSAGE_SIZE
            && read_buffer_size <= GOSSIPSUB_MAX_TRANSMIT_SIZE;
        assert_eq!(fits, expected_to_fit);
    }

    fn random_withdrawal_id<R: rand::Rng>(rng: &mut R) -> QualifiedRequestId {
        QualifiedRequestId {
            request_id: 1,
            txid: fake::Faker.fake_with_rng(rng),
            block_hash: fake::Faker.fake_with_rng(rng),
        }
    }

    fn signed_presign(private_key: &PrivateKey, withdrawals: &[QualifiedRequestId]) -> Msg {
        let presign = BitcoinPreSignRequest {
            request_package: vec![TxRequestIds {
                deposits: Vec::new(),
                withdrawals: withdrawals.to_vec(),
            }],
            fee_rate: 1.0,
            last_fees: None,
        };
        SignerMessage {
            bitcoin_chain_tip: BitcoinBlockHash::from([1; 32]),
            payload: Payload::BitcoinPreSignRequest(presign),
        }
        .sign_ecdsa(private_key)
    }

    /// A distinct signed message of about 200 bytes.
    fn small_message<R: rand::Rng>(rng: &mut R, private_key: &PrivateKey) -> Msg {
        signed_presign(private_key, &[random_withdrawal_id(rng)])
    }

    /// A signed presign request that encodes to exactly `data_len` bytes.
    fn signed_message_with_len<R>(rng: &mut R, private_key: &PrivateKey, data_len: usize) -> Msg
    where
        R: rand::Rng,
    {
        let withdrawal = random_withdrawal_id(rng);
        let sign = |withdrawals: &[QualifiedRequestId]| {
            let msg = signed_presign(private_key, withdrawals);
            let len = proto::Signed::from(msg.clone()).encoded_len();
            (msg, len)
        };

        // Each withdrawal adds at least one byte.
        let mut withdrawals = Vec::new();
        for _ in 0..data_len {
            withdrawals.push(withdrawal.clone());
            if sign(&withdrawals).1 > data_len {
                withdrawals.pop();
                break;
            }
        }

        // A request ID of 1 << (7 * k) encodes in k more bytes than 1.
        for index in 0..withdrawals.len() {
            let missing = data_len - sign(&withdrawals).1;
            if missing == 0 {
                break;
            }
            withdrawals[index].request_id = 1 << (7 * missing.min(9));
        }

        let (msg, len) = sign(&withdrawals);
        assert_eq!(len, data_len);
        msg
    }

    /// A swarm admitting only `allowed`, for the test to drive by hand.
    fn manual_swarm(
        private_key: &PrivateKey,
        allowed: &[PublicKey],
        max_transmit_size: usize,
    ) -> Swarm<SignerBehavior> {
        let state = Arc::new(SignerState::default());
        for public_key in allowed {
            state.current_signer_set().add_signer(*public_key);
        }
        let swarm = SignerSwarmBuilder::new(private_key)
            .enable_mdns(false)
            .enable_kademlia(false)
            .enable_autonat(false)
            .enable_memory_transport(true)
            .with_initial_bootstrap_delay(Duration::MAX)
            .with_max_transmit_size(max_transmit_size)
            .with_signer_state(state)
            .build()
            .unwrap();
        let mut swarm = Arc::into_inner(swarm.swarm).unwrap().into_inner();
        swarm.behaviour_mut().gossipsub.subscribe(&TOPIC).unwrap();
        swarm
    }

    /// A signer on `addr` that runs the production event loop and admits only `allowed`.
    fn start_signer(
        private_key: PrivateKey,
        allowed: &[PublicKey],
        addr: Multiaddr,
    ) -> (
        impl Context + 'static,
        tokio::task::JoinHandle<Result<(), SignerSwarmError>>,
    ) {
        let ctx = TestContext::builder()
            .with_in_memory_storage()
            .with_mocked_clients()
            .with_private_key(private_key)
            .build();
        for public_key in allowed {
            ctx.state().current_signer_set().add_signer(*public_key);
        }
        let mut swarm = SignerSwarmBuilder::new(&private_key)
            .enable_mdns(false)
            .enable_kademlia(false)
            .enable_autonat(false)
            .enable_memory_transport(true)
            .with_initial_bootstrap_delay(Duration::MAX)
            .add_listen_endpoint(addr)
            .with_signer_state(ctx.state().clone())
            .build()
            .unwrap();
        let task_ctx = ctx.clone();
        let task = tokio::spawn(async move { swarm.start(&task_ctx).await });
        (ctx, task)
    }

    async fn stop_signer(
        ctx: &impl Context,
        task: tokio::task::JoinHandle<Result<(), SignerSwarmError>>,
    ) {
        ctx.get_termination_handle().signal_shutdown();
        tokio::time::timeout(Duration::from_secs(5), task)
            .await
            .expect("swarm did not stop")
            .expect("swarm task panicked")
            .expect("swarm failed");
    }

    /// Polls `swarm` until `stop` matches an event or `timeout` passes.
    async fn poll_until<F>(
        swarm: &mut Swarm<SignerBehavior>,
        timeout: Duration,
        mut stop: F,
    ) -> Option<SwarmEvent<SignerBehaviorEvent>>
    where
        F: FnMut(&SwarmEvent<SignerBehaviorEvent>) -> bool,
    {
        let poll = async {
            loop {
                let event = swarm.select_next_some().await;
                if stop(&event) {
                    return event;
                }
            }
        };
        tokio::time::timeout(timeout, poll).await.ok()
    }

    /// Polls both swarms until `receiver` gets `want` or `timeout` passes, returning
    /// what it got.
    async fn receive_until(
        sender: &mut Swarm<SignerBehavior>,
        receiver: &mut Swarm<SignerBehavior>,
        want: Option<&[u8]>,
        timeout: Duration,
    ) -> Vec<Vec<u8>> {
        let mut received = Vec::new();
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            tokio::select! {
                _ = tokio::time::sleep_until(deadline) => return received,
                _ = sender.select_next_some() => {}
                event = receiver.select_next_some() => {
                    let SwarmEvent::Behaviour(SignerBehaviorEvent::Gossipsub(
                        gossipsub::Event::Message { message, .. },
                    )) = event else {
                        continue;
                    };
                    let done = want == Some(message.data.as_slice());
                    received.push(message.data);
                    if done {
                        return received;
                    }
                }
            }
        }
    }

    /// The relay constants cover real frames, and `InlineKeyOnly` drops only keyed messages.
    #[test]
    fn relayed_frames_stay_within_the_relay_overhead() {
        let mut rng = get_rng();

        let largest_presign = construct_large_signer_message(&mut rng).encoded_len();
        more_asserts::assert_le!(largest_presign, GOSSIPSUB_MAX_RELAY_DATA_SIZE);

        // Strict DER signatures are at most 72 bytes.
        for signature_len in 0..=72 {
            let source: PeerId = PublicKey::from_private_key(&PrivateKey::new(&mut rng)).into();
            // Length varints are 3 bytes from 16 KiB up.
            let mut data = vec![0; rng.gen_range(16_384..=GOSSIPSUB_MAX_TRANSMIT_SIZE)];
            rng.fill_bytes(&mut data);
            let mut signature = vec![0; signature_len];
            rng.fill_bytes(&mut signature);
            let raw = gossipsub::RawMessage {
                source: Some(source),
                data,
                sequence_number: Some(rng.next_u64()),
                topic: TOPIC.hash(),
                signature: Some(signature),
                key: None,
                validated: false,
            };

            // A relayed message is one `Rpc { publish: [message] }` frame with a length prefix.
            let message_len = raw.raw_protobuf_len();
            let rpc_len = 1 + prost::encoding::encoded_len_varint(message_len as u64) + message_len;
            let frame_len = prost::encoding::encoded_len_varint(rpc_len as u64) + rpc_len;
            more_asserts::assert_le!(frame_len, raw.data.len() + GOSSIPSUB_RELAY_FRAME_OVERHEAD);

            assert!(InlineKeyOnly.inbound_transform(raw.clone()).is_ok());
            let mut key = vec![0; rng.gen_range(1..=60 * 1024)];
            rng.fill_bytes(&mut key);
            let padded = gossipsub::RawMessage { key: Some(key), ..raw };
            assert!(InlineKeyOnly.inbound_transform(padded).is_err());
        }
    }

    /// A signer relays verified messages up to the relay limit and only processes longer ones.
    #[test_log::test(tokio::test)]
    async fn signers_relay_only_messages_within_the_relay_limit() {
        let mut rng = get_rng();
        let origin_key = PrivateKey::new(&mut rng);
        let relay_key = PrivateKey::new(&mut rng);
        let receiver_key = PrivateKey::new(&mut rng);
        let origin_public_key = PublicKey::from_private_key(&origin_key);
        let relay_public_key = PublicKey::from_private_key(&relay_key);
        let receiver_public_key = PublicKey::from_private_key(&receiver_key);

        // The origin and the receiver connect only through the relay.
        let relay_addr = Multiaddr::random_memory(&mut rng);
        let allowed = [origin_public_key, receiver_public_key];
        let (ctx, task) = start_signer(relay_key, &allowed, relay_addr.clone());
        let mut origin = manual_swarm(
            &origin_key,
            &[relay_public_key],
            GOSSIPSUB_MAX_TRANSMIT_SIZE,
        );
        // A receiver's effective limit when its read buffer holds the next RPC.
        let mut receiver = manual_swarm(
            &receiver_key,
            &[relay_public_key],
            GOSSIPSUB_MAX_TRANSMIT_SIZE - GOSSIPSUB_READ_BUFFER_SLACK,
        );
        for swarm in [&mut origin, &mut receiver] {
            let dial = DialOpts::unknown_peer_id().address(relay_addr.clone());
            swarm.dial(dial.build()).unwrap();
        }
        // The relay grafts both peers into its mesh on a heartbeat.
        receive_until(&mut origin, &mut receiver, None, Duration::from_secs(3)).await;

        let mut signals = ctx.get_signal_receiver();
        let at_limit =
            signed_message_with_len(&mut rng, &origin_key, GOSSIPSUB_MAX_RELAY_DATA_SIZE);
        let over_limit =
            signed_message_with_len(&mut rng, &origin_key, GOSSIPSUB_MAX_RELAY_DATA_SIZE + 1);
        let small = small_message(&mut rng, &origin_key);
        let [at_limit_data, over_limit_data, small_data] = [&at_limit, &over_limit, &small]
            .map(|msg| proto::Signed::from(msg.clone()).encode_to_vec());

        let gossipsub = &mut origin.behaviour_mut().gossipsub;
        gossipsub
            .publish(TOPIC.hash(), at_limit_data.clone())
            .unwrap();
        let timeout = Duration::from_secs(5);
        let want = Some(at_limit_data.as_slice());
        let received = receive_until(&mut origin, &mut receiver, want, timeout).await;
        assert_eq!(received, vec![at_limit_data]);

        // Messages are handled in order, so a relayed `over_limit` would arrive before `small`.
        let gossipsub = &mut origin.behaviour_mut().gossipsub;
        gossipsub.publish(TOPIC.hash(), over_limit_data).unwrap();
        gossipsub.publish(TOPIC.hash(), small_data.clone()).unwrap();
        let want = Some(small_data.as_slice());
        let received = receive_until(&mut origin, &mut receiver, want, timeout).await;
        assert_eq!(received, vec![small_data]);

        let mut processed = Vec::new();
        while let Ok(signal) = signals.try_recv() {
            if let SignerSignal::Event(SignerEvent::P2P(P2PEvent::MessageReceived(msg))) = signal {
                processed.push(*msg);
            }
        }
        assert_eq!(processed, vec![at_limit, over_limit, small]);

        stop_signer(&ctx, task).await;
    }

    /// A signer disconnects a peer that stopped reading, and a new connection delivers again.
    #[test_log::test(tokio::test)]
    async fn signers_disconnect_peers_that_stop_reading() {
        let mut rng = get_rng();
        let sender_key = PrivateKey::new(&mut rng);
        let receiver_key = PrivateKey::new(&mut rng);
        let sender_public_key = PublicKey::from_private_key(&sender_key);
        let receiver_public_key = PublicKey::from_private_key(&receiver_key);
        let sender_peer_id: PeerId = sender_public_key.into();

        let sender_addr = Multiaddr::random_memory(&mut rng);
        let (ctx, task) = start_signer(sender_key, &[receiver_public_key], sender_addr.clone());
        let mut network = P2PNetwork::new(&ctx);

        // A frame over this limit makes the receiver drop its inbound stream.
        let receiver_max_transmit_size = 16 * 1024;
        let mut receiver = manual_swarm(
            &receiver_key,
            &[sender_public_key],
            receiver_max_transmit_size,
        );
        let is_sender_subscribed = |event: &SwarmEvent<SignerBehaviorEvent>| {
            matches!(
                event,
                SwarmEvent::Behaviour(SignerBehaviorEvent::Gossipsub(
                    gossipsub::Event::Subscribed { peer_id, .. }
                )) if *peer_id == sender_peer_id
            )
        };
        let is_sender_closed = |event: &SwarmEvent<SignerBehaviorEvent>| {
            matches!(
                event,
                SwarmEvent::ConnectionClosed { peer_id, num_established: 0, .. }
                    if *peer_id == sender_peer_id
            )
        };
        let dial = || {
            DialOpts::unknown_peer_id()
                .address(sender_addr.clone())
                .build()
        };

        receiver.dial(dial()).unwrap();
        let timeout = Duration::from_secs(5);
        poll_until(&mut receiver, timeout, is_sender_subscribed)
            .await
            .expect("sender never subscribed");
        // Let the sender see our subscription too.
        poll_until(&mut receiver, Duration::from_secs(1), |_| false).await;

        let too_large =
            signed_message_with_len(&mut rng, &sender_key, 2 * receiver_max_transmit_size);
        network.broadcast(too_large).await.unwrap();

        // Each publish adds two signals and the bus holds 1024.
        let max_published = 20_000;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(60);
        let mut published = 0;
        let mut published_bytes = 0;
        let mut closed = false;
        while !closed && published < max_published && tokio::time::Instant::now() < deadline {
            for _ in 0..200 {
                let msg = small_message(&mut rng, &sender_key);
                published_bytes += proto::Signed::from(msg.clone()).encoded_len();
                network.broadcast(msg).await.unwrap();
                published += 1;
            }
            let poll = Duration::from_millis(50);
            closed = poll_until(&mut receiver, poll, is_sender_closed)
                .await
                .is_some();
        }
        assert!(
            closed,
            "the sender kept the link after {published} messages of {published_bytes} bytes"
        );
        tracing::info!(
            published,
            published_bytes,
            "the sender disconnected the receiver"
        );

        // Redial after the next heartbeat, which reports the old connection's failures.
        poll_until(&mut receiver, Duration::from_millis(1500), |_| false).await;
        receiver.dial(dial()).unwrap();
        poll_until(&mut receiver, timeout, is_sender_subscribed)
            .await
            .expect("sender never subscribed again");
        poll_until(&mut receiver, Duration::from_secs(1), |_| false).await;

        let after = small_message(&mut rng, &sender_key);
        let after_data = proto::Signed::from(after.clone()).encode_to_vec();
        network.broadcast(after).await.unwrap();
        let is_after = |event: &SwarmEvent<SignerBehaviorEvent>| {
            matches!(
                event,
                SwarmEvent::Behaviour(SignerBehaviorEvent::Gossipsub(
                    gossipsub::Event::Message { message, .. }
                )) if message.data == after_data
            )
        };
        poll_until(&mut receiver, timeout, is_after)
            .await
            .expect("the new connection did not deliver");

        stop_signer(&ctx, task).await;
    }

    /// A peer that stops reading for a few seconds keeps its link and every relayed message.
    #[test_log::test(tokio::test)]
    async fn signers_keep_peers_that_pause_briefly() {
        let mut rng = get_rng();
        let origin_key = PrivateKey::new(&mut rng);
        let relay_key = PrivateKey::new(&mut rng);
        let receiver_key = PrivateKey::new(&mut rng);
        let origin_public_key = PublicKey::from_private_key(&origin_key);
        let relay_public_key = PublicKey::from_private_key(&relay_key);
        let receiver_public_key = PublicKey::from_private_key(&receiver_key);
        let relay_peer_id: PeerId = relay_public_key.into();

        // The origin and the receiver connect only through the relay.
        let relay_addr = Multiaddr::random_memory(&mut rng);
        let allowed = [origin_public_key, receiver_public_key];
        let (ctx, task) = start_signer(relay_key, &allowed, relay_addr.clone());
        let mut origin = manual_swarm(
            &origin_key,
            &[relay_public_key],
            GOSSIPSUB_MAX_TRANSMIT_SIZE,
        );
        let mut receiver = manual_swarm(
            &receiver_key,
            &[relay_public_key],
            GOSSIPSUB_MAX_TRANSMIT_SIZE,
        );
        for swarm in [&mut origin, &mut receiver] {
            let dial = DialOpts::unknown_peer_id().address(relay_addr.clone());
            swarm.dial(dial.build()).unwrap();
        }
        receive_until(&mut origin, &mut receiver, None, Duration::from_secs(3)).await;

        // About 850 KB, more than the yamux window, so relays queue while the receiver pauses.
        let published: Vec<Vec<u8>> = (0..40)
            .map(|_| {
                let withdrawals: Vec<_> =
                    (0..250).map(|_| random_withdrawal_id(&mut rng)).collect();
                proto::Signed::from(signed_presign(&origin_key, &withdrawals)).encode_to_vec()
            })
            .collect();
        for data in &published {
            let gossipsub = &mut origin.behaviour_mut().gossipsub;
            gossipsub.publish(TOPIC.hash(), data.clone()).unwrap();
        }
        // Longer than gossipsub's 1 s default forward deadline.
        poll_until(&mut origin, Duration::from_millis(2500), |_| false).await;

        let mut received = Vec::new();
        let stopped_by = poll_until(&mut receiver, Duration::from_secs(5), |event| match event {
            SwarmEvent::Behaviour(SignerBehaviorEvent::Gossipsub(gossipsub::Event::Message {
                message,
                ..
            })) => {
                received.push(message.data.clone());
                received.len() == published.len()
            }
            SwarmEvent::ConnectionClosed { peer_id, .. } => *peer_id == relay_peer_id,
            _ => false,
        })
        .await;
        assert!(
            !matches!(stopped_by, Some(SwarmEvent::ConnectionClosed { .. })),
            "the relay disconnected the receiver after {} messages",
            received.len()
        );
        assert_eq!(received.len(), published.len());
        assert!(
            received == published,
            "relayed messages changed or reordered"
        );

        stop_signer(&ctx, task).await;
    }
}
