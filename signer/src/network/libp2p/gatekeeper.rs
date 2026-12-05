//! LibP2P behaviour that gates connections to peers in the current signer
//! set. Placed first in [`super::swarm::SignerBehavior`] so its denial
//! fires during the connection-upgrade phase, before any other behaviour
//! records per-connection state.
//!
//! Pending inbound connections have no peer id yet, so they are capped per
//! source and per transport instead.
//!
//! The behaviour holds an [`Arc<SignerState>`] — the same handle the rest
//! of the signer shares — and reads the live signer set on each
//! connection. The set is `RwLock`-guarded internally, so updates made
//! anywhere else are observed here without any extra wiring.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::net::Ipv6Addr;
use std::sync::Arc;

use libp2p::Multiaddr;
use libp2p::PeerId;
use libp2p::core::Endpoint;
use libp2p::core::transport::PortUse;
use libp2p::multiaddr::Protocol;
use libp2p::swarm::ConnectionDenied;
use libp2p::swarm::ConnectionId;
use libp2p::swarm::FromSwarm;
use libp2p::swarm::ListenFailure;
use libp2p::swarm::NetworkBehaviour;
use libp2p::swarm::THandler;
use libp2p::swarm::THandlerInEvent;
use libp2p::swarm::ToSwarm;
use libp2p::swarm::behaviour::ConnectionEstablished;
use libp2p::swarm::dummy;

use super::MultiaddrExt as _;
use crate::context::SignerState;

/// Pending inbound cap per source and transport. A peer needs one or two.
pub(super) const MAX_PENDING_INBOUND_PER_SOURCE: usize = 4;

/// Pending inbound cap per transport, far above any signer set.
const MAX_PENDING_INBOUND_PER_TRANSPORT: usize = 128;

/// Pending inbound cap for `connection_limits`, across all transports.
pub const MAX_PENDING_INBOUND_TOTAL: u32 = 256;

const _: () = assert!(
    MAX_PENDING_INBOUND_PER_TRANSPORT >= MAX_PENDING_INBOUND_PER_SOURCE,
    "a transport budget must admit at least one source's budget"
);
const _: () = assert!(
    MAX_PENDING_INBOUND_TOTAL as usize >= 2 * MAX_PENDING_INBOUND_PER_TRANSPORT,
    "connection_limits would deny before the gatekeeper's TCP and QUIC budgets fill"
);

/// Reason returned to libp2p when a peer is rejected. Surfaces in the
/// `ConnectionDenied` cause chain.
#[derive(Debug, thiserror::Error)]
#[error("peer {0} is not in the current signer set")]
pub struct PeerNotInSignerSet(pub PeerId);

/// Transport of a pending inbound connection, each with its own budget.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PendingTransport {
    /// Source address proven by the TCP handshake.
    Tcp,
    /// UDP source address, spoofable before the handshake.
    Quic,
}

/// Why a pending inbound connection was refused.
#[derive(Debug, thiserror::Error)]
pub enum PendingInboundLimit {
    /// The source's budget on this transport is full.
    #[error("{1} has too many pending inbound {0:?} connections")]
    PerSource(PendingTransport, IpAddr),
    /// The transport's budget is full.
    #[error("too many pending inbound {0:?} connections")]
    PerTransport(PendingTransport),
}

/// Behavior for allowing only signers to connect to the signer.
pub struct Behavior {
    /// The signer state to check against.
    state: Arc<SignerState>,
    /// Transport and source of each pending inbound connection, capped per transport.
    pending_inbound: BTreeMap<ConnectionId, (PendingTransport, IpAddr)>,
}

impl Behavior {
    /// Creates a new [`Behavior`] that admits only peers in the current signer
    /// set of the given shared state.
    pub fn new(state: Arc<SignerState>) -> Self {
        Self {
            state,
            pending_inbound: BTreeMap::new(),
        }
    }

    fn check(&self, peer_id: PeerId) -> Result<(), ConnectionDenied> {
        if self.state.current_signer_set().is_allowed_peer(&peer_id) {
            Ok(())
        } else {
            Err(ConnectionDenied::new(PeerNotInSignerSet(peer_id)))
        }
    }

    fn pending_source(addr: &Multiaddr) -> Option<(PendingTransport, IpAddr)> {
        let ip = addr.iter().find_map(|protocol| {
            if let Protocol::Ip4(ip) = protocol {
                return Some(IpAddr::V4(ip));
            }
            if let Protocol::Ip6(ip) = protocol {
                return Some(IpAddr::V6(ip));
            }
            None
        })?;
        let transport = if addr.is_quic() {
            PendingTransport::Quic
        } else {
            PendingTransport::Tcp
        };
        let source = match ip.to_canonical() {
            IpAddr::V4(ip) => IpAddr::V4(ip),
            IpAddr::V6(ip) => {
                let [a, b, c, d, ..] = ip.segments();
                IpAddr::V6(Ipv6Addr::new(a, b, c, d, 0, 0, 0, 0))
            }
        };
        Some((transport, source))
    }
}

impl NetworkBehaviour for Behavior {
    type ConnectionHandler = dummy::ConnectionHandler;
    type ToSwarm = std::convert::Infallible;

    fn handle_pending_inbound_connection(
        &mut self,
        connection_id: ConnectionId,
        _local_addr: &Multiaddr,
        remote_addr: &Multiaddr,
    ) -> Result<(), ConnectionDenied> {
        let Some((transport, source)) = Self::pending_source(remote_addr) else {
            return Ok(());
        };
        let same_transport = || {
            self.pending_inbound
                .values()
                .filter(|(pending, _)| *pending == transport)
        };
        if same_transport().count() >= MAX_PENDING_INBOUND_PER_TRANSPORT {
            let limit = PendingInboundLimit::PerTransport(transport);
            return Err(ConnectionDenied::new(limit));
        }
        let same_source = same_transport().filter(|(_, pending)| *pending == source);
        if same_source.count() >= MAX_PENDING_INBOUND_PER_SOURCE {
            let limit = PendingInboundLimit::PerSource(transport, source);
            return Err(ConnectionDenied::new(limit));
        }
        self.pending_inbound
            .insert(connection_id, (transport, source));
        assert!(
            self.pending_inbound.len() <= MAX_PENDING_INBOUND_TOTAL as usize,
            "the per-transport budgets bound the pending map"
        );
        Ok(())
    }

    fn handle_established_inbound_connection(
        &mut self,
        _connection_id: ConnectionId,
        peer_id: PeerId,
        _local_addr: &Multiaddr,
        _remote_addr: &Multiaddr,
    ) -> Result<THandler<Self>, ConnectionDenied> {
        self.check(peer_id)?;
        Ok(dummy::ConnectionHandler)
    }

    fn handle_established_outbound_connection(
        &mut self,
        _connection_id: ConnectionId,
        peer_id: PeerId,
        _address: &Multiaddr,
        _role_override: Endpoint,
        _port_use: PortUse,
    ) -> Result<THandler<Self>, ConnectionDenied> {
        self.check(peer_id)?;
        Ok(dummy::ConnectionHandler)
    }

    fn on_swarm_event(&mut self, event: FromSwarm) {
        // Every pending inbound connection ends in exactly one of these events.
        if let FromSwarm::ConnectionEstablished(ConnectionEstablished { connection_id, .. })
        | FromSwarm::ListenFailure(ListenFailure { connection_id, .. }) = event
        {
            self.pending_inbound.remove(&connection_id);
        }
    }

    fn on_connection_handler_event(
        &mut self,
        _peer_id: PeerId,
        _connection_id: ConnectionId,
        _event: libp2p::swarm::THandlerOutEvent<Self>,
    ) {
    }

    fn poll(
        &mut self,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<ToSwarm<Self::ToSwarm, THandlerInEvent<Self>>> {
        std::task::Poll::Pending
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use libp2p::core::ConnectedPoint;
    use libp2p::core::transport::PortUse;
    use libp2p::swarm::ListenError;
    use rand::Rng as _;
    use rand::rngs::StdRng;

    use crate::keys::PrivateKey;
    use crate::keys::PublicKey;
    use crate::testing::get_rng;

    use super::*;

    /// Generate a random public key / peer id pair using the given RNG.
    fn peer_id<R: rand::RngCore + ?Sized>(rng: &mut R) -> (PublicKey, PeerId) {
        let public_key = PublicKey::from_private_key(&PrivateKey::new(rng));
        (public_key, public_key.into())
    }

    /// Create a behavior with the given public key
    fn behaviour_allowing(public_key: PublicKey) -> Behavior {
        let state = Arc::new(SignerState::default());
        state.current_signer_set().add_signer(public_key);
        Behavior::new(state)
    }

    /// Test that the behavior allows an inbound connection from a peer in
    /// the signer set and rejects with the expected error peers who are
    /// not part of the signer set.
    #[test]
    fn admits_inbound_signer_and_rejects_others() {
        let mut rng = get_rng();
        let (allowed_key, allowed_peer) = peer_id(&mut rng);
        let (_, other_peer) = peer_id(&mut rng);
        let mut behaviour = behaviour_allowing(allowed_key);

        let conn = ConnectionId::new_unchecked(0);
        let addr = Multiaddr::empty();

        assert!(
            behaviour
                .handle_established_inbound_connection(conn, allowed_peer, &addr, &addr)
                .is_ok()
        );

        let denied = behaviour
            .handle_established_inbound_connection(conn, other_peer, &addr, &addr)
            .err()
            .expect("a non-signer must be rejected");
        assert!(denied.downcast::<PeerNotInSignerSet>().is_ok());
    }

    /// Test that the behavior allows an outbound connection from a peer in
    /// the signer set and rejects peers who are not.
    #[test]
    fn admits_outbound_signer_and_rejects_others() {
        let mut rng = get_rng();
        let (allowed_key, allowed_peer) = peer_id(&mut rng);
        let (_, other_peer) = peer_id(&mut rng);
        let mut behaviour = behaviour_allowing(allowed_key);

        let conn = ConnectionId::new_unchecked(0);
        let addr = Multiaddr::empty();

        assert!(
            behaviour
                .handle_established_outbound_connection(
                    conn,
                    allowed_peer,
                    &addr,
                    Endpoint::Dialer,
                    PortUse::New,
                )
                .is_ok()
        );

        assert!(
            behaviour
                .handle_established_outbound_connection(
                    conn,
                    other_peer,
                    &addr,
                    Endpoint::Dialer,
                    PortUse::New,
                )
                .is_err()
        );
    }

    /// Test that updates to the signer set in the state are reflected in
    /// the behavior.
    #[test]
    fn tracks_live_signer_set_updates() {
        let mut rng = get_rng();
        let (allowed_key, allowed_peer) = peer_id(&mut rng);
        let state = Arc::new(SignerState::default());
        let mut behaviour = Behavior::new(Arc::clone(&state));

        let conn = ConnectionId::new_unchecked(0);
        let addr = Multiaddr::empty();

        // Initially the set is empty, so the peer is rejected.
        assert!(
            behaviour
                .handle_established_inbound_connection(conn, allowed_peer, &addr, &addr)
                .is_err()
        );

        // Adding the signer to the shared state is observed without rebuilding
        // the behaviour.
        state.current_signer_set().add_signer(allowed_key);
        assert!(
            behaviour
                .handle_established_inbound_connection(conn, allowed_peer, &addr, &addr)
                .is_ok()
        );
    }

    const V4_SOURCES: u8 = 40;
    const V6_SOURCES: u8 = 40;

    const _: () = assert!(
        (V4_SOURCES as usize + V6_SOURCES as usize) * MAX_PENDING_INBOUND_PER_SOURCE
            > MAX_PENDING_INBOUND_PER_TRANSPORT,
        "the model test could never fill a transport budget"
    );

    #[derive(Debug, Clone, Copy, PartialEq)]
    enum Refusal {
        Source,
        Transport,
    }

    fn source_addr(rng: &mut StdRng, source: u8, quic: bool) -> Multiaddr {
        let ip = if source < V4_SOURCES {
            let ip = Ipv4Addr::new(203, 0, 113, source);
            if rng.gen_bool(0.5) {
                Protocol::Ip4(ip)
            } else {
                Protocol::Ip6(ip.to_ipv6_mapped())
            }
        } else {
            let mut host = || rng.gen_range(0..=u16::MAX);
            let (e, f, g, h) = (host(), host(), host(), host());
            Protocol::Ip6(Ipv6Addr::new(0x2001, 0xdb8, 0, source.into(), e, f, g, h))
        };
        let port = rng.gen_range(1..=u16::MAX);
        let addr = Multiaddr::empty().with(ip);
        if quic {
            addr.with(Protocol::Udp(port)).with(Protocol::QuicV1)
        } else {
            addr.with(Protocol::Tcp(port))
        }
    }

    /// Ends `id` as the swarm would: established or failed.
    fn resolve(behaviour: &mut Behavior, id: ConnectionId, established: bool, peer: PeerId) {
        let addr = Multiaddr::empty();
        if established {
            let endpoint = ConnectedPoint::Listener {
                local_addr: addr.clone(),
                send_back_addr: addr.clone(),
            };
            behaviour.on_swarm_event(FromSwarm::ConnectionEstablished(ConnectionEstablished {
                peer_id: peer,
                connection_id: id,
                endpoint: &endpoint,
                failed_addresses: &[],
                other_established: 0,
            }));
        } else {
            behaviour.on_swarm_event(FromSwarm::ListenFailure(ListenFailure {
                local_addr: &addr,
                send_back_addr: &addr,
                error: &ListenError::Aborted,
                connection_id: id,
                peer_id: None,
            }));
        }
    }

    /// Seeded model check against a per-transport, per-source reference, with
    /// random resolution order and stray events, checked after every step.
    #[test]
    fn pending_inbound_bound_matches_reference() {
        let mut rng = get_rng();
        let (_, peer) = peer_id(&mut rng);
        let mut behaviour = Behavior::new(Arc::new(SignerState::default()));
        let local: Multiaddr = "/ip4/198.51.100.2/tcp/4122".parse().unwrap();
        // Pending admitted connections: (id, is QUIC, source).
        let mut open: Vec<(ConnectionId, bool, u8)> = Vec::new();
        let mut refused_source = 0;
        let mut refused_transport = 0;

        for step in 0..20_000 {
            let id = ConnectionId::new_unchecked(step);
            let roll = rng.gen_range(0..10);
            if roll < 6 {
                let quic = rng.gen_bool(0.5);
                let source = rng.gen_range(0..V4_SOURCES + V6_SOURCES);
                let addr = source_addr(&mut rng, source, quic);

                let same_transport = open.iter().filter(|(_, open_quic, _)| *open_quic == quic);
                let expected =
                    if same_transport.clone().count() >= MAX_PENDING_INBOUND_PER_TRANSPORT {
                        Some(Refusal::Transport)
                    } else if same_transport.filter(|(.., s)| *s == source).count()
                        >= MAX_PENDING_INBOUND_PER_SOURCE
                    {
                        Some(Refusal::Source)
                    } else {
                        None
                    };

                let got = behaviour
                    .handle_pending_inbound_connection(id, &local, &addr)
                    .err()
                    .map(|denied| match denied.downcast::<PendingInboundLimit>() {
                        Ok(PendingInboundLimit::PerSource(..)) => Refusal::Source,
                        Ok(PendingInboundLimit::PerTransport(_)) => Refusal::Transport,
                        Err(other) => panic!("unexpected denial: {other:?}"),
                    });
                assert_eq!(got, expected, "step {step}: attempt from {addr}");

                match got {
                    None => open.push((id, quic, source)),
                    Some(Refusal::Source) => refused_source += 1,
                    Some(Refusal::Transport) => refused_transport += 1,
                }
                if got.is_some() {
                    // The swarm reports a refusal as a listen failure.
                    resolve(&mut behaviour, id, false, peer);
                }
            } else if roll < 9 {
                if !open.is_empty() {
                    let (id, ..) = open.swap_remove(rng.gen_range(0..open.len()));
                    resolve(&mut behaviour, id, rng.gen_bool(0.5), peer);
                }
            } else {
                let stray = ConnectionId::new_unchecked(rng.gen_range(0..=step));
                if !open.iter().any(|(open_id, ..)| *open_id == stray) {
                    resolve(&mut behaviour, stray, rng.gen_bool(0.5), peer);
                }
            }

            let mut expected: Vec<_> = open.iter().map(|(id, ..)| *id).collect();
            expected.sort();
            let tracked: Vec<_> = behaviour.pending_inbound.keys().copied().collect();
            assert_eq!(
                tracked, expected,
                "step {step}: tracked set differs from open set"
            );
        }

        assert!(refused_source > 0, "no attempt hit a source budget");
        assert!(refused_transport > 0, "no attempt hit a transport budget");

        for (id, ..) in open.drain(..) {
            resolve(&mut behaviour, id, false, peer);
        }
        assert!(behaviour.pending_inbound.is_empty());
    }
}
