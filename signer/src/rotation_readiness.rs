//! # Rotation readiness event loop
//!
//! This loop is used to handle the signer's readiness protocol during a
//! key rotation. It broadcasts readiness at each Bitcoin block whenever it
//! detects that the signer set from the config doesn't match the
//! registry's. It also records peer readiness for signer peers.
//!
//! The information stored here is used when validating a proposed key
//! rotation contract call.

use futures::StreamExt as _;

use crate::ROTATION_READINESS_WINDOW;
use crate::context::Context;
use crate::context::P2PEvent;
use crate::context::RotationReadinessEvent;
use crate::context::SignerCommand;
use crate::context::SignerEvent;
use crate::context::SignerSignal;
use crate::ecdsa::SignEcdsa as _;
use crate::ecdsa::Signed;
use crate::error::Error;
use crate::keys::PrivateKey;
use crate::message::Payload;
use crate::message::RotationReadiness;
use crate::message::SignerMessage;
use crate::network::MessageTransfer;
use crate::storage::DbRead as _;
use crate::storage::model::BitcoinBlockRef;

/// Count us and peers whose latest readiness message for our key set is at
/// a stored Bitcoin block within the readiness window ending at
/// `chain_tip`.
pub async fn num_ready_signers<C>(ctx: &C, chain_tip: &BitcoinBlockRef) -> Result<usize, Error>
where
    C: Context,
{
    let state = ctx.state();
    let db = ctx.get_storage();
    let oldest_height = chain_tip
        .block_height
        .saturating_sub(ROTATION_READINESS_WINDOW - 1);

    let mut num_ready = usize::from(state.configured_key_set_id().is_some());
    for (block_hash, num_signers) in state.rotation_readiness_tips() {
        let block = db.get_bitcoin_block(&block_hash).await?;
        if block.is_some_and(|block| block.block_height >= oldest_height) {
            num_ready += num_signers;
        }
    }
    Ok(num_ready)
}

/// Broadcasts and records rotation readiness.
#[derive(Debug)]
pub struct RotationReadinessEventLoop<C, N> {
    /// The signer context.
    pub context: C,
    /// Interface to the signer network.
    pub network: N,
    /// Private key of the signer for network communication.
    pub signer_private_key: PrivateKey,
}

/// Select signals for the readiness loop.
fn run_loop_message_filter(signal: &SignerSignal) -> bool {
    match signal {
        SignerSignal::Event(SignerEvent::P2P(P2PEvent::MessageReceived(msg))) => {
            matches!(msg.payload, Payload::RotationReadiness(_))
        }
        SignerSignal::Command(SignerCommand::Shutdown)
        | SignerSignal::Event(SignerEvent::BitcoinBlockObserved(_)) => true,
        _ => false,
    }
}

impl<C, N> RotationReadinessEventLoop<C, N>
where
    C: Context,
    N: MessageTransfer,
{
    /// Run the rotation readiness event loop.
    #[tracing::instrument(skip_all, name = "rotation-readiness")]
    pub async fn run(mut self) -> Result<(), Error> {
        let mut signal_stream = self.context.as_signal_stream(run_loop_message_filter);
        // We are subscribed now, so signals sent after this one reach us.
        self.context
            .signal(RotationReadinessEvent::EventLoopStarted.into())?;

        while let Some(signal) = signal_stream.next().await {
            match signal {
                SignerSignal::Command(SignerCommand::Shutdown) => break,
                SignerSignal::Event(SignerEvent::BitcoinBlockObserved(chain_tip)) => {
                    if let Err(error) = self.send_rotation_readiness(&chain_tip).await {
                        tracing::warn!(%error, "could not send our rotation readiness");
                    }
                }
                SignerSignal::Event(SignerEvent::P2P(P2PEvent::MessageReceived(msg))) => {
                    self.record_rotation_readiness(&msg);
                }
                _ => {}
            }
        }

        tracing::info!("rotation readiness event loop has been stopped");
        Ok(())
    }

    /// Broadcast readiness while our key set differs from the registry.
    #[tracing::instrument(skip_all, fields(
        bitcoin_tip_hash = %chain_tip.block_hash,
        bitcoin_tip_height = %chain_tip.block_height,
    ))]
    async fn send_rotation_readiness(&mut self, chain_tip: &BitcoinBlockRef) -> Result<(), Error> {
        let config = &self.context.config().signer;
        let state = self.context.state();
        let Some(key_set_id) = state.configured_key_set_id() else {
            return Ok(());
        };
        let registry_matches = state.registry_signer_set_info().is_some_and(|info| {
            info.matches(
                &config.bootstrap_signing_set,
                config.bootstrap_signatures_required,
            )
        });
        if !config.is_dkg_disabled(chain_tip.block_height) || registry_matches {
            return Ok(());
        }

        tracing::info!(%key_set_id, "sending our rotation readiness");
        let readiness = RotationReadiness {
            key_set_id,
            chain_tip_height: chain_tip.block_height,
        };
        let msg = Payload::from(readiness)
            .to_message(chain_tip.block_hash)
            .sign_ecdsa(&self.signer_private_key);

        self.network.broadcast(msg).await
    }

    /// Record a peer's readiness message.
    #[tracing::instrument(skip_all, fields(
        sender = %msg.signer_public_key,
        bitcoin_tip_hash = %msg.bitcoin_chain_tip,
    ))]
    fn record_rotation_readiness(&self, msg: &Signed<SignerMessage>) {
        let Payload::RotationReadiness(readiness) = &msg.payload else {
            return;
        };
        let chain_tip = BitcoinBlockRef {
            block_hash: msg.bitcoin_chain_tip,
            block_height: readiness.chain_tip_height,
        };
        tracing::info!(key_set_id = %readiness.key_set_id, "received rotation readiness");
        self.context.state().record_rotation_readiness(
            msg.signer_public_key,
            chain_tip,
            readiness.key_set_id,
        );
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::collections::HashMap;
    use std::time::Duration;

    use fake::Fake as _;
    use fake::Faker;

    use super::*;
    use crate::keys::PublicKey;
    use crate::network::InMemoryNetwork;
    use crate::stacks::api::SignerSetInfo;
    use crate::storage::DbWrite as _;
    use crate::storage::model::BitcoinBlock;
    use crate::storage::model::BitcoinBlockHash;
    use crate::testing;
    use crate::testing::context::*;

    /// Cases for readiness broadcasts.
    #[derive(Debug, Clone, Copy)]
    enum ReadinessCase {
        /// A member sees a different registry threshold after DKG ends.
        RegistryDiffers,
        /// A member sees the configured set in the registry.
        RegistryMatches,
        /// DKG remains enabled.
        DkgEnabled,
    }

    /// Broadcast only after DKG ends and before rotation.
    #[test_case::test_case(ReadinessCase::RegistryDiffers, true; "registry differs")]
    #[test_case::test_case(ReadinessCase::RegistryMatches, false; "registry matches")]
    #[test_case::test_case(ReadinessCase::DkgEnabled, false; "dkg enabled")]
    #[tokio::test]
    async fn rotation_readiness_is_sent_only_while_a_rotation_is_due(
        case: ReadinessCase,
        should_send: bool,
    ) {
        let mut rng = testing::get_rng();
        let private_key = PrivateKey::new(&mut rng);
        let public_key = PublicKey::from_private_key(&private_key);

        let signer_set: BTreeSet<PublicKey> =
            std::iter::repeat_with(|| Faker.fake_with_rng(&mut rng))
                .take(2)
                .chain([public_key])
                .collect();
        let dkg_disable_height = match case {
            ReadinessCase::DkgEnabled => u64::MAX,
            _ => 0,
        };

        let context = TestContext::builder()
            .with_in_memory_storage()
            .with_mocked_clients()
            .modify_settings(|settings| {
                settings.signer.private_key = private_key;
                settings.signer.v2_signing_block_height = Some(0_u64.into());
                settings.signer.dkg_disable_block_height = Some(dkg_disable_height.into());
                settings.signer.bootstrap_signing_set = signer_set.clone();
                settings.signer.bootstrap_signatures_required = 2;
            })
            .build();
        let registry_threshold = match case {
            ReadinessCase::RegistryMatches => 2,
            _ => 3,
        };
        context
            .state()
            .update_registry_signer_set_info(SignerSetInfo {
                aggregate_key: Faker.fake_with_rng(&mut rng),
                signer_set: signer_set.clone(),
                signatures_required: registry_threshold,
            });

        let network = InMemoryNetwork::new();
        let mut peer = network.connect();
        let mut event_loop = RotationReadinessEventLoop {
            context,
            network: network.connect(),
            signer_private_key: private_key,
        };

        let chain_tip: BitcoinBlockRef = Faker.fake_with_rng(&mut rng);
        event_loop
            .send_rotation_readiness(&chain_tip)
            .await
            .unwrap();

        let received = tokio::time::timeout(Duration::from_millis(200), peer.receive()).await;
        if should_send {
            let msg = received.expect("the peer got nothing").unwrap();
            let expected = RotationReadiness {
                key_set_id: event_loop.context.state().configured_key_set_id().unwrap(),
                chain_tip_height: chain_tip.block_height,
            };
            assert_eq!(msg.signer_public_key, public_key);
            assert_eq!(msg.bitcoin_chain_tip, chain_tip.block_hash);
            assert_eq!(msg.inner.payload, Payload::RotationReadiness(expected));
        } else {
            assert!(received.is_err(), "the peer got a message");
        }
    }

    /// The running event loop records a peer's readiness message.
    #[tokio::test]
    async fn received_rotation_readiness_is_recorded() {
        let mut rng = testing::get_rng();
        let context = TestContext::builder()
            .with_in_memory_storage()
            .with_mocked_clients()
            .build();
        let state = context.state().clone();

        let network = InMemoryNetwork::new();
        let event_loop = RotationReadinessEventLoop {
            context: context.clone(),
            network: network.connect(),
            signer_private_key: context.config().signer.private_key,
        };
        let mut signals = context.get_signal_receiver();
        let handle = tokio::spawn(event_loop.run());
        let started = SignerSignal::from(RotationReadinessEvent::EventLoopStarted);
        let wait_for_start = async { while signals.recv().await.unwrap() != started {} };
        tokio::time::timeout(Duration::from_secs(5), wait_for_start)
            .await
            .unwrap();

        let message_tip: BitcoinBlockRef = Faker.fake_with_rng(&mut rng);
        let readiness = RotationReadiness {
            key_set_id: state.configured_key_set_id().unwrap(),
            chain_tip_height: message_tip.block_height,
        };
        let peer_key = PrivateKey::new(&mut rng);
        let msg = Payload::from(readiness)
            .to_message(message_tip.block_hash)
            .sign_ecdsa(&peer_key);

        context
            .signal(SignerEvent::P2P(P2PEvent::MessageReceived(Box::new(msg))).into())
            .unwrap();
        context
            .signal(SignerSignal::Command(SignerCommand::Shutdown))
            .unwrap();
        tokio::time::timeout(Duration::from_secs(5), handle)
            .await
            .unwrap()
            .unwrap()
            .unwrap();

        let expected = HashMap::from([(message_tip.block_hash, 1)]);
        assert_eq!(state.rotation_readiness_tips(), expected);
    }

    /// Readiness cases for the counting test.
    #[derive(Debug, Clone, Copy)]
    enum Vote {
        /// For our key set, at the chain tip this many blocks back.
        BlocksBack(u64),
        /// For our key set, at a stored block off the canonical chain.
        ForkBlock,
        /// For our key set, at a stored block above the chain tip.
        AboveChainTip,
        /// For our key set, at a block that we have not stored.
        UnknownBlock,
        /// For another key set.
        OtherKeySet,
    }

    /// Count matching messages at stored blocks within the window.
    #[test_case::test_case(Vote::BlocksBack(0), 1; "at the chain tip")]
    #[test_case::test_case(Vote::BlocksBack(ROTATION_READINESS_WINDOW - 1), 1; "oldest in the window")]
    #[test_case::test_case(Vote::BlocksBack(ROTATION_READINESS_WINDOW), 0; "before the window")]
    #[test_case::test_case(Vote::ForkBlock, 1; "at a fork block")]
    #[test_case::test_case(Vote::AboveChainTip, 1; "above the chain tip")]
    #[test_case::test_case(Vote::UnknownBlock, 0; "at an unknown block")]
    #[test_case::test_case(Vote::OtherKeySet, 0; "for another key set")]
    #[tokio::test]
    async fn num_ready_signers_counts_recent_messages_for_our_key_set(
        vote: Vote,
        num_ready_peers: usize,
    ) {
        let mut rng = testing::get_rng();
        let context = TestContext::builder()
            .with_in_memory_storage()
            .with_mocked_clients()
            .build();
        let state = context.state();
        let db = context.get_storage_mut();

        let mut blocks: Vec<BitcoinBlock> = Vec::new();
        let mut parent_hash: BitcoinBlockHash = Faker.fake_with_rng(&mut rng);
        for height in 100..=101 + ROTATION_READINESS_WINDOW {
            let block = BitcoinBlock {
                block_hash: Faker.fake_with_rng(&mut rng),
                block_height: height.into(),
                parent_hash,
            };
            db.write_bitcoin_block(&block).await.unwrap();
            parent_hash = block.block_hash;
            blocks.push(block);
        }
        // Check at the block below our newest, as a validator might.
        let newest = blocks.pop().unwrap();
        let chain_tip = BitcoinBlockRef::from(blocks.last().unwrap());

        let key_set_id = state.configured_key_set_id().unwrap();
        let (message_tip, message_key_set_id) = match vote {
            Vote::BlocksBack(blocks_back) => {
                let block = &blocks[blocks.len() - 1 - blocks_back as usize];
                (BitcoinBlockRef::from(block), key_set_id)
            }
            Vote::ForkBlock => {
                let fork = BitcoinBlock {
                    block_hash: Faker.fake_with_rng(&mut rng),
                    block_height: chain_tip.block_height,
                    parent_hash: blocks[blocks.len() - 2].block_hash,
                };
                db.write_bitcoin_block(&fork).await.unwrap();
                (BitcoinBlockRef::from(&fork), key_set_id)
            }
            Vote::AboveChainTip => (BitcoinBlockRef::from(&newest), key_set_id),
            Vote::UnknownBlock => (Faker.fake_with_rng(&mut rng), key_set_id),
            Vote::OtherKeySet => {
                let other: [u8; 32] = Faker.fake_with_rng(&mut rng);
                (chain_tip, other.into())
            }
        };

        // Two peers send the same message, so they share one lookup.
        for _ in 0..2 {
            let member: PublicKey = Faker.fake_with_rng(&mut rng);
            state.record_rotation_readiness(member, message_tip, message_key_set_id);
        }

        // Include our own readiness.
        let num_ready = num_ready_signers(&context, &chain_tip).await.unwrap();
        assert_eq!(num_ready, 1 + 2 * num_ready_peers);
    }
}
