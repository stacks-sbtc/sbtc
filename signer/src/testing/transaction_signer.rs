//! Test utilities for the transaction signer

use std::num::NonZeroUsize;
use std::time::Duration;

use crate::blocklist_client;
use crate::context::Context;
use crate::context::SignerEvent;
use crate::context::SignerSignal;
use crate::context::TxSignerEvent;
use crate::error::Error;
use crate::keys::PrivateKey;
use crate::network::MessageTransfer;
use crate::transaction_signer;
use crate::transaction_signer::BITCOIN_SIGN_REQUEST_LRU_SIZE;
use crate::transaction_signer::STACKS_SIGN_REQUEST_LRU_SIZE;

use lru::LruCache;
use tokio::sync::broadcast;
use tokio::time::error::Elapsed;

/// A test harness for the signer event loop.
pub struct TxSignerEventLoopHarness<Context, M> {
    context: Context,
    event_loop: EventLoop<Context, M>,
}

impl<Ctx, M> TxSignerEventLoopHarness<Ctx, M>
where
    Ctx: Context + 'static,
    M: MessageTransfer + Send + Sync + 'static,
{
    /// Create the test harness.
    pub fn create(
        context: Ctx,
        network: M,
        context_window: u16,
        signer_private_key: PrivateKey,
    ) -> Self {
        Self {
            event_loop: transaction_signer::TxSignerEventLoop {
                context: context.clone(),
                network,
                signer_private_key,
                context_window,
                wsts_state_machines: LruCache::new(NonZeroUsize::new(100).unwrap()),
                last_presign_block: None,
                stacks_sign_request: LruCache::new(STACKS_SIGN_REQUEST_LRU_SIZE),
                bitcoin_sign_request: LruCache::new(BITCOIN_SIGN_REQUEST_LRU_SIZE),
            },
            context,
        }
    }

    /// Start the event loop.
    pub fn start(self) -> RunningEventLoopHandle {
        tokio::spawn(async { self.event_loop.run().await });

        RunningEventLoopHandle {
            signal_rx: self.context.get_signal_receiver(),
        }
    }
}

/// A running event loop.
pub struct RunningEventLoopHandle {
    signal_rx: broadcast::Receiver<SignerSignal>,
}

impl RunningEventLoopHandle {
    /// Wait for `expected` instances of the given event `msg`, timing out after `timeout`.
    pub async fn wait_for_events(
        &mut self,
        msg: TxSignerEvent,
        expected: u16,
        timeout: Duration,
    ) -> Result<(), Elapsed> {
        let future = async {
            let mut n = 0;
            loop {
                if let Ok(SignerSignal::Event(SignerEvent::TxSigner(event))) =
                    self.signal_rx.recv().await
                {
                    if event == msg {
                        n += 1;
                    }

                    if n == expected {
                        return;
                    }
                }
            }
        };

        tokio::time::timeout(timeout, future).await
    }
}

type EventLoop<Context, M> = transaction_signer::TxSignerEventLoop<Context, M>;

impl blocklist_client::BlocklistChecker for () {
    async fn can_accept(&self, _address: &str) -> Result<bool, Error> {
        Ok(true)
    }
}
