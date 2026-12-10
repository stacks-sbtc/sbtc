#![doc = include_str!("../README.md")]

use std::num::NonZeroUsize;

pub mod api;
pub mod bitcoin;
pub mod block_observer;
pub mod blocklist_client;
pub mod codec;
pub mod config;
pub mod context;
pub mod dkg;
pub mod ecdsa;
pub mod emily_client;
pub mod error;
pub mod keys;
pub mod logging;
pub mod message;
pub mod metrics;
pub mod network;
pub mod proto;
pub mod request_decider;
pub mod rotation_readiness;
pub mod signature;
pub mod stacks;
pub mod storage;
#[cfg(any(test, feature = "testing"))]
pub mod testing;
pub mod transaction_coordinator;
pub mod transaction_signer;
pub mod util;
pub mod wsts_state_machine;

/// Package version
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// The maximum number of keys in the signers multi-sig wallet on Stacks.
///
/// There are a few practical limits on the maximum number of distinct
/// public keys:
/// 1. The maximum number of signatures allowed in a stacks transaction is
///    capped at u16::MAX, which is 65535.
/// 2. The maximum amount of data that can be sent as input into a clarity
///    contract call is capped at 1 MB. That limits the maximum number of
///    keys to ~31K.
/// 3. The signer bitmap in the clarity contract can take only 128 signers.
/// 4. The rotate-keys-wrapper public function in one of the clarity
///    contracts takes a maximum of 128 keys.
pub const MAX_KEYS: u16 = 128;

/// Each deposit has a reclaim script spend path that can be executed after
/// some "time". Right now this "time", the locktime, can only be
/// denominated in bitcoin blocks. Once locktime number of blocks have been
/// added to the blockchain after the deposit has been confirmed, the
/// depositor can reclaim the deposit transaction. Signers will not attempt
/// to sweep in the deposited funds if the number of blocks left is less
/// than or equal to this value.
///
/// If the current chain tip is at height 1000, the reclaim script on a
/// deposit can be spent on or after block 1001, and this constant value is
/// set to 1, then the signers WOULD NOT attempt to sweep the deposit. If
/// it were spendable on block 1002, then the signers WOULD attempt to sweep
/// the deposit.
pub const DEPOSIT_LOCKTIME_BLOCK_BUFFER: u16 = 3;

/// This is the capacity of the channel used for messages sent within the
/// signer.
pub const SIGNER_CHANNEL_CAPACITY: usize = 1024;

/// The maximum number of blocks that can be affected by a reorg on the
/// bitcoin blockchain. This is used when adding a buffer when searching
/// for the signers UTXO.
pub const MAX_REORG_BLOCK_COUNT: u64 = 10;

/// The maximum fee rate, in sats per vbyte, for a bitcoin transaction.
/// Transactions with a fee rate that exceeds this value will be rejected.
///
/// This value is about two times the max fee rate observed on bitcoin
/// mainnet.
pub const MAX_BITCOIN_FEE_RATE: f64 = 1000.0;

/// The minimum fee rate, in sats per vbyte, for a bitcoin transaction.
/// Transactions with a fee rate below this value will be rejected.
///
/// This value is below the default of bitcoin core's `minrelaytxfee`
/// setting, which is 1.0 sats/vB in bitcoin-core v25–v29 and was lowered
/// to 0.1 sats/vB in v30. We set it low to allow the sBTC signer network
/// to easily accommodate changes in our bitcoin node's mempool policy
/// without requiring a change to the signer binary.
///
/// <https://bitcoincore.org/en/releases/30.0/>
pub const MIN_BITCOIN_FEE_RATE: f64 = 0.001;

/// The range of valid fee rates for a bitcoin transaction.
pub const BITCOIN_FEE_RATE_RANGE: std::ops::RangeInclusive<f64> =
    MIN_BITCOIN_FEE_RATE..=MAX_BITCOIN_FEE_RATE;

/// The maximum number of sweep transactions that the signers can confirm
/// per block.
///
/// This is the default maximum number of transactions in a transaction
/// package in the bitcoin mempool. This value is configurable in bitcoin
/// core as the `limitancestorcount` and/or `limitdescendantcount` limits.
///
/// <https://github.com/bitcoin/bitcoin/blob/228aba2c4d9ac0b2ca3edd3c2cdf0a92e55f669b/doc/policy/mempool-limits.md>
/// <https://bitcoincore.reviews/21800>
/// <https://github.com/bitcoin/bitcoin/blob/v25.0/src/policy/policy.h#L58-L59>
pub const MAX_MEMPOOL_PACKAGE_TX_COUNT: u64 = 25;

/// The maximum number of deposit requests that may be included across all
/// transactions in one Bitcoin pre-sign request.
pub const MAX_DEPOSITS_PER_BITCOIN_PACKAGE: usize = 50;

/// The maximum number of Emily deposit requests the block observer
/// validates per bitcoin block
pub const MAX_DEPOSIT_VALIDATIONS_PER_BLOCK: usize = 100;

const _: () = assert!(
    MAX_DEPOSIT_VALIDATIONS_PER_BLOCK >= MAX_DEPOSITS_PER_BITCOIN_PACKAGE,
    "validating fewer deposits than a package sweeps would throttle sweeps"
);

/// The maximum number of v1 Bitcoin signing rounds retained in the replay
/// cache. This holds two full Bitcoin blocks, each containing at most 50
/// deposit inputs and 25 signer inputs: 2 * (50 + 25) = 150 sighashes.
pub const BITCOIN_SIGN_REQUEST_LRU_SIZE: NonZeroUsize = NonZeroUsize::new(
    2 * (MAX_DEPOSITS_PER_BITCOIN_PACKAGE + MAX_MEMPOOL_PACKAGE_TX_COUNT as usize),
)
.expect("the Bitcoin signing request cache size is non-zero");

/// The number of most recent Bitcoin blocks, including the chain tip, in
/// which a signer's readiness message counts.
pub const ROTATION_READINESS_WINDOW: u64 = 6;

/// Extra ready signers required beyond the threshold. This allows one
/// signer to go offline after rotation.
pub const ROTATION_READINESS_MARGIN: u16 = 1;

/// The default maximum number of deposit inputs per bitcoin transaction.
///
/// The default here is chosen so that there is a ~50% chance that the
/// signers finish signing all bitcoin inputs, before the arrival of the
/// next bitcoin block. This assumes signing rounds take ~16 seconds.
pub const DEFAULT_MAX_DEPOSITS_PER_BITCOIN_TX: u16 = 25;

/// This is the dust limit for deposits in the sBTC smart contracts.
/// Deposit amounts that is less than this amount will be rejected by the
/// smart contract.
pub const DEPOSIT_DUST_LIMIT: u64 = 546;

/// This is the max dust amount for a standard transaction using the
/// default `dustrelayfee` config setting from bitcoin core. The smart
/// contract has this dust limit as well, but we have our own to make sure
/// that we respect bitcoin's default dust limits even if the smart
/// contracts are updated and the check is removed.
///
/// See the following for more on the dustrelayfee:
/// https://github.com/bitcoin/bitcoin/blob/c242fa5be358150d83c2446896b6f4c45c6365e9/src/policy/policy.cpp#L26-L41
pub const WITHDRAWAL_DUST_LIMIT: u64 = 546;

/// The minimum number of consecutive Stacks blocks required in the tenure
/// that checkpoints a withdrawal request's ancestry.
///
/// Stacks signers reject an attempt to reorg a tenure that has more than
/// one globally accepted block. Requiring two blocks makes the checkpoint
/// independent of the timing exception that applies to one-block tenures.
/// Requiring a third block means that at least 70% of signer weight signed
/// a block built on the second block and therefore accepted a tenure with
/// more than one block. Withdrawal finality does not advance while
/// every new tenure contains fewer than this many blocks.
///
/// <https://github.com/stacks-network/stacks-core/blob/10474cdec9f9c0bdf05841b58cffc89cdad87a9b/stacks-signer/src/chainstate/mod.rs#L222-L235>
pub const WITHDRAWAL_FINALITY_MIN_STACKS_BLOCKS: i64 = 3;

/// The minimum number of canonical Bitcoin blocks required on top of a
/// withdrawal checkpoint tenure's anchor.
///
/// This is distinct from [`sbtc::WITHDRAWAL_MIN_CONFIRMATIONS`], which
/// determines when an old withdrawal sweep is no longer considered active.
pub const WITHDRAWAL_FINALITY_MIN_BITCOIN_BLOCKS: u64 = 4;

/// This is the number of bitcoin blocks that a withdrawal request will
/// remain live before it expires and is considered rejected.
///
/// This is the value suggested in
/// https://github.com/stacks-network/sbtc/issues/620.
pub const WITHDRAWAL_BLOCKS_EXPIRY: u64 = 24;

/// This is the number of bitcoin blocks prior to [`WITHDRAWAL_BLOCKS_EXPIRY`]
/// in which the coordinator will cease to include a withdrawal request in sweep
/// proposals.
///
/// This is the value in https://github.com/stacks-network/sbtc/issues/1363's
/// proposed "buffer for expiring requests" section.
pub const WITHDRAWAL_EXPIRY_BUFFER: u64 = 6;

/// This is the default maximum virtual size of a bitcoin transaction
/// package. This value is the default limit set in bitcoin core, and
/// corresponds to the `limitancestorsize` and/or `limitdescendantsize`
/// configurable limits.
///
/// <https://github.com/bitcoin/bitcoin/blob/228aba2c4d9ac0b2ca3edd3c2cdf0a92e55f669b/doc/policy/mempool-limits.md>
/// <https://bitcoincore.reviews/21800>
/// <https://github.com/bitcoin/bitcoin/blob/v25.0/src/policy/policy.h#L60-L61>
pub const MAX_MEMPOOL_PACKAGE_SIZE: u64 = 101000;

/// This is the maximum size of a bitcoin block in virtual bytes.
pub const MAX_BITCOIN_BLOCK_VSIZE: u64 = 1_000_000;

/// This is an upper bound on the number of signer state machines needed to
/// sign every input authorized by one Bitcoin pre-sign request while also
/// running DKG. Each transaction has one signer input, so a package can
/// authorize at most 50 deposit inputs and 25 signer inputs. We add one for
/// DKG and round up to the next power of two.
pub const MAX_SIGNER_STATE_MACHINES: u64 = (MAX_DEPOSITS_PER_BITCOIN_PACKAGE as u64)
    .saturating_add(MAX_MEMPOOL_PACKAGE_TX_COUNT)
    .saturating_add(1)
    .next_power_of_two();

/// This is the vsize of a signed key-spend taproot input on bitcoin, which
/// should be the smallest vsize that a signed taproot input could have on
/// bitcoin.
pub const MIN_BITCOIN_INPUT_VSIZE: u64 = 58;

/// The `max_transmit_size` configured on our libp2p-gossipsub behaviour.
/// This is the value passed to
/// [`gossipsub::ConfigBuilder::max_transmit_size`], and it controls the
/// maximum size of a published message, as well as the maximum size of a
/// received message.
///
/// ## Publish side
///
/// `Behaviour::publish` checks `data.len() > max_transmit_size` before
/// queuing the message. The check is against the raw application payload,
/// not the final wire frame. So our encoded `Signed<SignerMessage>` bytes
/// must stay within this limit.
///
/// Source (libp2p-gossipsub 0.49.3):
/// <https://github.com/libp2p/rust-libp2p/blob/84153a559bdbcb92a48413dd2a31035800cb882d/protocols/gossipsub/src/behaviour.rs#L574-L595>
///
/// ## Receive side
///
/// Inbound gossipsub frames are decoded by `quick-protobuf-codec`, whose
/// `max_len` is also set from `max_transmit_size`. This acts as a
/// frame-level limit: any single RPC frame (which carries one published
/// message) exceeding `max_len` is rejected by the codec before gossipsub
/// ever sees it. This check is against the full libp2p wire message size,
/// not just the part of the message that we've encoded. So our messages
/// need to stay well below the limit because libp2p adds in some
/// additional data.
///
/// Source (quick-protobuf-codec 0.3.1, decode rejects oversized frames):
/// <https://github.com/libp2p/rust-libp2p/blob/84153a559bdbcb92a48413dd2a31035800cb882d/protocols/gossipsub/src/protocol.rs#L134-L146>
/// <https://github.com/libp2p/rust-libp2p/blob/84153a559bdbcb92a48413dd2a31035800cb882d/protocols/gossipsub/src/protocol.rs#L184-L195>
/// <https://github.com/libp2p/rust-libp2p/blob/84153a559bdbcb92a48413dd2a31035800cb882d/misc/quick-protobuf-codec/src/lib.rs#L74-L89>
pub const GOSSIPSUB_MAX_TRANSMIT_SIZE: usize = 65536;

/// The `max_control_message_size` configured on our libp2p-gossipsub
/// behaviour. This is the value passed to
/// [`libp2p::gossipsub::ConfigBuilder::max_control_message_size`], and it
/// is the maximum number of bytes of control and subscription data that
/// we accept in one received RPC.
///
/// An RPC over the limit is rejected and the inbound stream is closed.
/// After five such closures, gossipsub stops accepting messages from that
/// peer for the rest of the connection. The library default is 16 KiB,
/// but senders do not respect that limit when they build IHAVE and IWANT
/// messages; they include up to 5,000 message IDs. Our message IDs take
/// about 22 bytes each on the wire, so with the default, an IHAVE listing
/// more than about 740 messages from the last three heartbeats would be
/// rejected. A large sweep signed by many signers can produce that many.
///
/// We set it to [`GOSSIPSUB_MAX_TRANSMIT_SIZE`], so control data is only
/// bounded by the size of the whole RPC frame. This is how
/// libp2p-gossipsub behaved before version 0.50.
///
/// Source (libp2p-gossipsub 0.50.1, receive-side check and default):
/// <https://github.com/libp2p/rust-libp2p/blob/f2244686b3ad217d6cb62e5703e6d7fa90e20d99/protocols/gossipsub/src/protocol.rs#L295-L345>
/// <https://github.com/libp2p/rust-libp2p/blob/f2244686b3ad217d6cb62e5703e6d7fa90e20d99/protocols/gossipsub/src/config.rs#L557>
///
/// Upstream issue: <https://github.com/libp2p/rust-libp2p/issues/6667>
pub const GOSSIPSUB_MAX_CONTROL_MESSAGE_SIZE: usize = GOSSIPSUB_MAX_TRANSMIT_SIZE;

/// The maximum number of message IDs that our libp2p-gossipsub behaviour
/// puts in one IHAVE message, and asks for in IWANT messages to one peer
/// per heartbeat. This is the value passed to
/// [`libp2p::gossipsub::ConfigBuilder::max_control_messages_sent`].
///
/// libp2p-gossipsub bounds these lists by the number of IDs, not by their
/// encoded size, so with the default of 5,000 IDs it can build an RPC
/// that receivers reject for exceeding
/// [`GOSSIPSUB_MAX_CONTROL_MESSAGE_SIZE`]. Each rejection closes the
/// inbound stream on the receiver, and after five of them the receiver
/// stops accepting gossip from us for the rest of the connection. With a
/// smaller count, the sender sends a random subset of the IDs instead.
///
/// Our message IDs are the decimal string of a `u64` hash, so they are at
/// most 20 bytes long, and each one takes at most 22 bytes on the wire
/// once the protobuf tag and length are added. We fit as many IDs as we
/// can after setting aside 9 KiB:
///
/// 1. 1 KiB for the rest of the RPC, which holds the topic and the length
///    prefixes. This needs less than 30 bytes today.
/// 2. 8 KiB because receivers on libp2p-gossipsub 0.50.1 compare the
///    whole read buffer with `max_transmit_size`, not just the RPC being
///    decoded. The buffer can also hold the start of the next RPC, up to
///    the 8 KiB that the stream reader reads at a time, so an RPC within
///    8 KiB of `max_transmit_size` can be rejected. This is fixed upstream
///    in <https://github.com/libp2p/rust-libp2p/pull/6695>, but the fix is
///    not in a release yet.
///
/// Source (libp2p-gossipsub 0.50.1, IHAVE and IWANT truncation):
/// <https://github.com/libp2p/rust-libp2p/blob/f2244686b3ad217d6cb62e5703e6d7fa90e20d99/protocols/gossipsub/src/behaviour.rs#L2849-L2855>
/// <https://github.com/libp2p/rust-libp2p/blob/f2244686b3ad217d6cb62e5703e6d7fa90e20d99/protocols/gossipsub/src/behaviour.rs#L1413-L1420>
///
/// Source (libp2p-gossipsub 0.50.1 read-buffer size check, and
/// asynchronous-codec 0.7.0 read size):
/// <https://github.com/libp2p/rust-libp2p/blob/f2244686b3ad217d6cb62e5703e6d7fa90e20d99/protocols/gossipsub/src/protocol.rs#L301-L307>
/// <https://github.com/mxinden/asynchronous-codec/blob/c818a83906891caf8aadcae8f899727c2c8393a8/src/framed_read.rs#L161>
pub const GOSSIPSUB_MAX_GOSSIP_MESSAGE_IDS: usize =
    (GOSSIPSUB_MAX_CONTROL_MESSAGE_SIZE - 9 * 1024) / 22;

/// The maximum request body size for the event observer endpoint.
///
/// Stacks event observer events include the subscribed events and the
/// transaction results for all transactions confirmed in the block. Stacks
/// consensus bounds the size of a valid block by the size of the events
/// and results produced by the confirmed transactions to 50 MiB, and
/// bounds the size of the confirmed transactions to 2 MiB. Since events,
/// results, and transactions are serialized in event webhooks as
/// hex-encoded strings, we need to allow at least 104 MiB of webhook
/// payload space. To arrive at 256, we pad 104 to 128 and multiply by 2 to
/// be safe.
///
/// In stacks-core, the variable that bounds event and result size is
/// `MAX_RECEIPT_SIZES`, which is defined in [1] (without comment) and used
/// in block production and processing in [2-3].
///
/// [1]: <https://github.com/stacks-network/stacks-core/blob/3.4.0.0.3/stackslib/src/chainstate/stacks/db/blocks.rs#L160>
/// [2]: <https://github.com/stacks-network/stacks-core/blob/3.4.0.0.3/stackslib/src/chainstate/nakamoto/miner.rs#L924>
/// [3]: <https://github.com/stacks-network/stacks-core/blob/3.4.0.0.3/stackslib/src/chainstate/stacks/db/blocks.rs#L4512>
pub const NEW_BLOCK_BODY_LIMIT: usize = 256 * 1024 * 1024;

// These are all build info variables. Many of them are set in build.rs.

/// The name of the binary that is being run,
pub const PACKAGE_NAME: &str = env!("CARGO_PKG_NAME");
/// The target environment ABI of the signer binary build.
pub const TARGET_ENV_ABI: &str = env!("CARGO_CFG_TARGET_ENV");
/// The CPU target architecture of the signer binary build.
pub const TARGET_ARCH: &str = env!("CARGO_CFG_TARGET_ARCH");
/// The version of rustc used to build the signer binary.
pub const RUSTC_VERSION: &str = env!("RUSTC_VERSION");
/// The git sha that the binary was built from.
pub const GIT_COMMIT: &str = env!("GIT_COMMIT");
