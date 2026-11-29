//! Integration tests for the sBTC signer.

#![allow(clippy::unwrap_in_result, clippy::unwrap_used, clippy::expect_used)]

mod bitcoin_client;
mod bitcoin_forks;
mod bitcoin_poller;
mod bitcoin_rpc;
mod bitcoin_validation;
mod block_observer;
mod canonical_queries;
mod communication;
mod complete_deposit;
mod containers;
mod contracts;
mod e2e;
mod emily;
mod malicious;
mod postgres;
mod postgres_performance;
mod rbf;
mod request_decider;
mod rotate_keys;
mod setup;
mod stacks;
mod taproot_multisig;
mod tls_checking;
mod transaction_coordinator;
mod transaction_signer;
mod utxo_construction;
mod withdrawal_accept;
mod withdrawal_reject;
