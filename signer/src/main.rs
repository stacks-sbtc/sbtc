//! The main entrypoint for the sBTC signer binary.

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::AtomicU64;
use std::sync::atomic::Ordering;
use std::time::Duration;

use axum::http::Request;
use axum::http::Response;
use cfg_if::cfg_if;
use clap::Parser;
use clap::ValueEnum;
use signer::api;
use signer::api::ApiState;
use signer::bitcoin::poller::BitcoinChainTipPoller;
use signer::bitcoin::rpc::BitcoinCoreClient;
use signer::block_observer;
use signer::blocklist_client::BlocklistClient;
use signer::config::Settings;
use signer::context::Context;
use signer::context::SignerContext;
use signer::emily_client::EmilyClient;
use signer::error::Error;
use signer::logging::SignerInfoLogger;
use signer::network::P2PNetwork;
use signer::network::libp2p::SignerSwarmBuilder;
use signer::request_decider::RequestDeciderEventLoop;
use signer::rotation_readiness::RotationReadinessEventLoop;
use signer::stacks::api::StacksClient;
use signer::storage::DbRead as _;
use signer::storage::DbWrite as _;
use signer::storage::model;
use signer::storage::postgres::PgStore;
use signer::transaction_coordinator;
use signer::transaction_signer;
use signer::util::ApiFallbackClient;
use time::OffsetDateTime;
use tokio::signal;
use tower_http::trace::TraceLayer;
use tracing::Instrument as _;
use tracing::Span;

// Timeout after which signer info logger will print new log.
// Currently chosen to be 1 hour.
// TODO: make this interval a config parameter.
const SIGNER_INFO_LOGGER_INTERVAL: Duration = Duration::from_secs(3600);

/// How long to wait before retrying network discovery when a node could
/// not be reached.
const NODE_NETWORK_RETRY_DELAY: Duration = Duration::from_secs(20);

/// The window of time in which we consider a peer to be known and valid for
/// inclusion in bootstrapping.
const KNOWN_PEER_WINDOW: Duration = Duration::from_secs(60 * 60 * 24 * 30); // 30 days

/// The maximum number of known peers we will attempt to bootstrap from, in
/// addition to the seed peers.
const MAX_KNOWN_PEERS: usize = 6;

#[derive(Debug, Clone, Copy, ValueEnum)]
enum LogOutputFormat {
    Json,
    Pretty,
}

/// Command line arguments for the signer.
#[derive(Debug, Parser)]
#[clap(name = "sBTC Signer")]
struct SignerArgs {
    /// Optional path to the configuration file. If not provided, it is expected
    /// that all parameters are provided via environment variables.
    #[clap(short = 'c', long, required = false)]
    config: Option<PathBuf>,

    /// If this flag is set, the signer will attempt to automatically apply any
    /// pending migrations to the database on startup.
    #[clap(long)]
    migrate_db: bool,

    #[clap(short = 'o', long = "output-format", default_value = "pretty")]
    output_format: Option<LogOutputFormat>,
}

// The allowed clippy lint is necessary because the expanded version of the
// function, the one produced because of the #[tokio::main] procedural
// macro, uses unwrap or expect.
#[allow(clippy::unwrap_in_result)]
#[tokio::main]
#[tracing::instrument(name = "signer")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Parse the command line arguments.
    let args = SignerArgs::parse();

    // Configure the binary's stdout/err output based on the provided output format.
    let pretty = matches!(args.output_format, Some(LogOutputFormat::Pretty));
    signer::logging::setup_logging("info,signer=debug", pretty);

    tracing::info!(
        rust_version = signer::RUSTC_VERSION,
        revision = signer::GIT_COMMIT,
        arch = signer::TARGET_ARCH,
        env_abi = signer::TARGET_ENV_ABI,
        "starting the sBTC signer",
    );

    // Load the configuration file and/or environment variables.
    let settings = Settings::new(args.config).inspect_err(|error| {
        tracing::error!(%error, "failed to construct the configuration");
    })?;

    let signer_public_key = settings.signer.public_key();
    tracing::info!(%signer_public_key, "config loaded successfully");

    signer::metrics::setup_metrics(settings.signer.prometheus_exporter_endpoint);

    // Open a connection to the signer db.
    let db = PgStore::connect(settings.signer.db_endpoint.as_str())
        .await
        .inspect_err(|err| {
            tracing::error!(%err, "failed to connect to the database");
        })?;

    // Apply any pending migrations if automatic migrations are enabled.
    if args.migrate_db {
        db.apply_migrations().await.inspect_err(|err| {
            tracing::error!(%err, "failed to apply database migrations");
        })?;
    }

    // This row is entirely config-derived, so persist it before starting any
    // signer event loops.
    let v2_key_set = settings.signer.v2_signer_key_set()?;
    db.write_signer_key_set(&model::SignerKeySet::from(v2_key_set))
        .await?;

    // Initialize the signer context.
    let context = SignerContext::<
        _,
        ApiFallbackClient<BitcoinCoreClient>,
        ApiFallbackClient<StacksClient>,
        ApiFallbackClient<EmilyClient>,
    >::init(settings, db)
    .inspect_err(|error| {
        tracing::error!(%error, "failed to initialize the signer context");
    })?;

    // TODO: We should first check "another source of truth" for the current
    // signing set, and only assume we are bootstrapping if that source is
    // empty.
    let settings = context.config();
    for signer in &settings.signer.bootstrap_signing_set {
        context.state().current_signer_set().add_signer(*signer);
    }

    // Run the application components concurrently. We're `join!`ing them
    // here so that every component can shut itself down gracefully when
    // the shutdown signal is received.
    //
    // Note that we must use `join` here instead of `select` as `select` would
    // immediately abort the remaining tasks on the first completion, which
    // deprives the other tasks of the opportunity to shut down gracefully. This
    // is the reason we also use the `run_checked` helper method, which will
    // intercept errors and send a shutdown signal to the other components if an error
    // does occur, otherwise the `join` will continue running indefinitely.
    let _ = tokio::join!(
        // Our global termination signal watcher. This does not run using `run_checked`
        // as it sends its own shutdown signal.
        run_shutdown_signal_watcher(context.clone()),
        // The rest of our services which run concurrently, and must all be
        // running for the signer to be operational.
        run_checked(run_node_network_check, &context),
        run_checked(run_api, &context),
        run_checked(run_libp2p_swarm, &context),
        run_checked(run_block_observer, &context),
        run_checked(run_request_decider, &context),
        run_checked(run_rotation_readiness, &context),
        run_checked(run_transaction_coordinator, &context),
        run_checked(run_transaction_signer, &context),
        // Signer info logger intentionally runned in unchecked mode,
        // since it is not necessary for signer to be operational.
        run_signer_info_logger(context.clone()),
    );

    Ok(())
}

/// A helper method that captures errors from the provided future and sends a
/// shutdown signal to the application if an error is encountered. This is needed
/// as otherwise the application would continue running indefinitely (since no
/// shutdown signal is sent automatically on error).
async fn run_checked<F, Fut, C>(f: F, ctx: &C) -> Result<(), Error>
where
    C: Context,
    F: FnOnce(C) -> Fut,
    Fut: std::future::Future<Output = Result<(), Error>>,
{
    if let Err(error) = f(ctx.clone()).await {
        tracing::error!(%error, "a fatal error occurred; shutting down the application");
        ctx.get_termination_handle().signal_shutdown();
        return Err(error);
    }

    Ok(())
}

/// Runs the shutdown-signal watcher. On Unix systems, this listens for SIGHUP,
/// SIGTERM, and SIGINT. On other systems, it listens for Ctrl-C.
#[tracing::instrument(skip(ctx), name = "shutdown-watcher")]
async fn run_shutdown_signal_watcher(ctx: impl Context) -> Result<(), Error> {
    let mut term = ctx.get_termination_handle();

    cfg_if! {
        // If we are on a Unix system, we can listen for more signals.
        if #[cfg(unix)] {
            let mut terminate = tokio::signal::unix::signal(signal::unix::SignalKind::terminate())?;
            let mut hangup = tokio::signal::unix::signal(signal::unix::SignalKind::hangup())?;
            let mut interrupt = tokio::signal::unix::signal(signal::unix::SignalKind::interrupt())?;

            tokio::select! {
                // If the shutdown signal is received, we'll shut down the signal watcher
                // by returning early; the rest of the components have already received
                // the shutdown signal.
                _ = term.wait_for_shutdown() => {
                    tracing::info!("termination signal received, signal watcher is shutting down");
                    return Ok(());
                },
                // SIGTERM (kill -15 "nice")
                _ = terminate.recv() => {
                    tracing::info!(signal = "SIGTERM", "received termination signal");
                },
                // SIGHUP (kill -1)
                _ = hangup.recv() => {
                    tracing::info!(signal = "SIGHUP", "received termination signal");
                },
                // Ctrl-C will be received as a SIGINT (kill -2)
                _ = interrupt.recv() => {
                    tracing::info!(signal = "SIGINT", "received termination signal");
                },
            }
        // Otherwise, we'll just listen for Ctrl-C, which is the most portable.
        } else {
            tokio::select! {
                // If the shutdown signal is received, we'll shut down the signal watcher
                // by returning early; the rest of the components have already received
                // the shutdown signal.
                Ok(_) = ctx.wait_for_shutdown() => {
                    tracing::info!("termination signal received, signal watcher is shutting down");
                    return Ok(());
                },
                _ = tokio::signal::ctrl_c() => {
                    tracing::info!(signal = "Ctrl+C", "received termination signal");
                }
            }
        }
    }

    // Send the shutdown signal to the rest of the application.
    tracing::info!("sending shutdown signal to the application");
    term.signal_shutdown();

    Ok(())
}

/// Discover and validate the network of the connected nodes.
///
/// Discovery also happens on first use, but running it at startup means a
/// misconfigured signer shuts down promptly. A validation failure, or
/// connected nodes that disagree with each other, is fatal. Errors
/// reaching the nodes are retried without limit, since the signer keeps
/// running through node outages everywhere else too.
async fn run_node_network_check(ctx: impl Context) -> Result<(), Error> {
    let mut term = ctx.get_termination_handle();
    loop {
        match ctx.node_network().await {
            Ok(network) => {
                tracing::info!(?network, "validated the network of the connected nodes");
                return Ok(());
            }
            Err(
                error @ (Error::SignerConfig(_)
                | Error::BitcoinNodeNetworkMismatch(_)
                | Error::StacksNodeChainIdMismatch(_)),
            ) => return Err(error),
            Err(error) => {
                tracing::warn!(
                    %error,
                    "could not discover the network of the connected nodes; retrying"
                );
            }
        }

        tokio::select! {
            _ = term.wait_for_shutdown() => return Ok(()),
            _ = tokio::time::sleep(NODE_NETWORK_RETRY_DELAY) => {}
        }
    }
}

/// Runs the libp2p swarm.
#[tracing::instrument(skip_all, name = "p2p")]
async fn run_libp2p_swarm(ctx: impl Context) -> Result<(), Error> {
    tracing::info!("initializing the p2p network");

    tracing::debug!("building the libp2p swarm");
    let config = ctx.config();

    // Look for known peers in the database which will be included as part of
    // the bootstrapping process. We will only include peers that have been
    // dialed within the KNOWN_PEER_WINDOW, and we will limit the number of
    // peers to MAX_KNOWN_PEERS. This filtering is done to give the signer a
    // reasonable list of peers to connect to, increasing its likelihood of
    // successfully bootstrapping and joining the network despite seed peer
    // failures.
    //
    // NOTE: We specify seed and known peers separately as seed peers are part
    // of the static configuration, are generally considered trusted/more stable
    // and as such are dialed first. Known peers are gathered from the network
    // and are dialed using their explicit known/verified peer ID for added
    // security.
    let known_peers = {
        // Fetch known peers from the database.
        let mut db_peers = ctx.get_storage()
            .get_p2p_peers()
            .await
            .inspect_err(|error| {
                tracing::warn!(%error, "failed to fetch known peers from the database; skipping known peers");
            })
            .unwrap_or_default();

        // Sort the peers by last successful dialed time, duration-descending.
        db_peers.sort_unstable_by_key(|a| std::cmp::Reverse(a.last_dialed_at));

        // Create a list of known peers, filtering out those that have not been
        // dialed within the KNOWN_PEER_WINDOW or are already included as seed
        // addresses.
        db_peers
            .into_iter()
            .filter_map(|peer| {
                let time_since_last_dialed = OffsetDateTime::now_utc() - *peer.last_dialed_at;
                let is_seed_addr = config.signer.p2p.seeds.contains(&*peer.address);
                let is_allowed_peer = ctx
                    .state()
                    .current_signer_set()
                    .is_allowed_peer(&peer.peer_id);

                if time_since_last_dialed > KNOWN_PEER_WINDOW || is_seed_addr || !is_allowed_peer {
                    None
                } else {
                    let peer_id = *peer.peer_id;
                    let peer_address = (*peer.address).clone();
                    Some((peer_id, peer_address))
                }
            })
            .take(MAX_KNOWN_PEERS)
            .collect::<Vec<_>>()
    };

    // Build the swarm.
    let mut swarm = SignerSwarmBuilder::from(&ctx)
        .add_known_peers(&known_peers)
        .build()?;

    // Start the libp2p swarm. This will run until either the shutdown signal is
    // received, or an unrecoverable error has occurred.
    tracing::info!("starting the libp2p swarm");
    swarm
        .start(&ctx)
        .in_current_span()
        .await
        .map_err(Error::SignerSwarm)
}

/// Runs the signer's API server, which includes the Stacks event observer.
#[tracing::instrument(skip_all, name = "api")]
async fn run_api(ctx: impl Context + 'static) -> Result<(), Error> {
    let socket_addr = ctx.config().signer.event_observer.bind;
    tracing::info!(%socket_addr, "initializing the signer API server");

    let state = ApiState { ctx: ctx.clone() };

    let request_id = Arc::new(AtomicU64::new(0));

    // Build the signer API application
    let app = api::get_router(signer::NEW_BLOCK_BODY_LIMIT)
        .layer(
            TraceLayer::new_for_http()
                .make_span_with(|request: &Request<_>| {
                    tracing::info_span!("api-request",
                        uri = %request.uri(),
                        method = %request.method(),
                        id = tracing::field::Empty,
                    )
                })
                .on_request(move |_: &Request<_>, span: &Span| {
                    span.record("id", request_id.fetch_add(1, Ordering::SeqCst));
                    tracing::trace!("processing request");
                })
                .on_response(|_: &Response<_>, duration: Duration, _: &Span| {
                    tracing::trace!(duration_ms = duration.as_millis(), "request completed");
                }),
        )
        .with_state(state);

    // Bind to the configured address and port
    let listener = tokio::net::TcpListener::bind(socket_addr)
        .await
        .expect("failed to bind the signer API to configured address");

    // Get the termination signal handle.
    let mut term = ctx.get_termination_handle();

    // Run our app with hyper
    axum::serve(listener, app)
        .with_graceful_shutdown(async move {
            // Listen for an application shutdown signal. We need to loop here
            // because we may receive other signals (which we will ignore here).
            term.wait_for_shutdown().await;
            tracing::info!("stopping the signer API server");
        })
        .await
        .map_err(|error| {
            tracing::error!(%error, "error running the signer API server");
            ctx.get_termination_handle().signal_shutdown();
            error.into()
        })
}

/// Run the block observer event-loop.
async fn run_block_observer(ctx: impl Context) -> Result<(), Error> {
    let bitcoin_client = ctx.get_bitcoin_client();
    let chain_tip_polling_interval = ctx.config().bitcoin.chain_tip_polling_interval;

    // Build and start the Bitcoin chain tip poller. This will block until it
    // can successfully fetch the initial block hash. If ths timeout is exceeded
    // while waiting for the initial block hash, an error will be returned.
    let bitcoin_block_source =
        BitcoinChainTipPoller::start_new(bitcoin_client, chain_tip_polling_interval).await;

    let result = block_observer::BlockObserver::new(ctx, bitcoin_block_source.clone())
        .run()
        .await;

    // Once the block observer has finished running, we need to stop the
    // Bitcoin chain tip poller before returning the result from the observer.
    bitcoin_block_source.stop();
    result
}

/// Run the signer info logger event loop.
async fn run_signer_info_logger(ctx: impl Context) {
    SignerInfoLogger::new(ctx, SIGNER_INFO_LOGGER_INTERVAL)
        .run()
        .await
}

/// Run the transaction signer event-loop.
async fn run_transaction_signer(ctx: impl Context) -> Result<(), Error> {
    let network = P2PNetwork::new(&ctx);

    transaction_signer::TxSignerEventLoop::new(ctx, network)?
        .run()
        .await
}

/// Run the transaction coordinator event-loop.
async fn run_transaction_coordinator(ctx: impl Context) -> Result<(), Error> {
    let config = ctx.config().clone();
    let private_key = config.signer.private_key;
    let network = P2PNetwork::new(&ctx);

    let coord = transaction_coordinator::TxCoordinatorEventLoop {
        network,
        context: ctx,
        context_window: config.signer.context_window,
        private_key,
        signing_round_max_duration: config.signer.signer_round_max_duration,
        bitcoin_presign_request_max_duration: config.signer.bitcoin_presign_request_max_duration,
        dkg_max_duration: config.signer.dkg_max_duration,
        is_epoch3: false,
    };

    coord.run().await
}

/// Run the request decider event-loop.
async fn run_request_decider(ctx: impl Context) -> Result<(), Error> {
    let config = ctx.config().clone();
    let network = P2PNetwork::new(&ctx);

    let decider = RequestDeciderEventLoop {
        network,
        context: ctx.clone(),
        context_window: config.signer.context_window,
        deposit_decisions_retry_window: config.signer.deposit_decisions_retry_window,
        withdrawal_decisions_retry_window: config.signer.withdrawal_decisions_retry_window,
        blocklist_checker: config.blocklist_client.as_ref().map(BlocklistClient::new),
        signer_private_key: config.signer.private_key,
    };

    decider.run().await
}

/// Run the rotation readiness event loop.
async fn run_rotation_readiness(ctx: impl Context) -> Result<(), Error> {
    let network = P2PNetwork::new(&ctx);

    RotationReadinessEventLoop { network, context: ctx }
        .run()
        .await
}
