//! Handler for the `/info` endpoint.

use axum::{Json, extract::State, response::IntoResponse};
use clarity::types::chainstate::StacksBlockId;
use serde::Serialize;

use crate::{
    bitcoin::BitcoinInteract,
    config::Settings,
    context::Context,
    stacks::api::StacksInteract,
    storage::model::{BitcoinBlockHash, BitcoinBlockHeight, StacksBlockHash, StacksBlockHeight},
};

use super::ApiState;

#[derive(Debug, Serialize)]
pub struct InfoResponse {
    pub bitcoin: BitcoinInfo,
    pub stacks: StacksInfo,
    pub config: Option<ConfigInfo>,
    pub build_info: BuildInfo,
    pub timestamp: String,
}

#[derive(Debug, Serialize)]
pub struct BuildInfo {
    pub rust_version: &'static str,
    pub git_revision: &'static str,
    pub target_arch: &'static str,
    pub target_env_abi: Option<&'static str>,
}

#[derive(Debug, Default, Serialize)]
pub struct BitcoinInfo {
    pub signer_tip: Option<ChainTipInfo<BitcoinBlockHash, BitcoinBlockHeight>>,
    pub node_tip: Option<ChainTipInfo<BitcoinBlockHash, BitcoinBlockHeight>>,
    pub node_chain: Option<String>,
    pub node_version: Option<usize>,
    pub node_subversion: Option<String>,
}

#[derive(Debug, Default, Serialize)]
pub struct StacksInfo {
    pub signer_tip: Option<ChainTipInfo<StacksBlockHash, StacksBlockHeight>>,
    pub node_tip: Option<ChainTipInfo<StacksBlockId, StacksBlockHeight>>,
    pub node_bitcoin_block_height: Option<BitcoinBlockHeight>,
    pub node_version: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct ChainTipInfo<THash, THeight> {
    pub block_hash: THash,
    pub block_height: THeight,
}

#[derive(Debug, Serialize)]
pub struct ConfigInfo {
    pub network: String,
    pub deployer: String,
    pub bootstrap_signatures_required: u16,
    pub bitcoin_processing_delay: u64,
    pub context_window: u16,
    pub signer_round_max_duration: u64,
    pub bitcoin_presign_request_max_duration: u64,
    pub sbtc_bitcoin_start_height: Option<BitcoinBlockHeight>,
    pub max_deposits_per_bitcoin_block: u16,
}

impl Default for InfoResponse {
    fn default() -> Self {
        // This is a build-time constant and varies per build environment,
        // so this lint is not applicable.
        #[allow(clippy::const_is_empty)]
        let target_env_abi = if crate::TARGET_ENV_ABI.is_empty() {
            None
        } else {
            Some(crate::TARGET_ENV_ABI)
        };

        Self {
            bitcoin: Default::default(),
            stacks: Default::default(),
            config: None,
            build_info: BuildInfo {
                rust_version: crate::RUSTC_VERSION,
                git_revision: crate::GIT_COMMIT,
                target_arch: crate::TARGET_ARCH,
                target_env_abi,
            },
            timestamp: time::OffsetDateTime::now_utc().to_string(),
        }
    }
}

impl IntoResponse for InfoResponse {
    fn into_response(self) -> axum::response::Response {
        Json(self).into_response()
    }
}

/// Handler for the `/info` endpoint. This method is infallible and returns
/// `null` for any missing information.
pub async fn info_handler<C: Context>(state: State<ApiState<C>>) -> InfoResponse {
    build_info(&state.ctx).await
}

/// Helper function to populate [`InfoResponse`] from given [`Context`]
pub async fn build_info<C: Context>(ctx: &C) -> InfoResponse {
    let bitcoin_client = ctx.get_bitcoin_client();
    let stacks_client = ctx.get_stacks_client();
    let config = ctx.config();

    let mut response = InfoResponse::default();

    response.populate_config_info(config);
    response.populate_local_chain_info(ctx).await;
    response.populate_bitcoin_node_info(&bitcoin_client).await;
    response.populate_stacks_node_info(&stacks_client).await;

    response
}

impl InfoResponse {
    fn populate_config_info(&mut self, config: &Settings) {
        self.config = Some(ConfigInfo {
            network: config.signer.network.to_string(),
            deployer: config.signer.deployer.to_string(),
            bootstrap_signatures_required: config.signer.bootstrap_signatures_required,
            bitcoin_processing_delay: config.signer.bitcoin_processing_delay.as_secs(),
            context_window: config.signer.context_window,
            signer_round_max_duration: config.signer.signer_round_max_duration.as_secs(),
            bitcoin_presign_request_max_duration: config
                .signer
                .bitcoin_presign_request_max_duration
                .as_secs(),
            sbtc_bitcoin_start_height: config.signer.sbtc_bitcoin_start_height,
            max_deposits_per_bitcoin_block: config.signer.max_deposits_per_bitcoin_tx.get(),
        });
    }

    /// Populates the local Bitcoin and Stacks chain tip information.
    async fn populate_local_chain_info<C: Context>(&mut self, ctx: &C) {
        match ctx.state().bitcoin_chain_tip() {
            Some(bitcoin_block) => {
                self.bitcoin.signer_tip = Some(ChainTipInfo {
                    block_hash: bitcoin_block.block_hash,
                    block_height: bitcoin_block.block_height,
                });
            }
            None => {
                tracing::debug!("no local bitcoin tip found in the signer's state");
            }
        }
        match ctx.state().stacks_chain_tip() {
            Some(local_stacks_chain_tip) => {
                self.stacks.signer_tip = Some(ChainTipInfo {
                    block_hash: local_stacks_chain_tip.block_hash,
                    block_height: local_stacks_chain_tip.block_height,
                });
            }
            None => {
                tracing::debug!("no local stacks tip found in the signer's state");
            }
        }
    }

    /// Populates the Bitcoin node tip information from the provided Bitcoin
    /// client. This uses a combination of `getblockchaininfo` and
    /// `getnetworkinfo` RPC calls to populate the information.
    async fn populate_bitcoin_node_info(&mut self, bitcoin_client: &impl BitcoinInteract) {
        let blockchain_info = bitcoin_client.get_blockchain_info().await;
        let network_info = bitcoin_client.get_network_info().await;

        match blockchain_info {
            Ok(info) => {
                self.bitcoin.node_chain = Some(info.chain.to_string());
                self.bitcoin.node_tip = Some(ChainTipInfo {
                    block_hash: info.best_block_hash.into(),
                    block_height: info.blocks.into(),
                });
            }
            Err(error) => {
                tracing::error!(%error, "error getting bitcoin node blockchain info");
            }
        }

        match network_info {
            Ok(info) => {
                self.bitcoin.node_version = Some(info.version);
                self.bitcoin.node_subversion = Some(info.subversion);
            }
            Err(error) => {
                tracing::error!(%error, "error getting bitcoin node network info");
            }
        }
    }

    /// Populates the Stacks node tip information from the provided Stacks client.
    /// This uses the `/v2/info` RPC endpoint to populate the information.
    async fn populate_stacks_node_info(&mut self, stacks_client: &impl StacksInteract) {
        let node_info = stacks_client.get_node_info().await;

        match node_info {
            Ok(node_info) => {
                self.stacks.node_tip = Some(ChainTipInfo {
                    block_hash: node_info.stacks_chain_tip().into(),
                    block_height: node_info.stacks_tip_height,
                });
                self.stacks.node_bitcoin_block_height = Some(node_info.burn_block_height);
                self.stacks.node_version = Some(node_info.server_version);
            }
            Err(error) => {
                tracing::error!(%error, "error getting stacks node info");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::{num::NonZeroU16, sync::LazyLock, time::Duration};

    use clarity::types::chainstate::StacksAddress;
    use fake::{Fake as _, Faker};

    use crate::stacks::api::GetNodeInfoResponse;
    use crate::{
        api::ApiState,
        error::Error,
        storage::model::{BitcoinBlock, BitcoinBlockRef, StacksBlock},
        testing::context::*,
    };

    use super::*;

    #[tokio::test]
    async fn test_all_null() {
        let context = TestContext::default_mocked();

        context
            .with_bitcoin_client(|client| {
                client
                    .expect_get_blockchain_info()
                    .once()
                    .returning(|| Box::pin(async { Err(Error::Dummy) }));

                client
                    .expect_get_network_info()
                    .once()
                    .returning(|| Box::pin(async { Err(Error::Dummy) }));
            })
            .await;

        context
            .with_stacks_client(|client| {
                client
                    .expect_get_node_info()
                    .once()
                    .returning(|| Box::pin(async { Err(Error::Dummy) }));
            })
            .await;

        let state = State(ApiState { ctx: context });
        let result = info_handler(state).await;

        // Assert bitcoin info
        assert!(result.bitcoin.signer_tip.is_none());
        assert!(result.bitcoin.node_tip.is_none());

        // Assert stacks info
        assert!(result.stacks.signer_tip.is_none());
        assert!(result.stacks.node_tip.is_none());
        assert!(result.stacks.node_bitcoin_block_height.is_none());
        assert!(result.stacks.node_version.is_none());

        // Assert config info
        assert!(result.config.is_some());

        // Assert build info
        #[allow(clippy::const_is_empty)]
        let target_env_abi = if crate::TARGET_ENV_ABI.is_empty() {
            None
        } else {
            Some(crate::TARGET_ENV_ABI)
        };
        assert_eq!(result.build_info.rust_version, crate::RUSTC_VERSION);
        assert_eq!(result.build_info.git_revision, crate::GIT_COMMIT);
        assert_eq!(result.build_info.target_arch, crate::TARGET_ARCH);
        assert_eq!(result.build_info.target_env_abi, target_env_abi);
    }

    #[tokio::test]
    async fn test_local_chain_info() {
        let context = TestContext::default_mocked();

        context
            .with_bitcoin_client(|client| {
                client
                    .expect_get_blockchain_info()
                    .once()
                    .returning(|| Box::pin(async { Err(Error::Dummy) }));

                client
                    .expect_get_network_info()
                    .once()
                    .returning(|| Box::pin(async { Err(Error::Dummy) }));
            })
            .await;

        context
            .with_stacks_client(|client| {
                client
                    .expect_get_node_info()
                    .once()
                    .returning(|| Box::pin(async { Err(Error::Dummy) }));
            })
            .await;

        let bitcoin_block: BitcoinBlock = Faker.fake();
        context
            .state()
            .set_bitcoin_chain_tip(BitcoinBlockRef::from(&bitcoin_block));

        let stacks_block = StacksBlock {
            bitcoin_anchor: bitcoin_block.block_hash,
            ..Faker.fake()
        };
        context
            .state()
            .set_stacks_chain_tip(stacks_block.clone().into());

        let state = State(ApiState { ctx: context.clone() });
        let result = info_handler(state).await;

        // Assert local bitcoin tip
        let Some(bitcoin_local_tip) = result.bitcoin.signer_tip else {
            panic!("expected local bitcoin tip to be present");
        };
        assert_eq!(bitcoin_local_tip.block_hash, bitcoin_block.block_hash);
        assert_eq!(bitcoin_local_tip.block_height, bitcoin_block.block_height);

        // Assert local stacks tip
        let Some(stacks_local_tip) = result.stacks.signer_tip else {
            panic!("expected local stacks tip to be present");
        };
        assert_eq!(stacks_local_tip.block_hash, stacks_block.block_hash);
        assert_eq!(stacks_local_tip.block_height, stacks_block.block_height);
    }

    #[tokio::test]
    async fn test_bitcoin_node_info() {
        let context = TestContext::default_mocked();

        let get_network_info_response_json =
            include_str!("../../tests/fixtures/bitcoind-getnetworkinfo-data.json");
        let get_blockchain_info_response_json =
            include_str!("../../tests/fixtures/bitcoind-getblockchaininfo-data.json");

        let get_network_info_response: bitcoincore_rpc_json::GetNetworkInfoResult =
            serde_json::from_str(get_network_info_response_json).unwrap();
        let get_blockchain_info_response: bitcoincore_rpc_json::GetBlockchainInfoResult =
            serde_json::from_str(get_blockchain_info_response_json).unwrap();

        context
            .with_bitcoin_client(|client| {
                let get_network_info_response = get_network_info_response.clone();
                let get_blockchain_info_response = get_blockchain_info_response.clone();

                client.expect_get_network_info().once().returning(move || {
                    let get_network_info_response = get_network_info_response.clone();
                    Box::pin(async move { Ok(get_network_info_response) })
                });

                client
                    .expect_get_blockchain_info()
                    .once()
                    .returning(move || {
                        let get_blockchain_info_response = get_blockchain_info_response.clone();
                        Box::pin(async move { Ok(get_blockchain_info_response) })
                    });
            })
            .await;

        context
            .with_stacks_client(|client| {
                client
                    .expect_get_node_info()
                    .once()
                    .returning(|| Box::pin(async { Err(Error::Dummy) }));
            })
            .await;

        let state = State(ApiState { ctx: context.clone() });
        let result = info_handler(state).await;

        let Some(bitcoin_node_tip) = result.bitcoin.node_tip else {
            panic!("expected node bitcoin tip to be present");
        };
        assert_eq!(
            bitcoin_node_tip.block_hash,
            get_blockchain_info_response.best_block_hash.into()
        );
        assert_eq!(
            bitcoin_node_tip.block_height,
            get_blockchain_info_response.blocks.into()
        );
        assert_eq!(
            result.bitcoin.node_chain,
            Some(get_blockchain_info_response.chain.to_string())
        );
        assert_eq!(
            result.bitcoin.node_version,
            Some(get_network_info_response.version)
        );
        assert_eq!(
            result.bitcoin.node_subversion,
            Some(get_network_info_response.subversion)
        );
    }

    #[tokio::test]
    async fn test_stacks_node_info() {
        let context = TestContext::default_mocked();

        context
            .with_bitcoin_client(|client| {
                client
                    .expect_get_blockchain_info()
                    .once()
                    .returning(|| Box::pin(async { Err(Error::Dummy) }));

                client
                    .expect_get_network_info()
                    .once()
                    .returning(|| Box::pin(async { Err(Error::Dummy) }));
            })
            .await;

        static NODE_INFO_RESPONSE: LazyLock<GetNodeInfoResponse> = LazyLock::new(|| {
            let json = include_str!("../../tests/fixtures/stacksapi-get-node-info-test-data.json");
            serde_json::from_str(json).unwrap()
        });

        context
            .with_stacks_client(|client| {
                client
                    .expect_get_node_info()
                    .once()
                    .returning(|| Box::pin(async { Ok(NODE_INFO_RESPONSE.clone()) }));
            })
            .await;

        let state = State(ApiState { ctx: context.clone() });
        let result = info_handler(state).await;

        let Some(stacks_node_tip) = result.stacks.node_tip else {
            panic!("expected node stacks tip to be present");
        };
        assert_eq!(
            stacks_node_tip.block_hash,
            NODE_INFO_RESPONSE.stacks_chain_tip().into()
        );
        assert_eq!(
            stacks_node_tip.block_height,
            NODE_INFO_RESPONSE.stacks_tip_height
        );
        assert_eq!(
            result.stacks.node_bitcoin_block_height,
            Some(NODE_INFO_RESPONSE.burn_block_height)
        );
        assert_eq!(
            result.stacks.node_version.expect("no node version"),
            NODE_INFO_RESPONSE.server_version
        );
    }

    #[tokio::test]
    async fn test_config_info() {
        let context = TestContext::builder()
            .with_in_memory_storage()
            .with_mocked_clients()
            .modify_settings(|settings| {
                settings.signer.network = crate::config::NetworkKind::Regtest;
                settings.signer.deployer = StacksAddress::burn_address(false);
                settings.signer.bootstrap_signatures_required = 3;
                settings.signer.bitcoin_processing_delay = Duration::from_secs(1);
                settings.signer.context_window = 10;
                settings.signer.signer_round_max_duration = Duration::from_secs(2);
                settings.signer.bitcoin_presign_request_max_duration = Duration::from_secs(3);
                settings.signer.sbtc_bitcoin_start_height = Some(BitcoinBlockHeight::from(101u64));
                settings.signer.max_deposits_per_bitcoin_tx = NonZeroU16::new(6).unwrap();
            })
            .build();

        context
            .with_bitcoin_client(|client| {
                client
                    .expect_get_blockchain_info()
                    .once()
                    .returning(|| Box::pin(async { Err(Error::Dummy) }));

                client
                    .expect_get_network_info()
                    .once()
                    .returning(|| Box::pin(async { Err(Error::Dummy) }));
            })
            .await;

        context
            .with_stacks_client(|client| {
                client
                    .expect_get_node_info()
                    .once()
                    .returning(|| Box::pin(async { Err(Error::Dummy) }));
            })
            .await;

        let state = State(ApiState { ctx: context.clone() });
        let result = info_handler(state).await;

        let Some(config) = result.config else {
            panic!("config info not populated");
        };

        let settings = context.config().clone().signer;

        assert_eq!(config.network, settings.network.to_string());
        assert_eq!(
            config.bootstrap_signatures_required,
            settings.bootstrap_signatures_required
        );
        assert_eq!(config.deployer, settings.deployer.to_string());
        assert_eq!(
            config.bitcoin_processing_delay,
            settings.bitcoin_processing_delay.as_secs()
        );
        assert_eq!(config.context_window, settings.context_window);
        assert_eq!(
            config.signer_round_max_duration,
            settings.signer_round_max_duration.as_secs()
        );
        assert_eq!(
            config.bitcoin_presign_request_max_duration,
            settings.bitcoin_presign_request_max_duration.as_secs()
        );
        assert_eq!(
            config.sbtc_bitcoin_start_height,
            settings.sbtc_bitcoin_start_height
        );
        assert_eq!(
            config.max_deposits_per_bitcoin_block,
            settings.max_deposits_per_bitcoin_tx.get()
        );
    }
}
