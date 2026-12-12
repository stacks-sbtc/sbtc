//! Test utilities for the block observer

use std::collections::HashMap;
use std::ops::Deref as _;

use bitcoin::Amount;
use bitcoin::BlockHash;
use bitcoin::OutPoint;
use bitcoin::Txid;
use bitcoin::hashes::Hash as _;
use bitcoincore_rpc_json::GetTxOutResult;
use blockstack_lib::chainstate::nakamoto::NakamotoBlock;
use blockstack_lib::chainstate::nakamoto::NakamotoBlockHeader;
use blockstack_lib::chainstate::stacks::StacksTransaction;
use blockstack_lib::net::api::getcontractsrc::ContractSrcResponse;
use blockstack_lib::net::api::getsortition::SortitionInfo;
use blockstack_lib::types::chainstate::StacksAddress;
use blockstack_lib::types::chainstate::StacksBlockId;
use clarity::types::chainstate::BurnchainHeaderHash;
use clarity::types::chainstate::SortitionId;
use emily_client::models::DepositStatus;
use fake::Fake as _;
use rand::seq::IteratorRandom as _;
use sbtc::deposits::CreateDepositRequest;

use crate::bitcoin::BitcoinBlockHashStreamProvider;
use crate::bitcoin::BitcoinInteract;
use crate::bitcoin::GetTransactionFeeResult;
use crate::bitcoin::rpc::BitcoinBlockHeader;
use crate::bitcoin::rpc::BitcoinBlockInfo;
use crate::bitcoin::rpc::BitcoinTxInfo;
use crate::bitcoin::rpc::GetTxResponse;
use crate::bitcoin::rpc::OutPointSummary;
use crate::bitcoin::utxo;
use crate::context::SbtcLimits;
use crate::emily_client::EmilyInteract;
use crate::error::Error;
use crate::stacks::api::AccountInfo;
use crate::stacks::api::FeePriority;
use crate::stacks::api::GetNodeInfoResponse;
use crate::stacks::api::GetTenureInfoResponse;
use crate::stacks::api::SignerSetInfo;
use crate::stacks::api::StacksBlockHeader;
use crate::stacks::api::StacksEpochStatus;
use crate::stacks::api::StacksInteract;
use crate::stacks::api::SubmitTxResponse;
use crate::stacks::api::TenureBlockHeaders;
use crate::stacks::wallet::SignerWallet;
use crate::storage::model;
use crate::storage::model::BitcoinBlockHeight;
use crate::storage::model::ConsensusHash;
use crate::storage::model::RegistryKey;
use crate::storage::model::StacksBlockHash;
use crate::testing::block_observer::model::BitcoinBlockHash;
use crate::testing::dummy;
use crate::testing::stacks::DUMMY_SORTITION_INFO;
use crate::util::ApiFallbackClient;

/// A test harness for the block observer.
#[derive(Debug, Clone)]
pub struct TestHarness {
    bitcoin_blocks: Vec<BitcoinBlockInfo>,
    /// This represents the Stacks blockchain. The bitcoin::BlockHash
    /// is used to identify tenures. That is, all NakamotoBlocks that
    /// have the same bitcoin::BlockHash occur within the same tenure.
    stacks_blocks: Vec<(StacksBlockId, NakamotoBlock, BlockHash)>,
    /// This represents deposit transactions
    deposits: HashMap<Txid, (GetTxResponse, BitcoinTxInfo)>,
    /// This represents deposit requests that have not been processed, i.e.
    /// they are received from the Emily API.
    pending_deposits: Vec<CreateDepositRequest>,
}

impl TestHarness {
    /// Get the Bitcoin blocks in the test harness.
    pub fn bitcoin_blocks(&self) -> &[BitcoinBlockInfo] {
        &self.bitcoin_blocks
    }

    /// The minimum block height amount blocks in this blockchain
    pub fn min_block_height(&self) -> Option<BitcoinBlockHeight> {
        self.bitcoin_blocks.iter().map(|block| block.height).min()
    }

    /// Get the Stacks blocks in the test harness.
    pub fn stacks_blocks(&self) -> &[(StacksBlockId, NakamotoBlock, BlockHash)] {
        &self.stacks_blocks
    }

    /// Get the deposit transactions in the test harness.
    pub fn deposits(&self) -> &HashMap<Txid, (GetTxResponse, BitcoinTxInfo)> {
        &self.deposits
    }

    /// Add a single deposit transaction to the test harness.
    pub fn add_deposit(&mut self, txid: Txid, response: GetTxResponse) {
        let tx_info = BitcoinTxInfo {
            fee: Some(bitcoin::Amount::from_sat(1000)),
            tx: response.tx.clone(),
            vin: Vec::new(),
        };
        self.deposits.insert(txid, (response, tx_info));
    }

    /// Add multiple deposit transactions to the test harness.
    pub fn add_deposits(&mut self, deposits: &[(Txid, GetTxResponse)]) {
        for (txid, response) in deposits {
            self.add_deposit(*txid, response.clone());
        }
    }

    /// Get the pending deposit requests in the test harness.
    pub fn pending_deposits(&self) -> &[CreateDepositRequest] {
        &self.pending_deposits
    }

    /// Add a single pending deposit request to the test harness.
    pub fn add_pending_deposit(&mut self, deposit: CreateDepositRequest) {
        self.pending_deposits.push(deposit);
    }

    /// Add multiple pending deposit requests to the test harness.
    pub fn add_pending_deposits(&mut self, deposits: &[CreateDepositRequest]) {
        self.pending_deposits.extend(deposits.iter().cloned());
    }

    /// Generate a new test harness with random data.
    pub fn generate(
        rng: &mut impl rand::RngCore,
        num_bitcoin_blocks: usize,
        num_stacks_blocks_per_bitcoin_block: std::ops::Range<usize>,
    ) -> Self {
        // There is an issue with using heights less than 17. Bitcoin
        // mainnet doesn't have this issue because the block height was not
        // originally included anywhere until much later.
        let height = Some(BitcoinBlockHeight::from(17u64));

        let mut bitcoin_blocks: Vec<_> = std::iter::successors(height, |&height| Some(height + 1))
            .map(|height| BitcoinBlockInfo::random_with_height(height, rng))
            .take(num_bitcoin_blocks)
            .collect();

        for idx in 1..bitcoin_blocks.len() {
            bitcoin_blocks[idx].previous_block_hash = bitcoin_blocks[idx - 1].block_hash;
        }
        let bh2ch: HashMap<BlockHash, ConsensusHash> = bitcoin_blocks
            .iter()
            .map(|block| {
                let ch_bytes = fake::Faker.fake_with_rng(rng);
                (block.block_hash, ConsensusHash::new(ch_bytes))
            })
            .collect();

        let first_header = NakamotoBlockHeader::empty();
        let stacks_blocks: Vec<(StacksBlockId, NakamotoBlock, BlockHash)> = bitcoin_blocks
            .iter()
            .scan(first_header, |previous_stx_block_header, btc_block| {
                let num_blocks = num_stacks_blocks_per_bitcoin_block
                    .clone()
                    .choose(rng)
                    .unwrap_or_default();
                let initial_state = previous_stx_block_header.clone();
                let stacks_blocks: Vec<(StacksBlockId, NakamotoBlock, BlockHash)> =
                    std::iter::repeat_with(|| dummy::stacks_block(&fake::Faker, rng))
                        .take(num_blocks)
                        .scan(initial_state, |last_stx_block_header, mut stx_block| {
                            stx_block.header.parent_block_id = last_stx_block_header.block_id();
                            stx_block.header.chain_length = last_stx_block_header.chain_length + 1;
                            stx_block.header.consensus_hash = bh2ch[&btc_block.block_hash].into();
                            *last_stx_block_header = stx_block.header.clone();
                            Some((stx_block.block_id(), stx_block, btc_block.block_hash))
                        })
                        .collect();

                if let Some((_, stx_block, _)) = stacks_blocks.last() {
                    *previous_stx_block_header = stx_block.header.clone()
                };

                Some(stacks_blocks)
            })
            .flatten()
            .collect();

        Self {
            bitcoin_blocks,
            stacks_blocks,
            deposits: HashMap::new(),
            pending_deposits: Vec::new(),
        }
    }

    /// Spawn a Bitcoin block hash stream for testing.
    pub fn spawn_block_hash_stream(
        &self,
    ) -> tokio_stream::wrappers::ReceiverStream<Result<bitcoin::BlockHash, Error>> {
        let headers: Vec<_> = self
            .bitcoin_blocks
            .iter()
            .map(|block| Ok(block.block_hash))
            .collect();

        let (tx, rx) = tokio::sync::mpsc::channel(128);

        tokio::spawn(async move {
            for header in headers {
                tx.send(header).await.expect("failed to send header");
            }
        });

        rx.into()
    }
}

impl BitcoinBlockHashStreamProvider for TestHarness {
    type Error = Error;
    fn get_block_hash_stream(
        &self,
    ) -> impl futures::Stream<Item = Result<BlockHash, Self::Error>> + Send + Sync + Unpin + 'static
    {
        self.spawn_block_hash_stream()
    }
}

impl TryFrom<TestHarness> for ApiFallbackClient<TestHarness> {
    type Error = Error;
    fn try_from(value: TestHarness) -> Result<Self, Error> {
        ApiFallbackClient::new(vec![value]).map_err(Error::FallbackClient)
    }
}

impl BitcoinInteract for TestHarness {
    async fn get_utxo_info(&self, outpoint: &OutPoint) -> Result<Option<OutPointSummary>, Error> {
        let Some((tx_response, _)) = self.deposits.get(&outpoint.txid).cloned() else {
            return Ok(None);
        };

        let Some(block_hash) = tx_response.block_hash else {
            return Ok(None);
        };

        Ok(Some(OutPointSummary {
            block_hash,
            is_coinbase: tx_response.tx.is_coinbase(),
        }))
    }

    async fn find_confirmed_utxos(
        &self,
        outpoints: &[OutPoint],
    ) -> Result<std::collections::BTreeMap<OutPoint, u32>, Error> {
        // Confirmations count from the highest block, as bitcoin-core does.
        let tip_height = self.bitcoin_blocks.iter().map(|block| block.height).max();
        let mut confirmed = std::collections::BTreeMap::new();
        for outpoint in outpoints {
            let Some(summary) = self.get_utxo_info(outpoint).await? else {
                continue;
            };
            let block = self
                .bitcoin_blocks
                .iter()
                .find(|b| b.block_hash == summary.block_hash);
            let depth = block
                .zip(tip_height)
                .and_then(|(block, tip)| tip.checked_sub(*block.height))
                .ok_or(Error::BitcoinCoreUnknownBlockHeader(summary.block_hash))?;
            confirmed.insert(*outpoint, u32::try_from(depth + 1).unwrap());
        }
        Ok(confirmed)
    }

    async fn get_tx(&self, txid: &bitcoin::Txid) -> Result<Option<GetTxResponse>, Error> {
        Ok(self.deposits.get(txid).cloned().map(|(resp, _)| resp))
    }

    async fn get_block_header(
        &self,
        block_hash: &BlockHash,
    ) -> Result<Option<BitcoinBlockHeader>, Error> {
        Ok(self
            .bitcoin_blocks
            .iter()
            .find(|block| &block.block_hash == block_hash)
            .map(|block| BitcoinBlockHeader {
                hash: *block_hash,
                height: block.height,
                time: block.time,
                previous_block_hash: block.previous_block_hash,
            }))
    }

    async fn get_tx_info(
        &self,
        txid: &Txid,
        _: &BlockHash,
    ) -> Result<Option<BitcoinTxInfo>, Error> {
        Ok(self.deposits.get(txid).cloned().map(|(_, tx_info)| tx_info))
    }

    async fn get_block(
        &self,
        block_hash: &bitcoin::BlockHash,
    ) -> Result<Option<BitcoinBlockInfo>, Error> {
        Ok(self
            .bitcoin_blocks
            .iter()
            .find(|block| &block.block_hash == block_hash)
            .cloned())
    }

    async fn estimate_fee_rate(&self, _num_blocks: u16) -> Result<f64, Error> {
        unimplemented!()
    }

    async fn broadcast_transaction(&self, _tx: &bitcoin::Transaction) -> Result<(), Error> {
        unimplemented!()
    }

    async fn find_mempool_transactions_spending_output(
        &self,
        _outpoint: &bitcoin::OutPoint,
    ) -> Result<Vec<Txid>, Error> {
        unimplemented!()
    }

    async fn find_mempool_descendants(&self, _txid: &Txid) -> Result<Vec<Txid>, Error> {
        unimplemented!()
    }

    async fn get_transaction_output(
        &self,
        _outpoint: &bitcoin::OutPoint,
        _include_mempool: bool,
    ) -> Result<Option<GetTxOutResult>, Error> {
        unimplemented!()
    }

    async fn get_transaction_fee(
        &self,
        _txid: &bitcoin::Txid,
    ) -> Result<GetTransactionFeeResult, Error> {
        unimplemented!()
    }

    async fn get_mempool_entry(
        &self,
        _txid: &Txid,
    ) -> Result<Option<bitcoincore_rpc_json::GetMempoolEntryResult>, Error> {
        unimplemented!()
    }

    async fn get_blockchain_info(
        &self,
    ) -> Result<bitcoincore_rpc_json::GetBlockchainInfoResult, Error> {
        unimplemented!()
    }

    async fn get_network_info(&self) -> Result<bitcoincore_rpc_json::GetNetworkInfoResult, Error> {
        unimplemented!()
    }

    async fn get_best_block_hash(&self) -> Result<BlockHash, Error> {
        unimplemented!()
    }
}

impl StacksInteract for TestHarness {
    async fn get_current_signer_set_info(
        &self,
        _contract_principal: &StacksAddress,
    ) -> Result<Option<SignerSetInfo>, Error> {
        Ok(None)
    }
    async fn get_current_signers_aggregate_key(
        &self,
        _contract_principal: &StacksAddress,
    ) -> Result<Option<RegistryKey>, Error> {
        // issue #118
        todo!()
    }
    async fn is_deposit_completed(
        &self,
        _: &StacksAddress,
        _: &bitcoin::OutPoint,
    ) -> Result<bool, Error> {
        unimplemented!()
    }
    async fn is_withdrawal_completed(&self, _: &StacksAddress, _: u64) -> Result<bool, Error> {
        unimplemented!()
    }
    async fn get_account(&self, _address: &StacksAddress) -> Result<AccountInfo, Error> {
        // issue #118
        todo!()
    }

    async fn submit_tx(&self, _tx: &StacksTransaction) -> Result<SubmitTxResponse, Error> {
        // issue #118
        todo!()
    }

    async fn get_block(&self, block_id: &StacksBlockHash) -> Result<NakamotoBlock, Error> {
        self.stacks_blocks
            .iter()
            .skip_while(|(id, _, _)| id != &block_id.into())
            .map(|(_, block, _)| block)
            .next()
            .cloned()
            .ok_or(Error::MissingBlock)
    }

    async fn get_tenure_headers(
        &self,
        consensus_hash: &ConsensusHash,
    ) -> Result<TenureBlockHeaders, Error> {
        let headers: Vec<StacksBlockHeader> = self
            .stacks_blocks
            .iter()
            .filter(|(_, nakamoto_block, _)| {
                &ConsensusHash::from(nakamoto_block.header.consensus_hash.clone()) == consensus_hash
            })
            .map(|(_, nakamoto_block, _)| nakamoto_block.header.clone().into())
            .collect();

        let (_, _, btc_block_id) = self
            .stacks_blocks
            .iter()
            .find(|(_, nakamoto_block, _)| {
                &ConsensusHash::from(nakamoto_block.header.consensus_hash.clone()) == consensus_hash
            })
            .ok_or(Error::MissingBlock)?;

        let mut sortition_info = DUMMY_SORTITION_INFO.clone();
        sortition_info.burn_block_hash = BitcoinBlockHash::from(*btc_block_id).into();
        sortition_info.burn_block_height = *self
            .bitcoin_blocks
            .iter()
            .find(|block| block.block_hash == *btc_block_id)
            .unwrap()
            .height;
        sortition_info.consensus_hash = (*consensus_hash).into();
        let previous_tenure_last_block_id = headers[0].parent_block_id.into();
        let previous_ch = &self
            .stacks_blocks
            .iter()
            .find(|(block_id, _, _)| *block_id == previous_tenure_last_block_id)
            .map(|(_, block, _)| block.header.consensus_hash.clone())
            .unwrap_or_else(|| ConsensusHash::new([0; 20]).into());

        sortition_info.last_sortition_ch = Some(previous_ch.clone());
        TenureBlockHeaders::try_new(headers, sortition_info)
    }

    async fn get_tenure_info(&self) -> Result<GetTenureInfoResponse, Error> {
        let (block_id, block, btc_block_id) = self.stacks_blocks.last().unwrap();

        Ok(GetTenureInfoResponse {
            consensus_hash: block.header.consensus_hash.clone().into(),
            tenure_start_block_id: self
                .stacks_blocks
                .iter()
                .find(|(_, _, block_id)| block_id == btc_block_id)
                .map(|(stx_block_id, _, _)| stx_block_id.clone().into())
                .unwrap(),
            parent_consensus_hash: ConsensusHash::new([0; 20]),
            parent_tenure_start_block_id: StacksBlockId::first_mined().into(),
            tip_block_id: block_id.clone().into(),
            tip_height: (self.stacks_blocks.len() as u64).into(),
            reward_cycle: 0,
        })
    }

    async fn get_sortition_info(
        &self,
        consensus_hash: &ConsensusHash,
    ) -> Result<SortitionInfo, Error> {
        let bitcoin_block = self.bitcoin_blocks.last().unwrap();
        let stacks_parent_ch = self
            .stacks_blocks
            .iter()
            .find(|(_, _, bitcoin_hash)| bitcoin_hash == &bitcoin_block.previous_block_hash)
            .map(|(_, block, _)| block.header.consensus_hash.clone());

        Ok(SortitionInfo {
            burn_block_hash: BurnchainHeaderHash::from_bytes_be(
                bitcoin_block.block_hash.as_byte_array(),
            )
            .ok_or(Error::MissingBlock)?,
            burn_block_height: 0,
            burn_header_timestamp: 0,
            sortition_id: SortitionId([0; 32]),
            parent_sortition_id: SortitionId([0; 32]),
            consensus_hash: (*consensus_hash).into(),
            was_sortition: true,
            miner_pk_hash160: None,
            stacks_parent_ch,
            last_sortition_ch: None,
            committed_block_hash: None,
            vrf_seed: None,
        })
    }

    async fn estimate_fees<T>(&self, _: &SignerWallet, _: &T, _: FeePriority) -> Result<u64, Error>
    where
        T: crate::stacks::contracts::AsTxPayload,
    {
        Ok(500_000)
    }

    async fn get_epoch_status(&self) -> Result<StacksEpochStatus, Error> {
        // Current burnchain (Bitcoin) height from the last Bitcoin block we have.
        let current = self
            .bitcoin_blocks
            .last()
            .map(|b| b.height)
            .unwrap_or_default();

        // For tests, use the first Stacks block's chain_length as the Epoch 3.0 start.
        let maybe_start = self
            .stacks_blocks
            .first()
            .map(|(_, block, _)| BitcoinBlockHeight::from(block.header.chain_length));

        match maybe_start {
            Some(start) if current < start => Ok(StacksEpochStatus::PreNakamoto {
                reported_bitcoin_height: current,
                nakamoto_start_height: start,
            }),
            Some(start) => Ok(StacksEpochStatus::PostNakamoto { nakamoto_start_height: start }),
            None => Err(Error::MissingNakamotoStartHeight),
        }
    }

    async fn get_node_info(&self) -> Result<GetNodeInfoResponse, Error> {
        let mut data = get_node_info_data();

        data.burn_block_height = (self.bitcoin_blocks.len() as u64).into();
        data.stacks_tip_height = (self.stacks_blocks.len() as u64).into();

        if let Some((_, block, _)) = self.stacks_blocks.last() {
            data.stacks_tip_consensus_hash = block.header.consensus_hash.clone().into();
        };

        Ok(data)
    }

    async fn get_contract_source(
        &self,
        _address: &StacksAddress,
        _contract_name: &str,
    ) -> Result<ContractSrcResponse, Error> {
        Ok(ContractSrcResponse {
            source: "contract source".to_string(),
            publish_height: 1000,
            marf_proof: None,
        })
    }

    async fn get_sbtc_total_supply(&self, _: &StacksAddress) -> Result<Amount, Error> {
        Ok(Amount::from_sat(u64::MAX))
    }
}

impl EmilyInteract for TestHarness {
    async fn get_deposit(
        &self,
        txid: &model::BitcoinTxId,
        output_index: u32,
    ) -> Result<Option<CreateDepositRequest>, Error> {
        let deposit = self
            .pending_deposits
            .iter()
            .find(|request| {
                &request.outpoint.txid == txid.deref() && request.outpoint.vout == output_index
            })
            .cloned();
        Ok(deposit)
    }
    async fn get_deposits(&self) -> Result<Vec<CreateDepositRequest>, Error> {
        Ok(self.pending_deposits.clone())
    }

    async fn get_deposits_with_status(
        &self,
        status: DepositStatus,
    ) -> Result<Vec<CreateDepositRequest>, Error> {
        match status {
            DepositStatus::Pending => Ok(self.pending_deposits.clone()),
            _ => Ok(Vec::new()),
        }
    }

    async fn update_deposits(
        &self,
        _update_deposits: Vec<emily_client::models::DepositUpdate>,
    ) -> Result<emily_client::models::UpdateDepositsResponse, Error> {
        unimplemented!()
    }

    async fn accept_deposits<'a>(
        &'a self,
        _transaction: &'a utxo::UnsignedTransaction<'a>,
    ) -> Result<emily_client::models::UpdateDepositsResponse, Error> {
        unimplemented!()
    }

    async fn accept_withdrawals<'a>(
        &'a self,
        _transaction: &'a utxo::UnsignedTransaction<'a>,
    ) -> Result<emily_client::models::UpdateWithdrawalsResponse, Error> {
        unimplemented!()
    }

    async fn update_withdrawals(
        &self,
        _update_withdrawals: Vec<emily_client::models::WithdrawalUpdate>,
    ) -> Result<emily_client::models::UpdateWithdrawalsResponse, Error> {
        unimplemented!()
    }

    async fn get_limits(&self) -> Result<SbtcLimits, Error> {
        Ok(SbtcLimits::unlimited())
    }
}

fn get_node_info_data() -> GetNodeInfoResponse {
    let raw_json_response = r#"
    {
        "peer_version": 4207599114,
        "pox_consensus": "daf212e6103309e3918de4b2bf39ae2399109d9a",
        "burn_block_height": 2083,
        "stable_pox_consensus": "11fc12900b1f1369098f1099bcb2708ea78ea3b4",
        "stable_burn_block_height": 2082,
        "server_version": "stacks-node 0.0.1 (:b26f406fc0bfd271a5cd5b54ccb064e7d3a0650a, debug build, linux [x86_64])",
        "network_id": 2147483648,
        "parent_network_id": 3669344250,
        "stacks_tip_height": 9520,
        "stacks_tip": "ffd652ff665bb1b07b19e537a5a007d44ea1e8cd0ddfd8753d9f95f915aaee41",
        "stacks_tip_consensus_hash": "11fc12900b1f1369098f1099bcb2708ea78ea3b4",
        "genesis_chainstate_hash": "74237aa39aa50a83de11a4f53e9d3bb7d43461d1de9873f402e5453ae60bc59b",
        "unanchored_tip": null,
        "unanchored_seq": null,
        "exit_at_block_height": null,
        "is_fully_synced": true,
        "node_public_key": "035379aa40c02890d253cfa577964116eb5295570ae9f7287cbae5f2585f5b2c7c",
        "node_public_key_hash": "1dc27eba0247f8cc9575e7d45e50a0bc7e72427d",
        "affirmations": {
            "heaviest": "nnnnnnnnnn",
            "stacks_tip": "nnnnnnnnnnp",
            "sortition_tip": "nnnnnnnnnnp",
            "tentative_best": "nnnnnnnnnnp"
        },
        "last_pox_anchor": {
            "anchor_block_hash": "4f57cfdc7fe6cc7cfa5b7caa5791993cd01a9fa3162326d6cc74f34007ded99b",
            "anchor_block_txid": "f96a10160fbece3070aed33ffe6afeb3540fa6a13e0d0c4f88b43ee8ebb68f9d"
        },
        "stackerdbs": []
    }"#;

    serde_json::from_str::<GetNodeInfoResponse>(raw_json_response).unwrap()
}
