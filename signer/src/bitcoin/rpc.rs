//! Contains client wrappers for bitcoin core and electrum.

use std::io::{BufRead as _, BufReader, Read as _, Write as _};
use std::net::{TcpStream, ToSocketAddrs as _};
use std::sync::Arc;
use std::time::Duration;

use bitcoin::Amount;
use bitcoin::BlockHash;
use bitcoin::Denomination;
use bitcoin::OutPoint;
use bitcoin::ScriptBuf;
use bitcoin::Transaction;
use bitcoin::Txid;
use bitcoincore_rpc::Error as BtcRpcError;
use bitcoincore_rpc::RpcApi as _;
use bitcoincore_rpc::json::EstimateMode;
use bitcoincore_rpc::jsonrpc::error::Error as JsonRpcError;
use bitcoincore_rpc::jsonrpc::error::RpcError;
use bitcoincore_rpc_json::GetBlockchainInfoResult;
use bitcoincore_rpc_json::GetMempoolEntryResult;
use bitcoincore_rpc_json::GetNetworkInfoResult;
use bitcoincore_rpc_json::GetTxOutResult;
use futures::future::try_join_all;
use jsonrpc::simple_http;
use serde::Deserialize;
use url::Url;

use crate::bitcoin::BitcoinInteract;
use crate::bitcoin::utxo::Fees;
use crate::bitcoin::utxo::SignerUtxo;
use crate::error::Error;
use crate::storage::model::BitcoinBlockHeight;

use super::GetTransactionFeeResult;

/// A slimmed down type representing a response from bitcoin-core's
/// getrawtransaction RPC.
///
/// The docs for the getrawtransaction RPC call can be found here:
/// <https://bitcoincore.org/en/doc/25.0.0/rpc/rawtransactions/getrawtransaction/>.
#[derive(Debug, Clone, Deserialize)]
pub struct GetTxResponse {
    /// The raw bitcoin transaction.
    #[serde(with = "bitcoin::consensus::serde::With::<bitcoin::consensus::serde::Hex>")]
    #[serde(rename = "hex")]
    pub tx: Transaction,
    /// The block hash of the Bitcoin block that includes this transaction.
    #[serde(rename = "blockhash")]
    pub block_hash: Option<BlockHash>,
    /// The number of confirmations deep from that chain tip of the bitcoin
    /// block that includes this transaction.
    ///
    /// TODO(384): In the case of a reorg, it's not entirely clear what
    /// happens here. We need to make sure that the "reasonable thing"
    /// happens.
    pub confirmations: Option<u32>,
    /// The Unix epoch time when the block was mined. It reflects the
    /// timestamp as recorded by the miner of the block.
    #[serde(rename = "blocktime")]
    pub block_time: Option<u64>,
}

/// A type containing basic information about an unspent output
#[derive(Debug, Clone)]
#[cfg_attr(feature = "testing", derive(PartialEq))]
pub struct OutPointSummary {
    /// The block hash of the Bitcoin block that confirms a transaction
    /// that created the associated output.
    pub block_hash: BlockHash,
    /// Whether the transaction is a coinbase transaction.
    ///
    /// This is true for coinbase transactions, and false for other
    /// transactions.
    pub is_coinbase: bool,
}

/// A struct containing the response from bitcoin-core for requests for
/// detailed transactions. Specifically, this object can be used for:
/// 1. The response object for `getrawtransaction` RPC where verbose is set
///    to 2 when the block hash is supplied as an RPC argument, or
/// 2. For objects in the `tx` field in the response to a `getblock` RPC.
///
/// # Notes
///
/// * This struct is a modified version of the
///   [`GetRawTransactionResult`](bitcoincore_rpc_json::GetRawTransactionResult)
///   type, which is what the bitcoincore-rpc crate returns for the
///   `getrawtransaction` RPC with verbosity set to 1. That type is missing
///   some information that we want.
/// * All optional fields are omitted from bitcoin-core for coinbase
///   transactions and whenever the "block undo data" is missing for a
///   block. The block undo data is always present for validated blocks,
///   and block validation is always done for blocks on the currently
///   active chain [1-4]. So if an optional field is `None` then the block
///   that confirmed this transaction has not been validated and so is not
///   on the active blockchain, or this is a coinbase transaction.
/// * This type omits fields that are typically returned in responses to
///   `getrawtransactions` requests. The most notable ones include the
///   `block_hash`, `block_time`, `confirmations`, and `in_active_chain`
///   fields. These fields are not returned for transaction objects in the
///   `tx` array for `getblock` requests, so they are omitted here. Other
///   omitted fields include `hash`, `size`, `version`, `locktime`, and
///   `vout`.
/// * Since we require bitcoin-core v25 or later these docs were taken from
///   <https://bitcoincore.org/en/doc/25.0.0/rpc/rawtransactions/getrawtransaction/>,
///   <https://bitcoincore.org/en/doc/25.0.0/rpc/blockchain/getblock/>, and
///   not from the more generic bitcoin.org docs
///   <https://developer.bitcoin.org/reference/rpc/getrawtransaction.html>.
///
/// [1]: <https://bitcoincore.reviews/23319#l-133>
/// [2]: <https://bitcoincore.reviews/23319#l-141>
/// [3]: <https://bitcoincore.reviews/23319#l-147>
/// [4]: <https://bitcoincore.reviews/23319#l-153>
#[derive(Clone, PartialEq, Eq, Debug, serde::Deserialize, serde::Serialize)]
pub struct BitcoinTxInfo {
    /// The transaction fee paid to the bitcoin miners.
    #[serde(default, with = "bitcoin::amount::serde::as_btc::opt")]
    pub fee: Option<Amount>,
    /// The raw bitcoin transaction.
    #[serde(with = "bitcoin::consensus::serde::With::<bitcoin::consensus::serde::Hex>")]
    #[serde(rename = "hex")]
    pub tx: Transaction,
    /// The inputs into the transaction.
    pub vin: Vec<BitcoinTxVin>,
}

/// A struct with more detailed information for transaction inputs. It is
/// returned in responses to bitcoin core's `getrawtransaction` and
/// `getblock` RPCs.
///
/// This struct omits several fields: `scriptSig`, `txinwitness`, for
/// non-coinbase transactions, the `coinbase` field for coinbase
/// transactions, and the `sequence` field. See
/// [`bitcoincore_rpc_json::GetRawTransactionResultVin`] or
/// https://bitcoincore.org/en/doc/25.0.0/rpc/rawtransactions/getrawtransaction/
/// for more information on what is missing.
#[derive(Clone, PartialEq, Eq, Debug, serde::Deserialize, serde::Serialize)]
pub struct BitcoinTxVin {
    /// The transaction ID. Not provided for coinbase transactions.
    pub txid: Option<Txid>,
    /// The output index. Not provided for coinbase transactions.
    pub vout: Option<u32>,
    /// The previous output.
    ///
    /// For non-coinbase transactions, this field is omitted if block undo
    /// data is not available, so it is missing whenever the `fee` field is
    /// missing in the [`BitcoinTxInfo`]. It is always omitted for coinbase
    /// transactions.
    pub prevout: Option<BitcoinTxVinPrevout>,
}

/// The previous output of a transaction input.
///
/// The `height` and `generated` fields are included in the `getblock` and
/// `getrawtransaction` RPC responses, but is omitted here.
#[derive(Clone, PartialEq, Eq, Debug, serde::Deserialize, serde::Serialize)]
pub struct BitcoinTxVinPrevout {
    /// The value of the prevout in BTC.
    #[serde(with = "bitcoin::amount::serde::as_btc")]
    pub value: Amount,
    /// The scriptPubKey of the prevout.
    #[serde(rename = "scriptPubKey")]
    pub script_pubkey: OutputScriptPubKey,
}

impl BitcoinTxInfo {
    /// Check that the object returned from bitcoin core has all necessary
    /// fields and data.
    ///
    /// The necessary data should only ever be missing when bitcoin-core
    /// has not computed the undo data for the block that confirmed the
    /// transaction. This should never happen for blocks on the canonical
    /// chain.
    pub fn validate(&self) -> Result<(), Error> {
        // This would likely mean a bug in bitcoin core.
        if self.vin.len() != self.tx.input.len() {
            return Err(Error::BitcoinTxMissingData(self.compute_txid()));
        }

        // This would likely mean a bug in bitcoin core.
        let inputs_disordered = self
            .vin
            .iter()
            .zip(self.tx.input.iter())
            .any(|(vin, tx_in)| {
                vin.txid != Some(tx_in.previous_output.txid)
                    || vin.vout != Some(tx_in.previous_output.vout)
            });
        if inputs_disordered {
            return Err(Error::BitcoinTxInvalidData(self.compute_txid()));
        }

        // This `fee` and `vin.prevout` fields are missing for coinbase
        // transactions and whenever the block's undo data is missing in
        // bitcoin core.
        if self.fee.is_none() || self.vin.iter().any(|x| x.prevout.is_none()) {
            return Err(Error::BitcoinTxMissingFields(self.compute_txid()));
        }

        Ok(())
    }

    /// Computes the [`Txid`].
    ///
    /// Hashes the transaction **excluding** the segwit data (i.e. the
    /// marker, flag bytes, and the witness fields themselves).
    pub fn compute_txid(&self) -> Txid {
        self.tx.compute_txid()
    }
}

/// The scriptPubKey of a transaction output
///
/// This type contains the `vin[*].prevout.scriptPubKey` field for the
/// `getrawtransaction` RPC response when verbose = 2, and the
/// `tx[*].vin[*].prevout.scriptPubKey` field for the `getblock` RPC when
/// verbose = 3. This struct leaves out the following fields because we
/// have no use for them:
/// * `asm`
/// * `addresses`
/// * `address`
/// * `req_sigs`
/// * `type`
#[derive(Clone, PartialEq, Eq, Debug, serde::Deserialize, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct OutputScriptPubKey {
    /// The scriptPubKey locking the UTXO.
    #[serde(rename = "hex")]
    pub script: ScriptBuf,
}

/// A detailed version of a bitcoin block. It is a slimmed down version of
/// the response from a `getblock` RPC call from bitcoin core with a
/// verbosity of 3.
///
/// See https://bitcoincore.org/en/doc/25.0.0/rpc/blockchain/getblock/ for
/// more information on what is missing.
#[derive(Clone, PartialEq, Debug, Deserialize)]
pub struct BitcoinBlockInfo {
    /// The hash of the consensus encoded header of the block.
    #[serde(rename = "hash")]
    pub block_hash: BlockHash,
    /// The number of blocks preceding this one on the blockchain that
    /// includes this block.
    pub height: BitcoinBlockHeight,
    /// The Unix epoch time when the block was mined. It reflects the
    /// timestamp as recorded by the miner of the block.
    pub time: u64,
    /// The median block time expressed in UNIX epoch time
    #[serde(rename = "mediantime")]
    pub median_time: Option<u64>,
    /// The hash of the consensus encoded header of the parent block to
    /// this one.
    ///
    /// The official docs describe this as optional, but each block that we
    /// care about should always have one, so we require it.
    #[serde(rename = "previousblockhash")]
    pub previous_block_hash: BlockHash,
    /// The transactions included in this block.
    #[serde(rename = "tx")]
    pub transactions: Vec<BitcoinTxInfo>,
}

/// A struct containing the response from bitcoin-core for a
/// `gettxspendingprevout` RPC call. The actual response is an array; this
/// struct represents a single element of that array.
///
/// # Notes
///
/// * This endpoint requires bitcoin-core v25.0 or later.
/// * Documentation for this endpoint can be found at
///   https://bitcoincore.org/en/doc/25.0.0/rpc/blockchain/gettxspendingprevout/
/// * This struct omits some fields returned from bitcoin-core: `txid` and
///   `vout`, which are just the txid and vout of the outpoint which was passed
///   as RPC arguments. We don't need them because we're not providing multiple
///   outpoints to check, so we don't need to map the results back to specific
///   outpoints.
#[derive(Clone, PartialEq, Eq, Debug, serde::Deserialize, serde::Serialize)]
pub struct TxSpendingPrevOut {
    /// The txid of the transaction which spent the output.
    #[serde(rename = "spendingtxid")]
    pub spending_txid: Option<Txid>,
}

/// A struct representing an output of a transaction. This is necessary as
/// the [`bitcoin::OutPoint`] type does not serialize to the format that the
/// bitcoin-core RPC expects.
#[derive(Clone, PartialEq, Eq, Debug, serde::Deserialize, serde::Serialize)]
pub struct RpcOutPoint {
    /// The txid of the transaction including the output.
    pub txid: Txid,
    /// The index of the output in the transaction.
    pub vout: u32,
}

impl From<&OutPoint> for RpcOutPoint {
    fn from(outpoint: &OutPoint) -> Self {
        Self {
            txid: outpoint.txid,
            vout: outpoint.vout,
        }
    }
}

/// The response for a `getblockheader` RPC call to bitcoin-core with
/// verbose set to `true`.
///
/// Some fields from the actual response have been omitted because they
/// were unneeded at the time.
#[derive(Clone, PartialEq, Debug, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BitcoinBlockHeader {
    /// The consensus hash of the block header.
    pub hash: BlockHash,
    /// The height of the block associated with the header.
    pub height: BitcoinBlockHeight,
    /// The time value in the block header.
    pub time: u64,
    /// The block hash of this blocks parent block.
    #[serde(rename = "previousblockhash")]
    pub previous_block_hash: BlockHash,
}

/// A struct representing the recommended fee, in sats per vbyte, from a
/// particular source.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct FeeEstimate {
    /// Satoshis per vbyte
    pub sats_per_vbyte: f64,
}

/// A client for interacting with bitcoin-core
#[derive(Debug, Clone)]
pub struct BitcoinCoreClient {
    /// The underlying bitcoin-core client
    inner: Arc<bitcoincore_rpc::Client>,
}

/// A struct containing the data needed to create a [`BitcoinCoreClient`].
pub struct BitcoinCoreClientParams {
    /// The URL of a bitcoin-core node.
    pub url: Url,
    /// The max wait time for responses from RPC requests to bitcoin-core.
    pub timeout: Duration,
}

/// Implement TryFrom for Url to allow for easy conversion from a URL to a
/// BitcoinCoreClient.
impl TryFrom<&BitcoinCoreClientParams> for BitcoinCoreClient {
    type Error = Error;

    fn try_from(params: &BitcoinCoreClientParams) -> Result<Self, Self::Error> {
        let timeout = params.timeout;
        let url = &params.url;
        let username = url.username().to_string();
        let password = url.password().unwrap_or_default().to_string();
        let host = url
            .host_str()
            .ok_or(Error::InvalidUrl(url::ParseError::EmptyHost))?;
        let port = url.port().ok_or(Error::PortRequired)?;

        let endpoint = format!("{}://{host}:{port}", url.scheme());

        Self::new(&endpoint, username, password, timeout)
    }
}

/// Minimal HTTP/1.1 JSON-RPC transport that sends the URL's original host (domain name or
/// literal IP) in the `Host` header instead of the resolved `SocketAddr` IP used by
/// `jsonrpc 0.18`'s `SimpleHttpTransport`.
#[derive(Debug, Clone)]
struct HostHeaderHttpTransport {
    connect_target: String,
    host_header: String,
    path: String,
    basic_auth: String,
    timeout: Duration,
}

impl HostHeaderHttpTransport {
    fn new(
        url: &str,
        username: String,
        password: String,
        timeout: Duration,
    ) -> Result<Self, Error> {
        let parsed = Url::parse(url).map_err(Error::InvalidUrl)?;
        let host_header = format_host_header(&parsed)?;
        let port = parsed.port_or_known_default().unwrap_or(8332);
        let raw_host = parsed
            .host_str()
            .ok_or(Error::InvalidUrl(url::ParseError::EmptyHost))?;
        let connect_target = if raw_host.contains(':') && !raw_host.starts_with('[') {
            format!("[{raw_host}]:{port}")
        } else {
            format!("{raw_host}:{port}")
        };
        let path = match parsed.query() {
            Some(q) => format!("{}?{q}", parsed.path()),
            None => parsed.path().to_string(),
        };
        let creds = format!("{username}:{password}");
        let basic_auth = format!("Basic {}", encode_base64(creds.as_bytes()));

        Ok(Self {
            connect_target,
            host_header,
            path,
            basic_auth,
            timeout,
        })
    }

    fn send_json<R>(&self, req: &impl serde::Serialize) -> Result<R, JsonRpcError>
    where
        R: for<'a> serde::de::Deserialize<'a>,
    {
        let body = serde_json::to_vec(req).map_err(JsonRpcError::Json)?;
        let addrs: Vec<_> = self
            .connect_target
            .to_socket_addrs()
            .map_err(|e| JsonRpcError::Transport(Box::new(e)))?
            .collect();
        if addrs.is_empty() {
            return Err(JsonRpcError::Transport(Box::new(std::io::Error::new(
                std::io::ErrorKind::AddrNotAvailable,
                format!("could not resolve {}", self.connect_target),
            ))));
        }

        let mut last_err = None;
        let mut connected = None;
        for addr in addrs {
            match TcpStream::connect_timeout(&addr, self.timeout) {
                Ok(s) => {
                    connected = Some(s);
                    break;
                }
                Err(e) => last_err = Some(e),
            }
        }
        let mut stream = connected.ok_or_else(|| {
            JsonRpcError::Transport(Box::new(last_err.unwrap_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::AddrNotAvailable,
                    format!("could not connect to {}", self.connect_target),
                )
            })))
        })?;
        stream
            .set_read_timeout(Some(self.timeout))
            .map_err(|e| JsonRpcError::Transport(Box::new(e)))?;
        stream
            .set_write_timeout(Some(self.timeout))
            .map_err(|e| JsonRpcError::Transport(Box::new(e)))?;

        write!(
            stream,
            "POST {} HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nAuthorization: {}\r\nConnection: close\r\n\r\n",
            self.path,
            self.host_header,
            body.len(),
            self.basic_auth,
        )
        .and_then(|()| stream.write_all(&body))
        .and_then(|()| stream.flush())
        .map_err(|e| JsonRpcError::Transport(Box::new(e)))?;

        let mut reader = BufReader::new(stream);
        let mut status_line = String::new();
        reader
            .read_line(&mut status_line)
            .map_err(|e| JsonRpcError::Transport(Box::new(e)))?;

        let status_code = status_line
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse::<u16>().ok())
            .ok_or_else(|| {
                JsonRpcError::Transport(Box::new(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!("malformed HTTP status line: {}", status_line.trim()),
                )))
            })?;

        let mut content_length: Option<usize> = None;
        loop {
            let mut line = String::new();
            let n = reader
                .read_line(&mut line)
                .map_err(|e| JsonRpcError::Transport(Box::new(e)))?;
            if n == 0 || line == "\r\n" || line == "\n" {
                break;
            }
            if let Some((name, value)) = line.split_once(':')
                && name.trim().eq_ignore_ascii_case("content-length")
            {
                content_length = value.trim().parse::<usize>().ok();
            }
        }

        let resp_bytes = match content_length {
            Some(len) => {
                let mut buf = vec![0u8; len];
                reader
                    .read_exact(&mut buf)
                    .map_err(|e| JsonRpcError::Transport(Box::new(e)))?;
                buf
            }
            None => {
                let mut buf = Vec::new();
                reader
                    .read_to_end(&mut buf)
                    .map_err(|e| JsonRpcError::Transport(Box::new(e)))?;
                buf
            }
        };

        // Bitcoin Core returns JSON-RPC error bodies with HTTP 500; try parsing JSON first
        // before falling back to an HTTP status error, matching jsonrpc's SimpleHttpTransport.
        match serde_json::from_slice::<R>(&resp_bytes) {
            Ok(parsed) => Ok(parsed),
            Err(json_err) if status_code != 200 => Err(JsonRpcError::Transport(Box::new(
                std::io::Error::other(format!("HTTP {status_code}: {json_err}")),
            ))),
            Err(json_err) => Err(JsonRpcError::Json(json_err)),
        }
    }
}

impl jsonrpc::Transport for HostHeaderHttpTransport {
    fn send_request(&self, req: jsonrpc::Request<'_>) -> Result<jsonrpc::Response, JsonRpcError> {
        self.send_json(&req)
    }

    fn send_batch(
        &self,
        reqs: &[jsonrpc::Request<'_>],
    ) -> Result<Vec<jsonrpc::Response>, JsonRpcError> {
        self.send_json(&reqs)
    }

    fn fmt_target(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "http://{}{}", self.host_header, self.path)
    }
}

fn format_host_header(url: &Url) -> Result<String, Error> {
    let host = url
        .host_str()
        .ok_or(Error::InvalidUrl(url::ParseError::EmptyHost))?;
    let host = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]")
    } else {
        host.to_string()
    };
    Ok(match url.port() {
        Some(port) => format!("{host}:{port}"),
        None => host,
    })
}

fn encode_base64(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((triple >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3f) as usize] as char);
        out.push(if chunk.len() > 1 {
            TABLE[((triple >> 6) & 0x3f) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[(triple & 0x3f) as usize] as char
        } else {
            '='
        });
    }
    out
}

impl BitcoinCoreClient {
    /// Return a bitcoin-core RPC client. Will error if the URL is an invalid URL.
    ///
    /// # Notes
    ///
    /// This function does not attempt to establish a connection to bitcoin-core.
    pub fn new(
        url: &str,
        username: String,
        password: String,
        timeout: Duration,
    ) -> Result<Self, Error> {
        // Validate URL through simple_http first to preserve the existing error variant.
        let _ = simple_http::Builder::new()
            .url(url)
            .map_err(|error| Error::BitcoinCoreRpcClient(error, url.to_string()))?;

        let transport = HostHeaderHttpTransport::new(url, username, password, timeout)?;
        let client = Arc::new(bitcoincore_rpc::Client::from_jsonrpc(
            bitcoincore_rpc::jsonrpc::Client::with_transport(transport),
        ));
        Ok(Self { inner: client })
    }

    /// Return a reference to the inner bitcoin-core RPC client.
    pub fn inner_client(&self) -> &bitcoincore_rpc::Client {
        &self.inner
    }

    /// Fetch the block identified by the given block hash with additional
    /// information about each transaction included in the block, including
    /// prevout information for inputs, but only for unpruned blocks in the
    /// current best chain.
    pub fn get_block(&self, block_hash: &BlockHash) -> Result<Option<BitcoinBlockInfo>, Error> {
        let args = [
            serde_json::to_value(block_hash).map_err(Error::JsonSerialize)?,
            // This is the verbosity level. The acceptable values are 0, 1,
            // 2, and 3, and we want the 3 because it will include all the
            // required fields of the type.
            serde_json::Value::Number(serde_json::value::Number::from(3u32)),
        ];
        match self.inner.call("getblock", &args) {
            Ok(block) => Ok(Some(block)),
            Err(BtcRpcError::JsonRpc(JsonRpcError::Rpc(RpcError { code: -5, .. }))) => Ok(None),
            Err(error) => Err(Error::BitcoinCoreGetBlock(error, *block_hash)),
        }
    }

    /// Fetch the header of the block identified by the given block hash.
    ///
    /// <https://bitcoincore.org/en/doc/25.0.0/rpc/blockchain/getblockheader/>
    pub fn get_block_header(
        &self,
        block_hash: &BlockHash,
    ) -> Result<Option<BitcoinBlockHeader>, Error> {
        let args = [
            serde_json::to_value(block_hash).map_err(Error::JsonSerialize)?,
            serde_json::Value::Bool(true),
        ];
        match self.inner.call("getblockheader", &args) {
            Ok(header_hex) => Ok(Some(header_hex)),
            Err(BtcRpcError::JsonRpc(JsonRpcError::Rpc(RpcError { code: -5, .. }))) => Ok(None),
            Err(err) => Err(Error::BitcoinCoreGetBlockHeader(err, *block_hash)),
        }
    }

    /// Fetch and decode raw transaction from bitcoin-core using the
    /// getrawtransaction RPC with a verbosity of 1 [1]. None is returned
    /// if the node cannot find the transaction in a bitcoin block or the
    /// mempool.
    ///
    /// # Notes
    ///
    /// By default, this call only returns a transaction if it is in the
    /// mempool. If -txindex is enabled on bitcoin-core and no blockhash
    /// argument is passed, it will return the transaction if it is in the
    /// mempool or any block. We do not require -txindex to be enabled
    /// (same with stacks-core[2]), so we only claim that this function
    /// works with transactions in the mempool.
    ///
    /// [1]: <https://bitcoincore.org/en/doc/25.0.0/rpc/rawtransactions/getrawtransaction/>
    /// [2]: <https://docs.stacks.co/operate/run-a-node/run-a-pruned-bitcoin-node>
    #[cfg(any(test, feature = "testing"))]
    pub fn get_tx(&self, txid: &Txid) -> Result<Option<GetTxResponse>, Error> {
        let args = [
            serde_json::to_value(txid).map_err(Error::JsonSerialize)?,
            // This is the verbosity level. The acceptable values are 0, 1,
            // and 2, and we want the 1 for some additional information
            // over just the raw transaction.
            serde_json::Value::Number(serde_json::value::Number::from(1u32)),
            serde_json::Value::Null,
        ];

        match self.inner.call::<GetTxResponse>("getrawtransaction", &args) {
            Ok(tx_info) => Ok(Some(tx_info)),
            Err(BtcRpcError::JsonRpc(JsonRpcError::Rpc(RpcError { code: -5, .. }))) => Ok(None),
            Err(err) => Err(Error::BitcoinCoreGetTransaction(err, *txid)),
        }
    }

    /// Fetch the summary of a UTXO identified by the given outpoint.
    ///
    /// This function ends up making three calls to bitcoin-core:
    /// 1. We use the `gettxout` RPC to get confirmation height relative to
    ///    the chain tip.
    /// 2. We use the `getblockheader` RPC to get the block height of the
    ///    chain tip returned in (1).
    /// 3. We use the `getblockhash` RPC to get the block hash of the block
    ///    confirming the transaction that created the UTXO.
    ///
    /// # Notes
    ///
    /// This function can return an incorrect response if our bitcoin node
    /// detects a reorg in the middle of this function call and the reorg
    /// affects the outpoint in question.
    ///
    /// This function returns Ok(None) if:
    /// * the associated output has been spent.
    /// * the associated output is not confirmed in a block on the
    ///   canonical bitcoin blockchain.
    ///
    /// The documentation of the `getblockhash` RPC can be found at:
    /// <https://bitcoincore.org/en/doc/25.0.0/rpc/blockchain/getblockhash/>
    pub fn get_utxo_info(&self, outpoint: &OutPoint) -> Result<Option<OutPointSummary>, Error> {
        // This returns Some(_) if the transaction is confirmed in a canonical
        // block and unspent.
        let Some(out) = self.get_tx_out(outpoint, false)? else {
            return Ok(None);
        };

        // This should always succeed, since we are just asking for the
        // chain tip header.
        let Some(chain_tip) = self.get_block_header(&out.bestblock)? else {
            return Err(Error::BitcoinCoreUnknownChainTip(out.bestblock, *outpoint));
        };

        // Now that we know the height of the chain tip and how many
        // confirmations the transaction has, we can get the height of the
        // block confirming the transaction with simple arithmetic. Note
        // that we need to add 1; the confirmations value is one more than
        // the "offset" value that we want. For example, a transaction that
        // is confirmed at the chain tip has 1 confirmation, but the offset
        // from the chain tip is 0.
        let confirmation_height = chain_tip
            .height
            .saturating_sub(out.confirmations as u64)
            .saturating_add(1u64);

        match self.inner.get_block_hash(*confirmation_height) {
            Ok(block_hash) => Ok(Some(OutPointSummary {
                block_hash,
                is_coinbase: out.coinbase,
            })),
            Err(err) => Err(Error::BitcoinCoreGetBlockHash(err, *confirmation_height)),
        }
    }

    /// Fetch and decode raw transaction from bitcoin-core using the
    /// `getrawtransaction` RPC with a verbosity of 2.
    ///
    /// #### From the bitcoin-core docs:
    ///
    /// By default, this call only returns a transaction if it is in the
    /// mempool. If -txindex is enabled and no blockhash argument is passed, it
    /// will return the transaction if it is in the mempool or any block. If a
    /// blockhash argument is passed, it will return the transaction if the
    /// specified block is available and the transaction is in that block.
    ///
    /// # Notes
    ///
    /// - This method requires bitcoin-core v25 or later.
    /// - The implementation is based on the documentation at
    ///   <https://bitcoincore.org/en/doc/25.0.0/rpc/rawtransactions/getrawtransaction/>
    pub fn get_tx_info(
        &self,
        txid: &Txid,
        block_hash: &BlockHash,
    ) -> Result<Option<BitcoinTxInfo>, Error> {
        let args = [
            serde_json::to_value(txid).map_err(Error::JsonSerialize)?,
            // This is the verbosity level. The acceptable values are 0, 1,
            // and 2, and we want the 2 because it will include all the
            // required fields of the type.
            serde_json::Value::Number(serde_json::value::Number::from(2u32)),
            serde_json::to_value(block_hash).map_err(Error::JsonSerialize)?,
        ];

        match self.inner.call::<BitcoinTxInfo>("getrawtransaction", &args) {
            Ok(tx_info) => Ok(Some(tx_info)),
            // If the `block_hash` is not found then the message is "Block
            // hash not found", while if the transaction is not found in an
            // actual block then the message is "No such transaction found
            // in the provided block. Use `gettransaction` for wallet
            // transactions." In both cases the code is the same.
            Err(BtcRpcError::JsonRpc(JsonRpcError::Rpc(RpcError { code: -5, .. }))) => Ok(None),
            Err(err) => Err(Error::BitcoinCoreGetTransaction(err, *txid)),
        }
    }

    /// Scan the Bitcoin node's mempool to find transactions spending the
    /// provided output. This method uses the `gettxspendingprevout` RPC
    /// endpoint.
    ///
    /// # Notes
    ///
    /// This method requires bitcoin-core v25 or later and is based on the
    /// documentation at
    /// https://bitcoincore.org/en/doc/25.0.0/rpc/blockchain/gettxspendingprevout/
    pub fn get_tx_spending_prevout(&self, outpoint: &OutPoint) -> Result<Vec<Txid>, Error> {
        let rpc_outpoint = RpcOutPoint::from(outpoint);
        let args = [serde_json::to_value(vec![rpc_outpoint]).map_err(Error::JsonSerialize)?];

        let response = self
            .inner
            .call::<Vec<TxSpendingPrevOut>>("gettxspendingprevout", &args);

        let results = match response {
            Ok(response) => Ok(response),
            Err(err) => Err(Error::BitcoinCoreGetTxSpendingPrevout(err, *outpoint)),
        }?;

        // We will get results for each outpoint we pass in, and if there is no
        // transaction spending the outpoint then the `spending_txid` field will
        // be `None`. We filter out the `None`s and collect the `Some`s into a
        // vector of `Txid`s.
        let txids = results
            .into_iter()
            .filter_map(|result| result.spending_txid)
            .collect::<Vec<_>>();

        Ok(txids)
    }

    /// Scan the Bitcoin node's mempool to find transactions that are
    /// descendants of the provided transaction. This method uses the
    /// `getmempooldescendants` RPC endpoint.
    ///
    /// If the transaction is not in the mempool then an empty vector is
    /// returned.
    ///
    /// If there is a chain of transactions in the mempool which implicitly
    /// depend on the provided transaction, then the entire chain of
    /// transactions is returned, not just the immediate descendants.
    ///
    /// The ordering of the transactions in the returned vector is not
    /// guaranteed to be in any particular order.
    ///
    /// # Notes
    ///
    /// - This method requires bitcoin-core v25 or later.
    /// - The RPC endpoint does not in itself return raw transaction data, so
    ///   [`Self::get_tx`] must be used to fetch each transaction separately.
    /// - Implementation based on documentation at
    ///   https://bitcoincore.org/en/doc/25.0.0/rpc/blockchain/getmempooldescendants/
    pub fn get_mempool_descendants(&self, txid: &Txid) -> Result<Vec<Txid>, Error> {
        let args = [serde_json::to_value(txid).map_err(Error::JsonSerialize)?];

        let result = self.inner.call::<Vec<Txid>>("getmempooldescendants", &args);

        match result {
            Ok(txids) => Ok(txids),
            Err(BtcRpcError::JsonRpc(JsonRpcError::Rpc(RpcError { code: -5, .. }))) => Ok(vec![]),
            Err(err) => Err(Error::BitcoinCoreGetMempoolDescendants(err, *txid)),
        }
    }

    /// Fetch the output of a transaction identified by the given outpoint,
    /// optionally including mempool transactions.
    pub fn get_tx_out(
        &self,
        outpoint: &OutPoint,
        include_mempool: bool,
    ) -> Result<Option<GetTxOutResult>, Error> {
        match self
            .inner
            .get_tx_out(&outpoint.txid, outpoint.vout, Some(include_mempool))
        {
            Ok(txout) => Ok(txout),
            Err(BtcRpcError::JsonRpc(JsonRpcError::Rpc(RpcError { code: -5, .. }))) => Ok(None),
            Err(err) => Err(Error::BitcoinCoreGetTxOut(err, *outpoint, include_mempool)),
        }
    }

    /// Estimates the approximate fee in sats per vbyte needed for a
    /// transaction to be confirmed within `num_blocks`.
    ///
    /// # Notes
    ///
    /// Modified from the bitcoin-core docs[1]:
    ///
    /// Bitcoin-core has two different modes for fee rate estimation,
    /// "conservative" and "economical". We use "economical" since we are fine
    /// with a higher risk of confirmation delay in favor of generally lower
    /// fees.
    ///
    /// Also, the docs mention the response is in BTC/kB, but from the comments
    /// in bitcoin-core[2] this is really BTC/kvB (kvB is kilo-vbyte).
    ///
    /// [^1]: https://developer.bitcoin.org/reference/rpc/estimatesmartfee.html
    /// [^2]: https://github.com/bitcoin/bitcoin/blob/d367a4e36f7357c4ebd018e8e1c9c5071db2e1c2/src/rpc/fees.cpp#L90-L91
    pub fn estimate_fee_rate(&self, num_blocks: u16) -> Result<FeeEstimate, Error> {
        let estimate_mode = Some(EstimateMode::Economical);
        let resp = self
            .inner
            .estimate_smart_fee(num_blocks, estimate_mode)
            .map_err(|err| Error::EstimateSmartFee(err, num_blocks))?;

        // In local testing resp.fee_rate is `None` whenever there haven't
        // been enough transactions to make an estimate. Also, the fee rate
        // is in BTC/kvB, so we need to convert that to sats/vb.
        let sats_per_vbyte = match resp.fee_rate {
            Some(fee_rate) => fee_rate.to_float_in(Denomination::Satoshi) / 1000.,
            None => {
                let errors = resp.errors.unwrap_or_default().join(",");
                return Err(Error::EstimateSmartFeeResponse(errors, num_blocks));
            }
        };

        Ok(FeeEstimate { sats_per_vbyte })
    }

    /// Gets mempool data for the given transaction id. If the transaction was
    /// not found in the mempool, `None` is returned.
    ///
    /// Documentation for the `getmempoolentry` RPC call can be found here:
    /// https://bitcoincore.org/en/doc/25.0.0/rpc/blockchain/getmempoolentry/
    pub fn get_mempool_entry(&self, txid: &Txid) -> Result<Option<GetMempoolEntryResult>, Error> {
        match self.inner.get_mempool_entry(txid) {
            Ok(entry) => Ok(Some(entry)),
            Err(BtcRpcError::JsonRpc(JsonRpcError::Rpc(RpcError { code: -5, .. }))) => Ok(None),
            Err(err) => Err(Error::BitcoinCoreRpc(err)),
        }
    }

    /// Gets the blockchain info from the Bitcoin node.
    pub fn get_blockchain_info(&self) -> Result<GetBlockchainInfoResult, Error> {
        self.inner
            .get_blockchain_info()
            .map_err(Error::BitcoinCoreRpc)
    }

    /// Gets the best block hash from the Bitcoin node.
    pub fn get_best_block_hash(&self) -> Result<BlockHash, Error> {
        self.inner
            .get_best_block_hash()
            .map_err(Error::BitcoinCoreRpc)
    }

    /// Gets the network info from the Bitcoin node.
    pub fn get_network_info(&self) -> Result<GetNetworkInfoResult, Error> {
        self.inner.get_network_info().map_err(Error::BitcoinCoreRpc)
    }
}

impl BitcoinInteract for BitcoinCoreClient {
    async fn get_utxo_info(&self, outpoint: &OutPoint) -> Result<Option<OutPointSummary>, Error> {
        self.get_utxo_info(outpoint)
    }

    async fn broadcast_transaction(&self, tx: &Transaction) -> Result<(), Error> {
        self.inner
            .send_raw_transaction(tx)
            .map_err(Error::BitcoinCoreRpc)
            .map(|_| ())
    }

    async fn get_block(&self, block_hash: &BlockHash) -> Result<Option<BitcoinBlockInfo>, Error> {
        self.get_block(block_hash)
    }

    async fn get_block_header(
        &self,
        block_hash: &BlockHash,
    ) -> Result<Option<BitcoinBlockHeader>, Error> {
        self.get_block_header(block_hash)
    }

    #[cfg(any(test, feature = "testing"))]
    async fn get_tx(&self, txid: &Txid) -> Result<Option<GetTxResponse>, Error> {
        self.get_tx(txid)
    }

    async fn get_tx_info(
        &self,
        txid: &Txid,
        block_hash: &BlockHash,
    ) -> Result<Option<BitcoinTxInfo>, Error> {
        self.get_tx_info(txid, block_hash)
    }

    async fn estimate_fee_rate(&self, num_blocks: u16) -> Result<f64, Error> {
        self.estimate_fee_rate(num_blocks)
            .map(|estimate| estimate.sats_per_vbyte)
    }

    async fn find_mempool_transactions_spending_output(
        &self,
        outpoint: &OutPoint,
    ) -> Result<Vec<Txid>, Error> {
        self.get_tx_spending_prevout(outpoint)
    }

    async fn find_mempool_descendants(&self, txid: &Txid) -> Result<Vec<Txid>, Error> {
        self.get_mempool_descendants(txid)
    }

    async fn get_transaction_output(
        &self,
        outpoint: &OutPoint,
        include_mempool: bool,
    ) -> Result<Option<GetTxOutResult>, Error> {
        self.get_tx_out(outpoint, include_mempool)
    }

    async fn get_transaction_fee(&self, txid: &Txid) -> Result<GetTransactionFeeResult, Error> {
        let mempool_entry = self
            .get_mempool_entry(txid)?
            .ok_or(Error::BitcoinTxMissing(*txid, None))?;
        let vsize = mempool_entry.vsize;
        let fee = mempool_entry.fees.base.to_sat();

        // This should never happen since we're pulling the vsize from an actual
        // bitcoin transaction, but we'll check just in case.
        if vsize == 0 {
            return Err(Error::DivideByZero);
        }

        // Calculate the fee rate.
        let fee_rate = fee as f64 / vsize as f64;

        // Return the fee information.
        Ok(GetTransactionFeeResult { fee, fee_rate, vsize })
    }

    async fn get_mempool_entry(&self, txid: &Txid) -> Result<Option<GetMempoolEntryResult>, Error> {
        self.get_mempool_entry(txid)
    }

    async fn get_blockchain_info(
        &self,
    ) -> Result<bitcoincore_rpc_json::GetBlockchainInfoResult, Error> {
        self.get_blockchain_info()
    }

    async fn get_network_info(&self) -> Result<bitcoincore_rpc_json::GetNetworkInfoResult, Error> {
        self.get_network_info()
    }

    async fn get_best_block_hash(&self) -> Result<BlockHash, Error> {
        self.get_best_block_hash()
    }
}

/// Assesses the total fees paid for any outstanding sweep transactions in
/// the mempool which may need to be RBF'd. If there are no sweep
/// transactions which are spending the signer's UTXO, then this function
/// will return [`None`].
#[tracing::instrument(skip_all, fields(signer_utxo = %signer_utxo.outpoint))]
pub async fn assess_mempool_sweep_transaction_fees<B>(
    bitcoin_client: &B,
    signer_utxo: &SignerUtxo,
) -> Result<Option<Fees>, Error>
where
    B: BitcoinInteract + Clone,
{
    // Find the mempool transactions that are spending the provided UTXO.
    let mempool_txs_spending_utxo = bitcoin_client
        .find_mempool_transactions_spending_output(&signer_utxo.outpoint)
        .await?;

    // If no transactions are found, we have nothing to do.
    if mempool_txs_spending_utxo.is_empty() {
        tracing::debug!(
            outpoint = %signer_utxo.outpoint,
            "no mempool transactions found spending signer output; nothing to do"
        );
        return Ok(None);
    }

    tracing::debug!(
        outpoint = %signer_utxo.outpoint,
        "found mempool transactions spending signer output; assessing fees"
    );

    // If we have some transactions, we need to find the one that pays the
    // highest fee. This is the transaction that we will use as the root of
    // the sweep package. Note that even if only one transaction was
    // returned above, we still need to get the fee for it, which is why
    // there's no special logic for one vs multiple.
    //
    // This can technically error if the mempool transactions are not found,
    // but it shouldn't happen since we got the transaction ids from
    // bitcoin-core itself.
    let best_sweep_root = try_join_all(mempool_txs_spending_utxo.iter().map(|txid| {
        let bitcoin_client = bitcoin_client.clone();
        async move {
            bitcoin_client
                .get_transaction_fee(txid)
                .await
                .map(|fee| (txid, fee))
        }
    }))
    .await?
    .into_iter()
    .max_by_key(|(_, fees)| fees.fee);

    // Since we got the transaction ids from bitcoin-core, these should
    // not be missing, but we double-check here just in case (it could
    // happen that the client has failed-over to the next node which isn't
    // in sync with the previous one, for example).
    let Some((best_sweep_root_txid, fees)) = best_sweep_root else {
        tracing::warn!(
            outpoint = %signer_utxo.outpoint,
            "no fees found for mempool transactions spending signer output"
        );
        return Ok(None);
    };

    // Retrieve all descendant transactions of the best sweep root.
    let descendant_txids = bitcoin_client
        .find_mempool_descendants(best_sweep_root_txid)
        .await?;

    // Retrieve fees for all descendant transactions. If there were no
    // descendants then this will just result in an empty list.
    let descendant_fees = try_join_all(descendant_txids.iter().map(|txid| {
        let bitcoin_client = bitcoin_client.clone();
        async move { bitcoin_client.get_transaction_fee(txid).await }
    }))
    .await?;

    // Sum the fees of the best sweep root and its descendants, while also
    // summing the vsize of the transactions for fee-rate calculation later.
    // If there were no descendants then this will just be the fee and size
    // from the best root sweep transaction.
    let (total_fees, total_vsize) =
        descendant_fees
            .into_iter()
            .fold((fees.fee, fees.vsize), |acc, fees| {
                (
                    acc.0.saturating_add(fees.fee),
                    acc.1.saturating_add(fees.vsize),
                )
            });

    Fees::new(total_fees, total_vsize).map(Some)
}

#[cfg(test)]
mod tests {
    use fake::Fake as _;
    use fake::Faker;

    use crate::testing;
    use crate::testing::get_rng;

    use super::*;

    #[test]
    fn validate_bitcoin_tx_info_missing_vin() {
        let mut rng = get_rng();

        let mut tx_info: BitcoinTxInfo = Faker.fake_with_rng(&mut rng);
        // Let's make sure that we start with a valid transaction object,
        // although this kinda tests that the Dummy implementation
        // generates a valid transaction
        tx_info.validate().unwrap();

        tx_info.vin.pop();
        match tx_info.validate() {
            Err(Error::BitcoinTxMissingData(txid)) if txid == tx_info.compute_txid() => {}
            _ => panic!("Did not get the right error when validating"),
        }
    }

    #[test]
    fn validate_bitcoin_tx_info_missing_required_fields() {
        let mut rng = get_rng();

        let mut tx_info: BitcoinTxInfo = Faker.fake_with_rng(&mut rng);
        // Let's make sure that we start with a valid transaction object,
        // although this kinda tests that the Dummy implementation
        // generates a valid transaction
        tx_info.validate().unwrap();

        // The fee field is required.
        tx_info.fee = None;
        match tx_info.validate() {
            Err(Error::BitcoinTxMissingFields(txid)) if txid == tx_info.compute_txid() => {}
            _ => panic!("Did not get the right error when validating"),
        }

        tx_info.fee = Some(Amount::ONE_BTC);
        tx_info.validate().unwrap();

        // The vin.prevout field is required.
        let prevout = tx_info.vin[0].prevout.clone();
        tx_info.vin[0].prevout = None;

        match tx_info.validate() {
            Err(Error::BitcoinTxMissingFields(txid)) if txid == tx_info.compute_txid() => {}
            _ => panic!("Did not get the right error when validating"),
        }

        tx_info.vin[0].prevout = prevout;
        tx_info.validate().unwrap();
    }

    #[test]
    fn validate_bitcoin_tx_info_disordered_vin() {
        let mut rng = get_rng();

        let mut tx_info: BitcoinTxInfo = Faker.fake_with_rng(&mut rng);
        // Let's make sure that we start with a valid transaction object,
        // although this kinda tests that the Dummy implementation
        // generates a valid transaction.
        tx_info.validate().unwrap();
        assert_eq!(tx_info.tx.input.len(), 1);

        // Let's add another input so that they can be disordered.
        let tx_in = testing::dummy::txin(&Faker, &mut rng);
        let vin: BitcoinTxVin = tx_in.fake_with_rng(&mut rng);
        tx_info.tx.input.push(tx_in);
        tx_info.vin.push(vin);

        // Things are still ordered correctly, so it should be valid.
        tx_info.validate().unwrap();

        // Okay let's mess up the order.
        tx_info.vin.reverse();
        match tx_info.validate() {
            Err(Error::BitcoinTxInvalidData(txid)) if txid == tx_info.compute_txid() => {}
            _ => panic!("Did not get the right error when validating"),
        }

        // Let's mess up the order of the tx inputs in the same way as we
        // did for the vin field. Things should validate now.
        tx_info.tx.input.reverse();
        tx_info.validate().unwrap();
    }

    #[test]
    fn format_host_header_preserves_domain_and_ipv6() {
        let with_port = Url::parse("http://btc.example.com:8332/").unwrap();
        assert_eq!(
            format_host_header(&with_port).unwrap(),
            "btc.example.com:8332"
        );

        let without_port = Url::parse("http://btc.example.com/").unwrap();
        assert_eq!(
            format_host_header(&without_port).unwrap(),
            "btc.example.com"
        );

        let ipv6 = Url::parse("http://[::1]:18443/").unwrap();
        assert_eq!(format_host_header(&ipv6).unwrap(), "[::1]:18443");
    }

    #[test]
    fn bitcoin_core_client_sends_url_hostname_in_host_header() {
        use std::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();

        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(&mut stream);
            let mut headers = Vec::new();
            let mut content_length = 0usize;
            loop {
                let mut line = String::new();
                reader.read_line(&mut line).unwrap();
                if line == "\r\n" || line == "\n" || line.is_empty() {
                    break;
                }
                if let Some((name, val)) = line.split_once(':')
                    && name.trim().eq_ignore_ascii_case("content-length")
                {
                    content_length = val.trim().parse().unwrap();
                }
                headers.push(line);
            }
            let mut body = vec![0u8; content_length];
            reader.read_exact(&mut body).unwrap();

            let resp = r#"{"result":100,"error":null,"id":1}"#;
            write!(
                stream,
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                resp.len(),
                resp
            )
            .unwrap();
            stream.flush().unwrap();
            headers
        });

        let client = BitcoinCoreClient::new(
            &format!("http://localhost:{port}"),
            "user".to_string(),
            "pass".to_string(),
            Duration::from_secs(5),
        )
        .unwrap();

        let height: u64 = client.inner_client().call("getblockcount", &[]).unwrap();
        assert_eq!(height, 100);

        let headers = server.join().unwrap();
        let host_header = headers
            .iter()
            .find_map(|line| {
                let (name, val) = line.split_once(':')?;
                name.trim()
                    .eq_ignore_ascii_case("host")
                    .then(|| val.trim().to_string())
            })
            .expect("request must include a Host header");
        assert_eq!(host_header, format!("localhost:{port}"));

        let auth_header = headers
            .iter()
            .find_map(|line| {
                let (name, val) = line.split_once(':')?;
                name.trim()
                    .eq_ignore_ascii_case("authorization")
                    .then(|| val.trim().to_string())
            })
            .expect("request must include an Authorization header");
        assert_eq!(auth_header, "Basic dXNlcjpwYXNz");
    }
}
