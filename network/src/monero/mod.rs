use std::{future::Future, ops::RangeInclusive, sync::Arc, time::Duration};

use alloy::primitives::U256;
use async_trait::async_trait;
use errors::network::NetworkErrors;
use history::{status::TransactionStatus, transaction::HistoricalTransaction};
use monero_address::MoneroAddress;
use monero_daemon_rpc::{HttpTransport, MoneroDaemon};
use monero_epee::{Epee, HEADER as EPEE_HEADER, Type as EpeeType, VERSION as EPEE_VERSION};
use monero_interface::{
    FeePriority, FeeRate, InterfaceError, ProvidesBlockchain, ProvidesBlockchainMeta,
    ProvidesFeeRates, ProvidesScannableBlocks, ProvidesTransactions, PublishTransaction,
    ScannableBlock,
};
use monero_oxide::{
    block::Block,
    ringct::RctType,
    transaction::{NotPruned, Pruned, Transaction},
};
use monero_wallet::{
    send::{Change, SendError, SignableTransaction},
    OutputWithDecoys,
};
use proto::tx::{TransactionReceipt, TransactionRequest};
use serde_json::{json, Value};
use tokio::sync::Mutex;
use zeroize::Zeroizing;

use crate::{
    evm::{GasFeeHistory, RequiredTxParams},
    provider::NetworkProvider,
    Result,
};

const MONERO_HTTP_TIMEOUT_SECS: u64 = 30;
const MONERO_FALLBACK_WEIGHT: u64 = 2_000;
const MONERO_BLOCKS_BIN_MAX_RESPONSE: usize = 100 * 1024 * 1024;

struct RawEpeeTx {
    tx: Transaction<Pruned>,
    prunable_hash: Option<[u8; 32]>,
}

struct RawEpeeBlock {
    block: Block,
    txs: Vec<RawEpeeTx>,
    output_index_for_first_ringct_output: Option<u64>,
}

fn build_get_blocks_bin_request(start_height: u64, max_block_count: u64) -> Vec<u8> {
    let mut request = Vec::with_capacity(65);
    request.extend_from_slice(&EPEE_HEADER);
    request.push(EPEE_VERSION);
    request.push(3 << 2);

    request.push(5);
    request.extend_from_slice(b"prune");
    request.push(EpeeType::Bool as u8);
    request.push(1);

    request.push(12);
    request.extend_from_slice(b"start_height");
    request.push(EpeeType::Uint64 as u8);
    request.extend_from_slice(&start_height.to_le_bytes());

    request.push(15);
    request.extend_from_slice(b"max_block_count");
    request.push(EpeeType::Uint64 as u8);
    request.extend_from_slice(&max_block_count.to_le_bytes());

    request
}

fn parse_blocks_bin_epee(bytes: &[u8]) -> std::result::Result<Vec<RawEpeeBlock>, String> {
    let epee_err = |e: monero_epee::EpeeError| format!("Epee decode error: {e:?}");
    let mut epee = Epee::new(bytes).map_err(epee_err)?;
    let mut fields = epee.entry().map_err(epee_err)?.fields().map_err(epee_err)?;

    let mut parsed_blocks: Vec<(Block, Vec<RawEpeeTx>)> = Vec::new();
    let mut all_output_indexes: Vec<u64> = Vec::new();

    while let Some(item) = fields.next() {
        let (key, value) = item.map_err(epee_err)?;
        match key.consume() {
            b"blocks" => {
                let mut blocks_iter = value.iterate().map_err(epee_err)?;
                while let Some(block_entry) = blocks_iter.next() {
                    let mut block_fields =
                        block_entry.map_err(epee_err)?.fields().map_err(epee_err)?;
                    let mut block: Option<Block> = None;
                    let mut txs: Vec<RawEpeeTx> = Vec::new();
                    while let Some(bf) = block_fields.next() {
                        let (bkey, bval) = bf.map_err(epee_err)?;
                        match bkey.consume() {
                            b"block" => {
                                let mut enc = bval.to_str().map_err(epee_err)?.consume();
                                let decoded = Block::read(&mut enc).map_err(|e| {
                                    format!("Invalid block in get_blocks.bin: {e:?}")
                                })?;
                                if !enc.is_empty() {
                                    return Err("Block in get_blocks.bin had trailing bytes"
                                        .to_string());
                                }
                                block = Some(decoded);
                            }
                            b"txs" => {
                                let mut tx_iter = bval.iterate().map_err(epee_err)?;
                                while let Some(tx_entry) = tx_iter.next() {
                                    let mut tx_fields =
                                        tx_entry.map_err(epee_err)?.fields().map_err(epee_err)?;
                                    let mut tx: Option<Transaction<Pruned>> = None;
                                    let mut prunable_hash: Option<[u8; 32]> = None;
                                    while let Some(tf) = tx_fields.next() {
                                        let (tkey, tval) = tf.map_err(epee_err)?;
                                        match tkey.consume() {
                                            b"blob" => {
                                                let mut enc =
                                                    tval.to_str().map_err(epee_err)?.consume();
                                                let decoded = Transaction::<Pruned>::read(&mut enc)
                                                    .map_err(|e| {
                                                        format!(
                                                            "Invalid pruned tx in get_blocks.bin: {e:?}"
                                                        )
                                                    })?;
                                                if !enc.is_empty() {
                                                    return Err(
                                                        "Pruned tx in get_blocks.bin had trailing bytes"
                                                            .to_string(),
                                                    );
                                                }
                                                tx = Some(decoded);
                                            }
                                            b"prunable_hash" => {
                                                let slice = tval
                                                    .to_fixed_len_str(32)
                                                    .map_err(epee_err)?
                                                    .consume();
                                                let hash: [u8; 32] = slice
                                                    .try_into()
                                                    .map_err(|_| "prunable_hash not 32 bytes")?;
                                                prunable_hash = Some(hash);
                                            }
                                            _ => {}
                                        }
                                    }
                                    let tx = tx.ok_or_else(|| {
                                        "Transaction entry in get_blocks.bin missing blob"
                                            .to_string()
                                    })?;
                                    txs.push(RawEpeeTx { tx, prunable_hash });
                                }
                            }
                            _ => {}
                        }
                    }

                    let block = block.ok_or_else(|| {
                        "Block entry in get_blocks.bin missing block field".to_string()
                    })?;
                    if block.transactions.len() != txs.len() {
                        return Err(format!(
                            "Block #{} declared {} txs but get_blocks.bin returned {}",
                            block.number(),
                            block.transactions.len(),
                            txs.len()
                        ));
                    }
                    parsed_blocks.push((block, txs));
                }
            }
            b"output_indices" => {
                let mut blocks_idx = value.iterate().map_err(epee_err)?;
                while let Some(block_idx_entry) = blocks_idx.next() {
                    let mut bf = block_idx_entry
                        .map_err(epee_err)?
                        .fields()
                        .map_err(epee_err)?;
                    while let Some(f) = bf.next() {
                        let (k, v) = f.map_err(epee_err)?;
                        if k.consume() == b"indices" {
                            let mut tx_idx_iter = v.iterate().map_err(epee_err)?;
                            while let Some(tx_idx_entry) = tx_idx_iter.next() {
                                let mut tf = tx_idx_entry
                                    .map_err(epee_err)?
                                    .fields()
                                    .map_err(epee_err)?;
                                while let Some(tfield) = tf.next() {
                                    let (tk, tv) = tfield.map_err(epee_err)?;
                                    if tk.consume() == b"indices" {
                                        let mut out_iter = tv.iterate().map_err(epee_err)?;
                                        while let Some(idx_entry) = out_iter.next() {
                                            all_output_indexes.push(
                                                idx_entry
                                                    .map_err(epee_err)?
                                                    .to_u64()
                                                    .map_err(epee_err)?,
                                            );
                                        }
                                        break;
                                    }
                                }
                            }
                            break;
                        }
                    }
                }
            }
            _ => {}
        }
    }

    let mut idx_slice = all_output_indexes.as_slice();
    let mut consume_tx_indices = |first_rct: &mut Option<u64>,
                                  is_v1: bool,
                                  outputs: usize|
     -> std::result::Result<(), String> {
        if idx_slice.len() < outputs {
            return Err("get_blocks.bin omitted output indices for present transactions".to_string());
        }
        if !is_v1 && outputs != 0 && first_rct.is_none() {
            *first_rct = Some(idx_slice[0]);
        }
        idx_slice = &idx_slice[outputs..];
        Ok(())
    };

    let mut result = Vec::with_capacity(parsed_blocks.len());
    for (block, txs) in parsed_blocks {
        let mut first_rct = None;
        let miner_tx = block.miner_transaction();
        consume_tx_indices(
            &mut first_rct,
            matches!(miner_tx, Transaction::V1 { .. }),
            miner_tx.prefix().outputs.len(),
        )?;
        for raw_tx in &txs {
            consume_tx_indices(
                &mut first_rct,
                matches!(raw_tx.tx, Transaction::V1 { .. }),
                raw_tx.tx.prefix().outputs.len(),
            )?;
        }
        result.push(RawEpeeBlock {
            block,
            txs,
            output_index_for_first_ringct_output: first_rct,
        });
    }

    if !idx_slice.is_empty() {
        return Err(format!(
            "get_blocks.bin had {} unexpected trailing output indices",
            idx_slice.len()
        ));
    }

    Ok(result)
}

fn validate_contiguous_raw_blocks(
    sub_start: u64,
    end: u64,
    initial_prev_hash: Option<[u8; 32]>,
    blocks: &[RawEpeeBlock],
) -> std::result::Result<(), String> {
    let expected_count = (end - sub_start)
        .checked_add(1)
        .and_then(|c| usize::try_from(c).ok())
        .ok_or_else(|| "Requested Monero block range overflowed usize".to_string())?;
    if blocks.len() != expected_count {
        return Err(format!(
            "Expected {expected_count} blocks for {sub_start}..={end}, received {}",
            blocks.len()
        ));
    }

    let mut prev_hash = initial_prev_hash;
    for (expected_num, entry) in (sub_start..=end).zip(blocks) {
        let actual_num = entry.block.number() as u64;
        if actual_num != expected_num {
            return Err(format!(
                "Requested block #{expected_num}, received #{actual_num}"
            ));
        }
        if let Some(expected_prev) = prev_hash {
            if entry.block.header.previous != expected_prev {
                return Err(format!(
                    "Block #{expected_num} header.previous did not link to prior block"
                ));
            }
        }
        prev_hash = Some(entry.block.hash());
    }

    Ok(())
}

/// Fetches and cryptographically verifies a contiguous range of `ScannableBlock`s using
/// `get_blocks.bin` (`prune: true`) plus batched `get_transactions` for any transactions whose
/// `prunable_hash` was omitted/zeroed by `monerod` (upstream issue #10120).
///
/// This eliminates the O(N) sequential `get_block` + `get_o_indexes.bin` fallback in
/// `monero-daemon-rpc` while preserving full block-link and tx-hash verification.
async fn fetch_scannable_blocks_fast(
    daemon: &MoneroDaemon<ReqwestMoneroTransport>,
    range: RangeInclusive<u64>,
) -> std::result::Result<Vec<ScannableBlock>, String> {
    let start = *range.start();
    let end = *range.end();
    if start > end {
        return Ok(Vec::new());
    }

    let total_expected = (end - start)
        .checked_add(1)
        .and_then(|c| usize::try_from(c).ok())
        .ok_or_else(|| "Requested block count overflowed usize".to_string())?;
    let mut final_blocks = Vec::with_capacity(total_expected);
    let mut initial_prev_hash = None;

    let sub_start = if start == 0 {
        let genesis = <MoneroDaemon<ReqwestMoneroTransport> as ProvidesScannableBlocks>::scannable_block_by_number(
            daemon, 0,
        )
        .await
        .map_err(|e| format!("Failed fetching genesis scannable block: {e}"))?;
        initial_prev_hash = Some(genesis.block.hash());
        final_blocks.push(genesis);
        if end == 0 {
            return Ok(final_blocks);
        }
        1u64
    } else {
        start
    };

    let sub_expected = (end - sub_start)
        .checked_add(1)
        .and_then(|c| usize::try_from(c).ok())
        .ok_or_else(|| "Requested sub-range count overflowed usize".to_string())?;
    let mut collected: Vec<RawEpeeBlock> = Vec::with_capacity(sub_expected);
    let mut cursor = sub_start;
    let mut remaining = end - sub_start + 1;

    while cursor <= end {
        let req = build_get_blocks_bin_request(cursor, remaining);
        let epee_bytes = daemon
            .bin_call("get_blocks.bin", req, MONERO_BLOCKS_BIN_MAX_RESPONSE)
            .await
            .map_err(|e| format!("get_blocks.bin({cursor}..={end}) failed: {e}"))?;

        let decoded_blocks = parse_blocks_bin_epee(&epee_bytes)?;
        let take_count = usize::try_from(remaining)
            .unwrap_or(usize::MAX)
            .min(decoded_blocks.len());
        if take_count == 0 {
            return Err(format!(
                "get_blocks.bin returned 0 blocks starting at {cursor}"
            ));
        }

        collected.extend(decoded_blocks.into_iter().take(take_count));
        remaining = remaining.saturating_sub(take_count as u64);
        if remaining == 0 {
            break;
        }
        cursor = cursor.saturating_add(take_count as u64);
    }

    validate_contiguous_raw_blocks(sub_start, end, initial_prev_hash, &collected)?;

    let mut missing_verified: Vec<(usize, usize, [u8; 32])> = Vec::new();
    for (block_idx, raw) in collected.iter().enumerate() {
        for (tx_idx, (expected_hash, raw_tx)) in
            raw.block.transactions.iter().zip(&raw.txs).enumerate()
        {
            match &raw_tx.tx {
                Transaction::V1 { .. } => {
                    missing_verified.push((block_idx, tx_idx, *expected_hash));
                }
                Transaction::V2 { proofs: None, .. } => {
                    if raw_tx.tx.hash_with_prunable_hash([0u8; 32]) != Some(*expected_hash) {
                        return Err(format!(
                            "Block #{} tx #{tx_idx} hash mismatch",
                            raw.block.number()
                        ));
                    }
                }
                Transaction::V2 {
                    proofs: Some(_), ..
                } => match raw_tx.prunable_hash {
                    Some(ph) if ph != [0u8; 32] => {
                        if raw_tx.tx.hash_with_prunable_hash(ph) != Some(*expected_hash) {
                            return Err(format!(
                                "Block #{} tx #{tx_idx} prunable_hash verification failed",
                                raw.block.number()
                            ));
                        }
                    }
                    _ => {
                        missing_verified.push((block_idx, tx_idx, *expected_hash));
                    }
                },
            }
        }
    }

    if !missing_verified.is_empty() {
        let hashes: Vec<[u8; 32]> = missing_verified.iter().map(|(_, _, h)| *h).collect();
        let verified_txs =
            <MoneroDaemon<ReqwestMoneroTransport> as ProvidesTransactions>::pruned_transactions(
                daemon, &hashes,
            )
            .await
            .map_err(|e| format!("Batched pruned_transactions verification failed: {e}"))?;
        if verified_txs.len() != missing_verified.len() {
            return Err(format!(
                "Expected {} verified pruned transactions, got {}",
                missing_verified.len(),
                verified_txs.len()
            ));
        }
        for ((block_idx, tx_idx, _), verified_tx) in
            missing_verified.into_iter().zip(verified_txs)
        {
            collected[block_idx].txs[tx_idx].tx = verified_tx;
        }
    }

    for raw in collected {
        final_blocks.push(ScannableBlock {
            block: raw.block,
            transactions: raw.txs.into_iter().map(|t| t.tx).collect(),
            output_index_for_first_ringct_output: raw.output_index_for_first_ringct_output,
        });
    }

    Ok(final_blocks)
}

/// Transport implementation for `monero-daemon-rpc` backed by `bearby-core`'s `reqwest::Client`.
///
/// Enforces two critical security & protocol invariants:
/// 1. Holds a per-transport sequential `Mutex` until the full HTTP response body is read
///    (`monerod` terminates connections with >25 MB unread response backlog).
/// 2. Enforces `response_size_limit` incrementally while streaming chunks to prevent OOM DoS
///    from malicious remote nodes, and omits `Content-Type: application/json` for `.bin` EPEE routes.
#[derive(Clone)]
pub struct ReqwestMoneroTransport {
    base_url: String,
    client: reqwest::Client,
    conn_lock: Arc<Mutex<()>>,
}

impl ReqwestMoneroTransport {
    pub fn new(base_url: String) -> std::result::Result<Self, InterfaceError> {
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(MONERO_HTTP_TIMEOUT_SECS))
            .build()
            .map_err(|e| {
                InterfaceError::InternalError(format!("reqwest client build failed: {e}"))
            })?;

        Ok(Self {
            base_url: base_url.trim_end_matches('/').to_string(),
            client,
            conn_lock: Arc::new(Mutex::new(())),
        })
    }
}

impl HttpTransport for ReqwestMoneroTransport {
    fn post(
        &self,
        route: &str,
        body: Vec<u8>,
        response_size_limit: Option<usize>,
    ) -> impl Send + Future<Output = std::result::Result<Vec<u8>, InterfaceError>> {
        let this = self.clone();
        let route_owned = route.trim_start_matches('/').to_string();
        async move {
            let _guard = this.conn_lock.lock().await;
            let url = format!("{}/{}", this.base_url, route_owned);
            let mut req = this.client.post(&url).body(body);
            if !route_owned.ends_with(".bin") {
                req = req.header(reqwest::header::CONTENT_TYPE, "application/json");
            }

            let mut resp = req
                .send()
                .await
                .map_err(|e| InterfaceError::InterfaceError(format!("HTTP POST {url}: {e}")))?;

            if !resp.status().is_success() {
                return Err(InterfaceError::InterfaceError(format!(
                    "HTTP POST {url} returned status {}",
                    resp.status()
                )));
            }

            let mut buf = Vec::with_capacity(256);
            while let Some(chunk) = resp.chunk().await.map_err(|e| {
                InterfaceError::InterfaceError(format!("Failed reading body from {url}: {e}"))
            })? {
                if let Some(limit) = response_size_limit {
                    if buf.len().saturating_add(chunk.len()) > limit {
                        return Err(InterfaceError::InvalidInterface(format!(
                            "Response from {url} exceeded size limit ({limit} bytes)"
                        )));
                    }
                }
                buf.extend_from_slice(&chunk);
            }

            Ok(buf)
        }
    }
}

pub fn fee_rate_mask(rate: FeeRate) -> u64 {
    let bytes = rate.serialize();
    if bytes.len() == 16 {
        u64::from_le_bytes(bytes[8..16].try_into().unwrap_or([1, 0, 0, 0, 0, 0, 0, 0])).max(1)
    } else {
        1
    }
}

fn estimate_fee_for_rate(req: &proto::monero_tx::MoneroTxRequest, rate: FeeRate) -> u64 {
    let mask = fee_rate_mask(rate);
    let fallback = (rate.per_weight().saturating_mul(MONERO_FALLBACK_WEIGHT))
        .div_ceil(mask)
        .saturating_mul(mask);

    if req.serialized_inputs.is_empty() {
        return fallback;
    }

    let Ok(network) = crypto::monero_seed_utils::monero_network_from_byte(req.network) else {
        return fallback;
    };
    let Ok(to_addr) = MoneroAddress::from_str(network, &req.to) else {
        return fallback;
    };
    let Ok(from_addr) = MoneroAddress::from_str(network, &req.from) else {
        return fallback;
    };

    let mut inputs = Vec::with_capacity(req.serialized_inputs.len());
    let mut total_in = 0u64;
    for raw in &req.serialized_inputs {
        let mut slice = raw.as_slice();
        let Ok(inp) = OutputWithDecoys::read(&mut slice) else {
            return fallback;
        };
        total_in = total_in.saturating_add(inp.commitment().amount);
        inputs.push(inp);
    }

    let probe_amount = if req.is_sweep {
        total_in.min(req.amount.max(1))
    } else {
        req.amount.max(1)
    };

    match SignableTransaction::new(
        RctType::ClsagBulletproofPlus,
        Zeroizing::new([0u8; 32]),
        inputs,
        vec![(to_addr, probe_amount)],
        Change::fingerprintable(Some(from_addr)),
        vec![],
        rate,
    ) {
        Ok(signable) => signable.necessary_fee(),
        Err(SendError::NotEnoughFunds {
            necessary_fee: Some(fee),
            ..
        }) => fee,
        Err(_) => fallback,
    }
}

#[async_trait]
pub trait MoneroOperations {
    async fn monero_connect_daemon(&self) -> Result<MoneroDaemon<ReqwestMoneroTransport>>;
    async fn monero_fetch_scannable_blocks(
        &self,
        daemon: &MoneroDaemon<ReqwestMoneroTransport>,
        range: RangeInclusive<u64>,
    ) -> Result<Vec<ScannableBlock>>;
    async fn monero_get_current_block_number(&self) -> Result<u64>;
    async fn monero_estimate_block_time(&self) -> Result<u64>;
    async fn monero_resolve_birthday_height(&self, unix_ts: u64) -> Result<u64>;
    async fn monero_estimate_params_batch(
        &self,
        tx: &TransactionRequest,
    ) -> Result<RequiredTxParams>;
    async fn monero_broadcast_signed_transactions(
        &self,
        txns: Vec<TransactionReceipt>,
    ) -> Result<Vec<TransactionReceipt>>;
    async fn monero_update_transactions_receipt(
        &self,
        txns: &mut [&mut HistoricalTransaction],
    ) -> Result<()>;
}

#[async_trait]
impl MoneroOperations for NetworkProvider {
    async fn monero_connect_daemon(&self) -> Result<MoneroDaemon<ReqwestMoneroTransport>> {
        let urls: &[String] = if self.config.fallback_enabled {
            &self.config.rpc
        } else {
            self.config.rpc.get(..1).unwrap_or(&[])
        };

        if urls.is_empty() {
            return Err(NetworkErrors::RPCError(
                "No Monero RPC URLs configured".to_string(),
            ));
        }

        let mut last_err = String::from("No reachable Monero daemon");
        for url in urls {
            let transport = match ReqwestMoneroTransport::new(url.clone()) {
                Ok(t) => t,
                Err(e) => {
                    last_err = format!("{url}: {e}");
                    continue;
                }
            };
            match MoneroDaemon::new(transport).await {
                Ok(daemon) => return Ok(daemon),
                Err(e) => {
                    last_err = format!("{url}: {e}");
                }
            }
        }

        Err(NetworkErrors::RPCError(format!(
            "Failed to connect to Monero daemon: {last_err}"
        )))
    }

    async fn monero_fetch_scannable_blocks(
        &self,
        daemon: &MoneroDaemon<ReqwestMoneroTransport>,
        range: RangeInclusive<u64>,
    ) -> Result<Vec<ScannableBlock>> {
        match fetch_scannable_blocks_fast(daemon, range.clone()).await {
            Ok(blocks) => Ok(blocks),
            Err(_) => {
                let start = usize::try_from(*range.start())
                    .map_err(|_| NetworkErrors::RPCError("Start block overflowed usize".into()))?;
                let end = usize::try_from(*range.end())
                    .map_err(|_| NetworkErrors::RPCError("End block overflowed usize".into()))?;
                <MoneroDaemon<ReqwestMoneroTransport> as ProvidesScannableBlocks>::contiguous_scannable_blocks(
                    daemon,
                    start..=end,
                )
                .await
                .map_err(|e| {
                    NetworkErrors::RPCError(format!(
                        "Monero contiguous_scannable_blocks({start}..={end}): {e}"
                    ))
                })
            }
        }
    }

    async fn monero_get_current_block_number(&self) -> Result<u64> {
        let daemon = self.monero_connect_daemon().await?;
        let latest = daemon
            .latest_block_number()
            .await
            .map_err(|e| NetworkErrors::RPCError(format!("Monero get_height failed: {e}")))?;
        Ok(latest as u64)
    }

    async fn monero_estimate_block_time(&self) -> Result<u64> {
        Ok(monero_oxide::BLOCK_TIME as u64)
    }

    async fn monero_resolve_birthday_height(&self, unix_ts: u64) -> Result<u64> {
        let daemon = self.monero_connect_daemon().await?;
        let latest = daemon
            .latest_block_number()
            .await
            .map_err(|e| NetworkErrors::RPCError(format!("Monero get_height failed: {e}")))?;
        if latest == 0 {
            return Ok(0);
        }

        // Apply 24-hour safety margin before the encoded Polyseed birthday.
        let target_ts = unix_ts.saturating_sub(86_400);
        let mut lo: usize = 0;
        let mut hi: usize = latest;

        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            let block = daemon.block_by_number(mid).await.map_err(|e| {
                NetworkErrors::RPCError(format!("Monero block_by_number({mid}) failed: {e}"))
            })?;
            if block.header.timestamp < target_ts {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }

        Ok((lo as u64).saturating_sub(50))
    }

    async fn monero_estimate_params_batch(
        &self,
        tx: &TransactionRequest,
    ) -> Result<RequiredTxParams> {
        let req = match tx {
            TransactionRequest::Monero((r, _)) => r,
            _ => {
                return Err(NetworkErrors::RPCError(
                    "Expected Monero transaction request".to_string(),
                ))
            }
        };

        let daemon = self.monero_connect_daemon().await?;

        let normal_rate = daemon
            .fee_rate(FeePriority::Normal, u64::MAX)
            .await
            .map_err(|e| NetworkErrors::RPCError(format!("Monero fee_rate failed: {e}")))?;
        let slow_rate = daemon
            .fee_rate(FeePriority::Unimportant, u64::MAX)
            .await
            .unwrap_or(normal_rate);
        let fast_rate = daemon
            .fee_rate(FeePriority::Elevated, u64::MAX)
            .await
            .unwrap_or(normal_rate);

        let slow_fee = estimate_fee_for_rate(req, slow_rate);
        let market_fee = estimate_fee_for_rate(req, normal_rate).max(slow_fee);
        let fast_fee = estimate_fee_for_rate(req, fast_rate).max(market_fee);
        let mask = fee_rate_mask(normal_rate);

        Ok(RequiredTxParams {
            gas_price: U256::from(normal_rate.per_weight()),
            max_priority_fee: U256::from(mask),
            fee_history: GasFeeHistory {
                base_fee: U256::from(slow_rate.per_weight()),
                priority_fee: U256::from(normal_rate.per_weight()),
                max_fee: U256::from(fast_rate.per_weight()),
            },
            tx_estimate_gas: U256::from(1u64),
            blob_base_fee: U256::ZERO,
            nonce: 0,
            slow: U256::from(slow_fee),
            market: U256::from(market_fee),
            fast: U256::from(fast_fee),
            current: U256::from(market_fee),
        })
    }

    async fn monero_broadcast_signed_transactions(
        &self,
        mut txns: Vec<TransactionReceipt>,
    ) -> Result<Vec<TransactionReceipt>> {
        let daemon = self.monero_connect_daemon().await?;

        for receipt in &mut txns {
            if let TransactionReceipt::Monero((monero_receipt, metadata)) = receipt {
                let raw_bytes = hex::decode(&monero_receipt.raw_tx_hex).map_err(|e| {
                    NetworkErrors::RPCError(format!("Invalid Monero raw_tx_hex: {e}"))
                })?;
                let mut slice = raw_bytes.as_slice();
                let tx = Transaction::<NotPruned>::read(&mut slice).map_err(|e| {
                    NetworkErrors::RPCError(format!("Invalid Monero serialized tx: {e}"))
                })?;
                daemon.publish_transaction(&tx).await.map_err(|e| {
                    NetworkErrors::RPCError(format!("Monero publish_transaction failed: {e}"))
                })?;
                metadata.hash = Some(monero_receipt.tx_hash.clone());
            }
        }

        Ok(txns)
    }

    async fn monero_update_transactions_receipt(
        &self,
        txns: &mut [&mut HistoricalTransaction],
    ) -> Result<()> {
        let hashes: Vec<String> = txns
            .iter()
            .filter_map(|t| {
                t.monero
                    .as_ref()
                    .map(|m| m.tx_hash.clone())
                    .or_else(|| t.metadata.hash.clone())
            })
            .filter(|h| !h.is_empty())
            .collect();

        if hashes.is_empty() {
            return Ok(());
        }

        let urls: &[String] = if self.config.fallback_enabled {
            &self.config.rpc
        } else {
            self.config.rpc.get(..1).unwrap_or(&[])
        };
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(MONERO_HTTP_TIMEOUT_SECS))
            .build()
            .map_err(|e| NetworkErrors::HttpNetworkError(e.to_string()))?;

        let payload = json!({
            "txs_hashes": hashes,
            "decode_as_json": false,
            "prune": true,
        });

        let mut response_json: Option<Value> = None;
        for url in urls {
            let endpoint = format!("{}/get_transactions", url.trim_end_matches('/'));
            if let Ok(resp) = client.post(&endpoint).json(&payload).send().await {
                if resp.status().is_success() {
                    if let Ok(val) = resp.json::<Value>().await {
                        response_json = Some(val);
                        break;
                    }
                }
            }
        }

        let Some(val) = response_json else {
            return Ok(());
        };

        let Some(tx_entries) = val.get("txs").and_then(Value::as_array) else {
            return Ok(());
        };

        for tx in txns.iter_mut() {
            let hash = tx
                .monero
                .as_ref()
                .map(|m| m.tx_hash.as_str())
                .or(tx.metadata.hash.as_deref())
                .unwrap_or_default();

            if let Some(found) = tx_entries.iter().find(|entry| {
                entry
                    .get("tx_hash")
                    .and_then(Value::as_str)
                    .is_some_and(|h| h.eq_ignore_ascii_case(hash))
            }) {
                let in_pool = found
                    .get("in_pool")
                    .and_then(Value::as_bool)
                    .unwrap_or(true);
                let double_spend = found
                    .get("double_spend_seen")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                let block_height = found
                    .get("block_height")
                    .and_then(Value::as_u64)
                    .unwrap_or(0);

                if double_spend {
                    tx.status = TransactionStatus::Failed;
                } else if !in_pool && block_height > 0 {
                    tx.status = TransactionStatus::Success;
                    if let Some(m) = tx.monero.as_mut() {
                        m.block_number = block_height;
                    }
                }
            }
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests_monero_network {
    use super::*;
    use monero_epee::Array as EpeeArray;
    use monero_oxide::{
        block::BlockHeader,
        ed25519::CompressedPoint,
        transaction::{Input, Output, Timelock, TransactionPrefix},
    };
    use std::time::Instant;

    fn epee_push_varint(buf: &mut Vec<u8>, len: usize) {
        if len < 64 {
            buf.push((len as u8) << 2);
        } else if len < 16_384 {
            let v = ((len as u16) << 2) | 0b01;
            buf.extend_from_slice(&v.to_le_bytes());
        } else {
            let v = ((len as u32) << 2) | 0b10;
            buf.extend_from_slice(&v.to_le_bytes());
        }
    }

    fn epee_push_key(buf: &mut Vec<u8>, key: &str) {
        buf.push(key.len() as u8);
        buf.extend_from_slice(key.as_bytes());
    }

    fn epee_push_str(buf: &mut Vec<u8>, data: &[u8]) {
        buf.push(EpeeType::String as u8);
        epee_push_varint(buf, data.len());
        buf.extend_from_slice(data);
    }

    fn make_synthetic_block(height: usize, previous: [u8; 32]) -> Block {
        let miner_tx = Transaction::V2 {
            prefix: TransactionPrefix {
                additional_timelock: Timelock::Block(height + 60),
                inputs: vec![Input::Gen(height)],
                outputs: vec![Output {
                    amount: Some(600_000_000_000),
                    key: CompressedPoint::IDENTITY,
                    view_tag: Some(0xAB),
                }],
                extra: vec![],
            },
            proofs: None,
        };
        Block::new(
            BlockHeader {
                hardfork_version: 16,
                hardfork_signal: 16,
                timestamp: 1_700_000_000 + (height as u64) * 120,
                previous,
                nonce: 0,
            },
            miner_tx,
            vec![],
        )
        .expect("synthetic block is valid")
    }

    fn encode_blocks_bin_epee(blocks: &[Block], per_block_miner_indices: &[Vec<u64>]) -> Vec<u8> {
        let mut buf = Vec::new();
        buf.extend_from_slice(&EPEE_HEADER);
        buf.push(EPEE_VERSION);
        epee_push_varint(&mut buf, 3); // status, blocks, output_indices

        epee_push_key(&mut buf, "status");
        epee_push_str(&mut buf, b"OK");

        epee_push_key(&mut buf, "blocks");
        buf.push((EpeeType::Object as u8) | (EpeeArray::Array as u8));
        epee_push_varint(&mut buf, blocks.len());
        for block in blocks {
            let mut block_bytes = Vec::new();
            block.write(&mut block_bytes).unwrap();
            epee_push_varint(&mut buf, 1); // block field only (no non-miner txs)
            epee_push_key(&mut buf, "block");
            epee_push_str(&mut buf, &block_bytes);
        }

        epee_push_key(&mut buf, "output_indices");
        buf.push((EpeeType::Object as u8) | (EpeeArray::Array as u8));
        epee_push_varint(&mut buf, per_block_miner_indices.len());
        for tx_indices in per_block_miner_indices {
            epee_push_varint(&mut buf, 1); // indices (array of tx index objects)
            epee_push_key(&mut buf, "indices");
            buf.push((EpeeType::Object as u8) | (EpeeArray::Array as u8));
            epee_push_varint(&mut buf, 1); // 1 miner tx
            epee_push_varint(&mut buf, 1); // indices (array of u64)
            epee_push_key(&mut buf, "indices");
            buf.push((EpeeType::Uint64 as u8) | (EpeeArray::Array as u8));
            epee_push_varint(&mut buf, tx_indices.len());
            for idx in tx_indices {
                buf.extend_from_slice(&idx.to_le_bytes());
            }
        }

        buf
    }

    #[test]
    fn test_monero_epee_blocks_bin_decode_and_validation() {
        let b1 = make_synthetic_block(100, [0x11; 32]);
        let b2 = make_synthetic_block(101, b1.hash());

        let encoded = encode_blocks_bin_epee(&[b1.clone(), b2.clone()], &[vec![42], vec![43]]);
        let parsed = parse_blocks_bin_epee(&encoded).expect("valid EPEE should parse");
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0].block.number(), 100);
        assert_eq!(parsed[0].output_index_for_first_ringct_output, Some(42));
        assert_eq!(parsed[1].block.number(), 101);
        assert_eq!(parsed[1].output_index_for_first_ringct_output, Some(43));

        assert!(validate_contiguous_raw_blocks(100, 101, None, &parsed).is_ok());

        // Broken parent link must be rejected.
        let b2_bad_parent = make_synthetic_block(101, [0x99; 32]);
        let bad_chain = encode_blocks_bin_epee(&[b1.clone(), b2_bad_parent], &[vec![42], vec![43]]);
        let parsed_bad_chain = parse_blocks_bin_epee(&bad_chain).unwrap();
        assert!(validate_contiguous_raw_blocks(100, 101, None, &parsed_bad_chain).is_err());

        // Mismatched block height must be rejected.
        assert!(validate_contiguous_raw_blocks(200, 201, None, &parsed).is_err());

        // Extra output index must be rejected.
        let extra_idx = encode_blocks_bin_epee(&[b1.clone()], &[vec![42, 99]]);
        assert!(parse_blocks_bin_epee(&extra_idx).is_err());

        // Missing output index must be rejected.
        let missing_idx = encode_blocks_bin_epee(&[b1], &[vec![]]);
        assert!(parse_blocks_bin_epee(&missing_idx).is_err());

        // Request builder must match exact 65-byte EPEE layout.
        let req = build_get_blocks_bin_request(2_260_694, 500);
        assert_eq!(req.len(), 65);
    }

    #[tokio::test]
    #[ignore]
    async fn test_live_stagenet_fast_scannable_blocks_2260694() {
        let transport =
            ReqwestMoneroTransport::new("https://xmr.nodely.dev:38089".to_string()).unwrap();
        let daemon = MoneroDaemon::new(transport).await.unwrap();

        let started = Instant::now();
        let blocks = fetch_scannable_blocks_fast(&daemon, 2_260_694..=2_261_193)
            .await
            .expect("fast fetch of 500 live stagenet blocks should succeed");
        let elapsed = started.elapsed();
        let tx_count: usize = blocks.iter().map(|b| b.transactions.len()).sum();
        println!(
            "[live-smoke] fetched {} blocks ({} non-miner txs) in {:?}",
            blocks.len(),
            tx_count,
            elapsed
        );

        assert_eq!(blocks.len(), 500);
        assert_eq!(blocks.first().unwrap().block.number(), 2_260_694);
        assert_eq!(blocks.last().unwrap().block.number(), 2_261_193);
        assert!(
            tx_count > 0,
            "range should contain real V2 non-miner transactions"
        );
        assert!(
            elapsed < Duration::from_secs(15),
            "500-block fetch took too long: {elapsed:?}"
        );
    }
}
