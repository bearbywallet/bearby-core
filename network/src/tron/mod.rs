mod responses;

use crate::evm::{EvmOperations, GasFeeHistory, RequiredTxParams};
use crate::provider::NetworkProvider;
use crate::Result;
use alloy::dyn_abi::{DynSolValue, FunctionExt, JsonAbiExt};
use alloy::json_abi::JsonAbi;
use alloy::primitives::U256;
use async_trait::async_trait;
use config::abi::ERC20_ABI;
use errors::crypto::SignatureError;
use errors::network::NetworkErrors;
use errors::token::TokenError;
use errors::tx::TransactionErrors;
use prost::Message;
use proto::address::Address;
use proto::tron_generated::protocol;
use proto::tron_tx::TronTransaction;
use proto::tx::{TransactionReceipt, TransactionRequest};
use rand::seq::SliceRandom;
use reqwest::Client;
use responses::*;
use rpc::common::NetworkConfigTrait;
use serde_json::json;
use std::collections::HashMap;
use std::time::Duration;
use token::ft::FToken;

const TRON_REQUEST_TIMEOUT_SECS: u64 = 8;
const TRON_TOTAL_TIMEOUT_SECS: u64 = 60;
const TRON_BLOCK_TIME_SECS: u64 = 3;
const BLOCK_SAMPLE_SIZE: u64 = 10;
// Transaction size constants for bandwidth calculation.
// Matches snap-tron-wallet FeeCalculatorService.ts:43-55 and java-tron's
// bandwidth formula: raw_data_bytes + signature(65) + result_padding(64) +
// protobuf_overhead(5).
const SIGNATURE_SIZE: i64 = 65;
const MAX_RESULT_SIZE_IN_TX: i64 = 64;
const PROTOBUF_OVERHEAD: i64 = 5;
/// Total unsigned transaction overhead in bytes.
const UNSIGNED_TX_OVERHEAD: i64 = SIGNATURE_SIZE + MAX_RESULT_SIZE_IN_TX + PROTOBUF_OVERHEAD; // 134

// Fee constants (in SUN — 1 TRX = 1_000_000 SUN).
pub const FEE_LIMIT: i64 = 100_000_000; // 100 TRX — user-controlled cap (snap-tron-wallet default)
const ACCOUNT_ACTIVATION_FEE_SUN: i64 = 1_000_000; // 1 TRX
const MEMO_FEE_SUN: i64 = 1_000_000; // 1 TRX

// Default fallback values.
const DEFAULT_FALLBACK_ENERGY: i64 = 130_000;
const DEFAULT_ENERGY_FEE: i64 = 420; // SUN per energy unit (Tron mainnet)
const DEFAULT_TRANSACTION_FEE: i64 = 1000; // SUN per bandwidth byte

/// TRON returns a failed call's `result.message` hex-encoded (the raw bytes of e.g.
/// "REVERT opcode executed" or a VM "CPU timeout for '…' operation" message). Decode to UTF-8
/// best-effort, falling back to the raw string when it is not valid hex/UTF-8.
fn decode_tron_revert_message(msg: &str) -> String {
    alloy::hex::decode(msg)
        .ok()
        .and_then(|bytes| String::from_utf8(bytes).ok())
        .unwrap_or_else(|| msg.to_string())
}

macro_rules! tron_retry {
    ($self:expr, $method:expr, |$client:ident| $body:expr) => {{
        let retry_start = std::time::Instant::now();
        let total_deadline = Duration::from_secs(TRON_TOTAL_TIMEOUT_SECS);
        let mut last_error = None;
        // Random start + walk all endpoints until exhausted (mirrors the BTC
        // adapter's `with_electrum_client`). Load is distributed across nodes
        // instead of always hitting the first configured URL first.
        let mut endpoints = $self.tron_endpoints();
        endpoints.shuffle(&mut rand::rng());
        for (i, endpoint) in endpoints.iter().enumerate() {
            let remaining = total_deadline.saturating_sub(retry_start.elapsed());
            if remaining.is_zero() {
                break;
            }
            // Dynamic fair slice: divide the remaining budget evenly across the
            // endpoints still untried so every configured node gets a turn
            // within total_deadline (e.g. 5 nodes / 60s ≈ 12s each).
            let endpoints_left = (endpoints.len() - i) as u32;
            let per_attempt = remaining / endpoints_left.max(1);
            if per_attempt.is_zero() {
                break;
            }
            match tokio::time::timeout(per_attempt, async {
                let $client = TronHttpClient::new(endpoint)?;
                $body
            })
            .await
            {
                Ok(Ok(val)) => {
                    return Ok(val);
                }
                Ok(Err(e)) => {
                    last_error = Some(e);
                }
                Err(_) => {
                    last_error = Some(NetworkErrors::RPCError(format!(
                        "Timeout {}s: {}",
                        per_attempt.as_secs(),
                        endpoint
                    )));
                }
            }
        }
        Err(last_error
            .unwrap_or_else(|| NetworkErrors::RPCError("No Tron nodes configured".into())))
    }};
}

struct TronHttpClient {
    client: Client,
    base_url: String,
}

impl TronHttpClient {
    fn new(base_url: &str) -> std::result::Result<Self, NetworkErrors> {
        let client = Client::builder()
            .timeout(Duration::from_secs(TRON_REQUEST_TIMEOUT_SECS))
            .build()
            .map_err(|e| NetworkErrors::RPCError(format!("HTTP client error: {}", e)))?;
        Ok(Self {
            client,
            base_url: base_url.trim_end_matches('/').to_string(),
        })
    }

    async fn post<Req: serde::Serialize, Res: serde::de::DeserializeOwned>(
        &self,
        path: &str,
        body: &Req,
    ) -> std::result::Result<Res, NetworkErrors> {
        let url = format!("{}{}", self.base_url, path);
        let response = self
            .client
            .post(&url)
            .json(body)
            .send()
            .await
            .map_err(|e| NetworkErrors::RPCError(format!("HTTP request failed: {}", e)))?;

        let status = response.status();
        let text = response
            .text()
            .await
            .map_err(|e| NetworkErrors::RPCError(format!("Failed to read response: {}", e)))?;

        if !status.is_success() {
            return Err(NetworkErrors::RPCError(format!(
                "HTTP {}: {}",
                status, text
            )));
        }

        serde_json::from_str(&text)
            .map_err(|e| NetworkErrors::RPCError(format!("JSON parse error: {} - {}", e, text)))
    }

    async fn get_now_block(&self) -> std::result::Result<BlockResponse, NetworkErrors> {
        let body: serde_json::Value = json!({});
        self.post("/wallet/getnowblock", &body).await
    }

    async fn get_block_by_num(
        &self,
        num: i64,
    ) -> std::result::Result<BlockResponse, NetworkErrors> {
        let body = NumberMessage { num };
        self.post("/wallet/getblockbynum", &body).await
    }

    async fn get_chain_parameters(
        &self,
    ) -> std::result::Result<ChainParamsResponse, NetworkErrors> {
        let body: serde_json::Value = json!({});
        self.post("/wallet/getchainparameters", &body).await
    }

    async fn trigger_constant_contract(
        &self,
        owner_address: Vec<u8>,
        contract_address: Vec<u8>,
        data: Vec<u8>,
        call_value: i64,
    ) -> std::result::Result<TriggerContractResponse, NetworkErrors> {
        let body = TriggerSmartContractRequest {
            owner_address: alloy::hex::encode(&owner_address),
            contract_address: alloy::hex::encode(&contract_address),
            data: alloy::hex::encode(&data),
            call_value: (call_value > 0).then_some(call_value),
        };
        self.post("/wallet/triggerconstantcontract", &body).await
    }

    async fn broadcast_transaction(
        &self,
        tx_json: &serde_json::Value,
    ) -> std::result::Result<BroadcastResponse, NetworkErrors> {
        self.post("/wallet/broadcasttransaction", tx_json).await
    }

    async fn get_account_net(
        &self,
        address: &Address,
    ) -> std::result::Result<AccountNetResponse, NetworkErrors> {
        let tron_addr = address.auto_format();
        let body = json!({
            "address": &tron_addr,
            "visible": true
        });
        self.post("/wallet/getaccountnet", &body).await
    }

    async fn get_account_resource(
        &self,
        address: &Address,
    ) -> std::result::Result<AccountResourceResponse, NetworkErrors> {
        let tron_addr = address.auto_format();
        let body = json!({
            "address": &tron_addr,
            "visible": true
        });
        self.post("/wallet/getaccountresource", &body).await
    }

    async fn get_contract(
        &self,
        address: &Address,
    ) -> std::result::Result<ContractResponse, NetworkErrors> {
        let tron_addr = address.auto_format();
        let body = json!({
            "value": &tron_addr,
            "visible": true
        });
        self.post("/wallet/getcontract", &body).await
    }

    async fn get_account(
        &self,
        address: &Address,
    ) -> std::result::Result<AccountResponse, NetworkErrors> {
        let tron_addr = address.auto_format();
        let body = json!({
            "address": &tron_addr,
            "visible": true
        });
        self.post("/wallet/getaccount", &body).await
    }
}

impl NetworkProvider {
    fn tron_endpoints(&self) -> Vec<String> {
        self.config
            .nodes()
            .iter()
            .filter(|url| url.starts_with("http://") || url.starts_with("https://"))
            .cloned()
            .collect()
    }

    async fn tron_get_native_balance(&self, account: &Address) -> Result<U256> {
        tron_retry!(self, "get_account_balance", |client| {
            let resp = client.get_account(account).await?;
            if let Some(err) = &resp.error {
                if !err.is_empty() {
                    return Err(NetworkErrors::RPCError(err.clone()));
                }
            }
            Ok(U256::from(resp.balance.max(0) as u64))
        })
    }
}

fn decode_trc20_u256(bytes: &[u8]) -> U256 {
    if bytes.is_empty() {
        U256::ZERO
    } else if bytes.len() >= 32 {
        U256::from_be_slice(&bytes[..32])
    } else {
        U256::from_be_slice(bytes)
    }
}

fn decode_trc20_string(
    func: &alloy::json_abi::Function,
    bytes: &[u8],
) -> std::result::Result<String, TokenError> {
    if let Ok(values) = func.abi_decode_output(bytes) {
        if let Some(s) = values.first().and_then(|v| v.as_str()) {
            return Ok(s.to_string());
        }
    }
    if bytes.len() >= 32 {
        let trimmed: Vec<u8> = bytes[..32]
            .iter()
            .copied()
            .take_while(|&b| b != 0)
            .collect();
        if !trimmed.is_empty() {
            if let Ok(s) = String::from_utf8(trimmed) {
                return Ok(s);
            }
        }
    }
    Err(TokenError::InvalidContractInit)
}

#[async_trait]
pub trait TronOperations {
    async fn tron_get_current_block_number(&self) -> Result<u64>;
    async fn tron_estimate_block_time(&self) -> Result<u64>;
    async fn tron_estimate_params_batch(
        &self,
        tx: &TransactionRequest,
        sender: &Address,
    ) -> Result<RequiredTxParams>;
    async fn tron_broadcast_signed_transactions(
        &self,
        txns: Vec<TransactionReceipt>,
    ) -> Result<Vec<TransactionReceipt>>;
    async fn tron_fill_block_ref(&self, tx: &mut TronTransaction) -> Result<()>;
    /// Read-only TRON constant call (TRON's analogue of `eth_call`). Returns the
    /// decoded first result word(s) of `/wallet/triggerconstantcontract`.
    async fn tron_constant_call(
        &self,
        owner: &Address,
        contract: &Address,
        data: Vec<u8>,
    ) -> Result<Vec<u8>>;
    async fn tron_update_balances(
        &self,
        tokens: Vec<&mut FToken>,
        accounts: &[&Address],
    ) -> Result<()>;
    async fn tron_ftoken_meta(&self, contract: Address, accounts: &[&Address]) -> Result<FToken>;
}

#[async_trait]
impl TronOperations for NetworkProvider {
    async fn tron_get_current_block_number(&self) -> Result<u64> {
        tron_retry!(self, "get_block_number", |client| {
            let block = client.get_now_block().await?;
            block
                .block_header
                .and_then(|h| h.raw_data)
                .map(|r| r.number as u64)
                .ok_or(NetworkErrors::ResponseParseError)
        })
    }

    async fn tron_estimate_block_time(&self) -> Result<u64> {
        tron_retry!(self, "estimate_block_time", |client| {
            let current = client.get_now_block().await?;

            let header = current
                .block_header
                .and_then(|h| h.raw_data)
                .ok_or(NetworkErrors::ResponseParseError)?;
            let current_num = header.number as u64;
            let current_ts = header.timestamp as u64;

            if current_num < BLOCK_SAMPLE_SIZE {
                return Ok(TRON_BLOCK_TIME_SECS);
            }

            let earlier_block = client
                .get_block_by_num((current_num - BLOCK_SAMPLE_SIZE) as i64)
                .await?;
            let earlier_ts = earlier_block
                .block_header
                .and_then(|h| h.raw_data)
                .map(|r| r.timestamp as u64)
                .ok_or(NetworkErrors::ResponseParseError)?;

            let time_diff_ms = current_ts.saturating_sub(earlier_ts);
            if time_diff_ms == 0 {
                return Ok(TRON_BLOCK_TIME_SECS);
            }

            Ok((time_diff_ms / (BLOCK_SAMPLE_SIZE * 1000)).max(1))
        })
    }

    async fn tron_estimate_params_batch(
        &self,
        tx: &TransactionRequest,
        sender: &Address,
    ) -> Result<RequiredTxParams> {
        tron_retry!(self, "estimate_params_batch", |client| {
            let chain_params = client.get_chain_parameters().await?;

            let energy_fee = chain_params
                .chain_parameter
                .iter()
                .find(|p| p.key == "getEnergyFee")
                .map(|p| p.value as u64)
                .unwrap_or(DEFAULT_ENERGY_FEE as u64);

            let transaction_fee = chain_params
                .chain_parameter
                .iter()
                .find(|p| p.key == "getTransactionFee")
                .map(|p| p.value as u64)
                .unwrap_or(DEFAULT_TRANSACTION_FEE as u64);

            let fee_estimate = match tx {
                TransactionRequest::Tron((tron_tx, _)) => {
                    let contract_type = tron_tx.contract_type().unwrap_or("");
                    match contract_type {
                        "TransferContract" => {
                            let account_net = client.get_account_net(sender).await?;

                            let encoded_size = tron_tx.encode().len() as i64;
                            let tx_size = encoded_size + UNSIGNED_TX_OVERHEAD;
                            let free_net_available =
                                account_net.free_net_limit - account_net.free_net_used;

                            let bandwidth_fee = if free_net_available >= tx_size {
                                0u64
                            } else {
                                let bandwidth_needed = tx_size - free_net_available.max(0);
                                bandwidth_needed as u64 * transaction_fee
                            };

                            // Account activation: 1 TRX per unactivated recipient
                            let activation_fee = {
                                let mut fee: u64 = 0;
                                for contract in tron_tx.raw().contract.iter() {
                                    // We're in the TransferContract match arm
                                    if let Ok(tc) = protocol::TransferContract::decode(
                                        contract
                                            .parameter
                                            .as_ref()
                                            .map(|p| p.value.as_slice())
                                            .unwrap_or(&[]),
                                    ) {
                                        if tc.amount > 0 {
                                            let recipient =
                                                Address::from_tron_bytes(&tc.to_address);
                                            if let Ok(ref addr) = recipient {
                                                match client.get_account(addr).await {
                                                    Ok(resp) if resp.address.is_none() => {
                                                        fee += ACCOUNT_ACTIVATION_FEE_SUN as u64;
                                                    }
                                                    Err(_) => {
                                                        // Assume unactivated on error
                                                        fee += ACCOUNT_ACTIVATION_FEE_SUN as u64;
                                                    }
                                                    _ => {}
                                                }
                                            }
                                        }
                                    }
                                }
                                fee
                            };
                            let memo_fee = if tron_tx.raw().data.is_empty() {
                                0u64
                            } else {
                                MEMO_FEE_SUN as u64
                            };
                            bandwidth_fee + activation_fee + memo_fee
                        }
                        "TriggerSmartContract" => {
                            let contract_address = tron_tx.to_address()?;

                            let trigger = tron_tx
                                .raw()
                                .contract
                                .first()
                                .and_then(|c| c.parameter.as_ref())
                                .and_then(|p| {
                                    protocol::TriggerSmartContract::decode(&p.value[..]).ok()
                                })
                                .unwrap_or_default();
                            let data = trigger.data;
                            let call_value = trigger.call_value;

                            // Energy: simulate + energy sharing with contract deployer
                            let (sim, contract_info) = tokio::join!(
                                client.trigger_constant_contract(
                                    sender.to_tron_bytes(),
                                    contract_address.to_tron_bytes(),
                                    data.clone(),
                                    call_value,
                                ),
                                client.get_contract(&contract_address),
                            );

                            let energy_to_pay = match sim {
                                Ok(sim) => {
                                    // TRON's triggerconstantcontract reports reverts via
                                    // `result.message` (e.g. "REVERT opcode executed") WITHOUT
                                    // setting `result.code`. Checking only `code.is_some()`
                                    // misses reverts, causing the energy estimate to use the
                                    // tiny pre-revert energy_used → fee_limit far too low →
                                    // on-chain OUT_OF_ENERGY. A non-empty message signals failure.
                                    let failed = sim
                                        .result
                                        .as_ref()
                                        .map(|r| {
                                            r.code.is_some()
                                                || r.message.as_deref().is_some_and(|m| !m.is_empty())
                                        })
                                        .unwrap_or(false);
                                    if failed || sim.energy_used == 0 {
                                        DEFAULT_FALLBACK_ENERGY
                                    } else {
                                        let total_energy = sim.energy_used;
                                        let account_resource =
                                            client.get_account_resource(sender).await?;
                                        let free_energy = (account_resource.energy_limit
                                            - account_resource.energy_used)
                                            .max(0);

                                        // Energy sharing: compute user's actual portion
                                        let user_energy = match &contract_info {
                                            Ok(info) => {
                                                let user_pct = info
                                                    .consume_user_resource_percent
                                                    .unwrap_or(100);
                                                let max_subsidy =
                                                    info.origin_energy_limit.unwrap_or(0);

                                                if user_pct >= 100 || max_subsidy <= 0 {
                                                    total_energy
                                                } else {
                                                    let deployer_addr = info
                                                        .origin_address
                                                        .as_ref()
                                                        .and_then(|hex_str| {
                                                            let bytes =
                                                                alloy::hex::decode(hex_str).ok()?;
                                                            Address::from_tron_bytes(&bytes).ok()
                                                        });
                                                    let deployer_available = match deployer_addr {
                                                        Some(ref addr) => match client
                                                            .get_account_resource(addr)
                                                            .await
                                                        {
                                                            Ok(ar) => (ar.energy_limit
                                                                - ar.energy_used)
                                                                .max(0),
                                                            Err(_) => 0,
                                                        },
                                                        None => 0,
                                                    };

                                                    let user_theoretical =
                                                        (total_energy * user_pct + 99) / 100;
                                                    let deployer_theoretical =
                                                        total_energy - user_theoretical;
                                                    let deployer_actual = deployer_theoretical
                                                        .min(max_subsidy)
                                                        .min(deployer_available);

                                                    (total_energy - deployer_actual).max(0)
                                                }
                                            }
                                            Err(_) => total_energy,
                                        };

                                        (user_energy - free_energy).max(0)
                                    }
                                }
                                Err(_) => DEFAULT_FALLBACK_ENERGY,
                            };
                            let energy_cost = energy_to_pay as u64 * energy_fee;

                            // Bandwidth
                            let account_net = client.get_account_net(sender).await?;
                            let tx_size = tron_tx.encode().len() as i64 + UNSIGNED_TX_OVERHEAD;
                            let free_net = account_net.free_net_limit - account_net.free_net_used;
                            let bw_cost = if free_net >= tx_size {
                                0u64
                            } else {
                                (tx_size - free_net.max(0)) as u64 * transaction_fee
                            };

                            // Memo
                            let memo = if tron_tx.raw().data.is_empty() {
                                0u64
                            } else {
                                MEMO_FEE_SUN as u64
                            };

                            energy_cost + bw_cost + memo
                        }
                        _ => 0u64,
                    }
                }
                _ => 0u64,
            };

            let base = U256::from(fee_estimate);
            let slow = base;
            let market = base * U256::from(101) / U256::from(100);
            let fast = base * U256::from(102) / U256::from(100);

            Ok(RequiredTxParams {
                gas_price: U256::from(energy_fee),
                max_priority_fee: U256::ZERO,
                fee_history: GasFeeHistory::default(),
                tx_estimate_gas: base,
                blob_base_fee: U256::ZERO,
                nonce: 0,
                slow,
                market,
                fast,
                current: base,
            })
        })
    }

    async fn tron_broadcast_signed_transactions(
        &self,
        mut txns: Vec<TransactionReceipt>,
    ) -> Result<Vec<TransactionReceipt>> {
        for tx in &txns {
            if !tx.verify()? {
                Err(TransactionErrors::SignatureError(
                    SignatureError::InvalidLength,
                ))?;
            }
        }

        tron_retry!(self, "broadcast_txns", |client| {
            for tx in txns.iter_mut() {
                let (tron_tx, metadata) = match tx {
                    TransactionReceipt::Tron((t, m)) => (t, m),
                    _ => {
                        return Err(NetworkErrors::RPCError(
                            "Expected Tron transaction".to_string(),
                        ))
                    }
                };

                let tx_id_hex = alloy::hex::encode(tron_tx.tx_id);
                let tx_json = tron_tx
                    .to_tron_web_json()
                    .map_err(|e| NetworkErrors::RPCError(e.to_string()))?;

                let ret = client.broadcast_transaction(&tx_json).await?;

                let success = ret.result.unwrap_or(false);
                let error_msg = ret.error.clone().or_else(|| {
                    if ret.message.is_empty() {
                        None
                    } else {
                        Some(ret.message.clone())
                    }
                });

                if !success {
                    let msg = error_msg.unwrap_or_else(|| "Unknown error".to_string());
                    return Err(NetworkErrors::RPCError(format!(
                        "Broadcast failed: {}",
                        msg
                    )));
                }

                metadata.hash = Some(tx_id_hex);
            }

            Ok(txns.clone())
        })
    }

    async fn tron_fill_block_ref(&self, tx: &mut TronTransaction) -> Result<()> {
        tron_retry!(self, "fill_block_ref", |client| {
            let block = client.get_now_block().await?;

            if block.blockid.len() < 16 {
                return Err(NetworkErrors::ResponseParseError);
            }

            let ref_block_bytes = block.blockid[6..8].to_vec();
            let ref_block_hash = block.blockid[8..16].to_vec();

            let timestamp = block
                .block_header
                .and_then(|h| h.raw_data)
                .map(|r| r.timestamp)
                .ok_or(NetworkErrors::ResponseParseError)?;

            tx.set_block_ref(ref_block_bytes, ref_block_hash);
            tx.set_timestamp(timestamp);
            tx.set_expiration(timestamp + 300_000);

            Ok(())
        })
    }

    async fn tron_constant_call(
        &self,
        owner: &Address,
        contract: &Address,
        data: Vec<u8>,
    ) -> Result<Vec<u8>> {
        tron_retry!(self, "constant_call", |client| {
            let res = client
                .trigger_constant_contract(
                    owner.to_tron_bytes(),
                    contract.to_tron_bytes(),
                    data.clone(),
                    0,
                )
                .await?;
            if let Some(err) = &res.error {
                if !err.is_empty() {
                    return Err(NetworkErrors::RPCError(err.clone()));
                }
            }
            // TRON reports execution failures (revert, OutOfTime/OutOfEnergy) via `result.code`
            // and/or a non-empty `result.message`, leaving `constant_result` empty. Surface these
            // as errors instead of returning empty bytes: otherwise callers decode the empty payload
            // as a valid "no data" answer (e.g. the SunSwap quote path mislabels an OutOfTime as
            // "no liquidity for pair"). `result.message` is hex-encoded — decode it best-effort.
            if let Some(result) = &res.result {
                let failed = result.code.is_some()
                    || result.message.as_deref().is_some_and(|m| !m.is_empty());
                if failed {
                    let msg = result
                        .message
                        .as_deref()
                        .map(decode_tron_revert_message)
                        .or_else(|| result.code.clone())
                        .unwrap_or_else(|| "constant call failed".to_string());
                    return Err(NetworkErrors::RPCError(msg));
                }
            }
            let hex_str = res.constant_result.first().cloned().unwrap_or_default();
            alloy::hex::decode(&hex_str).map_err(|e| NetworkErrors::RPCError(e.to_string()))
        })
    }

    async fn tron_update_balances(
        &self,
        mut tokens: Vec<&mut FToken>,
        accounts: &[&Address],
    ) -> Result<()> {
        if tokens.is_empty() || accounts.is_empty() {
            return Ok(());
        }

        let abi: JsonAbi = serde_json::from_str(ERC20_ABI)
            .map_err(|e| TokenError::ABIError(format!("Failed to parse ERC20 ABI: {e}")))?;
        let balance_of_fn = abi
            .function("balanceOf")
            .and_then(|f| f.first())
            .ok_or_else(|| TokenError::ABIError("Function balanceOf not found".to_string()))?;

        let mut join_set = tokio::task::JoinSet::new();
        for (token_idx, token) in tokens.iter().enumerate() {
            for &account in accounts {
                let provider = NetworkProvider::new(self.config.clone());
                let acc_owned = account.clone();
                let acc_hash = account.to_hash();
                let is_native = token.native;
                let contract_addr = token.addr.clone();
                let calldata = if is_native {
                    Vec::new()
                } else {
                    balance_of_fn
                        .abi_encode_input(&[DynSolValue::Address(account.to_alloy_addr())])
                        .map_err(|e| TokenError::ABIError(e.to_string()))?
                };

                join_set.spawn(async move {
                    let bal = if is_native {
                        provider.tron_get_native_balance(&acc_owned).await?
                    } else {
                        let raw = provider
                            .tron_constant_call(&acc_owned, &contract_addr, calldata)
                            .await?;
                        decode_trc20_u256(&raw)
                    };
                    Ok::<(usize, usize, U256), NetworkErrors>((token_idx, acc_hash, bal))
                });
            }
        }

        let mut fetched: Vec<(usize, usize, U256)> = Vec::new();
        let mut first_err: Option<NetworkErrors> = None;

        while let Some(joined) = join_set.join_next().await {
            match joined {
                Ok(Ok(item)) => fetched.push(item),
                Ok(Err(e)) => {
                    if first_err.is_none() {
                        first_err = Some(e);
                    }
                }
                Err(e) => {
                    if first_err.is_none() {
                        first_err = Some(NetworkErrors::RPCError(e.to_string()));
                    }
                }
            }
        }

        if fetched.is_empty() {
            if let Some(http_err) = first_err {
                // Fall back to `/jsonrpc` if all native HTTP calls failed (e.g. JSON-RPC-only node).
                if self.evm_update_balances(tokens, accounts).await.is_ok() {
                    return Ok(());
                }
                return Err(http_err);
            }
            return Ok(());
        }

        for (token_idx, acc_hash, bal) in fetched {
            if let Some(tok) = tokens.get_mut(token_idx) {
                tok.balances.insert(acc_hash, bal);
            }
        }

        Ok(())
    }

    async fn tron_ftoken_meta(&self, contract: Address, accounts: &[&Address]) -> Result<FToken> {
        let abi: JsonAbi = serde_json::from_str(ERC20_ABI)
            .map_err(|e| TokenError::ABIError(format!("Failed to parse ERC20 ABI: {e}")))?;
        let name_fn = abi
            .function("name")
            .and_then(|f| f.first())
            .ok_or(TokenError::InvalidContractInit)?;
        let symbol_fn = abi
            .function("symbol")
            .and_then(|f| f.first())
            .ok_or(TokenError::InvalidContractInit)?;
        let decimals_fn = abi
            .function("decimals")
            .and_then(|f| f.first())
            .ok_or(TokenError::InvalidContractInit)?;
        let balance_of_fn = abi
            .function("balanceOf")
            .and_then(|f| f.first())
            .ok_or(TokenError::InvalidContractInit)?;

        let name_data = name_fn
            .abi_encode_input(&[])
            .map_err(|e| TokenError::ABIError(e.to_string()))?;
        let symbol_data = symbol_fn
            .abi_encode_input(&[])
            .map_err(|e| TokenError::ABIError(e.to_string()))?;
        let decimals_data = decimals_fn
            .abi_encode_input(&[])
            .map_err(|e| TokenError::ABIError(e.to_string()))?;

        let owner = accounts
            .first()
            .copied()
            .cloned()
            .unwrap_or_else(|| contract.clone());

        let (name_res, symbol_res, decimals_res) = tokio::join!(
            self.tron_constant_call(&owner, &contract, name_data),
            self.tron_constant_call(&owner, &contract, symbol_data),
            self.tron_constant_call(&owner, &contract, decimals_data),
        );

        let (name_raw, symbol_raw, decimals_raw) = match (name_res, symbol_res, decimals_res) {
            (Ok(n), Ok(s), Ok(d)) => (n, s, d),
            (Err(e), _, _) | (_, Err(e), _) | (_, _, Err(e)) => {
                if let Ok(evm_tok) = self.evm_ftoken_meta(contract, accounts).await {
                    return Ok(evm_tok);
                }
                return Err(e);
            }
        };

        let name = decode_trc20_string(name_fn, &name_raw)?;
        let symbol = decode_trc20_string(symbol_fn, &symbol_raw)?;
        if decimals_raw.is_empty() {
            return Err(TokenError::InvalidContractInit.into());
        }
        let decimals_u256 = decode_trc20_u256(&decimals_raw);
        let decimals: u8 = decimals_u256
            .try_into()
            .map_err(|_| TokenError::InvalidContractInit)?;

        let mut balances: HashMap<usize, U256> = HashMap::with_capacity(accounts.len());
        for &account in accounts {
            let calldata = balance_of_fn
                .abi_encode_input(&[DynSolValue::Address(account.to_alloy_addr())])
                .map_err(|e| TokenError::ABIError(e.to_string()))?;
            let raw = self.tron_constant_call(account, &contract, calldata).await?;
            balances.insert(account.to_hash(), decode_trc20_u256(&raw));
        }

        Ok(FToken {
            balances,
            name,
            symbol,
            decimals,
            addr: contract,
            logo: None,
            default: false,
            native: false,
            chain_hash: self.config.hash(),
            rate: 0f64,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy::dyn_abi::{DynSolValue, JsonAbiExt};
    use alloy::json_abi::JsonAbi;
    use config::abi::ERC20_ABI;
    use std::time::Instant;
    use test_data::gen_tron_testnet_conf;

    #[test]
    fn test_decode_tron_revert_message() {
        // Real `result.message` a TRON node returns for an over-budget constant call (the bug that
        // surfaced as a false "no liquidity for pair").
        let hex = "636c617373206f72672e74726f6e2e636f72652e766d2e70726f6772616d2e\
                   50726f6772616d244f75744f6654696d65457863657074696f6e203a20435055\
                   2074696d656f757420666f7220274455503427206f7065726174696f6e2065786563\
                   7574696e67";
        let decoded = decode_tron_revert_message(&hex.replace(['\n', ' '], ""));
        assert!(decoded.contains("OutOfTimeException"), "got: {decoded}");
        assert!(decoded.contains("CPU timeout"), "got: {decoded}");

        // Non-hex input is returned unchanged.
        assert_eq!(decode_tron_revert_message("plain text"), "plain text");
    }

    #[tokio::test]
    async fn test_tron_connect_timeout_unreachable() {
        let mut conf = gen_tron_testnet_conf();
        conf.rpc = vec!["https://192.0.2.1:443".to_string()];
        let provider = NetworkProvider::new(conf);

        let start = Instant::now();
        let result = provider.tron_get_current_block_number().await;
        let elapsed = start.elapsed();

        assert!(result.is_err());
        assert!(
            elapsed.as_secs() <= TRON_REQUEST_TIMEOUT_SECS + 2,
            "Request took {}s, expected <= {}s",
            elapsed.as_secs(),
            TRON_REQUEST_TIMEOUT_SECS + 2
        );
    }

    #[tokio::test]
    async fn test_tron_get_block_number() {
        let provider = NetworkProvider::new(gen_tron_testnet_conf());
        let block_number = provider.tron_get_current_block_number().await.unwrap();
        assert!(block_number > 0);
    }

    #[tokio::test]
    async fn test_tron_estimate_block_time() {
        let provider = NetworkProvider::new(gen_tron_testnet_conf());
        let block_time = provider.tron_estimate_block_time().await.unwrap();
        assert!((1..=10).contains(&block_time));
    }

    #[tokio::test]
    async fn test_tron_estimate_params_batch() {
        let provider = NetworkProvider::new(gen_tron_testnet_conf());
        let sender = Address::from_tron_address(test_data::tron_addresses::ADDR_0).unwrap();
        let to = Address::from_tron_address(test_data::tron_addresses::ADDR_1).unwrap();

        let tron_tx = TronTransaction::builder()
            .transfer(&sender, &to, 1_000_000)
            .build()
            .unwrap();
        let tx = TransactionRequest::Tron((tron_tx, proto::tx::TransactionMetadata::default()));

        let params = provider
            .tron_estimate_params_batch(&tx, &sender)
            .await
            .unwrap();

        println!("=== Tron Transfer Gas Estimation ===");
        println!("gas_price (energy_fee): {}", params.gas_price);
        println!(
            "tx_estimate_gas (bandwidth fee): {}",
            params.tx_estimate_gas
        );
        println!("current: {}", params.current);
        println!("====================================");

        assert!(params.gas_price > U256::ZERO);
    }

    #[tokio::test]
    async fn test_tron_estimate_params_trc20() {
        let provider = NetworkProvider::new(gen_tron_testnet_conf());
        let sender = Address::from_tron_address(test_data::tron_addresses::ADDR_0).unwrap();
        let contract = Address::from_tron_address("TNuoKL1ni8aoshfFL1ASca1Gou9RXwAzfn").unwrap();

        let abi: JsonAbi = serde_json::from_str(ERC20_ABI).unwrap();
        let to = Address::from_tron_address(test_data::tron_addresses::ADDR_1).unwrap();
        let func = abi.function("transfer").and_then(|f| f.first()).unwrap();
        let data = func
            .abi_encode_input(&[
                DynSolValue::Address(to.to_alloy_addr()),
                DynSolValue::Uint(U256::from(1_000_000), 256),
            ])
            .unwrap();

        let tron_tx = TronTransaction::builder()
            .trigger_smart_contract(&sender, &contract, 0, data, 0, 0)
            .build()
            .unwrap();
        let tx = TransactionRequest::Tron((tron_tx, proto::tx::TransactionMetadata::default()));

        let params = provider
            .tron_estimate_params_batch(&tx, &sender)
            .await
            .unwrap();

        println!("=== Tron TRC20 Gas Estimation ===");
        println!("gas_price (energy_fee): {}", params.gas_price);
        println!(
            "tx_estimate_gas (energy_used * energy_fee): {}",
            params.tx_estimate_gas
        );
        println!("slow: {}", params.slow);
        println!("market: {}", params.market);
        println!("fast: {}", params.fast);
        println!("current: {}", params.current);
        println!("=================================");

        assert!(params.gas_price > U256::ZERO);
        assert!(params.tx_estimate_gas > U256::ZERO);
        assert!(params.slow < params.market);
        assert!(params.market < params.fast);
        assert_eq!(params.slow, params.tx_estimate_gas);
    }

    #[tokio::test]
    async fn test_tron_update_balances_retries_when_node_disables_constant() {
        let mut bad_node = mockito::Server::new_async().await;
        let mut good_node = mockito::Server::new_async().await;

        let _bad_acc = bad_node
            .mock("POST", "/wallet/getaccount")
            .with_status(200)
            .with_body(r#"{"Error":"this node does not support constant"}"#)
            .create_async()
            .await;
        let _bad_const = bad_node
            .mock("POST", "/wallet/triggerconstantcontract")
            .with_status(200)
            .with_body(r#"{"Error":"this node does not support constant"}"#)
            .create_async()
            .await;

        let _good_acc = good_node
            .mock("POST", "/wallet/getaccount")
            .with_status(200)
            .with_body(r#"{"address":"T9yD14Nj9j7xAB4dbGeiX9h8unkKHxuWwb","balance":42000000}"#)
            .create_async()
            .await;
        let _good_const = good_node
            .mock("POST", "/wallet/triggerconstantcontract")
            .with_status(200)
            .with_body(r#"{"result":{"result":true},"constant_result":["0000000000000000000000000000000000000000000000000000000005f5e100"]}"#)
            .create_async()
            .await;

        let mut conf = gen_tron_testnet_conf();
        conf.rpc = vec![bad_node.url(), good_node.url()];
        conf.fallback_enabled = true;
        let provider = NetworkProvider::new(conf.clone());

        let account = Address::from_tron_address(test_data::tron_addresses::ADDR_0).unwrap();
        let trc20_addr = Address::from_tron_address("TNuoKL1ni8aoshfFL1ASca1Gou9RXwAzfn").unwrap();
        let mut native_trx = FToken {
            name: "Tron".to_string(),
            symbol: "TRX".to_string(),
            decimals: 6,
            addr: Address::from_tron_address("T9yD14Nj9j7xAB4dbGeiX9h8unkKHxuWwb").unwrap(),
            logo: None,
            balances: HashMap::new(),
            default: true,
            native: true,
            chain_hash: conf.hash(),
            rate: 0.0,
        };
        let mut usdt = FToken {
            name: "USDT".to_string(),
            symbol: "USDT".to_string(),
            decimals: 6,
            addr: trc20_addr,
            logo: None,
            balances: HashMap::new(),
            default: false,
            native: false,
            chain_hash: conf.hash(),
            rate: 0.0,
        };

        provider
            .update_balances(vec![&mut native_trx, &mut usdt], &[&account])
            .await
            .unwrap();

        assert_eq!(
            native_trx.balances.get(&account.to_hash()),
            Some(&U256::from(42_000_000u64))
        );
        assert_eq!(
            usdt.balances.get(&account.to_hash()),
            Some(&U256::from(100_000_000u64))
        );
    }

    #[tokio::test]
    async fn test_tron_jsonrpc_fallback_when_first_node_disables_constant() {
        let mut bad_node = mockito::Server::new_async().await;
        let mut good_node = mockito::Server::new_async().await;

        // Simulate JSON-RPC-only custom endpoints (404 on /wallet/*) where node 0 disables constant.
        let _bad_rpc = bad_node
            .mock("POST", "/jsonrpc")
            .with_status(200)
            .with_body(
                r#"[{"jsonrpc":"2.0","id":1,"result":"0x280de80"},{"jsonrpc":"2.0","id":2,"error":{"code":-32600,"message":"this node does not support constant","data":"{}"}}]"#,
            )
            .create_async()
            .await;
        let _good_rpc = good_node
            .mock("POST", "/jsonrpc")
            .with_status(200)
            .with_body(
                r#"[{"jsonrpc":"2.0","id":1,"result":"0x280de80"},{"jsonrpc":"2.0","id":2,"result":"0x0000000000000000000000000000000000000000000000000000000005f5e100"}]"#,
            )
            .create_async()
            .await;

        let mut conf = gen_tron_testnet_conf();
        conf.rpc = vec![bad_node.url(), good_node.url()];
        conf.fallback_enabled = true;
        let provider = NetworkProvider::new(conf.clone());

        let account = Address::from_tron_address(test_data::tron_addresses::ADDR_0).unwrap();
        let mut native_trx = FToken {
            name: "Tron".to_string(),
            symbol: "TRX".to_string(),
            decimals: 6,
            addr: Address::from_tron_address("T9yD14Nj9j7xAB4dbGeiX9h8unkKHxuWwb").unwrap(),
            logo: None,
            balances: HashMap::new(),
            default: true,
            native: true,
            chain_hash: conf.hash(),
            rate: 0.0,
        };
        let mut usdt = FToken {
            name: "USDT".to_string(),
            symbol: "USDT".to_string(),
            decimals: 6,
            addr: Address::from_tron_address("TNuoKL1ni8aoshfFL1ASca1Gou9RXwAzfn").unwrap(),
            logo: None,
            balances: HashMap::new(),
            default: false,
            native: false,
            chain_hash: conf.hash(),
            rate: 0.0,
        };

        provider
            .update_balances(vec![&mut native_trx, &mut usdt], &[&account])
            .await
            .unwrap();

        assert_eq!(
            native_trx.balances.get(&account.to_hash()),
            Some(&U256::from(42_000_000u64))
        );
        assert_eq!(
            usdt.balances.get(&account.to_hash()),
            Some(&U256::from(100_000_000u64))
        );
    }

    #[tokio::test]
    async fn test_tron_update_balances_partial_trc20_revert_updates_other_tokens() {
        let mut node = mockito::Server::new_async().await;
        let broken_contract =
            Address::from_tron_address("TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t").unwrap();
        let healthy_contract =
            Address::from_tron_address("TNuoKL1ni8aoshfFL1ASca1Gou9RXwAzfn").unwrap();
        let broken_hex = alloy::hex::encode(broken_contract.to_tron_bytes());
        let healthy_hex = alloy::hex::encode(healthy_contract.to_tron_bytes());

        let _acc_mock = node
            .mock("POST", "/wallet/getaccount")
            .with_status(200)
            .with_body(r#"{"address":"T9yD14Nj9j7xAB4dbGeiX9h8unkKHxuWwb","balance":25000000}"#)
            .create_async()
            .await;
        let _broken_mock = node
            .mock("POST", "/wallet/triggerconstantcontract")
            .match_body(mockito::Matcher::Regex(broken_hex))
            .with_status(200)
            .with_body(r#"{"result":{"code":"REVERT","message":"524556455254206f70636f6465206578656375746564"}}"#)
            .create_async()
            .await;
        let _healthy_mock = node
            .mock("POST", "/wallet/triggerconstantcontract")
            .match_body(mockito::Matcher::Regex(healthy_hex))
            .with_status(200)
            .with_body(r#"{"result":{"result":true},"constant_result":["0000000000000000000000000000000000000000000000000000000002faf080"]}"#)
            .create_async()
            .await;

        let mut conf = gen_tron_testnet_conf();
        conf.rpc = vec![node.url()];
        let provider = NetworkProvider::new(conf.clone());

        let account = Address::from_tron_address(test_data::tron_addresses::ADDR_0).unwrap();
        let acc_hash = account.to_hash();
        let mut trx = FToken {
            name: "Tron".to_string(),
            symbol: "TRX".to_string(),
            decimals: 6,
            addr: Address::from_tron_address("T9yD14Nj9j7xAB4dbGeiX9h8unkKHxuWwb").unwrap(),
            logo: None,
            balances: HashMap::new(),
            default: true,
            native: true,
            chain_hash: conf.hash(),
            rate: 0.0,
        };
        let mut broken = FToken {
            name: "Broken".to_string(),
            symbol: "BRK".to_string(),
            decimals: 6,
            addr: broken_contract,
            logo: None,
            balances: HashMap::from([(acc_hash, U256::from(123u64))]),
            default: false,
            native: false,
            chain_hash: conf.hash(),
            rate: 0.0,
        };
        let mut healthy = FToken {
            name: "Healthy".to_string(),
            symbol: "HLT".to_string(),
            decimals: 6,
            addr: healthy_contract,
            logo: None,
            balances: HashMap::new(),
            default: false,
            native: false,
            chain_hash: conf.hash(),
            rate: 0.0,
        };

        provider
            .update_balances(vec![&mut trx, &mut broken, &mut healthy], &[&account])
            .await
            .unwrap();

        assert_eq!(trx.balances.get(&acc_hash), Some(&U256::from(25_000_000u64)));
        assert_eq!(broken.balances.get(&acc_hash), Some(&U256::from(123u64)));
        assert_eq!(
            healthy.balances.get(&acc_hash),
            Some(&U256::from(50_000_000u64))
        );
    }
}
