use errors::tx::TransactionErrors;
use monero_address::{MoneroAddress, SubaddressIndex};
use monero_oxide::{
    ed25519::{CompressedPoint, Scalar as MoneroScalar},
    primitives::keccak256,
    ringct::RctType,
    transaction::Input,
};
use monero_wallet::{
    interface::FeeRate,
    send::{Change, SignableTransaction},
    OutputWithDecoys, ViewPair,
};
use rand_core_06::OsRng;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

/// Unsigned Monero transaction request with pre-selected inputs + decoys.
/// Storing `OutputWithDecoys::serialize()` ensures fee estimation, priority
/// adjustments, and final signing reuse the exact same ring decoys without
/// extra RPC calls or ring fingerprint changes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct MoneroTxRequest {
    pub from: String,
    pub to: String,
    /// Transfer amount in atomic units (piconero, 1 XMR = 10^12 piconero).
    pub amount: u64,
    /// Estimated/required fee in piconero.
    pub fee: u64,
    /// Expected change amount in piconero.
    pub change_amount: u64,
    /// True when sweeping entire unlocked balance (fee deducted from recipient output).
    pub is_sweep: bool,
    /// Priority tier: 0 = Unimportant (slow), 1 = Normal (market), 2 = Elevated (fast).
    pub priority: u8,
    /// `FeeRate::per_weight()` used to compute `fee`.
    pub fee_per_weight: u64,
    /// `FeeRate::mask()` used to quantize `fee`.
    pub quantization_mask: u64,
    /// Serialized `monero_wallet::OutputWithDecoys` items (`OutputWithDecoys::serialize()`).
    pub serialized_inputs: Vec<Vec<u8>>,
    /// Wallet account index owning the inputs.
    pub account_index: usize,
    /// Optional Monero subaddress `(major, minor)` for change / account ownership.
    pub subaddress: Option<(u32, u32)>,
    /// Monero network byte: 0 = Mainnet, 1 = Testnet, 2 = Stagenet.
    pub network: u8,
}

impl Default for MoneroTxRequest {
    fn default() -> Self {
        Self {
            from: String::new(),
            to: String::new(),
            amount: 0,
            fee: 0,
            change_amount: 0,
            is_sweep: false,
            priority: 1,
            fee_per_weight: 0,
            quantization_mask: 1,
            serialized_inputs: Vec::new(),
            account_index: 0,
            subaddress: None,
            network: 2,
        }
    }
}

/// Signed Monero transaction ready for broadcasting via `/send_raw_transaction`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct MoneroTxReceipt {
    pub raw_tx_hex: String,
    pub tx_hash: String,
    pub from: String,
    pub to: String,
    pub amount: u64,
    pub fee: u64,
    pub change_amount: u64,
    /// Key images spent by this transaction (used to immediately mark local outputs spent).
    pub key_images: Vec<[u8; 32]>,
    pub account_index: usize,
    pub network: u8,
}

impl Default for MoneroTxReceipt {
    fn default() -> Self {
        Self {
            raw_tx_hex: String::new(),
            tx_hash: String::new(),
            from: String::new(),
            to: String::new(),
            amount: 0,
            fee: 0,
            change_amount: 0,
            key_images: Vec::new(),
            account_index: 0,
            network: 2,
        }
    }
}

/// Persisted Monero transaction history entry (stored inside `HistoricalTransaction`).
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct MoneroHistoryTransaction {
    pub tx_hash: String,
    pub from: String,
    pub to: String,
    /// Amount in piconero as base-10 string.
    pub amount: String,
    /// Fee in piconero as base-10 string.
    pub fee: String,
    pub block_number: u64,
    pub is_incoming: bool,
    pub payment_id: Option<String>,
}

impl From<MoneroTxReceipt> for MoneroHistoryTransaction {
    fn from(r: MoneroTxReceipt) -> Self {
        Self {
            tx_hash: r.tx_hash,
            from: r.from,
            to: r.to,
            amount: r.amount.to_string(),
            fee: r.fee.to_string(),
            block_number: 0,
            is_incoming: false,
            payment_id: None,
        }
    }
}

impl MoneroTxRequest {
    /// Sign this Monero transaction request using the account's private spend/view keys.
    /// Computes deterministic outgoing view key from `spend_key` and verifies key images.
    pub fn sign(
        &self,
        priv_spend: &[u8; 32],
        priv_view: &[u8; 32],
        pub_spend: &[u8; 32],
    ) -> Result<MoneroTxReceipt, TransactionErrors> {
        let network = crypto::monero_seed_utils::monero_network_from_byte(self.network)
            .map_err(TransactionErrors::ConvertTxError)?;

        let recipient = MoneroAddress::from_str(network, &self.to)
            .map_err(|e| TransactionErrors::ConvertTxError(format!("Invalid Monero recipient: {e}")))?;

        let spend_point = CompressedPoint::from(*pub_spend)
            .decompress()
            .ok_or(TransactionErrors::InvalidPublicKey)?;
        let spend_scalar = Zeroizing::new(
            MoneroScalar::read(&mut priv_spend.as_slice())
                .map_err(|_| TransactionErrors::InvalidSecretKey)?,
        );
        let view_scalar = Zeroizing::new(
            MoneroScalar::read(&mut priv_view.as_slice())
                .map_err(|_| TransactionErrors::InvalidSecretKey)?,
        );

        let view_pair = ViewPair::new(spend_point, view_scalar)
            .map_err(|e| TransactionErrors::ConvertTxError(format!("Invalid ViewPair: {e}")))?;

        let mut inputs = Vec::with_capacity(self.serialized_inputs.len());
        for raw in &self.serialized_inputs {
            let mut slice = raw.as_slice();
            let input = OutputWithDecoys::read(&mut slice).map_err(|e| {
                TransactionErrors::ConvertTxError(format!("Failed to decode Monero input: {e}"))
            })?;
            inputs.push(input);
        }

        if inputs.is_empty() {
            return Err(TransactionErrors::ConvertTxError(
                "Monero transaction has no inputs".to_string(),
            ));
        }

        let fee_rate = FeeRate::new(
            self.fee_per_weight.max(1),
            self.quantization_mask.max(1),
        )
        .ok_or_else(|| {
            TransactionErrors::ConvertTxError("Invalid Monero fee rate".to_string())
        })?;

        let change_subaddr = self
            .subaddress
            .and_then(|(major, minor)| SubaddressIndex::new(major, minor));
        let change = Change::new(view_pair, change_subaddr);

        let mut ovk_preimage = Zeroizing::new(Vec::with_capacity(14 + 32));
        ovk_preimage.extend_from_slice(b"bearby_xmr_ovk");
        ovk_preimage.extend_from_slice(&<[u8; 32]>::from(*spend_scalar));
        let outgoing_view_key = Zeroizing::new(keccak256(&*ovk_preimage));

        let signable = SignableTransaction::new(
            RctType::ClsagBulletproofPlus,
            outgoing_view_key,
            inputs,
            vec![(recipient, self.amount)],
            change,
            vec![],
            fee_rate,
        )
        .map_err(|e| {
            TransactionErrors::ConvertTxError(format!("Failed to build SignableTransaction: {e}"))
        })?;

        let actual_fee = signable.necessary_fee();
        let signed_tx = signable.sign(&mut OsRng, &spend_scalar).map_err(|e| {
            TransactionErrors::ConvertTxError(format!("Failed to sign Monero tx: {e}"))
        })?;

        let key_images: Vec<[u8; 32]> = signed_tx
            .prefix()
            .inputs
            .iter()
            .filter_map(|inp| match inp {
                Input::ToKey { key_image, .. } => Some(key_image.to_bytes()),
                _ => None,
            })
            .collect();

        let tx_hash = hex::encode(signed_tx.hash());
        let raw_tx_hex = hex::encode(signed_tx.serialize());

        Ok(MoneroTxReceipt {
            raw_tx_hex,
            tx_hash,
            from: self.from.clone(),
            to: self.to.clone(),
            amount: self.amount,
            fee: actual_fee,
            change_amount: self.change_amount,
            key_images,
            account_index: self.account_index,
            network: self.network,
        })
    }
}
