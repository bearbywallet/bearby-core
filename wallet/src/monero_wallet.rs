use std::{
    cmp::Reverse,
    collections::{HashMap, HashSet},
    sync::{Arc, LazyLock, Mutex, RwLock},
};

use alloy::primitives::U256;
use async_trait::async_trait;
use cipher::{argon2::Argon2Seed, keychain::KeyChain};
use config::storage::XMR_WALLET_CACHE_DB_KEY_V1;
use crypto::{
    bip49::DerivationPath,
    monero_seed_utils::{
        derive_monero_keys_from_legacy_seed, derive_monero_keys_from_polyseed,
        monero_network_from_byte, monero_network_to_byte, DERIVATION_MONERO_LEGACY,
        DERIVATION_POLYSEED,
    },
    slip44,
};
use curve25519_dalek::{constants::ED25519_BASEPOINT_TABLE, scalar::Scalar as DalekScalar};
use errors::wallet::WalletErrors;
use history::{status::TransactionStatus, transaction::HistoricalTransaction};
use monero_address::{MoneroAddress, Network as MoneroNetwork, SubaddressIndex};
use monero_interface::{FeePriority, ProvidesBlockchainMeta, ProvidesFeeRates};
use monero_oxide::{
    ed25519::{CompressedPoint, Point, Scalar as MoneroScalar},
    ringct::RctType,
    transaction::{Input, Timelock},
    COINBASE_LOCK_WINDOW, DEFAULT_LOCK_WINDOW,
};
use monero_wallet::{
    extra::PaymentId,
    send::{Change, SendError, SignableTransaction},
    OutputWithDecoys, ScanError, Scanner, ViewPair, WalletOutput,
};
use network::{
    monero::{fee_rate_mask, MoneroOperations},
    provider::NetworkProvider,
};
use proto::{
    address::Address,
    keypair::KeyPair,
    monero_tx::{MoneroHistoryTransaction, MoneroTxReceipt, MoneroTxRequest},
    secret_key::SecretKey,
    tx::{TransactionMetadata, TransactionReceipt, TransactionRequest},
};
use rand_core_06::OsRng;
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use token::ft::FToken;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::{
    wallet_crypto::WalletCrypto, wallet_storage::StorageOperations, wallet_token::TokenManagement,
    wallet_types::WalletTypes,
    Result, Wallet, WalletAddrType,
};

const MONERO_RING_LEN: u8 = 16;
const MONERO_SCAN_CHUNK_BLOCKS: u64 = 500;
const MONERO_MAX_BLOCKS_PER_SYNC: u64 = 5_000;
const MONERO_DEFAULT_RESTORE_LOOKBACK_BLOCKS: u64 = 2_160;

/// In-memory session handle for an unlocked wallet's `Argon2Seed`.
/// Never written to disk; zeroized automatically on drop or lock.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
struct UnlockedXmrSession {
    argon_seed: Argon2Seed,
}

static UNLOCKED_XMR_SESSIONS: LazyLock<RwLock<HashMap<WalletAddrType, UnlockedXmrSession>>> =
    LazyLock::new(|| RwLock::new(HashMap::new()));

type XmrSyncKey = (WalletAddrType, u64, usize);
static XMR_SYNC_LOCKS: LazyLock<Mutex<HashMap<XmrSyncKey, Arc<tokio::sync::Mutex<()>>>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

fn get_xmr_sync_lock(
    wallet_address: WalletAddrType,
    chain_hash: u64,
    account_index: usize,
) -> Arc<tokio::sync::Mutex<()>> {
    let mut guard = XMR_SYNC_LOCKS.lock().unwrap_or_else(|e| e.into_inner());
    Arc::clone(
        guard
            .entry((wallet_address, chain_hash, account_index))
            .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(()))),
    )
}

pub fn cache_unlocked_xmr_session(wallet_address: WalletAddrType, seed: &Argon2Seed) {
    if let Ok(mut guard) = UNLOCKED_XMR_SESSIONS.write() {
        guard.insert(wallet_address, UnlockedXmrSession { argon_seed: *seed });
    }
}

pub fn get_unlocked_xmr_session(wallet_address: &WalletAddrType) -> Option<Zeroizing<Argon2Seed>> {
    UNLOCKED_XMR_SESSIONS
        .read()
        .ok()
        .and_then(|guard| guard.get(wallet_address).map(|s| Zeroizing::new(s.argon_seed)))
}

pub fn clear_unlocked_xmr_session(wallet_address: &WalletAddrType) {
    if let Ok(mut guard) = UNLOCKED_XMR_SESSIONS.write() {
        guard.remove(wallet_address);
    }
}

pub fn clear_unlocked_xmr_sessions() {
    if let Ok(mut guard) = UNLOCKED_XMR_SESSIONS.write() {
        guard.clear();
    }
}

#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct StoredMoneroOutput {
    /// `monero_wallet::WalletOutput::serialize()`
    pub serialized_output: Vec<u8>,
    pub tx_hash: [u8; 32],
    pub amount: u64,
    pub block_number: u64,
    pub timestamp: u64,
    pub key_image: [u8; 32],
    pub spent: bool,
    pub spending_tx_hash: Option<[u8; 32]>,
    pub locked_until_block: u64,
}

#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct MoneroAccountCache {
    pub restore_height: u64,
    pub scanned_height: Option<u64>,
    /// True for newly generated wallets when created without live RPC; first online sync sets
    /// `restore_height = latest_block_number` so scanning doesn't start from genesis.
    pub needs_tip_init: bool,
    /// True for restored wallets created without an explicit restore height or Polyseed birthday
    /// while offline; first online sync sets `restore_height` to a recent lookback window.
    pub needs_default_restore_init: bool,
    /// True when the user explicitly specified `restore_height` (including `0` for genesis).
    pub explicit_restore_height: bool,
    /// Polyseed embedded creation timestamp (Unix seconds) awaiting block-height resolution.
    pub birthday_timestamp: Option<u64>,
    pub outputs: Vec<StoredMoneroOutput>,
    /// Tracks every discovered output stealth key (`P`) to prevent the Monero burning bug.
    pub seen_output_keys: HashSet<[u8; 32]>,
}

#[allow(clippy::type_complexity)]
pub struct ResolvedMoneroKeys {
    pub priv_spend: Zeroizing<[u8; 32]>,
    pub priv_view: Zeroizing<[u8; 32]>,
    pub pub_spend: [u8; 32],
    pub subaddress: Option<(u32, u32)>,
}

#[async_trait]
pub trait MoneroWallet {
    type Error;

    fn get_monero_cache_key(
        wallet_addr: &WalletAddrType,
        chain_hash: u64,
        account_index: usize,
    ) -> Vec<u8>;

    fn save_monero_cache(
        &self,
        account_index: usize,
        chain_hash: u64,
        cache: &MoneroAccountCache,
        seed_bytes: &Argon2Seed,
    ) -> std::result::Result<(), Self::Error>;

    fn load_monero_cache(
        &self,
        account_index: usize,
        chain_hash: u64,
        seed_bytes: &Argon2Seed,
    ) -> std::result::Result<Option<MoneroAccountCache>, Self::Error>;

    fn resolve_monero_account_keys(
        &self,
        account_index: usize,
        seed_bytes: &Argon2Seed,
        passphrase: &SecretString,
        network: MoneroNetwork,
    ) -> std::result::Result<ResolvedMoneroKeys, Self::Error>;

    #[allow(clippy::too_many_arguments)]
    async fn init_monero_cache(
        &self,
        account_index: usize,
        chain_hash: u64,
        seed_bytes: &Argon2Seed,
        restore_height: Option<u64>,
        birthday_timestamp: Option<u64>,
        is_restore: bool,
        provider: Option<&NetworkProvider>,
    ) -> std::result::Result<(), Self::Error>;

    async fn sync_monero_account(
        &self,
        provider: &NetworkProvider,
        account_index: usize,
        matching_tokens: Vec<&mut FToken>,
    ) -> std::result::Result<(), Self::Error>;

    async fn build_unsigned_monero_transaction(
        &self,
        provider: &NetworkProvider,
        account_index: usize,
        to: Address,
        amount: u64,
        metadata: TransactionMetadata,
    ) -> std::result::Result<TransactionRequest, Self::Error>;

    async fn sign_monero_transaction(
        &self,
        req: MoneroTxRequest,
        metadata: TransactionMetadata,
        seed_bytes: &Argon2Seed,
        passphrase: &SecretString,
    ) -> std::result::Result<TransactionReceipt, Self::Error>;

    fn mark_monero_outputs_spent(
        &self,
        account_index: usize,
        chain_hash: u64,
        receipt: &MoneroTxReceipt,
    ) -> std::result::Result<(), Self::Error>;
}

#[async_trait]
impl MoneroWallet for Wallet {
    type Error = WalletErrors;

    fn get_monero_cache_key(
        wallet_addr: &WalletAddrType,
        chain_hash: u64,
        account_index: usize,
    ) -> Vec<u8> {
        let mut key = Vec::with_capacity(
            wallet_addr.len()
                + XMR_WALLET_CACHE_DB_KEY_V1.len()
                + std::mem::size_of::<u64>()
                + std::mem::size_of::<usize>(),
        );
        key.extend_from_slice(wallet_addr);
        key.extend_from_slice(XMR_WALLET_CACHE_DB_KEY_V1);
        key.extend_from_slice(&chain_hash.to_le_bytes());
        key.extend_from_slice(&account_index.to_le_bytes());
        key
    }

    fn save_monero_cache(
        &self,
        account_index: usize,
        chain_hash: u64,
        cache: &MoneroAccountCache,
        seed_bytes: &Argon2Seed,
    ) -> Result<()> {
        let data = self.get_wallet_data()?;
        let keychain = KeyChain::from_seed(seed_bytes)?;
        let mut plaintext = rmp_serde::to_vec_named(cache)
            .map_err(|e| WalletErrors::BincodeError(format!("Monero cache encode failed: {e}")))?;
        let encrypted = keychain.encrypt(plaintext.clone(), &data.settings.cipher_orders)?;
        plaintext.zeroize();

        let key = Self::get_monero_cache_key(&self.wallet_address, chain_hash, account_index);
        self.storage.set(&key, &encrypted)?;
        Ok(())
    }

    fn load_monero_cache(
        &self,
        account_index: usize,
        chain_hash: u64,
        seed_bytes: &Argon2Seed,
    ) -> Result<Option<MoneroAccountCache>> {
        let data = self.get_wallet_data()?;
        let key = Self::get_monero_cache_key(&self.wallet_address, chain_hash, account_index);
        let encrypted = match self.storage.get(&key) {
            Ok(bytes) => bytes,
            Err(_) => return Ok(None),
        };
        let keychain = KeyChain::from_seed(seed_bytes)?;
        let mut decrypted = keychain.decrypt(encrypted, &data.settings.cipher_orders)?;
        let cache = rmp_serde::from_slice::<MoneroAccountCache>(&decrypted).map_err(|e| {
            decrypted.zeroize();
            WalletErrors::BincodeError(format!("Monero cache decode failed: {e}"))
        })?;
        decrypted.zeroize();
        Ok(Some(cache))
    }

    fn resolve_monero_account_keys(
        &self,
        account_index: usize,
        seed_bytes: &Argon2Seed,
        passphrase: &SecretString,
        network: MoneroNetwork,
    ) -> Result<ResolvedMoneroKeys> {
        let data = self.get_wallet_data()?;
        let monero_bip = DerivationPath::default_bip(slip44::MONERO);
        let account = data
            .slip44_accounts
            .get(&slip44::MONERO)
            .and_then(|m| m.get(&monero_bip))
            .and_then(|list| list.get(account_index))
            .ok_or(WalletErrors::InvalidAccountIndex(account_index))?;
        let hd_index = account.account_type.value();

        match data.wallet_type {
            WalletTypes::SecretKey => {
                let keychain = KeyChain::from_seed(seed_bytes)?;
                let storage_key = usize::to_le_bytes(hd_index);
                let cipher_sk = self.storage.get(&storage_key)?;
                let sk_bytes = keychain.decrypt(cipher_sk, &data.settings.cipher_orders)?;
                let sk = SecretKey::from_bytes(sk_bytes.into())?;
                match sk {
                    SecretKey::Ed25519Monero((priv_s, priv_v, _)) => {
                        let spend_dalek = Option::<DalekScalar>::from(
                            DalekScalar::from_canonical_bytes(priv_s),
                        )
                        .unwrap_or_else(|| DalekScalar::from_bytes_mod_order(priv_s));
                        let pub_spend = Point::from(&spend_dalek * ED25519_BASEPOINT_TABLE)
                            .compress()
                            .to_bytes();
                        Ok(ResolvedMoneroKeys {
                            priv_spend: Zeroizing::new(spend_dalek.to_bytes()),
                            priv_view: Zeroizing::new(priv_v),
                            pub_spend,
                            subaddress: None,
                        })
                    }
                    _ => Err(WalletErrors::InvalidAccountType),
                }
            }
            WalletTypes::SecretPhrase((_, is_phr)) => {
                if is_phr && passphrase.expose_secret().is_empty() {
                    return Err(WalletErrors::PassphraseIsNone);
                }
                match data.monero_seed_type() {
                    DERIVATION_POLYSEED => {
                        let phrase = self.reveal_phrase_string(seed_bytes)?;
                        let (priv_s, priv_v, pub_s, _, _) =
                            derive_monero_keys_from_polyseed(&phrase)
                                .map_err(WalletErrors::BincodeError)?;
                        let subaddress = if hd_index > 0 {
                            Some((hd_index as u32, 0))
                        } else {
                            None
                        };
                        Ok(ResolvedMoneroKeys {
                            priv_spend: priv_s,
                            priv_view: priv_v,
                            pub_spend: pub_s,
                            subaddress,
                        })
                    }
                    DERIVATION_MONERO_LEGACY => {
                        let phrase = self.reveal_phrase_string(seed_bytes)?;
                        let (priv_s, priv_v, pub_s, _) =
                            derive_monero_keys_from_legacy_seed(&phrase)
                                .map_err(WalletErrors::BincodeError)?;
                        let subaddress = if hd_index > 0 {
                            Some((hd_index as u32, 0))
                        } else {
                            None
                        };
                        Ok(ResolvedMoneroKeys {
                            priv_spend: priv_s,
                            priv_view: priv_v,
                            pub_spend: pub_s,
                            subaddress,
                        })
                    }
                    _ => {
                        // Standard BIP39 derivation: m/44'/128'/0'/0/{hd_index}
                        let m = self.reveal_mnemonic(seed_bytes)?;
                        let seed_secret = m.to_seed(passphrase)?;
                        let path = DerivationPath::with_index(slip44::MONERO, (0, 0, hd_index));
                        let kp = KeyPair::from_bip39_seed(&seed_secret, &path, None)?
                            .to_monero(network);
                        match kp {
                            KeyPair::Ed25519Monero((pub_s, _, priv_s, priv_v, _)) => {
                                Ok(ResolvedMoneroKeys {
                                    priv_spend: Zeroizing::new(priv_s),
                                    priv_view: Zeroizing::new(priv_v),
                                    pub_spend: pub_s,
                                    subaddress: None,
                                })
                            }
                            _ => Err(WalletErrors::InvalidAccountType),
                        }
                    }
                }
            }
            WalletTypes::Ledger(_) => Err(WalletErrors::InvalidAccountType),
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn init_monero_cache(
        &self,
        account_index: usize,
        chain_hash: u64,
        seed_bytes: &Argon2Seed,
        restore_height: Option<u64>,
        birthday_timestamp: Option<u64>,
        is_restore: bool,
        provider: Option<&NetworkProvider>,
    ) -> Result<()> {
        if self
            .load_monero_cache(account_index, chain_hash, seed_bytes)?
            .is_some()
        {
            return Ok(());
        }

        let mut cache = MoneroAccountCache::default();
        if let Some(h) = restore_height {
            cache.restore_height = h;
            cache.explicit_restore_height = true;
            cache.needs_tip_init = false;
            cache.needs_default_restore_init = false;
        } else if !is_restore {
            // Brand new wallet: avoid scanning millions of historical blocks,
            // with a 20-block safety margin for immediate deposits / node lag.
            if let Some(prov) = provider {
                match prov.monero_get_current_block_number().await {
                    Ok(tip) => {
                        cache.restore_height = tip.saturating_sub(20);
                        cache.needs_tip_init = false;
                    }
                    Err(_) => {
                        cache.needs_tip_init = true;
                    }
                }
            } else {
                cache.needs_tip_init = true;
            }
        } else if let Some(ts) = birthday_timestamp {
            cache.birthday_timestamp = Some(ts);
        } else {
            // Restored wallet without explicit restore height or Polyseed birthday:
            // default to a recent lookback window (~3 days) instead of genesis.
            if let Some(prov) = provider {
                match prov.monero_get_current_block_number().await {
                    Ok(tip) => {
                        cache.restore_height =
                            tip.saturating_sub(MONERO_DEFAULT_RESTORE_LOOKBACK_BLOCKS);
                        cache.needs_default_restore_init = false;
                    }
                    Err(_) => {
                        cache.needs_default_restore_init = true;
                    }
                }
            } else {
                cache.needs_default_restore_init = true;
            }
        }

        self.save_monero_cache(account_index, chain_hash, &cache, seed_bytes)
    }

    async fn sync_monero_account(
        &self,
        provider: &NetworkProvider,
        account_index: usize,
        mut matching_tokens: Vec<&mut FToken>,
    ) -> Result<()> {
        let chain_hash = provider.config.hash();
        let sync_lock = get_xmr_sync_lock(self.wallet_address, chain_hash, account_index);
        let _sync_guard = sync_lock.lock().await;

        let network = provider
            .config
            .monero_network()
            .unwrap_or(MoneroNetwork::Stagenet);
        let data = self.get_wallet_data()?;
        let account = data.get_account(account_index)?;
        let balance_key = account.addr.to_hash();
        let own_addr_str = account.addr.auto_format();

        let Some(seed_bytes) = get_unlocked_xmr_session(&self.wallet_address) else {
            return Ok(());
        };

        let keys = match self.resolve_monero_account_keys(
            account_index,
            &seed_bytes,
            &crate::empty_passphrase(),
            network,
        ) {
            Ok(k) => k,
            Err(WalletErrors::PassphraseIsNone) | Err(WalletErrors::InvalidAccountType) => {
                return Ok(());
            }
            Err(e) => return Err(e),
        };

        let daemon = provider
            .monero_connect_daemon()
            .await
            .map_err(|e| WalletErrors::BincodeError(e.to_string()))?;

        let latest_block = daemon
            .latest_block_number()
            .await
            .map_err(|e| WalletErrors::BincodeError(format!("Monero latest_block_number: {e}")))?
            as u64;

        let mut cache = self
            .load_monero_cache(account_index, chain_hash, &seed_bytes)?
            .unwrap_or_else(|| MoneroAccountCache {
                restore_height: latest_block.saturating_sub(50),
                scanned_height: None,
                needs_tip_init: false,
                needs_default_restore_init: false,
                explicit_restore_height: false,
                birthday_timestamp: None,
                outputs: Vec::new(),
                seen_output_keys: HashSet::new(),
            });

        if cache.needs_tip_init {
            cache.restore_height = latest_block.saturating_sub(50);
            cache.needs_tip_init = false;
            self.save_monero_cache(account_index, chain_hash, &cache, &seed_bytes)?;
        } else if cache.needs_default_restore_init {
            cache.restore_height =
                latest_block.saturating_sub(MONERO_DEFAULT_RESTORE_LOOKBACK_BLOCKS);
            cache.needs_default_restore_init = false;
            self.save_monero_cache(account_index, chain_hash, &cache, &seed_bytes)?;
        } else if let Some(ts) = cache.birthday_timestamp.take() {
            if let Ok(resolved) = provider.monero_resolve_birthday_height(ts).await {
                cache.restore_height = resolved;
            }
            self.save_monero_cache(account_index, chain_hash, &cache, &seed_bytes)?;
        } else if !cache.explicit_restore_height
            && cache.restore_height == 0
            && cache.outputs.is_empty()
            && latest_block > 50_000
            && cache.scanned_height.unwrap_or(0).saturating_add(50_000) < latest_block
        {
            cache.restore_height =
                latest_block.saturating_sub(MONERO_DEFAULT_RESTORE_LOOKBACK_BLOCKS);
            cache.scanned_height = None;
            self.save_monero_cache(account_index, chain_hash, &cache, &seed_bytes)?;
        }

        let start_height = cache
            .scanned_height
            .map(|h| h.saturating_add(1))
            .unwrap_or(cache.restore_height);

        let spend_point = CompressedPoint::from(keys.pub_spend)
            .decompress()
            .ok_or_else(|| WalletErrors::BincodeError("Invalid Monero pub spend point".into()))?;
        let view_scalar = Zeroizing::new(
            MoneroScalar::read(&mut keys.priv_view.as_slice())
                .map_err(|e| WalletErrors::BincodeError(format!("Invalid view scalar: {e}")))?,
        );
        let spend_dalek = DalekScalar::from_canonical_bytes(*keys.priv_spend)
            .expect("resolved Monero spend key is canonical");

        let view_pair = ViewPair::new(spend_point, view_scalar)
            .map_err(|e| WalletErrors::BincodeError(format!("Invalid Monero ViewPair: {e}")))?;

        let mut scanner = Scanner::new(view_pair);
        if let Some((major, minor)) = keys.subaddress {
            if let Some(idx) = SubaddressIndex::new(major, minor) {
                scanner.register_subaddress(idx);
            }
        }

        let mut new_history: Vec<HistoricalTransaction> = Vec::new();
        let existing_hashes: HashSet<String> = self
            .get_history()
            .unwrap_or_default()
            .into_iter()
            .filter(|h| h.metadata.chain_hash == chain_hash)
            .filter_map(|h| {
                h.monero
                    .as_ref()
                    .map(|m| m.tx_hash.clone())
                    .or(h.metadata.hash)
            })
            .collect();

        if start_height <= latest_block {
            let sync_target = latest_block
                .min(start_height.saturating_add(MONERO_MAX_BLOCKS_PER_SYNC.saturating_sub(1)));
            let mut cursor = start_height;

            while cursor <= sync_target {
                let chunk_end = (cursor + MONERO_SCAN_CHUNK_BLOCKS - 1).min(sync_target);
                let blocks = provider
                    .monero_fetch_scannable_blocks(&daemon, cursor..=chunk_end)
                    .await
                    .map_err(|e| {
                        WalletErrors::BincodeError(format!(
                            "Monero monero_fetch_scannable_blocks({cursor}..={chunk_end}): {e}"
                        ))
                    })?;

                for scannable in blocks {
                    let block_num = scannable.block.number() as u64;
                    let block_ts_ms = scannable.block.header.timestamp.saturating_mul(1_000);

                    // 1. Scan incoming outputs
                    match scanner.scan(scannable.clone()) {
                        Ok(timelocked) => {
                            let outs = timelocked.ignore_additional_timelock();
                            for out in outs {
                                // Only attribute outputs belonging to this account's subaddress
                                let expected_sub = keys
                                    .subaddress
                                    .and_then(|(maj, min)| SubaddressIndex::new(maj, min));
                                if out.subaddress() != expected_sub {
                                    continue;
                                }

                                let out_key_bytes = out.key().compress().to_bytes();
                                // Burning-bug protection: duplicate output key cannot both be spent
                                if !cache.seen_output_keys.insert(out_key_bytes) {
                                    continue;
                                }

                                let output_priv = spend_dalek + out.key_offset().into();
                                let key_image = Point::from(
                                    output_priv * Point::biased_hash(out_key_bytes).into(),
                                )
                                .compress()
                                .to_bytes();

                                let amount = out.commitment().amount;
                                let tx_hash = out.transaction();
                                let default_unlock =
                                    block_num.saturating_add(DEFAULT_LOCK_WINDOW as u64);
                                let locked_until = match out.additional_timelock() {
                                    Timelock::None => default_unlock,
                                    Timelock::Block(b) => (b as u64).max(default_unlock),
                                    Timelock::Time(_) => {
                                        block_num.saturating_add(COINBASE_LOCK_WINDOW as u64)
                                    }
                                };
                                let payment_id = out.payment_id().map(|pid| match pid {
                                    PaymentId::Unencrypted(b) => hex::encode(b),
                                    PaymentId::Encrypted(b) => hex::encode(b),
                                });

                                cache.outputs.push(StoredMoneroOutput {
                                    serialized_output: out.serialize(),
                                    tx_hash,
                                    amount,
                                    block_number: block_num,
                                    timestamp: block_ts_ms,
                                    key_image,
                                    spent: false,
                                    spending_tx_hash: None,
                                    locked_until_block: locked_until,
                                });

                                let tx_hash_hex = hex::encode(tx_hash);
                                if !existing_hashes.contains(&tx_hash_hex) {
                                    if let Some(existing_entry) = new_history.iter_mut().find(|h| {
                                        h.monero
                                            .as_ref()
                                            .is_some_and(|m| m.tx_hash == tx_hash_hex)
                                    }) {
                                        if let Some(m) = existing_entry.monero.as_mut() {
                                            let prev = m.amount.parse::<u64>().unwrap_or(0);
                                            let sum = prev.saturating_add(amount);
                                            m.amount = sum.to_string();
                                            if let Some((ref mut tok_amt, _, _)) =
                                                existing_entry.metadata.token_info
                                            {
                                                *tok_amt = U256::from(sum);
                                            }
                                        }
                                    } else {
                                        new_history.push(HistoricalTransaction {
                                            status: TransactionStatus::Success,
                                            metadata: TransactionMetadata {
                                                chain_hash,
                                                hash: Some(tx_hash_hex.clone()),
                                                signer: Some(account.addr.clone()),
                                                token_info: Some((
                                                    U256::from(amount),
                                                    12,
                                                    provider
                                                        .config
                                                        .ftokens
                                                        .first()
                                                        .map(|t| t.symbol.clone())
                                                        .unwrap_or_else(|| "sXMR".to_string()),
                                                )),
                                                ..Default::default()
                                            },
                                            monero: Some(MoneroHistoryTransaction {
                                                tx_hash: tx_hash_hex,
                                                from: String::new(),
                                                to: own_addr_str.clone(),
                                                amount: amount.to_string(),
                                                fee: "0".to_string(),
                                                block_number: block_num,
                                                is_incoming: true,
                                                payment_id,
                                            }),
                                            timestamp: block_ts_ms,
                                            ..Default::default()
                                        });
                                    }
                                }
                            }
                        }
                        Err(ScanError::UnsupportedProtocol(_)) => {}
                        Err(e) => {
                            return Err(WalletErrors::BincodeError(format!(
                                "Monero scan failed at block {block_num}: {e}"
                            )));
                        }
                    }

                    // 2. Local spent-output detection (zero key-image network leak)
                    let unspent_kis: HashSet<[u8; 32]> = cache
                        .outputs
                        .iter()
                        .filter(|o| !o.spent)
                        .map(|o| o.key_image)
                        .collect();

                    if !unspent_kis.is_empty() {
                        for (tx_idx, tx) in scannable.transactions.iter().enumerate() {
                            let tx_hash_bytes = scannable
                                .block
                                .transactions
                                .get(tx_idx)
                                .copied()
                                .unwrap_or([0u8; 32]);
                            for inp in &tx.prefix().inputs {
                                if let Input::ToKey { key_image, .. } = inp {
                                    let ki_bytes = key_image.to_bytes();
                                    if unspent_kis.contains(&ki_bytes) {
                                        for stored in &mut cache.outputs {
                                            if stored.key_image == ki_bytes && !stored.spent {
                                                stored.spent = true;
                                                stored.spending_tx_hash = Some(tx_hash_bytes);
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }

                cache.scanned_height = Some(chunk_end);
                self.save_monero_cache(account_index, chain_hash, &cache, &seed_bytes)?;
                cursor = chunk_end.saturating_add(1);
            }
        }

        if !new_history.is_empty() {
            let _ = self.add_history(&new_history);
        }

        let total_unspent: u64 = cache
            .outputs
            .iter()
            .filter(|o| !o.spent)
            .fold(0u64, |acc, o| acc.saturating_add(o.amount));

        for token in &mut matching_tokens {
            if token.native {
                token.balances.insert(balance_key, U256::from(total_unspent));
            }
        }

        Ok(())
    }

    async fn build_unsigned_monero_transaction(
        &self,
        provider: &NetworkProvider,
        account_index: usize,
        to: Address,
        amount: u64,
        metadata: TransactionMetadata,
    ) -> Result<TransactionRequest> {
        let seed_bytes = get_unlocked_xmr_session(&self.wallet_address).ok_or_else(|| {
            WalletErrors::BincodeError("Monero wallet session is locked; unlock first".to_string())
        })?;
        let network = provider
            .config
            .monero_network()
            .unwrap_or(MoneroNetwork::Stagenet);
        let chain_hash = provider.config.hash();
        let data = self.get_wallet_data()?;
        let account = data.get_account(account_index)?;
        let from_str = account.addr.auto_format();
        let to_str = to.auto_format().trim().to_string();

        // Validate recipient belongs to the active Monero network!
        let recipient = MoneroAddress::from_str(network, &to_str).map_err(|e| {
            let preview = if to_str.is_ascii() && to_str.len() > 16 {
                format!("{}..{}", &to_str[..6], &to_str[to_str.len() - 6..])
            } else {
                to_str.clone()
            };
            WalletErrors::BincodeError(format!(
                "Recipient address ({preview}) is not valid for {network:?}: {e}"
            ))
        })?;

        let keys = self.resolve_monero_account_keys(
            account_index,
            &seed_bytes,
            &crate::empty_passphrase(),
            network,
        )?;
        let cache = self
            .load_monero_cache(account_index, chain_hash, &seed_bytes)?
            .unwrap_or_default();

        let daemon = provider
            .monero_connect_daemon()
            .await
            .map_err(|e| WalletErrors::BincodeError(e.to_string()))?;
        let latest_block = daemon
            .latest_block_number()
            .await
            .map_err(|e| WalletErrors::BincodeError(format!("Monero get_height: {e}")))?
            as u64;
        let fee_rate = daemon
            .fee_rate(FeePriority::Normal, u64::MAX)
            .await
            .map_err(|e| WalletErrors::BincodeError(format!("Monero fee_rate: {e}")))?;

        let mut unlocked: Vec<&StoredMoneroOutput> = cache
            .outputs
            .iter()
            .filter(|o| !o.spent && latest_block >= o.locked_until_block)
            .collect();
        unlocked.sort_by_key(|o| Reverse(o.amount));

        let total_unlocked: u64 = unlocked
            .iter()
            .fold(0u64, |acc, o| acc.saturating_add(o.amount));

        if total_unlocked == 0 || amount == 0 {
            return Err(WalletErrors::BincodeError(
                "Insufficient unlocked Monero balance (outputs require 10 confirmations)"
                    .to_string(),
            ));
        }

        let mask = fee_rate_mask(fee_rate);
        let rough_fee = (fee_rate.per_weight().saturating_mul(2_500))
            .div_ceil(mask)
            .saturating_mul(mask);
        let is_sweep = amount >= total_unlocked
            || total_unlocked.saturating_sub(amount) <= rough_fee.saturating_mul(3);

        let mut selected = Vec::new();
        let mut selected_sum = 0u64;
        let target_needed = if is_sweep {
            total_unlocked
        } else {
            amount.saturating_add(rough_fee)
        };

        for out in unlocked {
            selected.push(out);
            selected_sum = selected_sum.saturating_add(out.amount);
            if !is_sweep && selected_sum >= target_needed {
                break;
            }
        }

        if selected.is_empty() || (!is_sweep && selected_sum < amount) {
            return Err(WalletErrors::BincodeError(
                "Insufficient unlocked Monero funds".to_string(),
            ));
        }

        let mut inputs_with_decoys = Vec::with_capacity(selected.len());
        for stored in selected {
            let mut slice = stored.serialized_output.as_slice();
            let wallet_out = WalletOutput::read(&mut slice).map_err(|e| {
                WalletErrors::BincodeError(format!("Failed decoding stored WalletOutput: {e}"))
            })?;
            let with_decoys = OutputWithDecoys::new(
                &mut OsRng,
                &daemon,
                MONERO_RING_LEN,
                latest_block as usize,
                wallet_out,
            )
            .await
            .map_err(|e| {
                WalletErrors::BincodeError(format!("Monero decoy selection failed: {e}"))
            })?;
            inputs_with_decoys.push(with_decoys);
        }

        let spend_point = CompressedPoint::from(keys.pub_spend)
            .decompress()
            .ok_or_else(|| WalletErrors::BincodeError("Invalid spend point".into()))?;
        let view_scalar = Zeroizing::new(
            MoneroScalar::read(&mut keys.priv_view.as_slice())
                .map_err(|e| WalletErrors::BincodeError(format!("Invalid view scalar: {e}")))?,
        );
        let view_pair = ViewPair::new(spend_point, view_scalar)
            .map_err(|e| WalletErrors::BincodeError(format!("Invalid ViewPair: {e}")))?;
        let change_sub = keys
            .subaddress
            .and_then(|(maj, min)| SubaddressIndex::new(maj, min));

        // Probe exact necessary fee via SignableTransaction
        let probe_amt = if is_sweep { selected_sum } else { amount };
        let exact_fee = match SignableTransaction::new(
            RctType::ClsagBulletproofPlus,
            Zeroizing::new([0u8; 32]),
            inputs_with_decoys.clone(),
            vec![(recipient, probe_amt)],
            Change::new(view_pair.clone(), change_sub),
            vec![],
            fee_rate,
        ) {
            Ok(s) => s.necessary_fee(),
            Err(SendError::NotEnoughFunds {
                necessary_fee: Some(f),
                ..
            }) => f,
            Err(e) => {
                return Err(WalletErrors::BincodeError(format!(
                    "Failed to estimate Monero tx fee: {e}"
                )))
            }
        };

        let (final_amount, change_amount) = if is_sweep {
            let sweep_amt = selected_sum.checked_sub(exact_fee).ok_or_else(|| {
                WalletErrors::BincodeError(
                    "Insufficient Monero balance to cover network fee".to_string(),
                )
            })?;
            if sweep_amt == 0 {
                return Err(WalletErrors::BincodeError(
                    "Insufficient Monero balance to cover network fee".to_string(),
                ));
            }
            (sweep_amt, 0u64)
        } else {
            let change = selected_sum
                .checked_sub(amount.saturating_add(exact_fee))
                .ok_or_else(|| {
                    WalletErrors::BincodeError(
                        "Insufficient Monero funds for amount + fee".to_string(),
                    )
                })?;
            (amount, change)
        };

        let serialized_inputs: Vec<Vec<u8>> =
            inputs_with_decoys.iter().map(|i| i.serialize()).collect();

        let req = MoneroTxRequest {
            from: from_str,
            to: to_str,
            amount: final_amount,
            fee: exact_fee,
            change_amount,
            is_sweep,
            priority: 1,
            fee_per_weight: fee_rate.per_weight(),
            quantization_mask: mask,
            serialized_inputs,
            account_index,
            subaddress: keys.subaddress,
            network: monero_network_to_byte(network),
        };

        Ok(TransactionRequest::Monero((req, metadata)))
    }

    async fn sign_monero_transaction(
        &self,
        req: MoneroTxRequest,
        mut metadata: TransactionMetadata,
        seed_bytes: &Argon2Seed,
        passphrase: &SecretString,
    ) -> Result<TransactionReceipt> {
        let network =
            monero_network_from_byte(req.network).map_err(WalletErrors::BincodeError)?;
        let keys = self.resolve_monero_account_keys(
            req.account_index,
            seed_bytes,
            passphrase,
            network,
        )?;
        let receipt = req.sign(&keys.priv_spend, &keys.priv_view, &keys.pub_spend)?;
        metadata.hash = Some(receipt.tx_hash.clone());
        Ok(TransactionReceipt::Monero((receipt, metadata)))
    }

    fn mark_monero_outputs_spent(
        &self,
        account_index: usize,
        chain_hash: u64,
        receipt: &MoneroTxReceipt,
    ) -> Result<()> {
        let Some(seed_bytes) = get_unlocked_xmr_session(&self.wallet_address) else {
            return Ok(());
        };
        let Some(mut cache) = self.load_monero_cache(account_index, chain_hash, &seed_bytes)?
        else {
            return Ok(());
        };
        let tx_hash_bytes: [u8; 32] = hex::decode(&receipt.tx_hash)
            .ok()
            .and_then(|v| v.try_into().ok())
            .unwrap_or([0u8; 32]);
        let spent_set: HashSet<[u8; 32]> = receipt.key_images.iter().copied().collect();

        for out in &mut cache.outputs {
            if spent_set.contains(&out.key_image) {
                out.spent = true;
                out.spending_tx_hash = Some(tx_hash_bytes);
            }
        }

        self.save_monero_cache(account_index, chain_hash, &cache, &seed_bytes)?;

        // Update cached native balance immediately so UI reflects the spend.
        let data = self.get_wallet_data()?;
        if let Ok(account) = data.get_account(account_index) {
            let balance_key = account.addr.to_hash();
            let remaining: u64 = cache
                .outputs
                .iter()
                .filter(|o| !o.spent)
                .fold(0u64, |acc, o| acc.saturating_add(o.amount))
                .saturating_add(receipt.change_amount);
            let _ = self.update_ftokens(|fresh| {
                for tok in fresh
                    .iter_mut()
                    .filter(|t| t.chain_hash == chain_hash && t.native)
                {
                    tok.balances.insert(balance_key, U256::from(remaining));
                }
                Ok(())
            });
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests_monero_wallet {
    use super::*;
    use crate::{wallet_init::WalletInit, MoneroSeedParams, Wallet, WalletConfig};
    use cipher::{
        argon2::{derive_key, ARGON2_DEFAULT_CONFIG},
        options::CipherOrders,
    };
    use config::{cipher::PROOF_SIZE, session::AuthMethod};
    use crypto::monero_seed_utils::{
        derive_monero_keys_from_polyseed, gen_polyseed_phrase, monero_address_from_view_keys,
        DERIVATION_POLYSEED,
    };
    use curve25519_dalek::constants::ED25519_BASEPOINT_POINT;
    use monero_address::AddressType;
    use rand::RngExt;
    use rpc::network_config::ChainConfig;
    use settings::wallet_settings::WalletSettings;
    use std::sync::Arc;
    use storage::LocalStorage;

    fn test_monero_chain_config() -> ChainConfig {
        let base = Point::from(ED25519_BASEPOINT_POINT);
        let addr_str =
            MoneroAddress::new(MoneroNetwork::Stagenet, AddressType::Legacy, base, base)
                .to_string();
        let mut cfg = ChainConfig {
            name: "Monero Stagenet".to_string(),
            chain: "XMR".to_string(),
            short_name: "monero".to_string(),
            slip_44: slip44::MONERO,
            testnet: Some(true),
            chain_ids: [2, 0],
            diff_block_time: 120,
            rpc: vec!["http://127.0.0.1:1".to_string()],
            ..Default::default()
        };
        cfg.ftokens = vec![FToken {
            name: "Monero".to_string(),
            symbol: "sXMR".to_string(),
            decimals: 12,
            addr: Address::from_monero_address(&addr_str).unwrap(),
            logo: None,
            balances: HashMap::new(),
            native: true,
            default: true,
            chain_hash: cfg.hash(),
            rate: 0.0,
        }];
        cfg
    }

    #[test]
    fn test_subaddress_derivation_matches_monero_wallet_viewpair() {
        let phrase = gen_polyseed_phrase();
        let (_, priv_view, pub_spend, _, _) = derive_monero_keys_from_polyseed(&phrase).unwrap();

        let spend_point = CompressedPoint::from(pub_spend).decompress().unwrap();
        let view_scalar = Zeroizing::new(MoneroScalar::read(&mut priv_view.as_slice()).unwrap());
        let vp = ViewPair::new(spend_point, view_scalar).unwrap();

        let addr0_stage =
            monero_address_from_view_keys(pub_spend, *priv_view, MoneroNetwork::Stagenet, 0)
                .unwrap();
        let addr0_stage_ref = vp.legacy_address(MoneroNetwork::Stagenet).to_string();
        assert_eq!(addr0_stage, addr0_stage_ref);
        assert!(addr0_stage.starts_with('5'));

        let addr1_stage =
            monero_address_from_view_keys(pub_spend, *priv_view, MoneroNetwork::Stagenet, 1)
                .unwrap();
        let addr1_stage_ref = vp
            .subaddress(MoneroNetwork::Stagenet, SubaddressIndex::new(1, 0).unwrap())
            .to_string();
        assert_eq!(addr1_stage, addr1_stage_ref);
        assert!(addr1_stage.starts_with('7'));

        let addr0_test =
            monero_address_from_view_keys(pub_spend, *priv_view, MoneroNetwork::Testnet, 0)
                .unwrap();
        let addr0_test_ref = vp.legacy_address(MoneroNetwork::Testnet).to_string();
        assert_eq!(addr0_test, addr0_test_ref);
        assert!(addr0_test.starts_with('9') || addr0_test.starts_with('A'));

        let addr1_test =
            monero_address_from_view_keys(pub_spend, *priv_view, MoneroNetwork::Testnet, 1)
                .unwrap();
        let addr1_test_ref = vp
            .subaddress(MoneroNetwork::Testnet, SubaddressIndex::new(1, 0).unwrap())
            .to_string();
        assert_eq!(addr1_test, addr1_test_ref);
        assert!(addr1_test.starts_with('B'));
    }

    #[tokio::test]
    async fn test_monero_cache_encrypted_at_rest_including_ntrup1277() {
        let mut rng = rand::rng();
        let dir = format!("/tmp/bearby_xmr_cache_{}", rng.random::<u64>());
        let storage = Arc::new(LocalStorage::from(&dir).unwrap());
        let seed_bytes: Argon2Seed = [0x42u8; 64];
        let keychain = KeyChain::from_seed(&seed_bytes).unwrap();
        let proof = derive_key(&seed_bytes[..PROOF_SIZE], b"", &ARGON2_DEFAULT_CONFIG).unwrap();

        let chain = test_monero_chain_config();
        let phrase = gen_polyseed_phrase();

        let settings = WalletSettings {
            cipher_orders: vec![
                CipherOrders::AESGCM256,
                CipherOrders::KUZNECHIK,
                CipherOrders::NTRUP1277,
            ],
            ..Default::default()
        };

        let wallet = Wallet::from_monero_seed(
            MoneroSeedParams {
                phrase: &phrase,
                derivation_type: DERIVATION_POLYSEED,
                proof,
                wallet_name: "XMR PQ Cache Test".to_string(),
                biometric_type: AuthMethod::None,
                chain_config: &chain,
                indexes: &[(0, "Account 0".to_string())],
            },
            WalletConfig {
                keychain,
                storage: Arc::clone(&storage),
                settings,
            },
            chain.ftokens.clone(),
        )
        .await
        .unwrap();

        let secret_tx_hash = [0xABu8; 32];
        let secret_key_image = [0xCDu8; 32];
        let secret_amount: u64 = 123_456_789_012;
        let cache = MoneroAccountCache {
            restore_height: 2_500_000,
            scanned_height: Some(2_500_420),
            needs_tip_init: false,
            needs_default_restore_init: false,
            explicit_restore_height: false,
            birthday_timestamp: None,
            outputs: vec![StoredMoneroOutput {
                serialized_output: vec![0xEE; 48],
                tx_hash: secret_tx_hash,
                amount: secret_amount,
                block_number: 2_500_100,
                timestamp: 1_700_000_000_000,
                key_image: secret_key_image,
                spent: false,
                spending_tx_hash: None,
                locked_until_block: 2_500_110,
            }],
            seen_output_keys: HashSet::from([[0x77u8; 32]]),
        };

        let chain_hash = chain.hash();
        wallet
            .save_monero_cache(0, chain_hash, &cache, &seed_bytes)
            .unwrap();

        // Inspect raw sled bytes: ciphertext must not contain plaintext tx_hash, key_image, or amount bytes.
        let db_key = Wallet::get_monero_cache_key(&wallet.wallet_address, chain_hash, 0);
        let raw_cipher = storage.get(&db_key).unwrap();
        assert!(!raw_cipher.is_empty());
        assert!(
            !raw_cipher.windows(32).any(|w| w == secret_tx_hash),
            "plaintext tx_hash leaked into sled!"
        );
        assert!(
            !raw_cipher.windows(32).any(|w| w == secret_key_image),
            "plaintext key_image leaked into sled!"
        );
        assert!(
            !raw_cipher
                .windows(8)
                .any(|w| w == secret_amount.to_le_bytes() || w == secret_amount.to_be_bytes()),
            "plaintext amount leaked into sled!"
        );

        // Decryption with the right seed restores exact cache; wrong seed fails.
        let loaded = wallet
            .load_monero_cache(0, chain_hash, &seed_bytes)
            .unwrap()
            .unwrap();
        assert_eq!(loaded.restore_height, 2_500_000);
        assert_eq!(loaded.scanned_height, Some(2_500_420));
        assert_eq!(loaded.outputs.len(), 1);
        assert_eq!(loaded.outputs[0].amount, secret_amount);
        assert_eq!(loaded.outputs[0].key_image, secret_key_image);

        let wrong_seed: Argon2Seed = [0x99u8; 64];
        assert!(wallet.load_monero_cache(0, chain_hash, &wrong_seed).is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn test_monero_restore_height_defaults_and_legacy_cache_compat() {
        #[derive(Serialize)]
        struct LegacyMoneroAccountCache {
            restore_height: u64,
            scanned_height: Option<u64>,
            needs_tip_init: bool,
            birthday_timestamp: Option<u64>,
            outputs: Vec<StoredMoneroOutput>,
            seen_output_keys: HashSet<[u8; 32]>,
        }

        let mut rng = rand::rng();
        let dir = format!("/tmp/bearby_xmr_restore_defaults_{}", rng.random::<u64>());
        let storage = Arc::new(LocalStorage::from(&dir).unwrap());
        let seed_bytes: Argon2Seed = [0x55u8; 64];
        let keychain = KeyChain::from_seed(&seed_bytes).unwrap();
        let proof = derive_key(&seed_bytes[..PROOF_SIZE], b"", &ARGON2_DEFAULT_CONFIG).unwrap();

        let chain = test_monero_chain_config();
        let chain_hash = chain.hash();
        let phrase = gen_polyseed_phrase();

        let wallet = Wallet::from_monero_seed(
            MoneroSeedParams {
                phrase: &phrase,
                derivation_type: DERIVATION_POLYSEED,
                proof,
                wallet_name: "XMR Restore Defaults Test".to_string(),
                biometric_type: AuthMethod::None,
                chain_config: &chain,
                indexes: &[(0, "Account 0".to_string())],
            },
            WalletConfig {
                keychain,
                storage: Arc::clone(&storage),
                settings: WalletSettings::default(),
            },
            chain.ftokens.clone(),
        )
        .await
        .unwrap();

        // 1. Explicit restore_height = Some(0) preserves genesis scan intent.
        wallet
            .init_monero_cache(0, chain_hash, &seed_bytes, Some(0), None, true, None)
            .await
            .unwrap();
        let explicit_zero = wallet
            .load_monero_cache(0, chain_hash, &seed_bytes)
            .unwrap()
            .unwrap();
        assert_eq!(explicit_zero.restore_height, 0);
        assert!(explicit_zero.explicit_restore_height);
        assert!(!explicit_zero.needs_default_restore_init);
        assert!(!explicit_zero.needs_tip_init);

        // 2. Restore with None height and None birthday defers to recent lookback window.
        wallet
            .init_monero_cache(1, chain_hash, &seed_bytes, None, None, true, None)
            .await
            .unwrap();
        let deferred = wallet
            .load_monero_cache(1, chain_hash, &seed_bytes)
            .unwrap()
            .unwrap();
        assert_eq!(deferred.restore_height, 0);
        assert!(!deferred.explicit_restore_height);
        assert!(deferred.needs_default_restore_init);
        assert!(!deferred.needs_tip_init);

        // 3. Older MsgPack cache serialized without the new bool fields decodes cleanly.
        let legacy = LegacyMoneroAccountCache {
            restore_height: 0,
            scanned_height: Some(10_004),
            needs_tip_init: false,
            birthday_timestamp: None,
            outputs: Vec::new(),
            seen_output_keys: HashSet::new(),
        };
        let legacy_bytes = rmp_serde::to_vec_named(&legacy).unwrap();
        let decoded: MoneroAccountCache = rmp_serde::from_slice(&legacy_bytes).unwrap();
        assert_eq!(decoded.restore_height, 0);
        assert_eq!(decoded.scanned_height, Some(10_004));
        assert!(!decoded.needs_default_restore_init);
        assert!(!decoded.explicit_restore_height);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_monero_stagenet_recipient_54ablk_parses_cleanly() {
        let raw = "54abLKJkoQ8cUyHc7JrrJo7inMuzHv1vhVTjx3VDsytm2oAkg2VYo8KZAH7PaWWG1NCF4SVp1uxBAgvSMNdqiUejHwfQ5Xh";
        let addr = Address::from_str_hex(raw).expect("valid Stagenet address");
        assert_eq!(addr.get_monero_network().unwrap(), MoneroNetwork::Stagenet);
        assert!(MoneroAddress::from_str(MoneroNetwork::Stagenet, &addr.auto_format()).is_ok());

        let as_testnet = addr
            .re_encode_monero_network(MoneroNetwork::Testnet)
            .expect("re-encode to Testnet");
        assert_eq!(
            as_testnet.get_monero_network().unwrap(),
            MoneroNetwork::Testnet
        );

        let back_to_stagenet = as_testnet
            .re_encode_monero_network(MoneroNetwork::Stagenet)
            .expect("re-encode back to Stagenet");
        assert_eq!(back_to_stagenet.auto_format(), raw);
    }
}
