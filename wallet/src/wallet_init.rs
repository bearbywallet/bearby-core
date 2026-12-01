use crate::{
    account::AccountV2, bitcoin_wallet::BitcoinWallet, wallet_data::WalletDataV2,
    wallet_types::WalletTypes, Result, SecretKeyParams, Wallet, WalletAddrType,
};
use async_trait::async_trait;
use rand::{Rng, SeedableRng};
use rand_chacha::ChaCha20Rng;

use config::sha::SHA256_SIZE;
use crypto::slip44;
use errors::wallet::WalletErrors;
use secrecy::ExposeSecret;
use std::{
    collections::{HashMap, HashSet},
    sync::Arc,
};
use token::ft::FToken;

use crate::{
    wallet_storage::StorageOperations, Bip39Params, LedgerParams, MoneroSeedParams, WalletConfig,
};

#[async_trait]
pub trait WalletInit {
    type Error;

    async fn from_ledger(
        params: LedgerParams<'_>,
        config: WalletConfig,
        ftokens: Vec<FToken>,
    ) -> std::result::Result<Self, Self::Error>
    where
        Self: Sized;

    fn from_sk(
        params: SecretKeyParams,
        config: WalletConfig,
        ftokens: Vec<FToken>,
    ) -> std::result::Result<Self, Self::Error>
    where
        Self: Sized;

    fn wallet_key_gen() -> WalletAddrType;

    async fn from_bip39_words(
        params: Bip39Params<'_>,
        config: WalletConfig,
        ftokens: Vec<FToken>,
    ) -> std::result::Result<Self, Self::Error>
    where
        Self: Sized;

    async fn from_monero_seed(
        params: MoneroSeedParams<'_>,
        config: WalletConfig,
        ftokens: Vec<FToken>,
    ) -> std::result::Result<Self, Self::Error>
    where
        Self: Sized;
}

#[async_trait]
impl WalletInit for Wallet {
    type Error = WalletErrors;

    fn wallet_key_gen() -> WalletAddrType {
        let mut rng = ChaCha20Rng::from_rng(&mut rand::rng());
        let mut chacha_key = [0u8; SHA256_SIZE];

        rng.fill_bytes(&mut chacha_key);

        chacha_key
    }

    async fn from_ledger(
        params: LedgerParams<'_>,
        config: WalletConfig,
        ftokens: Vec<FToken>,
    ) -> Result<Self> {
        let cipher_proof = config
            .keychain
            .make_proof(&params.proof, &config.settings.cipher_orders)?;
        let proof_key = Self::safe_storage_save(&cipher_proof, Arc::clone(&config.storage))?;

        drop(cipher_proof);

        let wallet_address: [u8; SHA256_SIZE] = Self::wallet_key_gen();
        let target_bip = crypto::bip49::DerivationPath::default_bip(params.chain_config.slip_44);

        let wallet = Self {
            storage: config.storage,
            wallet_address,
        };

        let is_btc = params.chain_config.slip_44 == slip44::BITCOIN;
        let mut built_accounts: Vec<AccountV2> = Vec::new();

        for (i, ((ledger_index, opt_pub_key), account_name)) in params
            .accounts
            .into_iter()
            .zip(params.account_names)
            .enumerate()
        {
            if is_btc {
                let chains = params.btc_chains.get(&ledger_index).ok_or_else(|| {
                    WalletErrors::BincodeError(
                        "BTC Ledger import requires pre-scanned chains for each ledger_index"
                            .to_string(),
                    )
                })?;
                wallet.save_btc_addresses(i, chains, params.chain_config.hash())?;
                built_accounts.push(AccountV2::from_ledger(
                    ledger_index,
                    account_name,
                    None,
                    Some(chains),
                    params.chain_config,
                )?);
            } else {
                built_accounts.push(AccountV2::from_ledger(
                    ledger_index,
                    account_name,
                    opt_pub_key,
                    None,
                    params.chain_config,
                )?);
            }
        }

        let slip44_accounts = HashMap::from([(
            params.chain_config.slip_44,
            HashMap::from([(target_bip, built_accounts)]),
        )]);

        let data = WalletDataV2 {
            wallet_name: params.wallet_name,
            biometric_type: params.biometric_type,
            proof_key,
            settings: config.settings,
            slip44_accounts,
            slip44: params.chain_config.slip_44,
            wallet_type: WalletTypes::Ledger(params.ledger_id),
            selected_account: 0,
            chain_hash: params.chain_config.hash(),
            bip: target_bip,
            bip_preferences: HashMap::new(),
            derivation_type: 0,
        };

        wallet.save_wallet_data(&data)?;
        wallet.save_ftokens(&ftokens)?;

        Ok(wallet)
    }

    fn from_sk(
        params: SecretKeyParams,
        config: WalletConfig,
        ftokens: Vec<FToken>,
    ) -> Result<Self> {
        let sk_as_bytes = params.sk.to_bytes()?;
        let sk_btc_meta: Option<([u8; config::key::SECRET_KEY_SIZE], bitcoin::Network)> =
            match &params.sk {
                proto::secret_key::SecretKey::Secp256k1Bitcoin((bytes, network, _)) => {
                    Some((*bytes, *network))
                }
                _ => None,
            };

        let cipher_sk = config
            .keychain
            .encrypt(sk_as_bytes.to_vec(), &config.settings.cipher_orders)?;
        let cipher_proof = config
            .keychain
            .make_proof(&params.proof, &config.settings.cipher_orders)?;
        let proof_key = Self::safe_storage_save(&cipher_proof, Arc::clone(&config.storage))?;
        drop(cipher_proof);
        let cipher_entropy_key = Self::safe_storage_save(&cipher_sk, Arc::clone(&config.storage))?;
        let wallet_address: [u8; SHA256_SIZE] = Self::wallet_key_gen();
        let target_bip = crypto::bip49::DerivationPath::default_bip(params.chain_config.slip_44);

        // SecretKey may stores only one account.
        let mut account = AccountV2::from_secret_key(
            params.sk,
            params.wallet_name.to_owned(),
            cipher_entropy_key,
            params.chain_config.slip_44,
        )?;

        // For Bitcoin SK wallets, derive all four address formats from the
        // single private key so sync_balance / mark_btc_addresses_used / etc.
        // see populated chains. The default `account.addr` is the P2tr form.
        let btc_chains_to_save = if params.chain_config.slip_44 == crypto::slip44::BITCOIN {
            sk_btc_meta
                .map(|(sk_bytes, network)| {
                    crate::bitcoin_wallet::derive_sk_btc_address_chains(&sk_bytes, network)
                })
                .transpose()?
                .map(|(chains, primary_addr)| {
                    account.addr = primary_addr;
                    chains
                })
        } else {
            None
        };

        let slip44_accounts = HashMap::from([(
            params.chain_config.slip_44,
            HashMap::from([(target_bip, vec![account])]),
        )]);

        let data = WalletDataV2 {
            bip: target_bip,
            wallet_name: params.wallet_name,
            biometric_type: params.biometric_type,
            proof_key,
            settings: config.settings,
            slip44_accounts,
            slip44: params.chain_config.slip_44,
            wallet_type: WalletTypes::SecretKey,
            selected_account: 0,
            chain_hash: params.chain_config.hash(),
            bip_preferences: HashMap::new(),
            derivation_type: 0,
        };
        let wallet = Self {
            storage: config.storage,
            wallet_address,
        };

        wallet.save_wallet_data(&data)?;
        wallet.save_ftokens(&ftokens)?;

        if let Some(chains) = btc_chains_to_save {
            wallet.save_btc_addresses(0, &chains, params.chain_config.hash())?;
        }

        Ok(wallet)
    }

    async fn from_bip39_words(
        params: Bip39Params<'_>,
        config: WalletConfig,
        ftokens: Vec<FToken>,
    ) -> Result<Self> {
        let mnemonic_phrase = params.mnemonic.to_phrase();
        let mnemonic_str: Vec<u8> = mnemonic_phrase.expose_secret().as_bytes().to_vec();
        let cipher_entropy = config
            .keychain
            .encrypt(mnemonic_str, &config.settings.cipher_orders)?;
        let mnemonic_seed_secret = Arc::new(params.mnemonic.to_seed(params.passphrase)?);
        let cipher_proof = config
            .keychain
            .make_proof(&params.proof, &config.settings.cipher_orders)?;
        let proof_key = Self::safe_storage_save(&cipher_proof, Arc::clone(&config.storage))?;
        drop(cipher_proof);
        let cipher_entropy_key =
            Self::safe_storage_save(&cipher_entropy, Arc::clone(&config.storage))?;
        let wallet_address: [u8; SHA256_SIZE] = Self::wallet_key_gen();
        let target_bip = crypto::bip49::DerivationPath::default_bip(params.chain_config.slip_44);
        let chain_hash = params.chain_config.hash();

        let wallet = Self {
            storage: config.storage,
            wallet_address,
        };

        let mut slip44_accounts: HashMap<u32, HashMap<u32, Vec<AccountV2>>> = HashMap::new();
        let mut seen_slip44: HashSet<u32> = HashSet::new();

        for chain in params
            .chains
            .iter()
            .filter(|c| seen_slip44.insert(c.slip_44))
        {
            let slip44 = chain.slip_44;
            let effective_chain = if slip44 == params.chain_config.slip_44 {
                params.chain_config
            } else {
                chain
            };
            let bip = crypto::bip49::DerivationPath::default_bip(slip44);
            let network = effective_chain.bitcoin_network();
            let mut accounts = Vec::with_capacity(params.indexes.len());

            for (pos_idx, (idx, name)) in params.indexes.iter().enumerate() {
                let account = if slip44 == crypto::slip44::BITCOIN {
                    let account = wallet
                        .generate_bip39_btc_account(
                            &mnemonic_seed_secret,
                            *idx,
                            name.clone(),
                            effective_chain,
                        )
                        .await?;
                    if pos_idx != *idx {
                        let eff_chain_hash = effective_chain.hash();
                        let chains = wallet.get_btc_addresses(*idx, eff_chain_hash)?;
                        wallet.save_btc_addresses(pos_idx, &chains, eff_chain_hash)?;
                    }
                    account
                } else {
                    let path = crypto::bip49::DerivationPath::with_index(slip44, (0, 0, *idx));
                    let mut account =
                        AccountV2::from_hd(&mnemonic_seed_secret, name.clone(), &path, network)?;
                    if slip44 == slip44::MONERO {
                        if let Some(xmr_net) = effective_chain.monero_network() {
                            account.addr = account.addr.re_encode_monero_network(xmr_net)?;
                        }
                    }
                    account
                };
                accounts.push(account);
            }

            slip44_accounts
                .entry(slip44)
                .or_default()
                .insert(bip, accounts);
        }

        let data = WalletDataV2 {
            chain_hash,
            bip: target_bip,
            wallet_name: params.wallet_name,
            biometric_type: params.biometric_type.clone(),
            proof_key,
            settings: config.settings,
            slip44_accounts,
            slip44: params.chain_config.slip_44,
            wallet_type: WalletTypes::SecretPhrase((
                cipher_entropy_key,
                !params.passphrase.expose_secret().is_empty(),
            )),
            selected_account: 0,
            bip_preferences: HashMap::new(),
            derivation_type: 0,
        };

        wallet.save_wallet_data(&data)?;
        wallet.save_ftokens(&ftokens)?;
        wallet.storage.flush()?;

        Ok(wallet)
    }

    async fn from_monero_seed(
        params: MoneroSeedParams<'_>,
        config: WalletConfig,
        ftokens: Vec<FToken>,
    ) -> Result<Self> {
        use crypto::monero_seed_utils::{
            derive_monero_keys_from_legacy_seed, derive_monero_keys_from_polyseed,
            monero_address_from_view_keys, DERIVATION_MONERO_LEGACY, DERIVATION_POLYSEED,
        };
        use proto::address::Address;

        let (_, priv_view, pub_spend, _) = match params.derivation_type {
            DERIVATION_POLYSEED => {
                let (s, v, ps, pv, _) = derive_monero_keys_from_polyseed(params.phrase)
                    .map_err(WalletErrors::BincodeError)?;
                (s, v, ps, pv)
            }
            DERIVATION_MONERO_LEGACY => derive_monero_keys_from_legacy_seed(params.phrase)
                .map_err(WalletErrors::BincodeError)?,
            other => {
                return Err(WalletErrors::BincodeError(format!(
                    "Unsupported Monero derivation_type: {other}"
                )))
            }
        };

        let phrase_bytes: Vec<u8> = params.phrase.expose_secret().trim().as_bytes().to_vec();
        let cipher_entropy = config
            .keychain
            .encrypt(phrase_bytes, &config.settings.cipher_orders)?;
        let cipher_proof = config
            .keychain
            .make_proof(&params.proof, &config.settings.cipher_orders)?;
        let proof_key = Self::safe_storage_save(&cipher_proof, Arc::clone(&config.storage))?;
        drop(cipher_proof);
        let cipher_entropy_key =
            Self::safe_storage_save(&cipher_entropy, Arc::clone(&config.storage))?;

        let wallet_address: [u8; SHA256_SIZE] = Self::wallet_key_gen();
        let target_bip = crypto::bip49::DerivationPath::default_bip(slip44::MONERO);
        let chain_hash = params.chain_config.hash();
        let xmr_net = params
            .chain_config
            .monero_network()
            .unwrap_or(monero_address::Network::Stagenet);

        let mut accounts = Vec::with_capacity(params.indexes.len().max(1));
        if params.indexes.is_empty() {
            let addr_str =
                monero_address_from_view_keys(pub_spend, *priv_view, xmr_net, 0)
                    .map_err(WalletErrors::BincodeError)?;
            accounts.push(AccountV2 {
                name: "Account 0".to_string(),
                account_type: crate::account_type::AccountType::Bip39HD(0),
                addr: Address::from_monero_address(&addr_str)?,
                pub_key: None,
            });
        } else {
            for (idx, name) in params.indexes {
                let addr_str =
                    monero_address_from_view_keys(pub_spend, *priv_view, xmr_net, *idx as u32)
                        .map_err(WalletErrors::BincodeError)?;
                accounts.push(AccountV2 {
                    name: name.clone(),
                    account_type: crate::account_type::AccountType::Bip39HD(*idx),
                    addr: Address::from_monero_address(&addr_str)?,
                    pub_key: None,
                });
            }
        }

        let slip44_accounts = HashMap::from([(
            slip44::MONERO,
            HashMap::from([(target_bip, accounts)]),
        )]);

        let wallet = Self {
            storage: config.storage,
            wallet_address,
        };
        let data = WalletDataV2 {
            chain_hash,
            bip: target_bip,
            wallet_name: params.wallet_name,
            biometric_type: params.biometric_type,
            proof_key,
            settings: config.settings,
            slip44_accounts,
            slip44: slip44::MONERO,
            wallet_type: WalletTypes::SecretPhrase((cipher_entropy_key, false)),
            selected_account: 0,
            bip_preferences: HashMap::new(),
            derivation_type: params.derivation_type,
        };

        wallet.save_wallet_data(&data)?;
        wallet.save_ftokens(&ftokens)?;
        wallet.storage.flush()?;

        Ok(wallet)
    }
}

#[cfg(test)]
mod tests_init_wallet {
    use std::sync::Arc;

    use cipher::{
        argon2::{derive_key, ARGON2_DEFAULT_CONFIG},
        keychain::KeyChain,
    };
    use config::{argon::KEY_SIZE, bip39::EN_WORDS, cipher::PROOF_SIZE, session::AuthMethod};
    use crypto::slip44;
    use errors::wallet::WalletErrors;
    use pqbip39::mnemonic::Mnemonic;
    use proto::keypair::KeyPair;
    use rand::RngExt;
    use rpc::network_config::ChainConfig;
    use secrecy::SecretString;
    use storage::LocalStorage;
    use test_data::{empty_passphrase, ANVIL_MNEMONIC, TEST_PASSWORD};

    use crate::{
        wallet_crypto::WalletCrypto, wallet_init::WalletInit, wallet_storage::StorageOperations,
        wallet_types::WalletTypes, Bip39Params, SecretKeyParams, Wallet, WalletConfig,
    };

    fn setup_test_storage() -> (Arc<LocalStorage>, String) {
        let mut rng = rand::rng();
        let dir = format!("/tmp/{}", rng.random::<u64>());
        let storage = LocalStorage::from(&dir).unwrap();
        let storage = Arc::new(storage);

        (storage, dir)
    }

    #[tokio::test]
    async fn test_init_from_bip39_zil() {
        let (storage, _dir) = setup_test_storage();

        let argon_seed = derive_key(TEST_PASSWORD.as_bytes(), b"", &ARGON2_DEFAULT_CONFIG).unwrap();
        let keychain = KeyChain::from_seed(&argon_seed).unwrap();
        let mnemonic = Mnemonic::parse_str(&EN_WORDS, &SecretString::from(ANVIL_MNEMONIC)).unwrap();
        let indexes = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10].map(|i| (i, format!("account {i}")));
        let proof = derive_key(&argon_seed[..PROOF_SIZE], b"", &ARGON2_DEFAULT_CONFIG).unwrap();
        let wallet_config = WalletConfig {
            keychain,
            storage: Arc::clone(&storage),
            settings: Default::default(),
        };
        let chain_config = ChainConfig {
            slip_44: slip44::ZILLIQA,
            ..Default::default()
        };
        let wallet = Wallet::from_bip39_words(
            Bip39Params {
                chain_config: &chain_config,
                proof,
                mnemonic: &mnemonic,
                passphrase: &empty_passphrase(),
                indexes: &indexes,
                wallet_name: "Wllaet name".to_string(),
                biometric_type: AuthMethod::Biometric,
                chains: std::slice::from_ref(&chain_config),
            },
            wallet_config,
            vec![],
        )
        .await
        .unwrap();

        let data = wallet.get_wallet_data().unwrap();

        match data.wallet_type {
            WalletTypes::SecretPhrase((_, is_phr)) => {
                assert!(!is_phr);
            }
            _ => panic!("invalid type"),
        }

        assert_eq!(data.get_accounts().unwrap().len(), indexes.len());

        let wallet_addr = wallet.wallet_address;

        drop(wallet);

        let res_wallet = Wallet::init_wallet(wallet_addr, Arc::clone(&storage)).unwrap();

        assert!(res_wallet.reveal_mnemonic(&[0u8; KEY_SIZE]).is_err());
        assert!(res_wallet.reveal_mnemonic(&argon_seed).is_ok());
    }

    #[tokio::test]
    async fn test_init_from_bip39_btc() {
        let (storage, _dir) = setup_test_storage();

        let argon_seed = derive_key(TEST_PASSWORD.as_bytes(), b"", &ARGON2_DEFAULT_CONFIG).unwrap();
        let keychain = KeyChain::from_seed(&argon_seed).unwrap();
        let mnemonic = Mnemonic::parse_str(&EN_WORDS, &SecretString::from(ANVIL_MNEMONIC)).unwrap();
        let indexes = [0, 1, 2].map(|i| (i, format!("Bitcoin Account {i}")));
        let proof = derive_key(&argon_seed[..PROOF_SIZE], b"", &ARGON2_DEFAULT_CONFIG).unwrap();
        let wallet_config = WalletConfig {
            keychain,
            storage: Arc::clone(&storage),
            settings: Default::default(),
        };
        let chain_config = ChainConfig::default();
        let wallet = Wallet::from_bip39_words(
            Bip39Params {
                chain_config: &chain_config,
                proof,
                mnemonic: &mnemonic,
                passphrase: &empty_passphrase(),
                indexes: &indexes,
                wallet_name: "Bitcoin Wallet".to_string(),
                biometric_type: AuthMethod::Biometric,
                chains: std::slice::from_ref(&chain_config),
            },
            wallet_config,
            vec![],
        )
        .await
        .unwrap();

        let data = wallet.get_wallet_data().unwrap();

        let accounts = data.get_accounts().unwrap();
        assert_eq!(accounts.len(), indexes.len());

        for account in accounts {
            let addr_str = account.addr.auto_format();
            assert!(addr_str.starts_with("bc1"));
        }
    }

    #[test]
    fn test_init_from_sk() {
        let (storage, _dir) = setup_test_storage();

        let argon_seed = derive_key(TEST_PASSWORD.as_bytes(), b"", &ARGON2_DEFAULT_CONFIG).unwrap();
        let proof = derive_key(&argon_seed[..PROOF_SIZE], b"", &ARGON2_DEFAULT_CONFIG).unwrap();

        let storage = Arc::new(storage);
        let keychain = KeyChain::from_seed(&argon_seed).unwrap();
        let keypair = KeyPair::gen_keccak256().unwrap();
        let sk = keypair.get_secretkey().unwrap();
        let name = "SK Account 0";
        let wallet_config = WalletConfig {
            keychain,
            storage: Arc::clone(&storage),
            settings: Default::default(),
        };
        let chain_config = ChainConfig::default();
        let wallet = Wallet::from_sk(
            SecretKeyParams {
                sk,
                proof,
                wallet_name: name.to_string(),
                biometric_type: AuthMethod::None,
                chain_config: &chain_config,
            },
            wallet_config,
            vec![],
        )
        .unwrap();
        let data = wallet.get_wallet_data().unwrap();

        assert_eq!(data.get_accounts().unwrap().len(), 1);
        assert_eq!(
            wallet.reveal_mnemonic(&argon_seed),
            Err(WalletErrors::InvalidAccountType)
        );

        let wallet_address = wallet.wallet_address;
        let w = Wallet::init_wallet(wallet_address, Arc::clone(&storage)).unwrap();
        let w_data = w.get_wallet_data().unwrap();

        assert_eq!(w_data, data);
    }
}
