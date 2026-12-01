use curve25519_dalek::{constants::ED25519_BASEPOINT_TABLE, scalar::Scalar as DalekScalar};
use monero_address::{AddressType, MoneroAddress, Network, SubaddressIndex};
use monero_oxide::ed25519::{CompressedPoint, Point, Scalar as MoneroScalar};
use polyseed::{Language as PolyseedLanguage, Polyseed};
use rand_core_06::OsRng;
use secrecy::{ExposeSecret, SecretString};
use zeroize::Zeroizing;

pub const DERIVATION_BIP39: u8 = 0;
pub const DERIVATION_POLYSEED: u8 = 1;
pub const DERIVATION_MONERO_LEGACY: u8 = 2;

pub fn monero_network_to_byte(network: Network) -> u8 {
    match network {
        Network::Mainnet => 0,
        Network::Testnet => 1,
        Network::Stagenet => 2,
    }
}

pub fn monero_network_from_byte(byte: u8) -> Result<Network, String> {
    match byte {
        0 => Ok(Network::Mainnet),
        1 => Ok(Network::Testnet),
        2 => Ok(Network::Stagenet),
        other => Err(format!("invalid monero network byte: {other}")),
    }
}

/// Generate a fresh 16-word English Polyseed (embeds current UTC birthday).
pub fn gen_polyseed_phrase() -> SecretString {
    let polyseed = Polyseed::new(&mut OsRng, PolyseedLanguage::English);
    let words = polyseed.to_string();
    SecretString::new(words.as_str().into())
}

/// Generate a fresh 25-word English legacy Monero seed.
pub fn gen_monero_legacy_phrase() -> SecretString {
    let seed = monero_seed::Seed::new(&mut OsRng, monero_seed::Language::English);
    let words = seed.to_string();
    SecretString::new(words.as_str().into())
}

/// Validate a 16-word English Polyseed phrase (dictionary + GF(2048) checksum + Monero coin flag).
pub fn validate_polyseed(words: &SecretString) -> bool {
    let normalized = Zeroizing::new(words.expose_secret().trim().to_lowercase());
    Polyseed::from_string(PolyseedLanguage::English, normalized).is_ok()
}

/// Validate a 25-word (or 24-word) English legacy Monero seed phrase (dictionary + CRC32 checksum + canonical scalar).
pub fn validate_monero_legacy_seed(words: &SecretString) -> bool {
    let normalized = Zeroizing::new(words.expose_secret().trim().to_lowercase());
    monero_seed::Seed::from_string(monero_seed::Language::English, normalized).is_ok()
}

/// Extract the embedded birthday timestamp (Unix seconds) from a valid 16-word Polyseed.
pub fn polyseed_birthday_unix(words: &SecretString) -> Option<u64> {
    let normalized = Zeroizing::new(words.expose_secret().trim().to_lowercase());
    Polyseed::from_string(PolyseedLanguage::English, normalized)
        .ok()
        .map(|p| p.birthday())
}

/// Canonical Monero 1,626-word English wordlist (for UI validation & autocomplete).
pub fn monero_legacy_english_wordlist() -> Vec<String> {
    config::monero_words::MONERO_EN_WORDS
        .iter()
        .map(|w| (*w).to_string())
        .collect()
}

/// `(priv_spend, priv_view, pub_spend, pub_view)` for a Monero account.
pub type MoneroKeyTuple = (Zeroizing<[u8; 32]>, Zeroizing<[u8; 32]>, [u8; 32], [u8; 32]);

/// Derive `(priv_spend, priv_view, pub_spend, pub_view)` from a reduced canonical spend scalar.
pub fn keys_from_spend_scalar(spend_scalar: DalekScalar) -> MoneroKeyTuple {
    let priv_spend = Zeroizing::new(spend_scalar.to_bytes());
    let view_monero = MoneroScalar::hash(*priv_spend);
    let view_bytes = Zeroizing::new(<[u8; 32]>::from(view_monero));
    let view_dalek = DalekScalar::from_canonical_bytes(*view_bytes)
        .expect("MoneroScalar::hash always yields a canonical scalar");

    let pub_spend = Point::from(&spend_scalar * ED25519_BASEPOINT_TABLE)
        .compress()
        .to_bytes();
    let pub_view = Point::from(&view_dalek * ED25519_BASEPOINT_TABLE)
        .compress()
        .to_bytes();

    (priv_spend, view_bytes, pub_spend, pub_view)
}

/// Derive Monero keypair from 32-byte canonical spend key bytes (`l`-reduced).
pub fn keys_from_spend_bytes(spend_bytes: [u8; 32]) -> Result<MoneroKeyTuple, String> {
    let spend_opt: Option<DalekScalar> = DalekScalar::from_canonical_bytes(spend_bytes).into();
    let spend_scalar = spend_opt.ok_or_else(|| "Non-canonical Monero spend scalar".to_string())?;
    Ok(keys_from_spend_scalar(spend_scalar))
}

/// Derive Monero keypair from 32-byte raw key material (e.g., BIP32 child key or SK import)
/// via `spend = Keccak256(raw) mod l`, `view = Keccak256(spend) mod l`.
pub fn derive_monero_keys_from_raw_seed(raw_32: &[u8; 32]) -> MoneroKeyTuple {
    let spend_monero = MoneroScalar::hash(raw_32);
    let spend_bytes = Zeroizing::new(<[u8; 32]>::from(spend_monero));
    let spend_dalek = DalekScalar::from_canonical_bytes(*spend_bytes)
        .expect("MoneroScalar::hash always yields a canonical scalar");
    keys_from_spend_scalar(spend_dalek)
}

/// Derive Monero keys + birthday timestamp (Unix seconds) from a 16-word Polyseed phrase.
#[allow(clippy::type_complexity)]
pub fn derive_monero_keys_from_polyseed(
    phrase: &SecretString,
) -> Result<(Zeroizing<[u8; 32]>, Zeroizing<[u8; 32]>, [u8; 32], [u8; 32], u64), String> {
    let normalized = Zeroizing::new(phrase.expose_secret().trim().to_lowercase());
    let polyseed = Polyseed::from_string(PolyseedLanguage::English, normalized)
        .map_err(|e| format!("Invalid Polyseed: {e}"))?;
    let birthday = polyseed.birthday();
    let key = polyseed.key();
    let spend_dalek = DalekScalar::from_bytes_mod_order(*key);
    let (priv_spend, priv_view, pub_spend, pub_view) = keys_from_spend_scalar(spend_dalek);
    Ok((priv_spend, priv_view, pub_spend, pub_view, birthday))
}

/// Derive Monero keys from a 25-word legacy Monero seed phrase.
#[allow(clippy::type_complexity)]
pub fn derive_monero_keys_from_legacy_seed(
    phrase: &SecretString,
) -> Result<(Zeroizing<[u8; 32]>, Zeroizing<[u8; 32]>, [u8; 32], [u8; 32]), String> {
    let normalized = Zeroizing::new(phrase.expose_secret().trim().to_lowercase());
    let seed = monero_seed::Seed::from_string(monero_seed::Language::English, normalized)
        .map_err(|e| format!("Invalid Monero 25-word seed: {e}"))?;
    let entropy = seed.entropy();
    let spend_dalek = Option::<DalekScalar>::from(DalekScalar::from_canonical_bytes(*entropy))
        .ok_or_else(|| "Monero seed entropy is not a canonical scalar".to_string())?;
    Ok(keys_from_spend_scalar(spend_dalek))
}

/// Derive the canonical Monero address for `(pub_spend, priv_view)` on `network`:
/// - `account_index == 0`: primary legacy address (`4...` mainnet / `9...` testnet / `5...` stagenet)
/// - `account_index > 0`: major-account subaddress `SubaddressIndex(account_index, 0)` (`8...` / `B...` / `7...`)
pub fn monero_address_from_view_keys(
    pub_spend: [u8; 32],
    priv_view: [u8; 32],
    network: Network,
    account_index: u32,
) -> Result<String, String> {
    let spend_point = CompressedPoint::from(pub_spend)
        .decompress()
        .ok_or_else(|| "Invalid Monero public spend point".to_string())?;
    let view_scalar = MoneroScalar::read(&mut priv_view.as_slice())
        .map_err(|e| format!("Invalid Monero private view scalar: {e}"))?;
    let view_dalek = DalekScalar::from_canonical_bytes(priv_view)
        .expect("validated MoneroScalar is canonical");

    if account_index == 0 {
        let view_point = Point::from(&view_dalek * ED25519_BASEPOINT_TABLE);
        let addr = MoneroAddress::new(network, AddressType::Legacy, spend_point, view_point);
        return Ok(addr.to_string());
    }

    let subaddr = SubaddressIndex::new(account_index, 0)
        .ok_or_else(|| "Invalid subaddress index".to_string())?;
    // Standard Monero subaddress derivation matching `monero-wallet::ViewPair::subaddress`:
    // m = Hs("SubAddr\0" || a || account_le32 || address_le32)
    // D = B + m*G, C = a * D
    let mut preimage = Zeroizing::new(Vec::with_capacity(8 + 32 + 4 + 4));
    preimage.extend_from_slice(b"SubAddr\0");
    preimage.extend_from_slice(&<[u8; 32]>::from(view_scalar));
    preimage.extend_from_slice(&subaddr.account().to_le_bytes());
    preimage.extend_from_slice(&subaddr.address().to_le_bytes());
    let m_monero = MoneroScalar::hash(&*preimage);
    let m_dalek = DalekScalar::from_canonical_bytes(<[u8; 32]>::from(m_monero))
        .expect("MoneroScalar::hash is canonical");
    let spend_edwards: curve25519_dalek::EdwardsPoint = spend_point.into();
    let sub_spend_edwards: curve25519_dalek::EdwardsPoint =
        spend_edwards + (&m_dalek * ED25519_BASEPOINT_TABLE);
    let sub_view_edwards: curve25519_dalek::EdwardsPoint = view_dalek * sub_spend_edwards;
    let addr = MoneroAddress::new(
        network,
        AddressType::Subaddress,
        Point::from(sub_spend_edwards),
        Point::from(sub_view_edwards),
    );
    Ok(addr.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_polyseed_roundtrip_and_tamper_detection() {
        let phrase = gen_polyseed_phrase();
        let words: Vec<&str> = phrase.expose_secret().split_whitespace().collect();
        assert_eq!(words.len(), 16);
        assert!(validate_polyseed(&phrase));
        assert!(polyseed_birthday_unix(&phrase).is_some());

        // Tamper first word -> must fail checksum
        let mut tampered_words = words.clone();
        tampered_words[0] = if tampered_words[0] == "abandon" {
            "ability"
        } else {
            "abandon"
        };
        let tampered = SecretString::from(tampered_words.join(" "));
        assert!(!validate_polyseed(&tampered));

        let (priv_s, priv_v, pub_s, pub_v, birthday) =
            derive_monero_keys_from_polyseed(&phrase).unwrap();
        assert!(birthday > 1_635_768_000);
        assert_ne!(*priv_s, [0u8; 32]);
        assert_ne!(*priv_v, [0u8; 32]);
        assert_ne!(pub_s, [0u8; 32]);
        assert_ne!(pub_v, [0u8; 32]);

        let addr0 =
            monero_address_from_view_keys(pub_s, *priv_v, Network::Stagenet, 0).unwrap();
        let addr1 =
            monero_address_from_view_keys(pub_s, *priv_v, Network::Stagenet, 1).unwrap();
        assert!(addr0.starts_with('5'));
        assert!(addr1.starts_with('7'));
        assert_ne!(addr0, addr1);
    }

    #[test]
    fn test_monero_legacy_seed_roundtrip() {
        let phrase = gen_monero_legacy_phrase();
        let words: Vec<&str> = phrase.expose_secret().split_whitespace().collect();
        assert_eq!(words.len(), 25);
        assert!(validate_monero_legacy_seed(&phrase));

        let mut tampered_words = words.clone();
        tampered_words[24] = if tampered_words[24] == "abbey" {
            "ability"
        } else {
            "abbey"
        };
        let tampered = SecretString::from(tampered_words.join(" "));
        assert!(!validate_monero_legacy_seed(&tampered));

        let (_priv_s, priv_v, pub_s, _pub_v) =
            derive_monero_keys_from_legacy_seed(&phrase).unwrap();
        let addr = monero_address_from_view_keys(pub_s, *priv_v, Network::Stagenet, 0).unwrap();
        assert!(addr.starts_with('5'));
        assert!(MoneroAddress::from_str(Network::Stagenet, &addr).is_ok());
    }
}
