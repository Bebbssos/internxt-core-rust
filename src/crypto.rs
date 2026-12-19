//! Crypto primitives ported 1:1 from og/cli crypto.service.ts and og/inxt-js
//! crypto utils. Byte-for-byte compatible with the node CLI.

use aes::cipher::{BlockModeDecrypt, BlockModeEncrypt, KeyIvInit, StreamCipher, StreamCipherSeek};
use anyhow::{anyhow, Result};
use md5::Md5;
use rand::RngExt;
use ripemd::Ripemd160;
use sha1::Sha1;
use sha2::{Digest, Sha256, Sha512};

use crate::config;

type Aes256CbcEnc = cbc::Encryptor<aes::Aes256>;
type Aes256CbcDec = cbc::Decryptor<aes::Aes256>;
type Aes256Ctr = ctr::Ctr128BE<aes::Aes256>;

/// pbkdf2(password, salt, 10000, 32, sha1) -> (salt_hex, hash_hex)
pub fn pass_to_hash(password: &str, salt_hex: Option<&str>) -> Result<(String, String)> {
    let salt = match salt_hex {
        Some(s) => hex::decode(s)?,
        None => {
            let mut b = [0u8; 16];
            rand::rng().fill(&mut b);
            b.to_vec()
        }
    };
    let mut out = [0u8; 32];
    pbkdf2::pbkdf2_hmac::<Sha1>(password.as_bytes(), &salt, 10000, &mut out);
    Ok((hex::encode(&salt), hex::encode(out)))
}

/// OpenSSL EVP_BytesToKey (MD5, 1 iteration) used by CryptoJS for AES-256-CBC.
fn key_and_iv(secret: &str, salt: &[u8]) -> ([u8; 32], [u8; 16]) {
    let mut password = secret.as_bytes().to_vec();
    password.extend_from_slice(salt);

    let mut md5_hashes: Vec<[u8; 16]> = Vec::with_capacity(3);
    let mut digest = password.clone();
    for _ in 0..3 {
        let h: [u8; 16] = Md5::digest(&digest).into();
        md5_hashes.push(h);
        digest = h.to_vec();
        digest.extend_from_slice(&password);
    }

    let mut key = [0u8; 32];
    key[..16].copy_from_slice(&md5_hashes[0]);
    key[16..].copy_from_slice(&md5_hashes[1]);
    (key, md5_hashes[2])
}

/// CryptoJS-compatible AES-256-CBC encrypt. Output hex of: "Salted__" + salt(8) + ciphertext.
pub fn encrypt_text_with_key(text: &str, secret: &str) -> String {
    let mut salt = [0u8; 8];
    rand::rng().fill(&mut salt);
    let (key, iv) = key_and_iv(secret, &salt);

    let ct = Aes256CbcEnc::new_from_slices(&key, &iv)
        .expect("valid AES-256-CBC key/iv length")
        .encrypt_padded_vec::<cbc::cipher::block_padding::Pkcs7>(text.as_bytes());

    let mut out = b"Salted__".to_vec();
    out.extend_from_slice(&salt);
    out.extend_from_slice(&ct);
    hex::encode(out)
}

/// CryptoJS-compatible AES-256-CBC decrypt of hex string.
pub fn decrypt_text_with_key(encrypted_hex: &str, secret: &str) -> Result<String> {
    let data = hex::decode(encrypted_hex)?;
    if data.len() < 16 {
        return Err(anyhow!("ciphertext too short"));
    }
    let salt = &data[8..16];
    let (key, iv) = key_and_iv(secret, salt);
    let pt = Aes256CbcDec::new_from_slices(&key, &iv)
        .expect("valid AES-256-CBC key/iv length")
        .decrypt_padded_vec::<cbc::cipher::block_padding::Pkcs7>(&data[16..])
        .map_err(|e| anyhow!("cbc decrypt failed: {e}"))?;
    Ok(String::from_utf8(pt)?)
}

pub fn encrypt_text(text: &str) -> String {
    encrypt_text_with_key(text, &config::app_crypto_secret())
}

pub fn decrypt_text(encrypted_hex: &str) -> Result<String> {
    decrypt_text_with_key(encrypted_hex, &config::app_crypto_secret())
}

pub fn sha256(input: &[u8]) -> Vec<u8> {
    Sha256::digest(input).to_vec()
}

pub fn ripemd160(input: &[u8]) -> Vec<u8> {
    Ripemd160::digest(input).to_vec()
}

/// Network basic-auth password = sha256(userId).hex
pub fn network_password(user_id: &str) -> String {
    hex::encode(sha256(user_id.as_bytes()))
}

fn mnemonic_to_seed(mnemonic: &str) -> Result<[u8; 64]> {
    let m = bip39::Mnemonic::parse_normalized(mnemonic.trim())
        .map_err(|e| anyhow!("invalid mnemonic: {e}"))?;
    Ok(m.to_seed(""))
}

pub fn validate_mnemonic(mnemonic: &str) -> bool {
    bip39::Mnemonic::parse_normalized(mnemonic.trim()).is_ok()
}

/// GenerateFileKey(mnemonic, bucketId, index) -> 32-byte AES key.
pub fn generate_file_key(mnemonic: &str, bucket_id: &str, index: &[u8]) -> Result<[u8; 32]> {
    let seed = mnemonic_to_seed(mnemonic)?;
    let bucket_id_bytes = hex::decode(bucket_id)?;

    // bucketKey = sha512(seed || bucketIdBytes)
    let mut h = Sha512::new();
    h.update(seed);
    h.update(&bucket_id_bytes);
    let bucket_key = h.finalize();

    // fileKey = sha512(bucketKey[0..32] || index)[0..32]
    let mut h2 = Sha512::new();
    h2.update(&bucket_key[0..32]);
    h2.update(index);
    let file_key = h2.finalize();

    let mut key = [0u8; 32];
    key.copy_from_slice(&file_key[0..32]);
    Ok(key)
}

/// In-place AES-256-CTR (encrypt == decrypt). iv must be 16 bytes.
pub fn aes256ctr_apply(key: &[u8; 32], iv: &[u8], data: &mut [u8]) {
    let mut cipher =
        Aes256Ctr::new_from_slices(key, iv).expect("valid AES-256-CTR key/iv length");
    cipher.apply_keystream(data);
}

/// Generate a 6-digit TOTP code from a base32 secret (RFC 6238, SHA-1, 30s
/// period). Mirrors otpauth's `new OTPAuth.TOTP({ secret, digits: 6 })` used by
/// the node CLI's `--twofactortoken` flag.
pub fn totp_now(secret: &str) -> Result<String> {
    let timestamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|e| anyhow!("system clock before unix epoch: {e}"))?
        .as_secs();
    totp_at(secret, timestamp, 30, 6)
}

fn totp_at(secret: &str, timestamp: u64, period: u64, digits: u32) -> Result<String> {
    use hmac::digest::KeyInit as HmacKeyInit;
    use hmac::{Mac, SimpleHmac};
    // otpauth normalizes the secret: uppercase and drop non-base32 chars.
    let cleaned: String = secret
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_uppercase())
        .collect();
    let key = base32::decode(base32::Alphabet::Rfc4648 { padding: false }, &cleaned)
        .ok_or_else(|| anyhow!("invalid base32 TOTP secret"))?;
    if key.is_empty() {
        return Err(anyhow!("invalid base32 TOTP secret"));
    }

    let counter = timestamp / period;
    let mut mac = <SimpleHmac<Sha1> as HmacKeyInit>::new_from_slice(&key)
        .map_err(|e| anyhow!("totp hmac key: {e}"))?;
    mac.update(&counter.to_be_bytes());
    let digest = mac.finalize().into_bytes();

    let offset = (digest[digest.len() - 1] & 0x0f) as usize;
    let bin = (u32::from(digest[offset] & 0x7f) << 24)
        | (u32::from(digest[offset + 1]) << 16)
        | (u32::from(digest[offset + 2]) << 8)
        | u32::from(digest[offset + 3]);
    let code = bin % 10u32.pow(digits);
    Ok(format!("{code:0width$}", width = digits as usize))
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECRET: &str = "6KYQBP847D4ATSFA";
    const MNEMONIC: &str =
        "legal winner thank year wave sausage worth useful legal winner thank yellow";
    const BUCKET: &str = "0123456789abcdef0123456789abcdef";
    const INDEX_HEX: &str =
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    // Values produced by scripts/ref.js (node, identical algorithm).
    #[test]
    fn matches_node_decrypt() {
        let enc = "53616c7465645f5f00112233445566774556e47b00ca7ba4959bea3b6abdf0be";
        assert_eq!(decrypt_text_with_key(enc, SECRET).unwrap(), "hello world");
    }

    // RFC 6238 Appendix B test vector (SHA-1, secret "12345678901234567890").
    #[test]
    fn matches_rfc6238_totp() {
        let secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
        assert_eq!(totp_at(secret, 59, 30, 8).unwrap(), "94287082");
        assert_eq!(totp_at(secret, 1111111109, 30, 8).unwrap(), "07081804");
        // 6-digit truncation (what the CLI actually uses).
        assert_eq!(totp_at(secret, 59, 30, 6).unwrap(), "287082");
    }

    #[test]
    fn matches_node_pass_hash() {
        let (_, hash) = pass_to_hash("mypassword", Some("deadbeef")).unwrap();
        assert_eq!(
            hash,
            "c949a136c21c1b44b76e0c1d7e7f7178b7beb595d4fc18add5e4c6d01f980306"
        );
    }

    #[test]
    fn matches_node_file_key() {
        let index = hex::decode(INDEX_HEX).unwrap();
        let key = generate_file_key(MNEMONIC, BUCKET, &index).unwrap();
        assert_eq!(
            hex::encode(key),
            "ef27f0d3bbfe4b6d013c890b102af2df8c7cf3dcebe5683c54c71647f426e8cb"
        );
    }

    #[test]
    fn matches_node_ctr() {
        let index = hex::decode(INDEX_HEX).unwrap();
        let key = generate_file_key(MNEMONIC, BUCKET, &index).unwrap();
        let mut data = b"the quick brown fox".to_vec();
        aes256ctr_apply(&key, &index[0..16], &mut data);
        assert_eq!(hex::encode(&data), "9373448f118b254274c2ad6d5eccd424afc228");
    }

    #[test]
    fn matches_node_shard_hash() {
        let h = ripemd160(&sha256(b"encrypted-shard-content"));
        assert_eq!(hex::encode(h), "e1c941ff3e3e9f79d932941f88e8d3c833bc8e5d");
    }

    #[test]
    fn cbc_roundtrip() {
        let enc = encrypt_text_with_key("round trip me", SECRET);
        assert_eq!(decrypt_text_with_key(&enc, SECRET).unwrap(), "round trip me");
    }

    /// Ctr::seek must reproduce the exact keystream position of a continuous
    /// decrypt — this is what lets a range download skip the prefix. Encrypt a
    /// buffer as one stream, then for a spread of offsets (incl. mid-AES-block,
    /// which exercises the sub-block skip) decrypt from that offset and compare
    /// to the plaintext tail.
    #[test]
    fn ctr_seek_matches_continuous() {
        let index = hex::decode(INDEX_HEX).unwrap();
        let iv = &index[0..16];
        let key = generate_file_key(MNEMONIC, BUCKET, &index).unwrap();

        let plain: Vec<u8> = (0..5000u32).map(|i| (i * 31 + 7) as u8).collect();
        let mut cipher = plain.clone();
        Ctr::new(&key, iv).apply(&mut cipher); // continuous encrypt

        // 0 and 16 = block-aligned; 1/15/17/1234/4999 = mid-block.
        for &off in &[0usize, 1, 15, 16, 17, 1234, 4999] {
            let mut window = cipher[off..].to_vec();
            let mut ctr = Ctr::new(&key, iv);
            ctr.seek(off as u64);
            ctr.apply(&mut window);
            assert_eq!(window, plain[off..], "seek mismatch at offset {off}");
        }
    }
}

/// Streaming AES-256-CTR state for chunked encrypt/decrypt.
pub struct Ctr(Aes256Ctr);

impl Ctr {
    pub fn new(key: &[u8; 32], iv: &[u8]) -> Self {
        Ctr(Aes256Ctr::new_from_slices(key, iv).expect("valid AES-256-CTR key/iv length"))
    }
    pub fn apply(&mut self, data: &mut [u8]) {
        self.0.apply_keystream(data);
    }
    /// Seek the keystream to byte `pos` (CTR is seekable: block = pos/16,
    /// counter = iv + block). The next `apply` decrypts as if `pos` bytes had
    /// already been processed — lets a range download skip the prefix entirely.
    pub fn seek(&mut self, pos: u64) {
        self.0.seek(pos);
    }
}
