use argon2::{Algorithm, Argon2, Params, Version};
use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use chacha20poly1305::{
    aead::{Aead, KeyInit},
    ChaCha20Poly1305, Nonce,
};
use rand::RngCore;
use std::fmt;
use zeroize::{Zeroize, Zeroizing};

const TOKEN_PREFIX: &str = "q.qsh:";
const VERSION_BYTE: u8 = 0x02;
const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 12;

#[derive(Debug)]
pub enum QshError {
    InvalidFormat,
    InvalidVersion,
    KdfError,
    EncryptionError,
    DecryptionError,
}

impl fmt::Display for QshError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            QshError::InvalidFormat => write!(f, "Invalid q.qsh token format"),
            QshError::InvalidVersion => write!(f, "Unsupported token version"),
            QshError::KdfError => write!(f, "Key derivation failed"),
            QshError::EncryptionError => write!(f, "Encryption failed"),
            QshError::DecryptionError => write!(f, "Decryption failed"),
        }
    }
}

fn derive_key_argon2id(master_secret: &str, salt: &[u8]) -> Result<Zeroizing<[u8; 32]>, QshError> {
    let params = Params::new(19 * 1024, 2, 1, Some(32)).map_err(|_| QshError::KdfError)?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut key = Zeroizing::new([0u8; 32]);
    argon2
        .hash_password_into(master_secret.as_bytes(), salt, key.as_mut())
        .map_err(|_| QshError::KdfError)?;
    Ok(key)
}

/// Seals plaintext into `q.qsh:v2:<kid>:<base64(version|salt|nonce|ciphertext)>`
pub fn seal_qsh_with_kid(plaintext: &str, master_secret: &str, kid: &str) -> Result<String, QshError> {
    let mut salt = [0u8; SALT_LEN];
    let mut nonce_bytes = [0u8; NONCE_LEN];
    let mut rng = rand::thread_rng();
    rng.fill_bytes(&mut salt);
    rng.fill_bytes(&mut nonce_bytes);

    let key = derive_key_argon2id(master_secret, &salt)?;
    let cipher = ChaCha20Poly1305::new(key.as_ref().into());
    let nonce = Nonce::from_slice(&nonce_bytes);

    let mut plain_bytes = plaintext.as_bytes().to_vec();
    let ciphertext = cipher
        .encrypt(nonce, plain_bytes.as_slice())
        .map_err(|_| {
            plain_bytes.zeroize();
            QshError::EncryptionError
        })?;
    plain_bytes.zeroize();

    let mut payload = Vec::with_capacity(1 + SALT_LEN + NONCE_LEN + ciphertext.len());
    payload.push(VERSION_BYTE);
    payload.extend_from_slice(&salt);
    payload.extend_from_slice(&nonce_bytes);
    payload.extend_from_slice(&ciphertext);

    Ok(format!("{}v2:{}:{}", TOKEN_PREFIX, kid, BASE64.encode(payload)))
}

/// Backwards-compatible helper using default kid "k1"
pub fn seal_qsh(plaintext: &str, master_secret: &str) -> Result<String, QshError> {
    seal_qsh_with_kid(plaintext, master_secret, "k1")
}

/// Opens a `q.qsh:v2:<kid>:<base64>` token and returns the decrypted plaintext
pub fn open_qsh(token: &str, master_secret: &str) -> Result<Zeroizing<String>, QshError> {
    let stripped = token
        .strip_prefix(TOKEN_PREFIX)
        .ok_or(QshError::InvalidFormat)?;

    let parts: Vec<&str> = stripped.splitn(3, ':').collect();
    if parts.len() != 3 || parts[0] != "v2" {
        return Err(QshError::InvalidFormat);
    }

    let raw = BASE64
        .decode(parts[2])
        .map_err(|_| QshError::InvalidFormat)?;

    if raw.len() < 1 + SALT_LEN + NONCE_LEN + 16 {
        return Err(QshError::InvalidFormat);
    }

    if raw[0] != VERSION_BYTE {
        return Err(QshError::InvalidVersion);
    }

    let salt = &raw[1..1 + SALT_LEN];
    let nonce_bytes = &raw[1 + SALT_LEN..1 + SALT_LEN + NONCE_LEN];
    let ciphertext = &raw[1 + SALT_LEN + NONCE_LEN..];

    let key = derive_key_argon2id(master_secret, salt)?;
    let cipher = ChaCha20Poly1305::new(key.as_ref().into());
    let nonce = Nonce::from_slice(nonce_bytes);

    let decrypted = cipher
        .decrypt(nonce, ciphertext)
        .map_err(|_| QshError::DecryptionError)?;

    let s = String::from_utf8(decrypted).map_err(|_| QshError::DecryptionError)?;
    Ok(Zeroizing::new(s))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seal_and_open_roundtrip() {
        let secret = "super-strong-master-secret-key-2026";
        let plaintext = "user@example.com";
        let token = seal_qsh_with_kid(plaintext, secret, "k1").expect("seal failed");
        assert!(token.starts_with("q.qsh:v2:k1:"));

        let opened = open_qsh(&token, secret).expect("open failed");
        assert_eq!(opened.as_str(), plaintext);
    }

    #[test]
    fn wrong_master_secret_fails() {
        let token = seal_qsh("my-password", "correct-key").expect("seal failed");
        let res = open_qsh(&token, "wrong-key");
        assert!(res.is_err());
    }

    #[test]
    fn tampered_token_fails() {
        let mut token = seal_qsh("secret-data", "master-key").expect("seal failed");
        let last = token.pop().unwrap();
        token.push(if last == 'A' { 'B' } else { 'A' });
        assert!(open_qsh(&token, "master-key").is_err());
    }

    #[test]
    fn invalid_format_rejected() {
        assert!(open_qsh("not-a-token", "master-key").is_err());
        assert!(open_qsh("q.qsh:v1:abc", "master-key").is_err());
    }
}
