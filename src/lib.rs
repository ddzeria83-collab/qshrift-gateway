use argon2::{Algorithm, Argon2, Params, Version};
use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    ChaCha20Poly1305, Nonce,
};
use rand::RngCore;
use std::collections::HashMap;
use std::fmt;
use zeroize::{Zeroize, Zeroizing};

const TOKEN_PREFIX: &str = "q.qsh:";
const VERSION_BYTE: u8 = 0x03;
const NONCE_LEN: usize = 12;

#[derive(Debug)]
pub enum QshError {
    InvalidFormat,
    InvalidVersion,
    UnknownKeyId(String),
    KdfError,
    EncryptionError,
    DecryptionError,
    ShardingError,
}

impl fmt::Display for QshError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            QshError::InvalidFormat => write!(f, "Invalid q.qsh token format"),
            QshError::InvalidVersion => write!(f, "Unsupported token version"),
            QshError::UnknownKeyId(kid) => write!(f, "Unknown key ID: {}", kid),
            QshError::KdfError => write!(f, "Key derivation failed"),
            QshError::EncryptionError => write!(f, "Encryption failed"),
            QshError::DecryptionError => write!(f, "Decryption failed"),
            QshError::ShardingError => write!(f, "Invalid secret shards"),
        }
    }
}

fn derive_kek_argon2id(master_secret: &str, kid: &str) -> Result<Zeroizing<[u8; 32]>, QshError> {
    let salt_hash = blake3::hash(format!("qshrift:kek:{}", kid).as_bytes());
    let salt = &salt_hash.as_bytes()[..16];
    let params = Params::new(19 * 1024, 2, 1, Some(32)).map_err(|_| QshError::KdfError)?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut key = Zeroizing::new([0u8; 32]);
    argon2
        .hash_password_into(master_secret.as_bytes(), salt, key.as_mut())
        .map_err(|_| QshError::KdfError)?;
    Ok(key)
}

pub struct KeyRing {
    active_kid: String,
    keys: HashMap<String, Zeroizing<[u8; 32]>>,
}

impl KeyRing {
    pub fn from_env_str(raw: &str, active_kid: Option<&str>) -> Result<Self, QshError> {
        let mut keys = HashMap::new();
        let mut last_kid = String::new();

        for entry in raw.split(',') {
            let trimmed = entry.trim();
            if trimmed.is_empty() {
                continue;
            }
            let parts: Vec<&str> = trimmed.splitn(2, ':').collect();
            if parts.len() != 2 || parts[0].is_empty() || parts[1].is_empty() {
                return Err(QshError::KdfError);
            }
            let kid = parts[0].trim().to_string();
            let secret = parts[1].trim();
            let kek = derive_kek_argon2id(secret, &kid)?;
            keys.insert(kid.clone(), kek);
            last_kid = kid;
        }

        if keys.is_empty() {
            return Err(QshError::KdfError);
        }

        let active = match active_kid {
            Some(k) if keys.contains_key(k) => k.to_string(),
            Some(k) => return Err(QshError::UnknownKeyId(k.to_string())),
            None => last_kid,
        };

        Ok(Self {
            active_kid: active,
            keys,
        })
    }

    pub fn active_kid(&self) -> &str {
        &self.active_kid
    }

    /// Seals plaintext bound to `owner_aad` (client ID hash) to prevent IDOR across clients.
    pub fn seal_for(&self, plaintext: &str, owner_aad: &[u8]) -> Result<String, QshError> {
        let key = self
            .keys
            .get(&self.active_kid)
            .ok_or_else(|| QshError::UnknownKeyId(self.active_kid.clone()))?;

        let mut nonce_bytes = [0u8; NONCE_LEN];
        rand::thread_rng().fill_bytes(&mut nonce_bytes);

        let cipher = ChaCha20Poly1305::new(key.as_ref().into());
        let nonce = Nonce::from_slice(&nonce_bytes);

        let mut plain_bytes = plaintext.as_bytes().to_vec();
        let ciphertext = cipher
            .encrypt(
                nonce,
                Payload {
                    msg: plain_bytes.as_slice(),
                    aad: owner_aad,
                },
            )
            .map_err(|_| {
                plain_bytes.zeroize();
                QshError::EncryptionError
            })?;
        plain_bytes.zeroize();

        let mut payload = Vec::with_capacity(1 + NONCE_LEN + ciphertext.len());
        payload.push(VERSION_BYTE);
        payload.extend_from_slice(&nonce_bytes);
        payload.extend_from_slice(&ciphertext);

        Ok(format!(
            "{}v3:{}:{}.",
            TOKEN_PREFIX,
            self.active_kid,
            BASE64.encode(payload)
        ))
    }

    /// Opens a `q.qsh:v3:<kid>:<base64>` token only if `owner_aad` matches the sealing client.
    pub fn open_for(&self, token: &str, owner_aad: &[u8]) -> Result<Zeroizing<String>, QshError> {
        let stripped = token
            .strip_prefix(TOKEN_PREFIX)
            .ok_or(QshError::InvalidFormat)?;

        let parts: Vec<&str> = stripped.splitn(3, ':').collect();
        if parts.len() != 3 || parts[0] != "v3" {
            return Err(QshError::InvalidFormat);
        }

        let kid = parts[1];
        let key = self
            .keys
            .get(kid)
            .ok_or_else(|| QshError::UnknownKeyId(kid.to_string()))?;

        let b64_part = parts[2].strip_suffix('.').unwrap_or(parts[2]);
        let raw = BASE64
            .decode(b64_part)
            .map_err(|_| QshError::InvalidFormat)?;

        if raw.len() < 1 + NONCE_LEN + 16 {
            return Err(QshError::InvalidFormat);
        }
        if raw[0] != VERSION_BYTE {
            return Err(QshError::InvalidVersion);
        }

        let nonce_bytes = &raw[1..1 + NONCE_LEN];
        let ciphertext = &raw[1 + NONCE_LEN..];

        let cipher = ChaCha20Poly1305::new(key.as_ref().into());
        let nonce = Nonce::from_slice(nonce_bytes);

        let decrypted = cipher
            .decrypt(
                nonce,
                Payload {
                    msg: ciphertext,
                    aad: owner_aad,
                },
            )
            .map_err(|_| QshError::DecryptionError)?;

        let s = String::from_utf8(decrypted).map_err(|_| QshError::DecryptionError)?;
        Ok(Zeroizing::new(s))
    }
}

pub fn split_secret(secret: &[u8], shards: usize) -> Result<Vec<Vec<u8>>, QshError> {
    if shards < 2 || secret.is_empty() {
        return Err(QshError::ShardingError);
    }
    let mut rng = rand::thread_rng();
    let mut out = Vec::with_capacity(shards);
    let mut last = secret.to_vec();

    for _ in 0..shards - 1 {
        let mut s = vec![0u8; secret.len()];
        rng.fill_bytes(&mut s);
        for i in 0..secret.len() {
            last[i] ^= s[i];
        }
        out.push(s);
    }
    out.push(last);
    Ok(out)
}

pub fn combine_secret(shards: &[Vec<u8>]) -> Result<Zeroizing<Vec<u8>>, QshError> {
    if shards.len() < 2 {
        return Err(QshError::ShardingError);
    }
    let len = shards[0].len();
    if len == 0 || shards.iter().any(|s| s.len() != len) {
        return Err(QshError::ShardingError);
    }
    let mut res = Zeroizing::new(vec![0u8; len]);
    for shard in shards {
        for i in 0..len {
            res[i] ^= shard[i];
        }
    }
    Ok(res)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn idor_blocked_by_aad() {
        let ring = KeyRing::from_env_str("k1:secret1", Some("k1")).unwrap();
        let alice_aad = b"alice-hash";
        let bob_aad = b"bob-hash";

        let token = ring.seal_for("alice-secret", alice_aad).unwrap();
        assert_eq!(ring.open_for(&token, alice_aad).unwrap().as_str(), "alice-secret");
        assert!(ring.open_for(&token, bob_aad).is_err());
    }

    #[test]
    fn key_rotation_opens_old_and_new_tokens() {
        let aad = b"client-1";
        let ring_v1 = KeyRing::from_env_str("k1:old-secret", Some("k1")).unwrap();
        let old_token = ring_v1.seal_for("legacy@example.com", aad).unwrap();

        let ring_v2 = KeyRing::from_env_str("k1:old-secret,k2:new-secret", Some("k2")).unwrap();
        let new_token = ring_v2.seal_for("current@example.com", aad).unwrap();

        assert_eq!(ring_v2.open_for(&old_token, aad).unwrap().as_str(), "legacy@example.com");
        assert_eq!(ring_v2.open_for(&new_token, aad).unwrap().as_str(), "current@example.com");
    }

    #[test]
    fn unknown_kid_rejected() {
        let ring_v1 = KeyRing::from_env_str("k1:secret1", Some("k1")).unwrap();
        let token = ring_v1.seal_for("secret", b"c1").unwrap();
        let ring_v2 = KeyRing::from_env_str("k2:secret2", Some("k2")).unwrap();
        assert!(matches!(ring_v2.open_for(&token, b"c1"), Err(QshError::UnknownKeyId(_))));
    }

    #[test]
    fn tampered_token_fails() {
        let ring = KeyRing::from_env_str("k1:secret1", Some("k1")).unwrap();
        let mut token = ring.seal_for("secret-data", b"c1").unwrap();
        let last = token.pop().unwrap();
        token.push(if last == 'A' { 'B' } else { 'A' });
        assert!(ring.open_for(&token, b"c1").is_err());
    }

    #[test]
    fn secret_sharding_roundtrip() {
        let master = b"qshrift-master-key-bytes-32-len!";
        let shards = split_secret(master, 3).unwrap();
        assert_eq!(combine_secret(&shards).unwrap().as_slice(), master);
        assert_ne!(combine_secret(&shards[..2]).unwrap().as_slice(), master);
    }
}
