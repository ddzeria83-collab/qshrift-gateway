use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use blake3::Hasher;
use chacha20poly1305::{
    aead::{Aead, KeyInit},
    ChaCha20Poly1305, Nonce,
};
use rand::RngCore;
use zeroize::Zeroizing;

const MAGIC: &[u8; 4] = b"QSH1";
const ALGO_CHACHA20_BLAKE3: u8 = 0x01;
const PREFIX: &str = "q.qsh:";

fn derive_key(password: &str, salt: &[u8; 16]) -> Zeroizing<[u8; 32]> {
    let mut hasher = Hasher::new();
    hasher.update(MAGIC);
    hasher.update(salt);
    hasher.update(password.as_bytes());
    let hash = hasher.finalize();
    Zeroizing::new(*hash.as_bytes())
}

pub fn seal_qsh(plaintext: &str, master_secret: &str) -> Result<String, &'static str> {
    let mut salt = [0u8; 16];
    let mut nonce_bytes = [0u8; 12];
    let mut rng = rand::thread_rng();
    rng.fill_bytes(&mut salt);
    rng.fill_bytes(&mut nonce_bytes);

    let key = derive_key(master_secret, &salt);
    let cipher = ChaCha20Poly1305::new(key.as_ref().into());
    let nonce = Nonce::from_slice(&nonce_bytes);

    let ciphertext = cipher
        .encrypt(nonce, plaintext.as_bytes())
        .map_err(|_| "Encryption failed")?;

    let mut packet = Vec::with_capacity(4 + 1 + 12 + 16 + ciphertext.len());
    packet.extend_from_slice(MAGIC);
    packet.push(ALGO_CHACHA20_BLAKE3);
    packet.extend_from_slice(&nonce_bytes);
    packet.extend_from_slice(&salt);
    packet.extend_from_slice(&ciphertext);

    Ok(format!("{}{}", PREFIX, BASE64.encode(&packet)))
}

pub fn open_qsh(qsh_token: &str, master_secret: &str) -> Result<Zeroizing<String>, &'static str> {
    let b64 = qsh_token
        .strip_prefix(PREFIX)
        .ok_or("Invalid q.qsh prefix")?;
    let packet = BASE64.decode(b64).map_err(|_| "Invalid base64 encoding")?;

    if packet.len() < 33 || &packet[0..4] != MAGIC {
        return Err("Invalid QSH1 header");
    }
    if packet[4] != ALGO_CHACHA20_BLAKE3 {
        return Err("Unsupported algorithm ID");
    }

    let nonce_bytes = &packet[5..17];
    let mut salt = [0u8; 16];
    salt.copy_from_slice(&packet[17..33]);
    let ciphertext = &packet[33..];

    let key = derive_key(master_secret, &salt);
    let cipher = ChaCha20Poly1305::new(key.as_ref().into());
    let nonce = Nonce::from_slice(nonce_bytes);

    let plaintext_bytes = cipher
        .decrypt(nonce, ciphertext)
        .map_err(|_| "Decryption failed or tampered data")?;

    let plaintext = String::from_utf8(plaintext_bytes).map_err(|_| "Invalid UTF-8")?;
    Ok(Zeroizing::new(plaintext))
}
