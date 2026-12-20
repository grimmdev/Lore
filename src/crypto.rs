use std::fs;
use std::path::Path;

use argon2::Argon2;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use hkdf::Hkdf;
use ml_kem::kem::{Decapsulate, Encapsulate};
use ml_kem::{Encoded, EncodedSizeUser, KemCore, MlKem768};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use x25519_dalek::{EphemeralSecret, PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};

pub const ENC_MAGIC: [u8; 4] = *b"LENC";
pub const ENC_VERSION: u16 = 1;
const MODE_HYBRID_PQC: u8 = 1;
const MODE_PASSPHRASE: u8 = 2;
const MLKEM768_CT_LEN: usize = 1088;
const HYBRID_INFO: &[u8] = b"lore-pqc-hybrid-mlkem768-x25519-v1";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HybridPublicKey {
    pub algorithm: String,
    pub x25519_pk_hex: String,
    pub mlkem768_ek_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HybridIdentity {
    pub algorithm: String,
    pub x25519_sk_hex: String,
    pub x25519_pk_hex: String,
    pub mlkem768_dk_hex: String,
}

#[derive(Debug, Clone)]
pub enum EncryptTarget {
    HybridPublicKey(HybridPublicKey),
    Passphrase(String),
}

#[derive(Debug, Clone, Default)]
pub struct DecryptCredentials {
    pub identity: Option<HybridIdentity>,
    pub passphrase: Option<String>,
}

impl DecryptCredentials {
    pub fn from_sources(identity_path: Option<&Path>, passphrase: Option<String>) -> Result<Self, String> {
        let identity = match identity_path {
            Some(p) => Some(load_identity(p)?),
            None => None,
        };
        Ok(Self {
            identity,
            passphrase: passphrase.filter(|s| !s.is_empty()),
        })
    }
}

/// Generates a hybrid Post-Quantum (ML-KEM-768) + Traditional (X25519) keypair.
pub fn generate_hybrid_keypair() -> (HybridIdentity, HybridPublicKey) {
    let x_sk = X25519StaticSecret::random_from_rng(OsRng);
    let x_pk = X25519PublicKey::from(&x_sk);
    let (dk, ek) = MlKem768::generate(&mut OsRng);

    let x_pk_hex = hex_encode(x_pk.as_bytes());
    let x_sk_hex = hex_encode(&x_sk.to_bytes());
    let ek_bytes = ek.as_bytes();
    let dk_bytes = dk.as_bytes();

    let pub_key = HybridPublicKey {
        algorithm: "ML-KEM-768+X25519".to_string(),
        x25519_pk_hex: x_pk_hex.clone(),
        mlkem768_ek_hex: hex_encode(ek_bytes.as_slice()),
    };
    let identity = HybridIdentity {
        algorithm: "ML-KEM-768+X25519".to_string(),
        x25519_sk_hex: x_sk_hex,
        x25519_pk_hex: x_pk_hex,
        mlkem768_dk_hex: hex_encode(dk_bytes.as_slice()),
    };
    (identity, pub_key)
}

pub fn save_keypair(identity_path: &Path, pub_path: &Path) -> Result<(HybridIdentity, HybridPublicKey), String> {
    let (identity, pub_key) = generate_hybrid_keypair();
    if let Some(parent) = identity_path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
    }
    if let Some(parent) = pub_path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
    }
    let id_json = serde_json::to_string_pretty(&identity).map_err(|e| e.to_string())?;
    let pub_json = serde_json::to_string_pretty(&pub_key).map_err(|e| e.to_string())?;
    fs::write(identity_path, id_json)
        .map_err(|e| format!("Failed writing secret identity '{}': {}", identity_path.display(), e))?;
    fs::write(pub_path, pub_json)
        .map_err(|e| format!("Failed writing public key '{}': {}", pub_path.display(), e))?;
    Ok((identity, pub_key))
}

pub fn load_public_key(path: &Path) -> Result<HybridPublicKey, String> {
    let raw = fs::read_to_string(path)
        .map_err(|e| format!("Failed reading public key '{}': {}", path.display(), e))?;
    serde_json::from_str(&raw)
        .map_err(|e| format!("Invalid public key JSON in '{}': {}", path.display(), e))
}

pub fn load_identity(path: &Path) -> Result<HybridIdentity, String> {
    let raw = fs::read_to_string(path)
        .map_err(|e| format!("Failed reading identity key '{}': {}", path.display(), e))?;
    serde_json::from_str(&raw)
        .map_err(|e| format!("Invalid identity key JSON in '{}': {}", path.display(), e))
}

pub fn is_encrypted_envelope(bytes: &[u8]) -> bool {
    bytes.len() >= 4 && bytes[0..4] == ENC_MAGIC
}

/// Encrypts a `.lore` payload using either Hybrid ML-KEM-768+X25519 or Argon2id+XChaCha20-Poly1305.
pub fn encrypt_lore_bytes(plaintext: &[u8], target: &EncryptTarget) -> Result<Vec<u8>, String> {
    let mut nonce_bytes = [0u8; 24];
    OsRng.fill_bytes(&mut nonce_bytes);

    let (header, key) = match target {
        EncryptTarget::HybridPublicKey(pub_key) => {
            let x_pk_bytes = hex_decode_exact::<32>(&pub_key.x25519_pk_hex, "x25519_pk_hex")?;
            let recipient_x_pk = X25519PublicKey::from(x_pk_bytes);

            let ek_vec = hex_decode_vec(&pub_key.mlkem768_ek_hex, "mlkem768_ek_hex")?;
            type Ek = <MlKem768 as KemCore>::EncapsulationKey;
            let ek_encoded = Encoded::<Ek>::try_from(ek_vec.as_slice())
                .map_err(|_| "Invalid ML-KEM-768 encapsulation key length".to_string())?;
            let ek = Ek::from_bytes(&ek_encoded);

            let eph_sk = EphemeralSecret::random_from_rng(OsRng);
            let eph_pk = X25519PublicKey::from(&eph_sk);
            let x_ss = eph_sk.diffie_hellman(&recipient_x_pk);

            let (ml_ct, ml_ss) = ek
                .encapsulate(&mut OsRng)
                .map_err(|_| "ML-KEM-768 encapsulation failed".to_string())?;

            let cek = combine_hybrid_secrets(
                ml_ss.as_slice(),
                x_ss.as_bytes(),
                eph_pk.as_bytes(),
                recipient_x_pk.as_bytes(),
            )?;

            let mut hdr = Vec::with_capacity(8 + 32 + MLKEM768_CT_LEN + 24);
            hdr.extend_from_slice(&ENC_MAGIC);
            hdr.extend_from_slice(&ENC_VERSION.to_le_bytes());
            hdr.push(MODE_HYBRID_PQC);
            hdr.push(0);
            hdr.extend_from_slice(eph_pk.as_bytes());
            hdr.extend_from_slice(ml_ct.as_slice());
            hdr.extend_from_slice(&nonce_bytes);
            (hdr, cek)
        }
        EncryptTarget::Passphrase(pass) => {
            if pass.is_empty() {
                return Err("Encryption passphrase cannot be empty".to_string());
            }
            let mut salt = [0u8; 16];
            OsRng.fill_bytes(&mut salt);
            let cek = derive_passphrase_key(pass, &salt)?;

            let mut hdr = Vec::with_capacity(8 + 16 + 24);
            hdr.extend_from_slice(&ENC_MAGIC);
            hdr.extend_from_slice(&ENC_VERSION.to_le_bytes());
            hdr.push(MODE_PASSPHRASE);
            hdr.push(0);
            hdr.extend_from_slice(&salt);
            hdr.extend_from_slice(&nonce_bytes);
            (hdr, cek)
        }
    };

    let cipher = XChaCha20Poly1305::new((&key).into());
    let nonce = XNonce::from_slice(&nonce_bytes);
    let ciphertext = cipher
        .encrypt(
            nonce,
            Payload {
                msg: plaintext,
                aad: &header,
            },
        )
        .map_err(|_| "XChaCha20-Poly1305 encryption failed".to_string())?;

    let mut out = Vec::with_capacity(header.len() + ciphertext.len());
    out.extend_from_slice(&header);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

/// Decrypts an encrypted `.lore` envelope in-memory, verifying AEAD integrity and AAD header binding.
pub fn decrypt_lore_bytes(envelope: &[u8], creds: &DecryptCredentials) -> Result<Vec<u8>, String> {
    if envelope.len() < 8 || envelope[0..4] != ENC_MAGIC {
        return Err("Not a valid encrypted .lore envelope".to_string());
    }
    let version = u16::from_le_bytes(envelope[4..6].try_into().unwrap());
    if version != ENC_VERSION {
        return Err(format!("Unsupported encrypted .lore version {}", version));
    }
    let mode = envelope[6];

    let (hdr_len, nonce_start, key) = match mode {
        MODE_HYBRID_PQC => {
            let hdr_len = 8 + 32 + MLKEM768_CT_LEN + 24;
            if envelope.len() < hdr_len + 16 {
                return Err("Truncated hybrid-PQC .lore envelope".to_string());
            }
            let identity = creds.identity.as_ref().ok_or_else(|| {
                "Encrypted .lore pack requires a hybrid PQC identity key (--identity / LORE_IDENTITY)"
                    .to_string()
            })?;

            let x_sk_bytes = hex_decode_exact::<32>(&identity.x25519_sk_hex, "x25519_sk_hex")?;
            let x_sk = X25519StaticSecret::from(x_sk_bytes);
            let x_pk = X25519PublicKey::from(&x_sk);

            let dk_vec = hex_decode_vec(&identity.mlkem768_dk_hex, "mlkem768_dk_hex")?;
            type Dk = <MlKem768 as KemCore>::DecapsulationKey;
            let dk_encoded = Encoded::<Dk>::try_from(dk_vec.as_slice())
                .map_err(|_| "Invalid ML-KEM-768 decapsulation key length".to_string())?;
            let dk = Dk::from_bytes(&dk_encoded);

            let eph_pk_bytes: [u8; 32] = envelope[8..40].try_into().unwrap();
            let eph_pk = X25519PublicKey::from(eph_pk_bytes);
            let x_ss = x_sk.diffie_hellman(&eph_pk);

            let ml_ct_slice = &envelope[40..40 + MLKEM768_CT_LEN];
            let ml_ct = ml_kem::Ciphertext::<MlKem768>::try_from(ml_ct_slice)
                .map_err(|_| "Invalid ML-KEM-768 ciphertext".to_string())?;
            let ml_ss = dk
                .decapsulate(&ml_ct)
                .map_err(|_| "ML-KEM-768 decapsulation failed".to_string())?;

            let cek = combine_hybrid_secrets(
                ml_ss.as_slice(),
                x_ss.as_bytes(),
                eph_pk.as_bytes(),
                x_pk.as_bytes(),
            )?;
            (hdr_len, 8 + 32 + MLKEM768_CT_LEN, cek)
        }
        MODE_PASSPHRASE => {
            let hdr_len = 8 + 16 + 24;
            if envelope.len() < hdr_len + 16 {
                return Err("Truncated passphrase-encrypted .lore envelope".to_string());
            }
            let pass = creds.passphrase.as_deref().ok_or_else(|| {
                "Encrypted .lore pack requires a passphrase (--passphrase / LORE_PASSPHRASE)"
                    .to_string()
            })?;
            let salt = &envelope[8..24];
            let cek = derive_passphrase_key(pass, salt)?;
            (hdr_len, 24, cek)
        }
        other => {
            return Err(format!("Unsupported .lore encryption mode {}", other));
        }
    };

    let header = &envelope[..hdr_len];
    let nonce = XNonce::from_slice(&envelope[nonce_start..nonce_start + 24]);
    let ciphertext = &envelope[hdr_len..];

    let cipher = XChaCha20Poly1305::new((&key).into());
    cipher
        .decrypt(
            nonce,
            Payload {
                msg: ciphertext,
                aad: header,
            },
        )
        .map_err(|_| {
            "Decryption failed (wrong key/passphrase or corrupted/tampered .lore pack)".to_string()
        })
}

fn combine_hybrid_secrets(
    ml_kem_ss: &[u8],
    x25519_ss: &[u8],
    eph_x_pk: &[u8],
    rec_x_pk: &[u8],
) -> Result<[u8; 32], String> {
    let mut ikm = Vec::with_capacity(ml_kem_ss.len() + x25519_ss.len() + 64);
    ikm.extend_from_slice(ml_kem_ss);
    ikm.extend_from_slice(x25519_ss);
    ikm.extend_from_slice(eph_x_pk);
    ikm.extend_from_slice(rec_x_pk);

    let hk = Hkdf::<Sha256>::new(None, &ikm);
    let mut okm = [0u8; 32];
    hk.expand(HYBRID_INFO, &mut okm)
        .map_err(|_| "HKDF-SHA256 key expansion failed".to_string())?;
    Ok(okm)
}

fn derive_passphrase_key(passphrase: &str, salt: &[u8]) -> Result<[u8; 32], String> {
    let mut out = [0u8; 32];
    Argon2::default()
        .hash_password_into(passphrase.as_bytes(), salt, &mut out)
        .map_err(|e| format!("Argon2id key derivation failed: {}", e))?;
    Ok(out)
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0F) as usize] as char);
    }
    s
}

fn hex_decode_vec(s: &str, field: &str) -> Result<Vec<u8>, String> {
    let clean = s.trim();
    if clean.len() % 2 != 0 {
        return Err(format!("Invalid hex length for '{}'", field));
    }
    let mut out = Vec::with_capacity(clean.len() / 2);
    let bytes = clean.as_bytes();
    for i in (0..bytes.len()).step_by(2) {
        let hi = hex_nibble(bytes[i]).ok_or_else(|| format!("Invalid hex in '{}'", field))?;
        let lo = hex_nibble(bytes[i + 1]).ok_or_else(|| format!("Invalid hex in '{}'", field))?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn hex_decode_exact<const N: usize>(s: &str, field: &str) -> Result<[u8; N], String> {
    let v = hex_decode_vec(s, field)?;
    v.try_into()
        .map_err(|_| format!("Expected {} bytes for '{}'", N, field))
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}
