use std::fs;
use std::path::Path;

use argon2::Argon2;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use ed25519_dalek::{Signature as EdSignature, Signer as EdSigner, SigningKey as EdSigningKey, Verifier as EdVerifier, VerifyingKey as EdVerifyingKey};
use fips204::ml_dsa_65;
use fips204::traits::{SerDes, Signer as MlSigner, Verifier as MlVerifier};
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
    pub verify_key: Option<SigningPublicKey>,
    pub require_signed: bool,
}

impl DecryptCredentials {
    pub fn from_sources(identity_path: Option<&Path>, passphrase: Option<String>) -> Result<Self, String> {
        Self::from_all_sources(identity_path, passphrase, None, false)
    }

    pub fn from_all_sources(
        identity_path: Option<&Path>,
        passphrase: Option<String>,
        verify_key_path: Option<&Path>,
        require_signed: bool,
    ) -> Result<Self, String> {
        let identity = match identity_path {
            Some(p) => Some(load_identity(p)?),
            None => None,
        };
        let verify_key = match verify_key_path {
            Some(p) => Some(load_signing_public(p)?),
            None => None,
        };
        Ok(Self {
            identity,
            passphrase: passphrase.filter(|s| !s.is_empty()),
            verify_key,
            require_signed,
        })
    }
}

pub const SIG_MAGIC: [u8; 4] = *b"LSIG";
pub const SIG_VERSION: u16 = 1;
const ED25519_SIG_LEN: usize = 64;
const MLDSA65_SIG_LEN: usize = 3309;
const SIG_KEY_ID_LEN: usize = 16;
const SIG_TRAILER_LEN: usize = ED25519_SIG_LEN + MLDSA65_SIG_LEN + SIG_KEY_ID_LEN + 4 + 2 + 8;
const SIG_CONTEXT: &[u8] = b"lore-hybrid-sig-mldsa65-ed25519-v1";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SigningPublicKey {
    pub algorithm: String,
    pub key_id_hex: String,
    pub ed25519_pk_hex: String,
    pub mldsa65_pk_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SigningSecretKey {
    pub algorithm: String,
    pub key_id_hex: String,
    pub ed25519_sk_hex: String,
    pub ed25519_pk_hex: String,
    pub mldsa65_sk_hex: String,
    pub mldsa65_pk_hex: String,
}

pub fn generate_signing_keypair() -> Result<(SigningSecretKey, SigningPublicKey), String> {
    let ed_sk = EdSigningKey::generate(&mut OsRng);
    let ed_pk = ed_sk.verifying_key();
    let (ml_pk, ml_sk) = ml_dsa_65::try_keygen_with_rng(&mut OsRng)
        .map_err(|_| "ML-DSA-65 keygen failed".to_string())?;

    let ed_pk_bytes = ed_pk.to_bytes();
    let ml_pk_bytes = ml_pk.into_bytes();
    let key_id = compute_signing_key_id(&ed_pk_bytes, &ml_pk_bytes);
    let key_id_hex = hex_encode(&key_id);

    let pub_key = SigningPublicKey {
        algorithm: "ML-DSA-65+Ed25519".to_string(),
        key_id_hex: key_id_hex.clone(),
        ed25519_pk_hex: hex_encode(&ed_pk_bytes),
        mldsa65_pk_hex: hex_encode(&ml_pk_bytes),
    };
    let sec_key = SigningSecretKey {
        algorithm: "ML-DSA-65+Ed25519".to_string(),
        key_id_hex,
        ed25519_sk_hex: hex_encode(&ed_sk.to_bytes()),
        ed25519_pk_hex: hex_encode(&ed_pk_bytes),
        mldsa65_sk_hex: hex_encode(&ml_sk.into_bytes()),
        mldsa65_pk_hex: hex_encode(&ml_pk_bytes),
    };
    Ok((sec_key, pub_key))
}

pub fn save_signing_keypair(
    secret_path: &Path,
    pub_path: &Path,
) -> Result<(SigningSecretKey, SigningPublicKey), String> {
    let (sec, pub_k) = generate_signing_keypair()?;
    for p in [secret_path, pub_path] {
        if let Some(parent) = p.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent).map_err(|e| e.to_string())?;
            }
        }
    }
    fs::write(secret_path, serde_json::to_string_pretty(&sec).unwrap())
        .map_err(|e| format!("Failed writing signing key '{}': {}", secret_path.display(), e))?;
    fs::write(pub_path, serde_json::to_string_pretty(&pub_k).unwrap())
        .map_err(|e| format!("Failed writing verify key '{}': {}", pub_path.display(), e))?;
    Ok((sec, pub_k))
}

pub fn load_signing_secret(path: &Path) -> Result<SigningSecretKey, String> {
    let raw = fs::read_to_string(path)
        .map_err(|e| format!("Failed reading signing key '{}': {}", path.display(), e))?;
    serde_json::from_str(&raw)
        .map_err(|e| format!("Invalid signing key JSON in '{}': {}", path.display(), e))
}

pub fn load_signing_public(path: &Path) -> Result<SigningPublicKey, String> {
    let raw = fs::read_to_string(path)
        .map_err(|e| format!("Failed reading verify key '{}': {}", path.display(), e))?;
    serde_json::from_str(&raw)
        .map_err(|e| format!("Invalid verify key JSON in '{}': {}", path.display(), e))
}

fn compute_signing_key_id(ed_pk: &[u8], ml_pk: &[u8]) -> [u8; SIG_KEY_ID_LEN] {
    use sha2::Digest;
    let mut h = Sha256::new();
    h.update(SIG_CONTEXT);
    h.update(ed_pk);
    h.update(ml_pk);
    let dig = h.finalize();
    let mut out = [0u8; SIG_KEY_ID_LEN];
    out.copy_from_slice(&dig[..SIG_KEY_ID_LEN]);
    out
}

fn pack_digest_for_sig(payload: &[u8]) -> [u8; 32] {
    use sha2::Digest;
    let mut h = Sha256::new();
    h.update(SIG_CONTEXT);
    h.update((payload.len() as u64).to_le_bytes());
    h.update(payload);
    h.finalize().into()
}

pub fn has_signature_trailer(file_bytes: &[u8]) -> Option<usize> {
    if file_bytes.len() < SIG_TRAILER_LEN {
        return None;
    }
    let tail_start = file_bytes.len() - SIG_TRAILER_LEN;
    let meta_start = file_bytes.len() - 14;
    if file_bytes[meta_start..meta_start + 4] != SIG_MAGIC {
        return None;
    }
    let ver = u16::from_le_bytes(file_bytes[meta_start + 4..meta_start + 6].try_into().unwrap());
    if ver != SIG_VERSION {
        return None;
    }
    let payload_len =
        u64::from_le_bytes(file_bytes[meta_start + 6..meta_start + 14].try_into().unwrap()) as usize;
    if payload_len == tail_start {
        Some(payload_len)
    } else {
        None
    }
}

/// Signs a `.lore` file (plaintext or `LENC` encrypted) in-place with an attached `LSIG` trailer
/// containing both Ed25519 and ML-DSA-65 (FIPS 204) signatures.
pub fn sign_lore_file(pack_path: &Path, sec: &SigningSecretKey) -> Result<String, String> {
    let raw = fs::read(pack_path)
        .map_err(|e| format!("Failed reading '{}': {}", pack_path.display(), e))?;
    let payload = match has_signature_trailer(&raw) {
        Some(plen) => &raw[..plen],
        None => raw.as_slice(),
    };

    let ed_sk_bytes = hex_decode_exact::<32>(&sec.ed25519_sk_hex, "ed25519_sk_hex")?;
    let ed_sk = EdSigningKey::from_bytes(&ed_sk_bytes);

    let ml_sk_vec = hex_decode_vec(&sec.mldsa65_sk_hex, "mldsa65_sk_hex")?;
    let ml_sk_arr: [u8; 4032] = ml_sk_vec
        .try_into()
        .map_err(|_| "Invalid ML-DSA-65 secret key length".to_string())?;
    let ml_sk = ml_dsa_65::PrivateKey::try_from_bytes(ml_sk_arr)
        .map_err(|_| "Failed decoding ML-DSA-65 secret key".to_string())?;

    let key_id = hex_decode_exact::<SIG_KEY_ID_LEN>(&sec.key_id_hex, "key_id_hex")?;
    let digest = pack_digest_for_sig(payload);

    let ed_sig = ed_sk.sign(&digest).to_bytes();
    let ml_sig = ml_sk
        .try_sign_with_rng(&mut OsRng, &digest, SIG_CONTEXT)
        .map_err(|_| "ML-DSA-65 signing failed".to_string())?;

    let mut signed_bytes = Vec::with_capacity(payload.len() + SIG_TRAILER_LEN);
    signed_bytes.extend_from_slice(payload);
    signed_bytes.extend_from_slice(&ed_sig);
    signed_bytes.extend_from_slice(&ml_sig);
    signed_bytes.extend_from_slice(&key_id);
    signed_bytes.extend_from_slice(&SIG_MAGIC);
    signed_bytes.extend_from_slice(&SIG_VERSION.to_le_bytes());
    signed_bytes.extend_from_slice(&(payload.len() as u64).to_le_bytes());

    let tmp = pack_path.with_extension("lore.sigtmp");
    fs::write(&tmp, &signed_bytes).map_err(|e| e.to_string())?;
    if pack_path.exists() {
        let _ = fs::remove_file(pack_path);
    }
    fs::rename(&tmp, pack_path).map_err(|e| e.to_string())?;
    Ok(sec.key_id_hex.clone())
}

/// Strips any `LSIG` trailer and verifies both Ed25519 and ML-DSA-65 signatures if `verify_key` or `require_signed` is set.
/// Returns `(payload_slice, is_signed, signature_verified)`.
pub fn split_and_verify_signature<'a>(
    file_bytes: &'a [u8],
    verify_key: Option<&SigningPublicKey>,
    require_signed: bool,
) -> Result<(&'a [u8], bool, Option<bool>), String> {
    let Some(plen) = has_signature_trailer(file_bytes) else {
        if require_signed || verify_key.is_some() {
            return Err("Pack is unsigned, but signature verification is required".to_string());
        }
        return Ok((file_bytes, false, None));
    };

    let payload = &file_bytes[..plen];
    let trailer = &file_bytes[plen..];

    let Some(pub_k) = verify_key else {
        if require_signed {
            return Err("Pack is signed, but no verify key (--verify-key) was provided".to_string());
        }
        return Ok((payload, true, None));
    };

    let ed_sig_bytes: [u8; ED25519_SIG_LEN] = trailer[0..ED25519_SIG_LEN].try_into().unwrap();
    let ml_sig_bytes: [u8; MLDSA65_SIG_LEN] =
        trailer[ED25519_SIG_LEN..ED25519_SIG_LEN + MLDSA65_SIG_LEN]
            .try_into()
            .unwrap();
    let key_id_bytes =
        &trailer[ED25519_SIG_LEN + MLDSA65_SIG_LEN..ED25519_SIG_LEN + MLDSA65_SIG_LEN + SIG_KEY_ID_LEN];

    let expected_id = hex_decode_exact::<SIG_KEY_ID_LEN>(&pub_k.key_id_hex, "key_id_hex")?;
    if key_id_bytes != expected_id {
        return Err("Pack signature key ID does not match --verify-key".to_string());
    }

    let ed_pk_bytes = hex_decode_exact::<32>(&pub_k.ed25519_pk_hex, "ed25519_pk_hex")?;
    let ed_pk = EdVerifyingKey::from_bytes(&ed_pk_bytes)
        .map_err(|_| "Invalid Ed25519 verifying key".to_string())?;
    let ed_sig = EdSignature::from_bytes(&ed_sig_bytes);

    let ml_pk_vec = hex_decode_vec(&pub_k.mldsa65_pk_hex, "mldsa65_pk_hex")?;
    let ml_pk_arr: [u8; 1952] = ml_pk_vec
        .try_into()
        .map_err(|_| "Invalid ML-DSA-65 public key length".to_string())?;
    let ml_pk = ml_dsa_65::PublicKey::try_from_bytes(ml_pk_arr)
        .map_err(|_| "Failed decoding ML-DSA-65 public key".to_string())?;

    let digest = pack_digest_for_sig(payload);
    if ed_pk.verify(&digest, &ed_sig).is_err() {
        return Err("Ed25519 pack signature verification FAILED (pack tampered or wrong key)".to_string());
    }
    if !ml_pk.verify(&digest, &ml_sig_bytes, SIG_CONTEXT) {
        return Err("ML-DSA-65 post-quantum signature verification FAILED (pack tampered or wrong key)".to_string());
    }

    Ok((payload, true, Some(true)))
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
