//! Cryptographic utilities: canonical signing formats, signature verification, and envelope checks.

use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine;
use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair, UnparsedPublicKey, ED25519};
use sha2::{Digest, Sha256};
use shellumi_server_protocol::EncryptedEnvelope;
use thiserror::Error;
use uuid::Uuid;

pub const SALT_LEN: usize = 16;
pub const NONCE_LEN: usize = 12;
pub const GCM_TAG_LEN: usize = 16;
pub const MIN_KDF_ITERATIONS: u32 = 10_000;

#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("Invalid base64 encoding: {0}")]
    InvalidBase64(String),

    #[error("Invalid public key length: expected 32 bytes, got {0}")]
    InvalidPublicKeyLength(usize),

    #[error("Invalid signature length: expected 64 bytes, got {0}")]
    InvalidSignatureLength(usize),

    #[error("Signature verification failed: {0}")]
    SignatureVerificationFailed(String),

    #[error("Invalid salt length: expected {SALT_LEN} bytes, got {0}")]
    InvalidSaltLength(usize),

    #[error("Invalid nonce length: expected {NONCE_LEN} bytes, got {0}")]
    InvalidNonceLength(usize),

    #[error("Ciphertext too small: expected at least {GCM_TAG_LEN} bytes, got {0}")]
    CiphertextTooSmall(usize),

    #[error("Ciphertext too large: max {max_bytes} bytes, got {actual_bytes} bytes")]
    CiphertextTooLarge {
        max_bytes: usize,
        actual_bytes: usize,
    },

    #[error("KDF iterations too low: minimum {MIN_KDF_ITERATIONS}, got {0}")]
    KdfIterationsTooLow(u32),

    #[error("Unsupported cryptographic suite: {0}")]
    UnsupportedSuite(String),

    #[error("Key generation failed: {0}")]
    KeyGen(String),
}

/// Bind an epoch-one self-wrap to this vault and this enrolled signing device.
pub fn initial_team_vault_key_preimage(
    vault_id: Uuid,
    device_id: Uuid,
    wrapped_dek: &str,
    ephemeral_key: &str,
) -> Result<Vec<u8>, CryptoError> {
    // AES-GCM: 12-byte nonce, 32-byte DEK, 16-byte tag.
    if wrapped_dek.len() != 80 || ephemeral_key.len() != 44 {
        return Err(CryptoError::KeyGen(
            "Invalid initial key envelope length".into(),
        ));
    }
    let decode = |encoded| {
        BASE64_STANDARD
            .decode(encoded)
            .map_err(|_| CryptoError::KeyGen("Invalid initial key envelope encoding".into()))
    };
    let wrapped = decode(wrapped_dek)?;
    let ephemeral = decode(ephemeral_key)?;
    if wrapped.len() != 60 || ephemeral.len() != 32 || ephemeral.iter().all(|byte| *byte == 0) {
        return Err(CryptoError::KeyGen(
            "Invalid initial key envelope shape".into(),
        ));
    }
    let mut result = b"shellumi-stable-team-key-bootstrap-v1\0".to_vec();
    result.extend_from_slice(vault_id.as_bytes());
    result.extend_from_slice(device_id.as_bytes());
    result.extend_from_slice(&wrapped);
    result.extend_from_slice(&ephemeral);
    Ok(result)
}

/// Bind a member key grant to the vault, active epoch, and both enrolled devices.
pub fn member_device_key_preimage(
    vault: Uuid,
    epoch: u32,
    sender: Uuid,
    recipient: Uuid,
    wrapped_dek: &str,
    ephemeral_key: &str,
) -> Result<Vec<u8>, CryptoError> {
    if vault.is_nil() || epoch == 0 || sender.is_nil() || recipient.is_nil() || sender == recipient
    {
        return Err(CryptoError::KeyGen(
            "Invalid member key envelope scope".into(),
        ));
    }
    if wrapped_dek.len() != 80 || ephemeral_key.len() != 44 {
        return Err(CryptoError::KeyGen(
            "Invalid member key envelope length".into(),
        ));
    }
    let decode = |encoded| {
        BASE64_STANDARD
            .decode(encoded)
            .map_err(|_| CryptoError::KeyGen("Invalid member key envelope encoding".into()))
    };
    let wrapped = decode(wrapped_dek)?;
    let ephemeral = decode(ephemeral_key)?;
    if wrapped.len() != 60 || ephemeral.len() != 32 || ephemeral.iter().all(|byte| *byte == 0) {
        return Err(CryptoError::KeyGen(
            "Invalid member key envelope shape".into(),
        ));
    }
    let mut result = b"shellumi-stable-team-member-key-v1\0".to_vec();
    result.extend_from_slice(vault.as_bytes());
    result.extend_from_slice(&epoch.to_be_bytes());
    result.extend_from_slice(sender.as_bytes());
    result.extend_from_slice(recipient.as_bytes());
    result.extend_from_slice(&wrapped);
    result.extend_from_slice(&ephemeral);
    Ok(result)
}

/// Generates unambiguous length-prefixed binary preimage encoding for a mutation signature.
#[allow(clippy::too_many_arguments)]
pub fn canonical_mutation_preimage_bytes(
    vault_id: Uuid,
    object_id: &str,
    entity_type: &str,
    expected_revision: u64,
    deleted: bool,
    key_epoch: u32,
    device_counter: u64,
    ciphertext_digest: &str,
) -> Vec<u8> {
    let mut buf = Vec::with_capacity(128);
    buf.extend_from_slice(b"shellumi-v1-mutation\0");
    buf.extend_from_slice(vault_id.as_bytes());
    buf.extend_from_slice(&(object_id.len() as u32).to_be_bytes());
    buf.extend_from_slice(object_id.as_bytes());
    buf.extend_from_slice(&(entity_type.len() as u32).to_be_bytes());
    buf.extend_from_slice(entity_type.as_bytes());
    buf.extend_from_slice(&expected_revision.to_be_bytes());
    buf.push(if deleted { 1 } else { 0 });
    buf.extend_from_slice(&key_epoch.to_be_bytes());
    buf.extend_from_slice(&device_counter.to_be_bytes());
    buf.extend_from_slice(&(ciphertext_digest.len() as u32).to_be_bytes());
    buf.extend_from_slice(ciphertext_digest.as_bytes());
    buf
}

/// Generates the canonical UTF-8 preimage string for a mutation signature per ADR 0003.
#[allow(clippy::too_many_arguments)]
pub fn canonical_mutation_preimage(
    vault_id: Uuid,
    object_id: &str,
    entity_type: &str,
    expected_revision: u64,
    deleted: bool,
    key_epoch: u32,
    device_counter: u64,
    ciphertext_digest: &str,
) -> String {
    format!(
        "shellumi-v1-mutation:{}:{}:{}:{}:{}:{}:{}:{}",
        vault_id,
        object_id,
        entity_type,
        expected_revision,
        deleted,
        key_epoch,
        device_counter,
        ciphertext_digest
    )
}

/// Computes a hex-encoded SHA-256 digest of the canonical ciphertext envelope.
/// Binds suite, nonce, salt, kdf_iterations, associated_data, and ciphertext.
/// Returns an empty string for tombstones with no envelope.
pub fn compute_ciphertext_digest(envelope: Option<&EncryptedEnvelope>) -> String {
    match envelope {
        Some(env) => {
            let mut hasher = Sha256::new();
            hasher.update(b"shellumi-envelope-v1\0");
            hasher.update((env.suite.len() as u32).to_be_bytes());
            hasher.update(env.suite.as_bytes());
            hasher.update((env.nonce.len() as u32).to_be_bytes());
            hasher.update(env.nonce.as_bytes());
            hasher.update((env.salt.len() as u32).to_be_bytes());
            hasher.update(env.salt.as_bytes());
            hasher.update(env.kdf_iterations.to_be_bytes());
            hasher.update((env.associated_data.len() as u32).to_be_bytes());
            hasher.update(env.associated_data.as_bytes());
            hasher.update((env.ciphertext.len() as u32).to_be_bytes());
            hasher.update(env.ciphertext.as_bytes());
            hex::encode(hasher.finalize())
        }
        None => String::new(),
    }
}

/// Validates the structure and limits of an `EncryptedEnvelope`.
pub fn validate_envelope(
    envelope: &EncryptedEnvelope,
    max_record_bytes: usize,
) -> Result<(), CryptoError> {
    let nonce_bytes = BASE64_STANDARD
        .decode(&envelope.nonce)
        .map_err(|e| CryptoError::InvalidBase64(e.to_string()))?;
    if nonce_bytes.len() != NONCE_LEN {
        return Err(CryptoError::InvalidNonceLength(nonce_bytes.len()));
    }

    let ciphertext_bytes = BASE64_STANDARD
        .decode(&envelope.ciphertext)
        .map_err(|e| CryptoError::InvalidBase64(e.to_string()))?;
    if ciphertext_bytes.len() < GCM_TAG_LEN {
        return Err(CryptoError::CiphertextTooSmall(ciphertext_bytes.len()));
    }
    if ciphertext_bytes.len() > max_record_bytes {
        return Err(CryptoError::CiphertextTooLarge {
            max_bytes: max_record_bytes,
            actual_bytes: ciphertext_bytes.len(),
        });
    }

    // Direct-DEK record envelope: suite is aes256gcm_dek_v1 or no KDF/salt
    if envelope.suite == "aes256gcm_dek_v1"
        && envelope.kdf_iterations == 0
        && envelope.salt.is_empty()
    {
        return Ok(());
    }

    // Passphrase/recovery envelope: validate salt and iterations
    if envelope.suite == "argon2id_aes256gcm_legacy"
        || envelope.kdf_iterations > 0
        || !envelope.salt.is_empty()
    {
        if envelope.kdf_iterations < MIN_KDF_ITERATIONS {
            return Err(CryptoError::KdfIterationsTooLow(envelope.kdf_iterations));
        }
        let salt_bytes = BASE64_STANDARD
            .decode(&envelope.salt)
            .map_err(|e| CryptoError::InvalidBase64(e.to_string()))?;
        if salt_bytes.len() != SALT_LEN {
            return Err(CryptoError::InvalidSaltLength(salt_bytes.len()));
        }
        return Ok(());
    }

    if envelope.suite == "aes256gcm_dek_v1" {
        return Ok(());
    }

    Err(CryptoError::UnsupportedSuite(envelope.suite.clone()))
}

/// Verifies a base64-encoded challenge signature against a device's Ed25519 signing public key.
pub fn verify_device_challenge(
    public_key_b64: &str,
    challenge_nonce: &str,
    signature_b64: &str,
) -> Result<(), CryptoError> {
    let message = format!("shellumi-device-challenge:{challenge_nonce}");
    if verify_device_signature(public_key_b64, message.as_bytes(), signature_b64).is_ok() {
        return Ok(());
    }
    verify_device_signature(public_key_b64, challenge_nonce.as_bytes(), signature_b64)
}

/// Generates a secure random 32-byte hex challenge nonce.
pub fn generate_challenge_nonce() -> String {
    use ring::rand::SecureRandom;
    let rng = SystemRandom::new();
    let mut bytes = [0u8; 32];
    rng.fill(&mut bytes).expect("system randomness");
    hex::encode(bytes)
}

/// Computes SHA-256 key fingerprint (hex encoded) for a public key.
pub fn compute_key_fingerprint(public_key_b64: &str) -> Result<String, CryptoError> {
    let bytes = BASE64_STANDARD
        .decode(public_key_b64)
        .map_err(|e| CryptoError::InvalidBase64(e.to_string()))?;
    if bytes.len() != 32 {
        return Err(CryptoError::InvalidPublicKeyLength(bytes.len()));
    }
    let mut hasher = Sha256::new();
    hasher.update(&bytes);
    Ok(hex::encode(hasher.finalize()))
}

/// Verifies a base64-encoded Ed25519 signature against a base64-encoded public key.
pub fn verify_device_signature(
    public_key_b64: &str,
    message: &[u8],
    signature_b64: &str,
) -> Result<(), CryptoError> {
    let pk_bytes = BASE64_STANDARD
        .decode(public_key_b64)
        .map_err(|e| CryptoError::InvalidBase64(e.to_string()))?;
    if pk_bytes.len() != 32 {
        return Err(CryptoError::InvalidPublicKeyLength(pk_bytes.len()));
    }

    let sig_bytes = BASE64_STANDARD
        .decode(signature_b64)
        .map_err(|e| CryptoError::InvalidBase64(e.to_string()))?;
    if sig_bytes.len() != 64 {
        return Err(CryptoError::InvalidSignatureLength(sig_bytes.len()));
    }

    let peer_public_key = UnparsedPublicKey::new(&ED25519, &pk_bytes);
    peer_public_key
        .verify(message, &sig_bytes)
        .map_err(|e| CryptoError::SignatureVerificationFailed(e.to_string()))
}

/// Generates a test Ed25519 keypair and its base64-encoded public key.
pub fn generate_test_ed25519_keypair() -> Result<(Ed25519KeyPair, String), CryptoError> {
    let rng = SystemRandom::new();
    let pkcs8_bytes =
        Ed25519KeyPair::generate_pkcs8(&rng).map_err(|e| CryptoError::KeyGen(e.to_string()))?;
    let key_pair = Ed25519KeyPair::from_pkcs8(pkcs8_bytes.as_ref())
        .map_err(|e| CryptoError::KeyGen(e.to_string()))?;
    let public_key_b64 = BASE64_STANDARD.encode(key_pair.public_key().as_ref());
    Ok((key_pair, public_key_b64))
}

/// Signs a message with an Ed25519 keypair, returning a base64-encoded signature.
pub fn sign_message(keypair: &Ed25519KeyPair, message: &[u8]) -> String {
    let signature = keypair.sign(message);
    BASE64_STANDARD.encode(signature.as_ref())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_canonical_preimage_formatting() {
        let vault_id = Uuid::new_v4();
        let preimage = canonical_mutation_preimage(
            vault_id,
            "host-123",
            "host",
            5,
            false,
            1,
            42,
            "abcdef123456",
        );
        let expected = format!(
            "shellumi-v1-mutation:{}:host-123:host:5:false:1:42:abcdef123456",
            vault_id
        );
        assert_eq!(preimage, expected);
    }

    #[test]
    fn test_signature_verification_success_and_tamper_rejection() {
        let (keypair, public_key_b64) = generate_test_ed25519_keypair().unwrap();
        let message = b"shellumi canonical mutation test payload";
        let signature_b64 = sign_message(&keypair, message);

        // Verification should succeed
        assert!(verify_device_signature(&public_key_b64, message, &signature_b64).is_ok());

        // Verification must fail if message is tampered
        let tampered_message = b"shellumi canonical mutation test payload tampered";
        assert!(
            verify_device_signature(&public_key_b64, tampered_message, &signature_b64).is_err()
        );

        // Verification must fail if signature is invalid
        let invalid_sig = BASE64_STANDARD.encode([0u8; 64]);
        assert!(verify_device_signature(&public_key_b64, message, &invalid_sig).is_err());
    }

    #[test]
    fn test_envelope_validation() {
        let legacy_envelope = EncryptedEnvelope {
            format_version: 1,
            suite: "argon2id_aes256gcm_legacy".to_string(),
            key_epoch: 1,
            salt: BASE64_STANDARD.encode([1u8; SALT_LEN]),
            nonce: BASE64_STANDARD.encode([2u8; NONCE_LEN]),
            ciphertext: BASE64_STANDARD.encode(vec![3u8; 100]),
            associated_data: "host:001".to_string(),
            kdf_iterations: 600_000,
        };

        assert!(validate_envelope(&legacy_envelope, 1024).is_ok());

        // Direct-DEK envelope (no salt, no kdf_iterations)
        let direct_dek_envelope = EncryptedEnvelope {
            format_version: 1,
            suite: "aes256gcm_dek_v1".to_string(),
            key_epoch: 1,
            salt: String::new(),
            nonce: BASE64_STANDARD.encode([4u8; NONCE_LEN]),
            ciphertext: BASE64_STANDARD.encode(vec![5u8; 64]),
            associated_data: String::new(),
            kdf_iterations: 0,
        };
        assert!(validate_envelope(&direct_dek_envelope, 1024).is_ok());

        // Too low iterations on legacy envelope
        let mut low_iter = legacy_envelope.clone();
        low_iter.kdf_iterations = 100;
        assert!(matches!(
            validate_envelope(&low_iter, 1024),
            Err(CryptoError::KdfIterationsTooLow(_))
        ));

        // Invalid salt length on legacy envelope
        let mut bad_salt = legacy_envelope.clone();
        bad_salt.salt = BASE64_STANDARD.encode([1u8; 8]);
        assert!(matches!(
            validate_envelope(&bad_salt, 1024),
            Err(CryptoError::InvalidSaltLength(8))
        ));

        // Oversized ciphertext
        assert!(matches!(
            validate_envelope(&direct_dek_envelope, 50),
            Err(CryptoError::CiphertextTooLarge { .. })
        ));

        // Undersized ciphertext (less than GCM tag 16 bytes)
        let mut tiny_cipher = direct_dek_envelope.clone();
        tiny_cipher.ciphertext = BASE64_STANDARD.encode(vec![1u8; 8]);
        assert!(matches!(
            validate_envelope(&tiny_cipher, 1024),
            Err(CryptoError::CiphertextTooSmall(8))
        ));
    }

    #[test]
    fn test_device_challenge_and_fingerprint() {
        let (signing_kp, _agreement_kp) = generate_test_ed25519_keypair().unwrap();
        let pk_b64 = BASE64_STANDARD.encode(signing_kp.public_key().as_ref());
        let challenge = generate_challenge_nonce();
        assert_eq!(challenge.len(), 64); // 32 bytes hex

        let message = format!("shellumi-device-challenge:{challenge}");
        let sig = signing_kp.sign(message.as_bytes());
        let sig_b64 = BASE64_STANDARD.encode(sig.as_ref());

        assert!(verify_device_challenge(&pk_b64, &challenge, &sig_b64).is_ok());
        assert!(verify_device_challenge(&pk_b64, "wrong-challenge", &sig_b64).is_err());

        let fingerprint = compute_key_fingerprint(&pk_b64).unwrap();
        assert_eq!(fingerprint.len(), 64);
    }

    #[test]
    fn test_compute_ciphertext_digest_binds_whole_envelope() {
        let env1 = EncryptedEnvelope {
            format_version: 1,
            suite: "aes256gcm_dek_v1".to_string(),
            key_epoch: 1,
            salt: String::new(),
            nonce: BASE64_STANDARD.encode([1u8; NONCE_LEN]),
            ciphertext: BASE64_STANDARD.encode(vec![2u8; 32]),
            associated_data: "host:001".to_string(),
            kdf_iterations: 0,
        };

        let digest1 = compute_ciphertext_digest(Some(&env1));
        assert!(!digest1.is_empty());

        // Modifying associated_data MUST alter digest
        let mut env_tampered_aad = env1.clone();
        env_tampered_aad.associated_data = "host:002".to_string();
        assert_ne!(digest1, compute_ciphertext_digest(Some(&env_tampered_aad)));

        // Modifying nonce MUST alter digest
        let mut env_tampered_nonce = env1.clone();
        env_tampered_nonce.nonce = BASE64_STANDARD.encode([9u8; NONCE_LEN]);
        assert_ne!(
            digest1,
            compute_ciphertext_digest(Some(&env_tampered_nonce))
        );

        // Modifying suite MUST alter digest
        let mut env_tampered_suite = env1.clone();
        env_tampered_suite.suite = "other_suite".to_string();
        assert_ne!(
            digest1,
            compute_ciphertext_digest(Some(&env_tampered_suite))
        );

        // Modifying ciphertext MUST alter digest
        let mut env_tampered_cipher = env1.clone();
        env_tampered_cipher.ciphertext = BASE64_STANDARD.encode(vec![3u8; 32]);
        assert_ne!(
            digest1,
            compute_ciphertext_digest(Some(&env_tampered_cipher))
        );

        // None envelope gives empty digest
        assert_eq!(compute_ciphertext_digest(None), "");
    }
}
