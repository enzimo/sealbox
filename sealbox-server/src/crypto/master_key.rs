use rsa::{
    Oaep, PrivateKey as RsaPrivateKey, PublicKey as RsaPublicKey,
    pkcs1::{DecodeRsaPrivateKey, DecodeRsaPublicKey, EncodeRsaPrivateKey, EncodeRsaPublicKey},
    pkcs8::LineEnding,
};
use sha2::{Digest, Sha256};
use thiserror::Error;

#[derive(Error, Debug)]
pub enum MasterKeyCryptoError {
    #[error("Invalid private key")]
    InvalidPkcs1FormatPrivateKey(rsa::pkcs1::Error),
    #[error("Invalid public key")]
    InvalidPkcs1FormatPublicKey(rsa::pkcs1::Error),

    #[error("Failed to decrypt")]
    FailedToDecrypt(rsa::Error),
    #[error("Failed to encrypt")]
    FailedToEncrypt(rsa::Error),

    #[error("Failed to generate private key")]
    FailedToGeneratePrivateKey(rsa::Error),
    #[error("Failed to export PEM format")]
    FailedToExportPemFormat(rsa::pkcs1::Error),
}

pub type Result<T, E = MasterKeyCryptoError> = std::result::Result<T, E>;

fn new_padding() -> Oaep<Sha256> {
    Oaep::<Sha256>::new()
}

pub struct PrivateMasterKey(RsaPrivateKey);

/// Redact the key material.
///
/// The derived `Debug` would print the private exponent and prime factors on
/// any `{:?}`, so a single debug log, `dbg!`, or formatted error would leak the
/// key that all stored secrets depend on. The hand-written impl keeps `Debug`
/// available without making that possible.
impl std::fmt::Debug for PrivateMasterKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PrivateMasterKey(<redacted>)")
    }
}

impl PrivateMasterKey {
    /// Decrypt data using private key
    ///
    /// # Arguments
    ///
    /// * `ciphertext` - The encrypted data to decrypt
    ///
    /// # Returns
    ///
    /// Returns the decrypted plaintext data on success
    ///
    /// # Errors
    ///
    /// * `MasterKeyCryptoError::FailedToDecrypt` - Decryption failed (possibly corrupted ciphertext or key mismatch)
    ///
    /// # Security Notes
    ///
    /// - Uses RSA-OAEP-SHA256 padding scheme
    /// - For 2048-bit RSA keys, maximum decryptable data length is approximately 190 bytes
    pub fn decrypt(&self, ciphertext: &[u8]) -> Result<Vec<u8>> {
        let padding = new_padding();
        let decrypted = self
            .0
            .decrypt(padding, ciphertext)
            .map_err(MasterKeyCryptoError::FailedToDecrypt)?;
        Ok(decrypted)
    }

    /// Derive the matching public key.
    ///
    /// An RSA private key carries its public modulus and exponent, so a backup
    /// that only kept the private key can always recover the public half.
    pub fn public_key(&self) -> PublicMasterKey {
        PublicMasterKey(RsaPublicKey::from(&self.0))
    }
}

impl std::str::FromStr for PrivateMasterKey {
    type Err = MasterKeyCryptoError;

    /// Parse private key from PKCS#1 PEM format string
    ///
    /// # Arguments
    ///
    /// * `s` - PKCS#1 PEM format private key string, must start with "-----BEGIN RSA PRIVATE KEY-----"
    ///
    /// # Returns
    ///
    /// Returns `PrivateMasterKey` instance on success
    ///
    /// # Errors
    ///
    /// * `MasterKeyCryptoError::InvalidPkcs1FormatPrivateKey` - Invalid PEM format or not a valid RSA private key
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let priv_key = RsaPrivateKey::from_pkcs1_pem(s)
            .map_err(MasterKeyCryptoError::InvalidPkcs1FormatPrivateKey)?;
        Ok(PrivateMasterKey(priv_key))
    }
}

#[derive(Debug)]
pub struct PublicMasterKey(RsaPublicKey);

impl PublicMasterKey {
    /// Encrypt data using public key
    ///
    /// # Arguments
    ///
    /// * `plaintext` - The plaintext data to encrypt, length cannot exceed maximum supported by RSA key
    ///
    /// # Returns
    ///
    /// Returns the encrypted ciphertext data on success
    ///
    /// # Errors
    ///
    /// * `MasterKeyCryptoError::FailedToEncrypt` - Encryption failed (usually data too long or key format error)
    ///
    /// # Security Notes
    ///
    /// - Uses RSA-OAEP-SHA256 padding scheme
    /// - For 2048-bit RSA keys, maximum encryptable data length is approximately 190 bytes
    /// - Each encryption of the same data produces different ciphertext (due to random padding)
    ///
    /// # Examples
    ///
    /// ```
    /// use sealbox_server::crypto::master_key::PublicMasterKey;
    ///
    /// // Note: This example requires a valid PEM format public key string
    /// // let public_key: PublicMasterKey = pem_string.parse()?;
    /// // let plaintext = b"Hello, World!";
    /// // let ciphertext = public_key.encrypt(plaintext)?;
    /// ```
    pub fn encrypt(&self, plaintext: &[u8]) -> Result<Vec<u8>> {
        let padding = new_padding();
        let encrypted = self
            .0
            .encrypt(&mut rand::rng(), padding, plaintext)
            .map_err(MasterKeyCryptoError::FailedToEncrypt)?;
        Ok(encrypted)
    }

    /// Export the public key in PKCS#1 PEM format.
    pub fn to_pem(&self) -> Result<String> {
        self.0
            .to_pkcs1_pem(LineEnding::LF)
            .map_err(MasterKeyCryptoError::FailedToExportPemFormat)
    }

    /// Stable identifier for a key pair: `sha256:` followed by the hex SHA-256
    /// digest of the PKCS#1 DER public key.
    ///
    /// Hashing the DER encoding rather than the PEM text keeps the fingerprint
    /// independent of line endings and whitespace in key files.
    pub fn fingerprint(&self) -> Result<String> {
        let der = self
            .0
            .to_pkcs1_der()
            .map_err(MasterKeyCryptoError::FailedToExportPemFormat)?;
        let digest = Sha256::digest(der.as_bytes());
        let hex: String = digest.iter().map(|byte| format!("{byte:02x}")).collect();
        Ok(format!("sha256:{hex}"))
    }
}

impl std::str::FromStr for PublicMasterKey {
    type Err = MasterKeyCryptoError;

    /// Parse public key from PKCS#1 PEM format string
    ///
    /// # Arguments
    ///
    /// * `s` - PKCS#1 PEM format public key string, must start with "-----BEGIN RSA PUBLIC KEY-----"
    ///
    /// # Returns
    ///
    /// Returns `PublicMasterKey` instance on success
    ///
    /// # Errors
    ///
    /// * `MasterKeyCryptoError::InvalidPkcs1FormatPublicKey` - Invalid PEM format or not a valid RSA public key
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let pub_key = RsaPublicKey::from_pkcs1_pem(s)
            .map_err(MasterKeyCryptoError::InvalidPkcs1FormatPublicKey)?;
        Ok(PublicMasterKey(pub_key))
    }
}

/// Generate a new RSA key pair for master_key, returning (private_pem, public_pem).
///
/// **Note: This function is intended for client-side use only.** The server should
/// never generate or handle private keys as per the E2EE design. The private key
/// must remain on the client.
pub fn generate_key_pair() -> Result<(String, String), MasterKeyCryptoError> {
    // Generate 2048-bit RSA key pair
    let mut rng = rand::rng();
    let bits = 2048;
    let priv_key = RsaPrivateKey::new(&mut rng, bits)
        .map_err(MasterKeyCryptoError::FailedToGeneratePrivateKey)?;
    let pub_key = RsaPublicKey::from(&priv_key);

    // Export to PEM format
    let private_pem = priv_key
        .to_pkcs1_pem(LineEnding::LF)
        .map_err(MasterKeyCryptoError::FailedToExportPemFormat)?
        .to_string();
    let public_pem = pub_key
        .to_pkcs1_pem(LineEnding::LF)
        .map_err(MasterKeyCryptoError::FailedToExportPemFormat)?
        .to_string();

    Ok((private_pem, public_pem))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::str::FromStr;

    #[test]
    fn test_generate_key_pair() {
        let result = generate_key_pair();
        assert!(result.is_ok());

        let (private_pem, public_pem) = result.unwrap();

        // Check that we got valid PEM strings
        assert!(private_pem.starts_with("-----BEGIN RSA PRIVATE KEY-----"));
        assert!(private_pem.ends_with("-----END RSA PRIVATE KEY-----\n"));

        assert!(public_pem.starts_with("-----BEGIN RSA PUBLIC KEY-----"));
        assert!(public_pem.ends_with("-----END RSA PUBLIC KEY-----\n"));

        // Verify we can parse them back
        let _private_key: PrivateMasterKey = private_pem.parse().expect("Should parse private key");
        let _public_key: PublicMasterKey = public_pem.parse().expect("Should parse public key");
    }

    #[test]
    fn test_private_key_from_str_valid() {
        let (private_pem, _) = generate_key_pair().expect("Should generate key pair");
        let _private_key: PrivateMasterKey = private_pem.parse().expect("Should parse private key");

        // If we got here, the parsing worked
        // Test placeholder - functionality verified by integration tests
    }

    #[test]
    fn test_private_key_from_str_invalid() {
        let invalid_pem = "invalid pem data";
        let result = invalid_pem.parse::<PrivateMasterKey>();
        assert!(result.is_err());

        match result.unwrap_err() {
            MasterKeyCryptoError::InvalidPkcs1FormatPrivateKey(_) => {} // Expected
            _ => panic!("Expected InvalidPkcs1FormatPrivateKey error"),
        }
    }

    #[test]
    fn test_public_key_from_str_valid() {
        let (_, public_pem) = generate_key_pair().expect("Should generate key pair");
        let _public_key: PublicMasterKey = public_pem.parse().expect("Should parse public key");

        // If we got here, the parsing worked
        // Test placeholder - functionality verified by integration tests
    }

    #[test]
    fn test_public_key_from_str_invalid() {
        let invalid_pem = "invalid pem data";
        let result = invalid_pem.parse::<PublicMasterKey>();
        assert!(result.is_err());

        match result.unwrap_err() {
            MasterKeyCryptoError::InvalidPkcs1FormatPublicKey(_) => {} // Expected
            _ => panic!("Expected InvalidPkcs1FormatPublicKey error"),
        }
    }

    #[test]
    fn test_encrypt_decrypt_roundtrip() {
        let (private_pem, public_pem) = generate_key_pair().expect("Should generate key pair");
        let private_key: PrivateMasterKey = private_pem.parse().expect("Should parse private key");
        let public_key: PublicMasterKey = public_pem.parse().expect("Should parse public key");

        let plaintext = b"Hello, this is a secret message!";

        // Encrypt with public key
        let ciphertext = public_key
            .encrypt(plaintext)
            .expect("Should encrypt successfully");

        // Verify ciphertext is different from plaintext
        assert_ne!(ciphertext.as_slice(), plaintext);

        // Decrypt with private key
        let decrypted = private_key
            .decrypt(&ciphertext)
            .expect("Should decrypt successfully");

        // Verify roundtrip
        assert_eq!(decrypted, plaintext);
    }

    #[test]
    fn test_encrypt_different_results() {
        let (_, public_pem) = generate_key_pair().expect("Should generate key pair");
        let public_key: PublicMasterKey = public_pem.parse().expect("Should parse public key");

        let plaintext = b"Same message";

        // Encrypt the same message twice
        let ciphertext1 = public_key
            .encrypt(plaintext)
            .expect("First encryption should succeed");
        let ciphertext2 = public_key
            .encrypt(plaintext)
            .expect("Second encryption should succeed");

        // Results should be different due to random padding
        assert_ne!(ciphertext1, ciphertext2);
    }

    #[test]
    fn test_wrong_private_key_cannot_decrypt() {
        let (_, public_pem1) = generate_key_pair().expect("Should generate first key pair");
        let (private_pem2, _) = generate_key_pair().expect("Should generate second key pair");

        let public_key1: PublicMasterKey = public_pem1.parse().expect("Should parse public key");
        let private_key2: PrivateMasterKey =
            private_pem2.parse().expect("Should parse private key");

        let plaintext = b"Secret message";

        // Encrypt with first public key
        let ciphertext = public_key1
            .encrypt(plaintext)
            .expect("Should encrypt successfully");

        // Try to decrypt with second private key (should fail)
        let result = private_key2.decrypt(&ciphertext);
        assert!(result.is_err());

        match result.unwrap_err() {
            MasterKeyCryptoError::FailedToDecrypt(_) => {} // Expected
            _ => panic!("Expected FailedToDecrypt error"),
        }
    }

    #[test]
    fn test_decrypt_invalid_ciphertext() {
        let (private_pem, _) = generate_key_pair().expect("Should generate key pair");
        let private_key: PrivateMasterKey = private_pem.parse().expect("Should parse private key");

        let invalid_ciphertext = vec![0u8; 32]; // Invalid ciphertext

        let result = private_key.decrypt(&invalid_ciphertext);
        assert!(result.is_err());

        match result.unwrap_err() {
            MasterKeyCryptoError::FailedToDecrypt(_) => {} // Expected
            _ => panic!("Expected FailedToDecrypt error"),
        }
    }

    #[test]
    fn test_encrypt_empty_data() {
        let (private_pem, public_pem) = generate_key_pair().expect("Should generate key pair");
        let private_key: PrivateMasterKey = private_pem.parse().expect("Should parse private key");
        let public_key: PublicMasterKey = public_pem.parse().expect("Should parse public key");

        let plaintext = b"";

        let ciphertext = public_key
            .encrypt(plaintext)
            .expect("Should encrypt empty data");
        let decrypted = private_key
            .decrypt(&ciphertext)
            .expect("Should decrypt empty data");

        assert_eq!(decrypted, plaintext);
    }

    #[test]
    fn test_encrypt_max_size_data() {
        let (private_pem, public_pem) = generate_key_pair().expect("Should generate key pair");
        let private_key: PrivateMasterKey = private_pem.parse().expect("Should parse private key");
        let public_key: PublicMasterKey = public_pem.parse().expect("Should parse public key");

        // For 2048-bit RSA with OAEP-SHA256, max plaintext is around 190 bytes
        let plaintext = vec![42u8; 190];

        let ciphertext = public_key
            .encrypt(&plaintext)
            .expect("Should encrypt max size data");
        let decrypted = private_key
            .decrypt(&ciphertext)
            .expect("Should decrypt max size data");

        assert_eq!(decrypted, plaintext);
    }

    #[test]
    fn test_encrypt_oversized_data_fails() {
        let (_, public_pem) = generate_key_pair().expect("Should generate key pair");
        let public_key: PublicMasterKey = public_pem.parse().expect("Should parse public key");

        // Data too large for RSA encryption (should be > 214 bytes for 2048-bit RSA with OAEP)
        let plaintext = vec![42u8; 300];

        let result = public_key.encrypt(&plaintext);
        assert!(result.is_err());

        match result.unwrap_err() {
            MasterKeyCryptoError::FailedToEncrypt(_) => {} // Expected
            _ => panic!("Expected FailedToEncrypt error"),
        }
    }

    #[test]
    fn test_private_key_debug_is_redacted() {
        let (private_pem, _) = generate_key_pair().expect("Should generate key pair");
        let private_key: PrivateMasterKey = private_pem.parse().expect("Should parse private key");

        let rendered = format!("{private_key:?}");

        assert_eq!(rendered, "PrivateMasterKey(<redacted>)");

        // The derived Debug printed the private exponent and primes. Assert the
        // output carries no key material rather than only checking the label.
        for line in private_pem
            .lines()
            .filter(|line| !line.starts_with("-----") && !line.trim().is_empty())
        {
            assert!(
                !rendered.contains(line.trim()),
                "Debug output leaked private key material"
            );
        }
    }

    #[test]
    fn test_private_key_debug_redacted_in_nested_formatting() {
        let (private_pem, _) = generate_key_pair().expect("Should generate key pair");
        let private_key: PrivateMasterKey = private_pem.parse().expect("Should parse private key");

        // A key nested in a container or error chain must stay redacted too.
        let nested = format!("{:?}", vec![&private_key]);

        assert!(nested.contains("<redacted>"));
        assert!(!nested.contains("RsaPrivateKey"));
        assert!(!nested.contains("primes"));
    }

    #[test]
    fn test_generate_different_key_pairs() {
        let (private_pem1, public_pem1) =
            generate_key_pair().expect("Should generate first key pair");
        let (private_pem2, public_pem2) =
            generate_key_pair().expect("Should generate second key pair");

        // Keys should be different
        assert_ne!(private_pem1, private_pem2);
        assert_ne!(public_pem1, public_pem2);
    }

    #[test]
    fn test_public_key_derived_from_private_matches_generated_pair() {
        let (private_pem, public_pem) = generate_key_pair().unwrap();
        let private_key = PrivateMasterKey::from_str(&private_pem).unwrap();

        let derived = private_key.public_key();

        assert_eq!(derived.to_pem().unwrap(), public_pem);
    }

    #[test]
    fn test_fingerprint_is_stable_and_distinguishes_keys() {
        let (_, public_pem) = generate_key_pair().unwrap();
        let (_, other_public_pem) = generate_key_pair().unwrap();
        let public_key = PublicMasterKey::from_str(&public_pem).unwrap();
        let reparsed = PublicMasterKey::from_str(&public_pem.replace('\n', "\r\n")).unwrap();
        let other = PublicMasterKey::from_str(&other_public_pem).unwrap();

        let fingerprint = public_key.fingerprint().unwrap();

        assert!(fingerprint.starts_with("sha256:"));
        assert_eq!(fingerprint.len(), "sha256:".len() + 64);
        assert_eq!(fingerprint, reparsed.fingerprint().unwrap());
        assert_ne!(fingerprint, other.fingerprint().unwrap());
    }
}
