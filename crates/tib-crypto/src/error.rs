use thiserror::Error;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum CryptoError {
    #[error("ML-DSA key generation failed: {0}")]
    KeyGenFailed(String),

    #[error("ML-DSA signing failed: {0}")]
    SigningFailed(String),

    #[error("Invalid ML-DSA public key: {0}")]
    InvalidPublicKey(String),

    #[error("Invalid ML-DSA secret key: {0}")]
    InvalidSecretKey(String),

    #[error("Invalid ML-DSA signature length: expected {expected}, got {actual}")]
    InvalidSignatureLength { expected: usize, actual: usize },

    #[error("Invalid address format: {0}")]
    InvalidAddress(String),

    #[error("Bech32m encoding/decoding error: {0}")]
    Bech32m(String),
}
