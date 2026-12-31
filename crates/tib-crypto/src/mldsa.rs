use crate::error::CryptoError;
use crate::hash::{domain_hash, Hash256};
use fips204::ml_dsa_65;
use fips204::traits::{SerDes, Signer, Verifier};
use serde::{de, Deserialize, Deserializer, Serialize, Serializer};
use std::fmt;
use zeroize::{Zeroize, Zeroizing};

/// NIST FIPS 204 ML-DSA-65 parameter sizes (Security Category 3).
pub const ML_DSA_PK_LEN: usize = ml_dsa_65::PK_LEN;
pub const ML_DSA_SK_LEN: usize = ml_dsa_65::SK_LEN;
pub const ML_DSA_SIG_LEN: usize = ml_dsa_65::SIG_LEN;

/// Domain separation context for TIBCOIN transaction signatures.
pub const TIB_TX_SIGN_CONTEXT: &[u8] = b"TIBCOIN-TX-V1";

/// Serialized ML-DSA-65 public key (1952 bytes).
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct MlDsaPublicKey(pub Vec<u8>);

/// Serialized ML-DSA-65 secret key (4032 bytes).
/// Intentionally omits `Debug` printing of raw bytes to reduce accidental leaks.
#[derive(Clone, PartialEq, Eq)]
pub struct MlDsaSecretKey(Vec<u8>);

/// Serialized ML-DSA-65 signature (3309 bytes).
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct MlDsaSignature(pub Vec<u8>);

/// Post-quantum ML-DSA-65 keypair.
#[derive(Clone)]
pub struct MlDsaKeypair {
    pub public: MlDsaPublicKey,
    pub secret: MlDsaSecretKey,
}

impl MlDsaPublicKey {
    pub fn from_bytes(bytes: Vec<u8>) -> Result<Self, CryptoError> {
        if bytes.len() != ML_DSA_PK_LEN {
            return Err(CryptoError::InvalidPublicKey(format!(
                "expected {} bytes, got {}",
                ML_DSA_PK_LEN,
                bytes.len()
            )));
        }
        let mut arr = [0u8; ML_DSA_PK_LEN];
        arr.copy_from_slice(&bytes);
        let _ = ml_dsa_65::PublicKey::try_from_bytes(arr)
            .map_err(|e| CryptoError::InvalidPublicKey(e.to_string()))?;
        Ok(Self(bytes))
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// Computes the 32-byte recipient public-key hash (`pubkey_hash`) used in addresses & UTXOs.
    pub fn pubkey_hash(&self) -> Hash256 {
        domain_hash(b"TIBCOIN-ADDR-MLDSA65-V1", &self.0)
    }

    /// Verifies an ML-DSA-65 signature over `message` with `context`.
    pub fn verify(&self, message: &[u8], signature: &MlDsaSignature, context: &[u8]) -> bool {
        if self.0.len() != ML_DSA_PK_LEN || signature.0.len() != ML_DSA_SIG_LEN {
            return false;
        }
        let mut pk_arr = [0u8; ML_DSA_PK_LEN];
        pk_arr.copy_from_slice(&self.0);
        let pk = match ml_dsa_65::PublicKey::try_from_bytes(pk_arr) {
            Ok(pk) => pk,
            Err(_) => return false,
        };
        let mut sig_arr = [0u8; ML_DSA_SIG_LEN];
        sig_arr.copy_from_slice(&signature.0);
        pk.verify(message, &sig_arr, context)
    }
}

impl MlDsaSecretKey {
    pub fn from_bytes(mut bytes: Vec<u8>) -> Result<Self, CryptoError> {
        if bytes.len() != ML_DSA_SK_LEN {
            return Err(CryptoError::InvalidSecretKey(format!(
                "expected {} bytes, got {}",
                ML_DSA_SK_LEN,
                bytes.len()
            )));
        }
        let mut arr = Zeroizing::new([0u8; ML_DSA_SK_LEN]);
        arr.copy_from_slice(&bytes);
        if let Err(e) = ml_dsa_65::PrivateKey::try_from_bytes(*arr) {
            bytes.zeroize();
            return Err(CryptoError::InvalidSecretKey(e.to_string()));
        }
        Ok(Self(bytes))
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// Signs `message` with domain separation `context` using FIPS 204 ML-DSA-65.
    pub fn sign(&self, message: &[u8], context: &[u8]) -> Result<MlDsaSignature, CryptoError> {
        let mut sk_arr = Zeroizing::new([0u8; ML_DSA_SK_LEN]);
        sk_arr.copy_from_slice(&self.0);
        let sk = ml_dsa_65::PrivateKey::try_from_bytes(*sk_arr)
            .map_err(|e| CryptoError::InvalidSecretKey(e.to_string()))?;
        let sig = sk
            .try_sign(message, context)
            .map_err(|e| CryptoError::SigningFailed(e.to_string()))?;
        Ok(MlDsaSignature(sig.to_vec()))
    }
}

impl MlDsaSignature {
    pub fn from_bytes(bytes: Vec<u8>) -> Result<Self, CryptoError> {
        if bytes.len() != ML_DSA_SIG_LEN {
            return Err(CryptoError::InvalidSignatureLength {
                expected: ML_DSA_SIG_LEN,
                actual: bytes.len(),
            });
        }
        Ok(Self(bytes))
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl MlDsaKeypair {
    /// Generates a fresh post-quantum ML-DSA-65 keypair using OS CSPRNG.
    pub fn generate() -> Result<Self, CryptoError> {
        let (pk, sk) =
            ml_dsa_65::try_keygen().map_err(|e| CryptoError::KeyGenFailed(e.to_string()))?;
        Ok(Self {
            public: MlDsaPublicKey(pk.into_bytes().to_vec()),
            secret: MlDsaSecretKey(sk.into_bytes().to_vec()),
        })
    }

    pub fn sign(&self, message: &[u8], context: &[u8]) -> Result<MlDsaSignature, CryptoError> {
        self.secret.sign(message, context)
    }

    pub fn verify(&self, message: &[u8], sig: &MlDsaSignature, context: &[u8]) -> bool {
        self.public.verify(message, sig, context)
    }

    pub fn pubkey_hash(&self) -> Hash256 {
        self.public.pubkey_hash()
    }
}

impl fmt::Debug for MlDsaPublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "MlDsaPublicKey(hash={})", self.pubkey_hash())
    }
}

impl fmt::Debug for MlDsaSecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MlDsaSecretKey([REDACTED])")
    }
}

impl Drop for MlDsaSecretKey {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl fmt::Debug for MlDsaSignature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "MlDsaSignature({} bytes)", self.0.len())
    }
}

fn serialize_hex_or_bytes<S: Serializer>(bytes: &[u8], serializer: S) -> Result<S::Ok, S::Error> {
    if serializer.is_human_readable() {
        serializer.serialize_str(&hex::encode(bytes))
    } else {
        serializer.serialize_bytes(bytes)
    }
}

fn deserialize_hex_or_bytes<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Vec<u8>, D::Error> {
    if deserializer.is_human_readable() {
        let s = String::deserialize(deserializer)?;
        hex::decode(&s).map_err(de::Error::custom)
    } else {
        struct BytesVisitor;
        impl<'de> de::Visitor<'de> for BytesVisitor {
            type Value = Vec<u8>;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("byte array")
            }
            fn visit_bytes<E: de::Error>(self, v: &[u8]) -> Result<Self::Value, E> {
                Ok(v.to_vec())
            }
            fn visit_byte_buf<E: de::Error>(self, v: Vec<u8>) -> Result<Self::Value, E> {
                Ok(v)
            }
            fn visit_seq<A: de::SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let mut out = Vec::new();
                while let Some(b) = seq.next_element()? {
                    out.push(b);
                }
                Ok(out)
            }
        }
        deserializer.deserialize_byte_buf(BytesVisitor)
    }
}

impl Serialize for MlDsaPublicKey {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serialize_hex_or_bytes(&self.0, serializer)
    }
}

impl<'de> Deserialize<'de> for MlDsaPublicKey {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let bytes = deserialize_hex_or_bytes(deserializer)?;
        if bytes.len() != ML_DSA_PK_LEN {
            return Err(de::Error::custom(format!(
                "invalid ML-DSA public key length: expected {}, got {}",
                ML_DSA_PK_LEN,
                bytes.len()
            )));
        }
        Ok(Self(bytes))
    }
}

impl Serialize for MlDsaSecretKey {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serialize_hex_or_bytes(&self.0, serializer)
    }
}

impl<'de> Deserialize<'de> for MlDsaSecretKey {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let bytes = deserialize_hex_or_bytes(deserializer)?;
        if bytes.len() != ML_DSA_SK_LEN {
            return Err(de::Error::custom(format!(
                "invalid ML-DSA secret key length: expected {}, got {}",
                ML_DSA_SK_LEN,
                bytes.len()
            )));
        }
        Ok(Self(bytes))
    }
}

impl Serialize for MlDsaSignature {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serialize_hex_or_bytes(&self.0, serializer)
    }
}

impl<'de> Deserialize<'de> for MlDsaSignature {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let bytes = deserialize_hex_or_bytes(deserializer)?;
        if bytes.len() != ML_DSA_SIG_LEN {
            return Err(de::Error::custom(format!(
                "invalid ML-DSA signature length: expected {}, got {}",
                ML_DSA_SIG_LEN,
                bytes.len()
            )));
        }
        Ok(Self(bytes))
    }
}
