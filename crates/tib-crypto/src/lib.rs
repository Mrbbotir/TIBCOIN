//! Post-quantum cryptographic primitives for TIBCOIN.
//!
//! Uses only standardized, non-custom algorithms:
//! - Signatures: NIST FIPS 204 ML-DSA-65 (via `fips204`)
//! - Hashing & Merkle Trees: BLAKE3-256 with explicit domain separation
//! - Addresses: BIP-350 Bech32m over 32-byte public-key hashes

pub mod address;
pub mod error;
pub mod hash;
pub mod mldsa;

pub use address::{decode_address, encode_address, ADDR_VERSION_TRANSPARENT_MLDSA65};
pub use error::CryptoError;
pub use hash::{blake3_hash, compute_merkle_root, domain_hash, Hash256};
pub use mldsa::{
    MlDsaKeypair, MlDsaPublicKey, MlDsaSecretKey, MlDsaSignature, ML_DSA_PK_LEN, ML_DSA_SIG_LEN,
    ML_DSA_SK_LEN, TIB_TX_SIGN_CONTEXT,
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mldsa65_sign_verify_roundtrip() {
        let kp = MlDsaKeypair::generate().expect("keygen should succeed");
        assert_eq!(kp.public.as_bytes().len(), ML_DSA_PK_LEN);
        assert_eq!(kp.secret.as_bytes().len(), ML_DSA_SK_LEN);

        let msg = b"tibcoin-post-quantum-transaction-hash";
        let sig = kp
            .sign(msg, TIB_TX_SIGN_CONTEXT)
            .expect("signing should succeed");
        assert_eq!(sig.as_bytes().len(), ML_DSA_SIG_LEN);

        assert!(kp.verify(msg, &sig, TIB_TX_SIGN_CONTEXT));
        assert!(!kp.verify(b"tampered-message", &sig, TIB_TX_SIGN_CONTEXT));
        assert!(!kp.verify(msg, &sig, b"WRONG-CONTEXT"));

        let mut bad_sig = sig.0.clone();
        bad_sig[0] ^= 0xff;
        assert!(!kp.verify(msg, &MlDsaSignature(bad_sig), TIB_TX_SIGN_CONTEXT));

        let other = MlDsaKeypair::generate().expect("second keygen");
        assert!(!other.verify(msg, &sig, TIB_TX_SIGN_CONTEXT));
    }

    #[test]
    fn bech32m_address_roundtrip_and_tamper_detection() {
        let kp = MlDsaKeypair::generate().expect("keygen");
        let pkh = kp.pubkey_hash();

        let addr = encode_address("tib", &pkh).expect("encode address");
        assert!(addr.starts_with("tib1"));

        let (hrp, ver, decoded) = decode_address(&addr).expect("decode address");
        assert_eq!(hrp, "tib");
        assert_eq!(ver, ADDR_VERSION_TRANSPARENT_MLDSA65);
        assert_eq!(decoded, pkh);

        // Corrupt the last character to test checksum rejection
        let mut chars: Vec<char> = addr.chars().collect();
        let last = chars.last_mut().unwrap();
        *last = if *last == 'q' { 'p' } else { 'q' };
        let bad_addr: String = chars.into_iter().collect();
        assert!(decode_address(&bad_addr).is_err());

        for malformed in [
            "",
            "rtib",
            "rtib1",
            "rtib1not-a-valid-address",
            "rtib1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq",
        ] {
            assert!(
                decode_address(malformed).is_err(),
                "malformed address accepted: {malformed}"
            );
        }
    }

    #[test]
    fn merkle_root_is_deterministic_and_sensitive() {
        let h1 = blake3_hash(b"tx1");
        let h2 = blake3_hash(b"tx2");
        let h3 = blake3_hash(b"tx3");

        let r1 = compute_merkle_root(&[h1, h2, h3]);
        let r2 = compute_merkle_root(&[h1, h2, h3]);
        let r3 = compute_merkle_root(&[h1, h3, h2]);
        assert_eq!(r1, r2);
        assert_ne!(r1, r3);
    }
}
