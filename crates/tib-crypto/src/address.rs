use crate::error::CryptoError;
use crate::hash::Hash256;

/// BIP-350 Bech32m constant.
const BECH32M_CONST: u32 = 0x2bc830a3;
const CHARSET: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";

/// Address version byte:
/// - `0x00`: Transparent ML-DSA-65 pubkey-hash address
/// - `0x01`: Reserved for future STARK Shielded Payment Address
pub const ADDR_VERSION_TRANSPARENT_MLDSA65: u8 = 0x00;

fn polymod(values: &[u8]) -> u32 {
    const GEN: [u32; 5] = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];
    let mut chk: u32 = 1;
    for &v in values {
        let top = chk >> 25;
        chk = ((chk & 0x1ffffff) << 5) ^ (v as u32);
        for (i, &g) in GEN.iter().enumerate() {
            if (top >> i) & 1 != 0 {
                chk ^= g;
            }
        }
    }
    chk
}

fn hrp_expand(hrp: &str) -> Vec<u8> {
    let mut ret = Vec::with_capacity(hrp.len() * 2 + 1);
    for b in hrp.bytes() {
        ret.push(b >> 5);
    }
    ret.push(0);
    for b in hrp.bytes() {
        ret.push(b & 31);
    }
    ret
}

fn create_checksum(hrp: &str, data: &[u8]) -> [u8; 6] {
    let mut values = hrp_expand(hrp);
    values.extend_from_slice(data);
    values.extend_from_slice(&[0u8; 6]);
    let p = polymod(&values) ^ BECH32M_CONST;
    let mut out = [0u8; 6];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = ((p >> (5 * (5 - i))) & 31) as u8;
    }
    out
}

fn verify_checksum(hrp: &str, data: &[u8]) -> bool {
    let mut values = hrp_expand(hrp);
    values.extend_from_slice(data);
    polymod(&values) == BECH32M_CONST
}

fn convert_bits(
    data: &[u8],
    from_bits: u32,
    to_bits: u32,
    pad: bool,
) -> Result<Vec<u8>, CryptoError> {
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    let mut ret = Vec::new();
    let maxv: u32 = (1 << to_bits) - 1;
    let max_acc: u32 = (1 << (from_bits + to_bits - 1)) - 1;

    for &value in data {
        let v = value as u32;
        if (v >> from_bits) != 0 {
            return Err(CryptoError::Bech32m("input value exceeds bit width".into()));
        }
        acc = ((acc << from_bits) | v) & max_acc;
        bits += from_bits;
        while bits >= to_bits {
            bits -= to_bits;
            ret.push(((acc >> bits) & maxv) as u8);
        }
    }

    if pad {
        if bits > 0 {
            ret.push(((acc << (to_bits - bits)) & maxv) as u8);
        }
    } else if bits >= from_bits || ((acc << (to_bits - bits)) & maxv) != 0 {
        return Err(CryptoError::Bech32m("invalid padding bits".into()));
    }

    Ok(ret)
}

/// Encodes a 32-byte recipient pubkey hash as a Bech32m TIBCOIN address (e.g. `tib1...` or `ttib1...`).
pub fn encode_address(hrp: &str, pubkey_hash: &Hash256) -> Result<String, CryptoError> {
    if hrp.is_empty() || !hrp.bytes().all(|b| (33..=126).contains(&b)) {
        return Err(CryptoError::Bech32m("invalid HRP".into()));
    }
    let hrp_lower = hrp.to_ascii_lowercase();
    let mut data5 = Vec::with_capacity(53);
    data5.push(ADDR_VERSION_TRANSPARENT_MLDSA65);
    data5.extend_from_slice(&convert_bits(pubkey_hash.as_bytes(), 8, 5, true)?);
    let checksum = create_checksum(&hrp_lower, &data5);

    let mut encoded = String::with_capacity(hrp_lower.len() + 1 + data5.len() + 6);
    encoded.push_str(&hrp_lower);
    encoded.push('1');
    for d in data5.into_iter().chain(checksum) {
        encoded.push(CHARSET[d as usize] as char);
    }
    Ok(encoded)
}

/// Decodes and validates a Bech32m TIBCOIN address, returning `(hrp, version, pubkey_hash)`.
pub fn decode_address(addr: &str) -> Result<(String, u8, Hash256), CryptoError> {
    let has_lower = addr.bytes().any(|b| b.is_ascii_lowercase());
    let has_upper = addr.bytes().any(|b| b.is_ascii_uppercase());
    if has_lower && has_upper {
        return Err(CryptoError::InvalidAddress("mixed case address".into()));
    }
    let lower = addr.to_ascii_lowercase();
    let pos = lower
        .rfind('1')
        .ok_or_else(|| CryptoError::InvalidAddress("missing separator '1'".into()))?;
    if pos == 0 || pos + 7 > lower.len() {
        return Err(CryptoError::InvalidAddress(
            "invalid separator position".into(),
        ));
    }

    let hrp = &lower[..pos];
    let data_part = &lower[pos + 1..];
    let mut data = Vec::with_capacity(data_part.len());
    for ch in data_part.bytes() {
        let idx = CHARSET
            .iter()
            .position(|&c| c == ch)
            .ok_or_else(|| CryptoError::InvalidAddress("invalid character in data part".into()))?;
        data.push(idx as u8);
    }

    if !verify_checksum(hrp, &data) {
        return Err(CryptoError::InvalidAddress("checksum mismatch".into()));
    }

    let payload = &data[..data.len() - 6];
    if payload.is_empty() {
        return Err(CryptoError::InvalidAddress("empty payload".into()));
    }
    let version = payload[0];
    if version != ADDR_VERSION_TRANSPARENT_MLDSA65 {
        return Err(CryptoError::InvalidAddress(format!(
            "unsupported address version {}",
            version
        )));
    }
    let bytes = convert_bits(&payload[1..], 5, 8, false)?;
    let hash = Hash256::from_slice(&bytes)
        .ok_or_else(|| CryptoError::InvalidAddress("decoded payload is not 32 bytes".into()))?;
    Ok((hrp.to_string(), version, hash))
}
