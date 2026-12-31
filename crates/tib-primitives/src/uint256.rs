use serde::{de, Deserialize, Deserializer, Serialize, Serializer};
use std::cmp::Ordering;
use std::fmt;
use tib_crypto::Hash256;

/// Big-endian 256-bit unsigned integer used for PoW targets, difficulties, and cumulative chain work.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct U256(pub [u8; 32]);

impl U256 {
    pub const ZERO: Self = Self([0u8; 32]);
    pub const ONE: Self = {
        let mut b = [0u8; 32];
        b[31] = 1;
        Self(b)
    };
    pub const MAX: Self = Self([0xffu8; 32]);

    pub const fn from_be_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub fn from_u64(val: u64) -> Self {
        let mut b = [0u8; 32];
        b[24..32].copy_from_slice(&val.to_be_bytes());
        Self(b)
    }

    pub fn from_u128(val: u128) -> Self {
        let mut b = [0u8; 32];
        b[16..32].copy_from_slice(&val.to_be_bytes());
        Self(b)
    }

    pub fn from_hash(h: &Hash256) -> Self {
        Self(*h.as_bytes())
    }

    pub fn to_be_bytes(&self) -> [u8; 32] {
        self.0
    }

    pub fn is_zero(&self) -> bool {
        self.0.iter().all(|&x| x == 0)
    }

    /// Creates a target with `leading_zero_bits` leading zero bits (useful for testnet/regtest).
    pub fn target_with_leading_zero_bits(bits: u32) -> Self {
        if bits >= 256 {
            return Self::ZERO;
        }
        let mut out = [0xffu8; 32];
        let full_bytes = (bits / 8) as usize;
        let rem_bits = bits % 8;
        for slot in out.iter_mut().take(full_bytes) {
            *slot = 0;
        }
        if rem_bits > 0 && full_bytes < 32 {
            out[full_bytes] = 0xffu8 >> rem_bits;
        }
        Self(out)
    }

    /// Saturating addition of two `U256` values.
    pub fn saturating_add(self, rhs: Self) -> Self {
        let mut out = [0u8; 32];
        let mut carry: u16 = 0;
        for i in (0..32).rev() {
            let sum = self.0[i] as u16 + rhs.0[i] as u16 + carry;
            out[i] = (sum & 0xff) as u8;
            carry = sum >> 8;
        }
        if carry > 0 {
            Self::MAX
        } else {
            Self(out)
        }
    }

    /// Saturating subtraction `self - rhs`.
    pub fn saturating_sub(self, rhs: Self) -> Self {
        if self <= rhs {
            return Self::ZERO;
        }
        let mut out = [0u8; 32];
        let mut borrow: i16 = 0;
        for i in (0..32).rev() {
            let diff = self.0[i] as i16 - rhs.0[i] as i16 - borrow;
            if diff < 0 {
                out[i] = (diff + 256) as u8;
                borrow = 1;
            } else {
                out[i] = diff as u8;
                borrow = 0;
            }
        }
        Self(out)
    }

    /// Multiplies `self` by a `u64`, saturating at `U256::MAX`.
    pub fn saturating_mul_u64(self, rhs: u64) -> Self {
        let mut out = [0u8; 32];
        let mut carry: u128 = 0;
        let factor = rhs as u128;
        for i in (0..32).rev() {
            let prod = (self.0[i] as u128) * factor + carry;
            out[i] = (prod & 0xff) as u8;
            carry = prod >> 8;
        }
        if carry > 0 {
            Self::MAX
        } else {
            Self(out)
        }
    }

    /// Divides `self` by a non-zero `u64`. Panics if `rhs == 0`.
    pub fn div_u64(self, rhs: u64) -> Self {
        assert!(rhs > 0, "division by zero");
        let mut out = [0u8; 32];
        let mut rem: u128 = 0;
        let denom = rhs as u128;
        for i in 0..32 {
            rem = (rem << 8) | (self.0[i] as u128);
            out[i] = (rem / denom) as u8;
            rem %= denom;
        }
        Self(out)
    }

    /// Bitwise NOT (`!self`).
    pub fn bitnot(self) -> Self {
        let mut out = [0u8; 32];
        for i in 0..32 {
            out[i] = !self.0[i];
        }
        Self(out)
    }

    /// Long division `self / rhs` returning `(quotient, remainder)`.
    pub fn div_rem(self, rhs: Self) -> (Self, Self) {
        assert!(!rhs.is_zero(), "U256 division by zero");
        if self < rhs {
            return (Self::ZERO, self);
        }
        let mut q = Self::ZERO;
        let mut r = Self::ZERO;
        for bit_idx in 0..256 {
            // r <<= 1
            r = r.shl1();
            let byte_i = bit_idx / 8;
            let bit_in_byte = 7 - (bit_idx % 8);
            if (self.0[byte_i] >> bit_in_byte) & 1 == 1 {
                r.0[31] |= 1;
            }
            if r >= rhs {
                r = r.saturating_sub(rhs);
                q.0[byte_i] |= 1 << bit_in_byte;
            }
        }
        (q, r)
    }

    fn shl1(self) -> Self {
        let mut out = [0u8; 32];
        let mut carry = 0u8;
        for i in (0..32).rev() {
            out[i] = (self.0[i] << 1) | carry;
            carry = self.0[i] >> 7;
        }
        Self(out)
    }

    /// Computes canonical block work from a target:
    /// `work = floor(2^256 / (target + 1)) = ((~target) / (target + 1)) + 1`.
    /// This matches Bitcoin/Litecoin chain-work accounting and ensures fork choice
    /// uses target difficulty rather than lucky raw PoW hashes.
    pub fn work_from_target(target: Self) -> Self {
        if target == Self::MAX {
            return Self::ONE;
        }
        let denom = target.saturating_add(Self::ONE);
        let (q, _) = target.bitnot().div_rem(denom);
        q.saturating_add(Self::ONE)
    }

    pub fn to_hex(&self) -> String {
        hex::encode(self.0)
    }

    pub fn from_hex(s: &str) -> Result<Self, hex::FromHexError> {
        let bytes = hex::decode(s)?;
        if bytes.len() != 32 {
            return Err(hex::FromHexError::InvalidStringLength);
        }
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&bytes);
        Ok(Self(arr))
    }
}

impl Ord for U256 {
    fn cmp(&self, other: &Self) -> Ordering {
        self.0.cmp(&other.0)
    }
}

impl PartialOrd for U256 {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl fmt::Display for U256 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

impl fmt::Debug for U256 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "U256(0x{})", self.to_hex())
    }
}

impl Serialize for U256 {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        if serializer.is_human_readable() {
            serializer.serialize_str(&self.to_hex())
        } else {
            serializer.serialize_bytes(&self.0)
        }
    }
}

impl<'de> Deserialize<'de> for U256 {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        if deserializer.is_human_readable() {
            let s = String::deserialize(deserializer)?;
            Self::from_hex(&s).map_err(de::Error::custom)
        } else {
            struct U256Visitor;
            impl<'de> de::Visitor<'de> for U256Visitor {
                type Value = U256;
                fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                    f.write_str("32 big-endian bytes")
                }
                fn visit_bytes<E: de::Error>(self, v: &[u8]) -> Result<Self::Value, E> {
                    if v.len() != 32 {
                        return Err(E::invalid_length(v.len(), &self));
                    }
                    let mut out = [0u8; 32];
                    out.copy_from_slice(v);
                    Ok(U256(out))
                }
                fn visit_seq<A: de::SeqAccess<'de>>(
                    self,
                    mut seq: A,
                ) -> Result<Self::Value, A::Error> {
                    let mut out = [0u8; 32];
                    for (i, slot) in out.iter_mut().enumerate() {
                        *slot = seq
                            .next_element()?
                            .ok_or_else(|| de::Error::invalid_length(i, &self))?;
                    }
                    Ok(U256(out))
                }
            }
            deserializer.deserialize_bytes(U256Visitor)
        }
    }
}
