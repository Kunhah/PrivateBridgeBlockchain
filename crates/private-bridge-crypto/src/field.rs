//! Canonical field-element encoding shared by the circuit, the ledger, and the
//! wire format. Every consensus-relevant field element is exactly 32 bytes,
//! little-endian, and rejected if it is not the canonical representative.

use ark_ff::{BigInteger, PrimeField};
use sha2::{Digest, Sha256};

pub use ark_bn254::Fr as Field;

/// Canonical 32-byte encoding of a field element.
pub type FieldBytes = [u8; 32];

/// Little-endian canonical encoding.
pub fn to_bytes(value: Field) -> FieldBytes {
    let mut out = [0u8; 32];
    let le = value.into_bigint().to_bytes_le();
    out[..le.len()].copy_from_slice(&le);
    out
}

/// Decodes a canonical little-endian field element, rejecting any encoding that
/// is greater than or equal to the field modulus. Consensus code must never use
/// a reduce-on-decode helper here: two encodings of one element would let a
/// nullifier or anchor be replayed under a second byte string.
pub fn from_bytes(bytes: &FieldBytes) -> Option<Field> {
    let value = Field::from_le_bytes_mod_order(bytes);
    (to_bytes(value) == *bytes).then_some(value)
}

/// Maps arbitrary bytes into the field by hashing. Used for identifiers that
/// originate outside the field (asset IDs, external payload digests).
pub fn field_from_bytes(domain: &[u8], bytes: &[u8]) -> Field {
    let mut hasher = Sha256::new();
    hasher.update((domain.len() as u64).to_le_bytes());
    hasher.update(domain);
    hasher.update((bytes.len() as u64).to_le_bytes());
    hasher.update(bytes);
    let digest: [u8; 32] = hasher.finalize().into();
    // Reduction is safe here: the value is a hash, not a replayable identifier
    // that must round-trip byte-for-byte.
    Field::from_le_bytes_mod_order(&digest)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_and_rejects_non_canonical_encodings() {
        let value = Field::from(123_456_789u64);
        assert_eq!(from_bytes(&to_bytes(value)), Some(value));
        assert_eq!(from_bytes(&[0xff; 32]), None);
    }

    #[test]
    fn modulus_itself_is_rejected() {
        let mut modulus = [0u8; 32];
        let bytes = <Field as PrimeField>::MODULUS.to_bytes_le();
        modulus[..bytes.len()].copy_from_slice(&bytes);
        assert_eq!(from_bytes(&modulus), None);
    }
}
