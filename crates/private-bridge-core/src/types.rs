//! Consensus-visible types. Everything here is public chain data: identifiers,
//! commitments, nullifiers, and the amounts that deliberately leave the shielded
//! pool. Note values, owners, and recipients never appear.

use private_bridge_crypto::{Field, FieldBytes, field_from_bytes, from_bytes};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::fmt;

/// Serializes 32-byte identifiers as hex so that RPC output and on-disk state
/// are readable and stable.
pub mod hex_bytes {
    use super::*;

    pub fn serialize<S: Serializer>(value: &[u8; 32], serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&hex::encode(value))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<[u8; 32], D::Error> {
        let text = String::deserialize(deserializer)?;
        let raw = hex::decode(text.trim_start_matches("0x")).map_err(serde::de::Error::custom)?;
        raw.try_into()
            .map_err(|_| serde::de::Error::custom("expected 32 bytes"))
    }
}

/// Serializes byte strings (proofs, ciphertexts, authorizations) as hex.
pub mod hex_vec {
    use super::*;

    pub fn serialize<S: Serializer>(value: &[u8], serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&hex::encode(value))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<u8>, D::Error> {
        let text = String::deserialize(deserializer)?;
        hex::decode(text.trim_start_matches("0x")).map_err(serde::de::Error::custom)
    }
}

macro_rules! id_type {
    ($name:ident, $doc:literal) => {
        #[doc = $doc]
        #[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
        #[serde(transparent)]
        pub struct $name(#[serde(with = "hex_bytes")] pub [u8; 32]);

        impl $name {
            pub fn to_hex(self) -> String {
                hex::encode(self.0)
            }

            pub fn from_hex(text: &str) -> Option<Self> {
                let raw = hex::decode(text.trim_start_matches("0x")).ok()?;
                Some(Self(raw.try_into().ok()?))
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "{}({})", stringify!($name), &self.to_hex()[..16])
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.to_hex())
            }
        }
    };
}

id_type!(AssetId, "Chain-assigned identifier of a bridged asset.");
id_type!(Commitment, "A note-tree leaf.");
id_type!(Nullifier, "A one-time spend tag.");
id_type!(Anchor, "A note-tree root a proof may be made against.");
id_type!(TxId, "Transaction identifier.");
id_type!(DepositId, "Unique identifier of an external deposit event.");

impl AssetId {
    /// Identifier for a bridged asset, derived from its symbol. A real
    /// deployment derives this from the source chain and contract address
    /// instead, so that two chains' "USDC" can never collide.
    pub fn from_symbol(symbol: &str) -> Self {
        use sha2::{Digest, Sha256};
        let mut hasher = Sha256::new();
        hasher.update(b"private-bridge/asset-symbol/v1");
        hasher.update(symbol.as_bytes());
        Self(hasher.finalize().into())
    }

    /// The in-circuit representation of this asset. Asset IDs come from outside
    /// the field, so they are hashed in rather than reduced.
    pub fn field(self) -> Field {
        field_from_bytes(b"private-bridge/asset/v1", &self.0)
    }
}

/// Field-element identifiers must round-trip through the canonical encoding,
/// otherwise a second byte string could denote the same in-circuit value.
pub trait CanonicalField: Sized {
    fn bytes(&self) -> FieldBytes;

    fn to_field(&self) -> Option<Field> {
        from_bytes(&self.bytes())
    }
}

macro_rules! canonical_field {
    ($name:ident) => {
        impl CanonicalField for $name {
            fn bytes(&self) -> FieldBytes {
                self.0
            }
        }

        impl From<Field> for $name {
            fn from(value: Field) -> Self {
                Self(private_bridge_crypto::to_bytes(value))
            }
        }
    };
}

canonical_field!(Commitment);
canonical_field!(Nullifier);
canonical_field!(Anchor);

/// External chains the bridge can settle against.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ExternalChain {
    Ethereum,
    Bitcoin,
    Solana,
}

impl ExternalChain {
    pub fn code(self) -> u8 {
        match self {
            Self::Ethereum => 1,
            Self::Bitcoin => 2,
            Self::Solana => 3,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identifiers_round_trip_through_hex_and_json() {
        let asset = AssetId([3; 32]);
        assert_eq!(AssetId::from_hex(&asset.to_hex()), Some(asset));
        let json = serde_json::to_string(&asset).unwrap();
        assert_eq!(json, format!("\"{}\"", asset.to_hex()));
        assert_eq!(serde_json::from_str::<AssetId>(&json).unwrap(), asset);
    }

    #[test]
    fn non_canonical_field_identifiers_are_rejected() {
        assert!(Anchor([0xff; 32]).to_field().is_none());
        assert!(Anchor::from(Field::from(5u64)).to_field().is_some());
    }

    #[test]
    fn distinct_assets_map_to_distinct_field_elements() {
        assert_ne!(AssetId([1; 32]).field(), AssetId([2; 32]).field());
    }
}
