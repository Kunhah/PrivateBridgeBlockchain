//! Wallet-side privacy primitives: shielded addresses, note encryption, and the
//! sealed box used for every payload that must reach exactly one reader.
//!
//! None of this is audited, and none of it is Monero-protocol compatible.

pub mod sealed;
pub mod stealth;
pub mod wallet_keys;

pub use sealed::{PublicKey, SealError, SecretKey, open, seal};
pub use wallet_keys::{
    AddressError, ShieldedAddress, WalletKeys, decode_note, encode_note, encrypt_note,
};
