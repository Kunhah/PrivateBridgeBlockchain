//! Wallet library: key management, note scanning, proof construction, and the
//! development bridge tooling.

pub mod client;
pub mod store;
pub mod wallet;

pub use client::Client;
pub use store::{StoredNote, WalletFile};
pub use wallet::{DevBridgeAction, Wallet};
