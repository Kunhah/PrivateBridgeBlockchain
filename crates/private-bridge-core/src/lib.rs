//! Consensus state transitions for the shielded pool.
//!
//! This crate is deliberately free of networking, storage, and cryptographic
//! backends: it defines what a valid transaction does to the state, and takes
//! proof verification and bridge authorization as injected traits.

pub mod encoding;
pub mod ledger;
pub mod transaction;
pub mod types;

pub use encoding::Encoder;
pub use ledger::{
    ANCHOR_WINDOW, DepositAuthority, Ledger, LedgerError, MintPublicInputs, MintVerifier,
    SpendPublicInputs, SpendVerifier, TxEffects, Verifiers, WithdrawalRecord,
};
pub use transaction::{DepositRef, MintTx, NoteCiphertext, SpendTx, Transaction, WithdrawalIntent};
pub use types::{
    Anchor, AssetId, CanonicalField, Commitment, DepositId, ExternalChain, Nullifier, TxId,
};
