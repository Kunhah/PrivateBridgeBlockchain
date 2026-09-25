//! Bridge logic: who may mint against an external deposit, and who may pay a
//! withdrawal out.
//!
//! Both sides are threshold-authorized by one signer set, and both sides are
//! deterministic state so that validators agree on them. The external-chain
//! adapters (light clients, custody signing) are deliberately not here: see
//! `docs/PROTOCOL.md` for what still has to be built before this can hold value.

pub mod deposits;
pub mod oracle;
pub mod signers;
pub mod withdrawals;

pub use deposits::{
    AttestedDeposits, ChainPolicy, DepositAttestation, DepositError, ExternalDeposit,
};
pub use oracle::{OracleBook, OracleError, OraclePolicy, OracleReport, PriceSample, SignedPrice};
pub use signers::{SignerError, SignerSet, SignerSignature, sign};
pub use withdrawals::{BridgeState, OutflowPolicy, Withdrawal, WithdrawalError, WithdrawalStatus};
