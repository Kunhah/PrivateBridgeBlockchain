//! A runnable node for the private bridge chain: deterministic execution,
//! BFT-style block commitment, storage, peer gossip, and a wallet-facing RPC.
//!
//! Nothing in this workspace has been audited, the proving parameters are
//! development parameters with a publicly derivable trapdoor, and the bridge
//! trusts a signer set rather than a light client. It runs, and it enforces the
//! rules it claims to enforce, but it must not hold value.

pub mod consensus;
pub mod devnet;
pub mod mempool;
pub mod net;
pub mod node;
pub mod rpc;
pub mod state;
pub mod store;
pub mod types;

pub use node::{NetMessage, Node, NodeError};
pub use state::{ChainError, ChainState, NoteRecord};
pub use store::{Store, StoreError};
pub use types::{Block, BlockHeader, BridgeTx, ChainTx, Genesis, Proposal, ValidatorInfo, Vote};
