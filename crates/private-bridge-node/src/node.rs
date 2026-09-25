//! The node: state, mempool, consensus, and storage wired together.
//!
//! Every path that changes state goes through `commit`, and `commit` only ever
//! accepts a block that carries a quorum certificate and that reproduces the
//! state root when executed locally. A peer cannot make this node adopt state it
//! did not compute itself.

use crate::consensus::{
    ConsensusError, Validator, VotePool, propose, verify_certificate, verify_proposal, vote,
};
use crate::mempool::{Mempool, MempoolError};
use crate::state::{ChainError, ChainState, NoteRecord};
use crate::store::{Store, StoreError};
use crate::types::{Block, BlockHeader, BridgeTx, ChainTx, Genesis, Proposal, Vote};
use private_bridge_bridge::AttestedDeposits;
use private_bridge_core::{TxId, Verifiers};
use private_bridge_zk::{ProvingSystem, Verifier, ZkError};
use serde::{Deserialize, Serialize};
use std::path::Path;
use thiserror::Error;

pub const MAX_BLOCK_TRANSACTIONS: usize = 100;
pub const MEMPOOL_CAPACITY: usize = 1_000;

/// Messages exchanged between nodes.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "message", rename_all = "snake_case")]
pub enum NetMessage {
    Transaction(ChainTx),
    Proposal(Proposal),
    Vote(Vote),
    Block(Block),
    /// Asks a peer for every block from this height onwards.
    SyncRequest {
        from_height: u64,
    },
}

#[derive(Debug, Error)]
pub enum NodeError {
    #[error("transaction is invalid: {0}")]
    Invalid(#[from] ChainError),
    #[error("mempool refused the transaction: {0}")]
    Mempool(#[from] MempoolError),
    #[error("consensus rejected the message: {0}")]
    Consensus(#[from] ConsensusError),
    #[error("storage error: {0}")]
    Store(#[from] StoreError),
    #[error("proof system error: {0}")]
    Zk(#[from] ZkError),
    #[error(
        "this node's verifying keys ({local}) do not match the chain's ({chain}); it would reject every valid proof"
    )]
    VerifierMismatch { local: String, chain: String },
    #[error("this node is not a validator")]
    NotAValidator,
}

pub struct Node {
    pub genesis: Genesis,
    pub state: ChainState,
    pub mempool: Mempool,
    store: Store,
    verifier: Verifier,
    deposits: AttestedDeposits,
    validator: Option<Validator>,
    votes: VotePool,
    /// The proposal this node has voted for at the current height.
    pending: Option<Proposal>,
    outbox: Vec<NetMessage>,
}

impl Node {
    /// Opens a node, replaying every stored block so that state is recomputed
    /// rather than trusted.
    pub fn open(
        store: Store,
        genesis: Genesis,
        validator: Option<Validator>,
    ) -> Result<Self, NodeError> {
        let verifier = load_verifier(&store)?;
        if verifier.fingerprint() != genesis.verifier_fingerprint {
            return Err(NodeError::VerifierMismatch {
                local: verifier.fingerprint(),
                chain: genesis.verifier_fingerprint.clone(),
            });
        }
        let deposits = AttestedDeposits::new(genesis.signers.clone(), genesis.chains.clone());
        let state = ChainState::new(genesis.clone());
        let mut node = Self {
            votes: VotePool::new(state.height + 1),
            genesis,
            state,
            mempool: Mempool::new(MEMPOOL_CAPACITY),
            store,
            verifier,
            deposits,
            validator,
            pending: None,
            outbox: Vec::new(),
        };
        for block in node.store.load_blocks()? {
            node.replay(&block)?;
        }
        node.votes.reset(node.state.height + 1);
        Ok(node)
    }

    pub fn is_validator(&self) -> bool {
        self.validator.is_some()
    }

    pub fn validator_index(&self) -> Option<u16> {
        self.validator.as_ref().map(|v| v.index)
    }

    pub fn verifier(&self) -> &Verifier {
        &self.verifier
    }

    pub fn height(&self) -> u64 {
        self.state.height
    }

    pub fn blocks(&self) -> Result<Vec<Block>, NodeError> {
        Ok(self.store.load_blocks()?)
    }

    pub fn notes_from(&self, index: u64, limit: usize) -> Vec<NoteRecord> {
        self.state.notes_from(index, limit)
    }

    /// Messages to broadcast to every peer.
    pub fn drain_outbox(&mut self) -> Vec<NetMessage> {
        std::mem::take(&mut self.outbox)
    }

    /// Validates a transaction against current state before accepting it into
    /// the mempool, so an invalid transaction never occupies a block slot.
    pub fn submit_transaction(&mut self, tx: ChainTx) -> Result<TxId, NodeError> {
        let verifiers = Verifiers {
            spend: &self.verifier,
            mint: &self.verifier,
            deposits: &self.deposits,
        };
        let mut speculative = self.state.clone();
        speculative.apply_transaction(&verifiers, &tx, self.state.height + 1)?;
        let id = self.mempool.insert(tx.clone())?;
        self.outbox.push(NetMessage::Transaction(tx));
        Ok(id)
    }

    /// Called on a timer. Proposes a block when it is this node's turn and there
    /// is something to include.
    pub fn tick(&mut self, now_ms: u64) -> Result<(), NodeError> {
        let height = self.state.height + 1;
        let Some(validator) = self.validator.as_ref() else {
            return Ok(());
        };
        if self.pending.is_some()
            || self.mempool.is_empty()
            || self.genesis.proposer_for(height) != validator.index
        {
            return Ok(());
        }
        let Some(proposal) = self.build_proposal(now_ms)? else {
            return Ok(());
        };
        self.outbox.push(NetMessage::Proposal(proposal.clone()));
        self.on_proposal(proposal)?;
        Ok(())
    }

    /// Executes the mempool's transactions in order, dropping any that no longer
    /// apply, and signs the result.
    fn build_proposal(&mut self, now_ms: u64) -> Result<Option<Proposal>, NodeError> {
        let height = self.state.height + 1;
        let candidates = self.mempool.take(MAX_BLOCK_TRANSACTIONS);
        let mut speculative = self.state.clone();
        let mut included = Vec::new();
        let mut rejected = Vec::new();
        {
            let verifiers = Verifiers {
                spend: &self.verifier,
                mint: &self.verifier,
                deposits: &self.deposits,
            };
            for tx in candidates {
                match speculative.apply_transaction(&verifiers, &tx, height) {
                    Ok(()) => included.push(tx),
                    Err(_) => rejected.push(tx.id()),
                }
            }
        }
        for id in rejected {
            self.mempool.remove(&id);
        }
        if included.is_empty() {
            return Ok(None);
        }
        speculative.height = height;
        let header = BlockHeader {
            chain_id: self.genesis.chain_id.clone(),
            height,
            parent: self.state.head,
            timestamp_ms: now_ms,
            proposer: self
                .validator
                .as_ref()
                .ok_or(NodeError::NotAValidator)?
                .index,
            tx_root: Block::transaction_root(&included),
            state_root: {
                // The state root must be computed for a state whose head is this
                // block, which is only known once the header hash is known — so
                // the head is excluded from the state digest by construction.
                speculative.state_root()
            },
        };
        let validator = self.validator.as_ref().ok_or(NodeError::NotAValidator)?;
        Ok(Some(propose(&self.genesis, validator, header, included)))
    }

    /// Validates a proposal by executing it locally, then votes for it.
    pub fn on_proposal(&mut self, proposal: Proposal) -> Result<Option<Vote>, NodeError> {
        if proposal.header.height != self.state.height + 1 {
            return Ok(None);
        }
        verify_proposal(&self.genesis, &proposal)?;
        let candidate = Block {
            header: proposal.header.clone(),
            transactions: proposal.transactions.clone(),
            certificate: Vec::new(),
        };
        {
            let verifiers = Verifiers {
                spend: &self.verifier,
                mint: &self.verifier,
                deposits: &self.deposits,
            };
            // Execute on a copy: a proposal that does not reproduce the state
            // root it claims is rejected without touching this node's state.
            self.state.clone().apply_block(&verifiers, &candidate)?;
        }
        let hash = proposal.header.hash();
        self.pending = Some(proposal);
        let Some(validator) = self.validator.as_ref() else {
            return Ok(None);
        };
        let ballot = vote(&self.genesis, validator, self.state.height + 1, hash);
        self.outbox.push(NetMessage::Vote(ballot.clone()));
        self.on_vote(ballot.clone())?;
        Ok(Some(ballot))
    }

    /// Counts a precommit and commits the block once a quorum is reached.
    pub fn on_vote(&mut self, ballot: Vote) -> Result<Option<Block>, NodeError> {
        if ballot.height != self.state.height + 1 {
            return Ok(None);
        }
        let Some(certificate) = self.votes.add(&self.genesis, ballot)? else {
            return Ok(None);
        };
        let Some(proposal) = self.pending.clone() else {
            return Ok(None);
        };
        if certificate.first().map(|v| v.block) != Some(proposal.header.hash()) {
            return Ok(None);
        }
        let block = Block {
            header: proposal.header,
            transactions: proposal.transactions,
            certificate,
        };
        self.commit(&block)?;
        self.outbox.push(NetMessage::Block(block.clone()));
        Ok(Some(block))
    }

    /// Adopts a committed block received from a peer.
    pub fn on_block(&mut self, block: Block) -> Result<bool, NodeError> {
        if block.header.height <= self.state.height {
            return Ok(false);
        }
        if block.header.height != self.state.height + 1 {
            // A gap: ask peers to fill it rather than guessing.
            self.outbox.push(NetMessage::SyncRequest {
                from_height: self.state.height + 1,
            });
            return Ok(false);
        }
        verify_certificate(&self.genesis, &block)?;
        self.commit(&block)?;
        Ok(true)
    }

    fn commit(&mut self, block: &Block) -> Result<(), NodeError> {
        {
            let verifiers = Verifiers {
                spend: &self.verifier,
                mint: &self.verifier,
                deposits: &self.deposits,
            };
            self.state.apply_block(&verifiers, block)?;
        }
        self.store.append_block(block)?;
        self.mempool.remove_committed(&block.transactions);
        self.pending = None;
        self.votes.reset(self.state.height + 1);
        Ok(())
    }

    /// Replays a stored block at startup. The certificate is re-verified, so
    /// tampering with the block file is detected rather than trusted.
    fn replay(&mut self, block: &Block) -> Result<(), NodeError> {
        verify_certificate(&self.genesis, block)?;
        let verifiers = Verifiers {
            spend: &self.verifier,
            mint: &self.verifier,
            deposits: &self.deposits,
        };
        self.state.apply_block(&verifiers, block)?;
        Ok(())
    }

    /// Handles a network message, returning replies for the sending peer.
    pub fn handle(&mut self, message: NetMessage) -> Vec<NetMessage> {
        match message {
            NetMessage::Transaction(tx) => {
                if !self.mempool.contains(&tx.id()) {
                    let _ = self.submit_transaction(tx);
                }
                Vec::new()
            }
            NetMessage::Proposal(proposal) => {
                let _ = self.on_proposal(proposal);
                Vec::new()
            }
            NetMessage::Vote(ballot) => {
                let _ = self.on_vote(ballot);
                Vec::new()
            }
            NetMessage::Block(block) => {
                let _ = self.on_block(block);
                Vec::new()
            }
            NetMessage::SyncRequest { from_height } => self
                .store
                .load_blocks()
                .unwrap_or_default()
                .into_iter()
                .filter(|block| block.header.height >= from_height)
                .map(NetMessage::Block)
                .collect(),
        }
    }

    /// Convenience for tools: submit a bridge action.
    pub fn submit_bridge(&mut self, tx: BridgeTx) -> Result<TxId, NodeError> {
        self.submit_transaction(ChainTx::Bridge(tx))
    }
}

/// Loads the chain's verifying keys, deriving and caching the development
/// parameters on first use.
pub fn load_verifier(store: &Store) -> Result<Verifier, NodeError> {
    let path = store.root().join("verifier.key");
    if path.exists()
        && let Ok(bytes) = std::fs::read(&path)
        && let Ok(verifier) = Verifier::from_bytes(&bytes)
    {
        return Ok(verifier);
    }
    let verifier = ProvingSystem::devnet()?.verifier();
    let bytes = verifier.to_bytes()?;
    write_file(&path, &bytes)?;
    Ok(verifier)
}

fn write_file(path: &Path, bytes: &[u8]) -> Result<(), NodeError> {
    std::fs::write(path, bytes).map_err(|error| NodeError::Store(StoreError::Io(error.to_string())))
}
