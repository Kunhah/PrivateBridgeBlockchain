//! Deterministic execution: the function every validator must compute
//! identically.
//!
//! Ordering inside `apply_transaction` matters. A withdrawal is checked against
//! the bridge's circuit breakers *before* the ledger burns the note, so a
//! transaction that the bridge would refuse never destroys the user's value.

use crate::types::{Block, BridgeTx, ChainTx, Genesis};
use private_bridge_bridge::{BridgeState, WithdrawalError};
use private_bridge_core::{
    Commitment, Encoder, Ledger, LedgerError, SpendTx, Transaction, TxId, Verifiers,
    WithdrawalRecord,
};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// A note as a scanning wallet sees it: where it sits in the tree and the
/// ciphertext only its owner can open.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct NoteRecord {
    pub index: u64,
    pub commitment: Commitment,
    #[serde(with = "private_bridge_core::types::hex_vec")]
    pub ciphertext: Vec<u8>,
    pub height: u64,
}

#[derive(Clone, Debug, Error, Eq, PartialEq)]
pub enum ChainError {
    #[error("block is for chain {got}, this is chain {expected}")]
    WrongChain { got: String, expected: String },
    #[error("block height {got} does not follow {expected}")]
    WrongHeight { got: u64, expected: u64 },
    #[error("block parent does not match the current head")]
    WrongParent,
    #[error("block was proposed by validator {got}, expected {expected}")]
    WrongProposer { got: u16, expected: u16 },
    #[error("transaction root does not match the block's transactions")]
    WrongTransactionRoot,
    #[error("state root does not match the result of executing the block")]
    WrongStateRoot,
    #[error("block contains no transactions")]
    EmptyBlock,
    #[error("transaction {0} is invalid: {1}")]
    Transaction(TxId, String),
    #[error(transparent)]
    Ledger(#[from] LedgerError),
    #[error(transparent)]
    Withdrawal(#[from] WithdrawalError),
}

#[derive(Clone, Debug)]
pub struct ChainState {
    pub genesis: Genesis,
    pub ledger: Ledger,
    pub bridge: BridgeState,
    /// Height of the last committed block; 0 means only genesis exists.
    pub height: u64,
    pub head: [u8; 32],
    /// Note ciphertexts in tree order, so a wallet can scan from any point.
    pub notes: Vec<NoteRecord>,
}

impl ChainState {
    pub fn new(genesis: Genesis) -> Self {
        let bridge = BridgeState::new(genesis.signers.clone(), genesis.outflow.clone());
        let head = genesis.hash();
        Self {
            genesis,
            ledger: Ledger::new(),
            bridge,
            height: 0,
            head,
            notes: Vec::new(),
        }
    }

    /// Digest of everything consensus covers.
    pub fn state_root(&self) -> [u8; 32] {
        let mut encoder = Encoder::new("private-bridge/chain-state/v1");
        encoder
            .fixed(&self.ledger.state_root())
            .fixed(&self.bridge.state_digest())
            .u64(self.height)
            .u64(self.notes.len() as u64);
        encoder.digest()
    }

    /// Notes from `index` onwards, for wallet scanning.
    pub fn notes_from(&self, index: u64, limit: usize) -> Vec<NoteRecord> {
        self.notes
            .iter()
            .filter(|note| note.index >= index)
            .take(limit)
            .cloned()
            .collect()
    }

    pub fn apply_transaction(
        &mut self,
        verifiers: &Verifiers<'_>,
        tx: &ChainTx,
        height: u64,
    ) -> Result<(), ChainError> {
        match tx {
            ChainTx::Ledger(ledger_tx) => self.apply_ledger_tx(verifiers, ledger_tx, height),
            ChainTx::Bridge(bridge_tx) => self.apply_bridge_tx(bridge_tx),
        }
    }

    fn apply_ledger_tx(
        &mut self,
        verifiers: &Verifiers<'_>,
        tx: &Transaction,
        height: u64,
    ) -> Result<(), ChainError> {
        // Circuit breakers first: refusing here costs the user a rejected
        // transaction, refusing after the burn would cost them the note.
        if let Transaction::Spend(spend) = tx
            && let Some(record) = prospective_withdrawal(spend)
        {
            self.bridge.check(&record, height)?;
        }
        let effects = self.ledger.apply(verifiers, tx)?;
        // One ciphertext per appended note, in the same order, so a scanning
        // wallet can pair a commitment with the payload that opens it.
        let ciphertexts: Vec<Vec<u8>> = match tx {
            Transaction::Mint(mint) => vec![mint.ciphertext.clone()],
            Transaction::Spend(spend) => spend.ciphertexts.iter().map(|c| c.0.clone()).collect(),
        };
        for ((commitment, index), ciphertext) in effects.appended.into_iter().zip(ciphertexts) {
            self.notes.push(NoteRecord {
                index,
                commitment,
                ciphertext,
                height,
            });
        }
        if let Some(record) = effects.withdrawal {
            self.bridge.register(record, height)?;
        }
        Ok(())
    }

    fn apply_bridge_tx(&mut self, tx: &BridgeTx) -> Result<(), ChainError> {
        match tx {
            BridgeTx::AuthorizeWithdrawal {
                withdrawal,
                external_transaction,
                signatures,
            } => self
                .bridge
                .authorize(*withdrawal, external_transaction, signatures)?,
            BridgeTx::SettleWithdrawal {
                withdrawal,
                signatures,
            } => self.bridge.settle(*withdrawal, signatures)?,
            BridgeTx::SetPaused {
                paused,
                nonce,
                signatures,
            } => self.bridge.set_paused(*paused, *nonce, signatures)?,
        }
        Ok(())
    }

    /// Executes a block against a copy of the state and adopts the result only
    /// if every check passes, so a rejected block leaves the node untouched.
    pub fn apply_block(
        &mut self,
        verifiers: &Verifiers<'_>,
        block: &Block,
    ) -> Result<(), ChainError> {
        self.check_header(block)?;
        let mut next = self.clone();
        for tx in &block.transactions {
            next.apply_transaction(verifiers, tx, block.header.height)
                .map_err(|error| ChainError::Transaction(tx.id(), error.to_string()))?;
        }
        next.height = block.header.height;
        next.head = block.hash();
        if next.state_root() != block.header.state_root {
            return Err(ChainError::WrongStateRoot);
        }
        *self = next;
        Ok(())
    }

    fn check_header(&self, block: &Block) -> Result<(), ChainError> {
        let header = &block.header;
        if header.chain_id != self.genesis.chain_id {
            return Err(ChainError::WrongChain {
                got: header.chain_id.clone(),
                expected: self.genesis.chain_id.clone(),
            });
        }
        if header.height != self.height + 1 {
            return Err(ChainError::WrongHeight {
                got: header.height,
                expected: self.height + 1,
            });
        }
        if header.parent != self.head {
            return Err(ChainError::WrongParent);
        }
        let expected = self.genesis.proposer_for(header.height);
        if header.proposer != expected {
            return Err(ChainError::WrongProposer {
                got: header.proposer,
                expected,
            });
        }
        if block.transactions.is_empty() {
            return Err(ChainError::EmptyBlock);
        }
        if Block::transaction_root(&block.transactions) != header.tx_root {
            return Err(ChainError::WrongTransactionRoot);
        }
        Ok(())
    }
}

/// The withdrawal a spend would create, known before the spend is applied.
pub fn prospective_withdrawal(spend: &SpendTx) -> Option<WithdrawalRecord> {
    spend.withdrawal.as_ref().map(|intent| WithdrawalRecord {
        tx: spend.id(),
        nullifier: spend.nullifier,
        chain: intent.chain,
        asset: spend.asset,
        amount: spend.public_value,
        encrypted_recipient: intent.encrypted_recipient.clone(),
    })
}
