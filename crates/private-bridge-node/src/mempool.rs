//! Pending transactions.
//!
//! The mempool rejects a transaction whose conflict key (a nullifier, a deposit,
//! a withdrawal, or a guard nonce) is already pending, so two conflicting
//! transactions never reach the same block and waste a slot.

use crate::types::ChainTx;
use private_bridge_core::TxId;
use std::collections::{BTreeMap, BTreeSet};
use thiserror::Error;

#[derive(Clone, Debug, Error, Eq, PartialEq)]
pub enum MempoolError {
    #[error("transaction is already pending")]
    Duplicate,
    #[error("a pending transaction already spends this input")]
    Conflict,
    #[error("mempool is full")]
    Full,
}

#[derive(Debug)]
pub struct Mempool {
    capacity: usize,
    transactions: BTreeMap<TxId, ChainTx>,
    order: Vec<TxId>,
    conflicts: BTreeSet<[u8; 32]>,
}

impl Mempool {
    pub fn new(capacity: usize) -> Self {
        Self {
            capacity,
            transactions: BTreeMap::new(),
            order: Vec::new(),
            conflicts: BTreeSet::new(),
        }
    }

    pub fn len(&self) -> usize {
        self.order.len()
    }

    pub fn is_empty(&self) -> bool {
        self.order.is_empty()
    }

    pub fn contains(&self, id: &TxId) -> bool {
        self.transactions.contains_key(id)
    }

    pub fn insert(&mut self, tx: ChainTx) -> Result<TxId, MempoolError> {
        if self.order.len() >= self.capacity {
            return Err(MempoolError::Full);
        }
        let id = tx.id();
        if self.transactions.contains_key(&id) {
            return Err(MempoolError::Duplicate);
        }
        if !self.conflicts.insert(tx.conflict_key()) {
            return Err(MempoolError::Conflict);
        }
        self.transactions.insert(id, tx);
        self.order.push(id);
        Ok(id)
    }

    /// Transactions for the next block, oldest first.
    pub fn take(&self, limit: usize) -> Vec<ChainTx> {
        self.order
            .iter()
            .take(limit)
            .filter_map(|id| self.transactions.get(id).cloned())
            .collect()
    }

    /// Drops transactions that a committed block included.
    pub fn remove_committed(&mut self, committed: &[ChainTx]) {
        for tx in committed {
            let id = tx.id();
            if let Some(existing) = self.transactions.remove(&id) {
                self.conflicts.remove(&existing.conflict_key());
            }
            // A different transaction may have spent the same input.
            self.conflicts.remove(&tx.conflict_key());
            self.order.retain(|pending| pending != &id);
        }
        let stale: Vec<TxId> = self
            .order
            .iter()
            .filter(|id| {
                self.transactions
                    .get(id)
                    .map(|tx| {
                        committed
                            .iter()
                            .any(|c| c.conflict_key() == tx.conflict_key())
                    })
                    .unwrap_or(true)
            })
            .copied()
            .collect();
        for id in stale {
            self.transactions.remove(&id);
            self.order.retain(|pending| pending != &id);
        }
    }

    /// Drops a transaction that turned out to be invalid against current state.
    pub fn remove(&mut self, id: &TxId) {
        if let Some(tx) = self.transactions.remove(id) {
            self.conflicts.remove(&tx.conflict_key());
        }
        self.order.retain(|pending| pending != id);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::BridgeTx;

    fn tx(nonce: u64) -> ChainTx {
        ChainTx::Bridge(BridgeTx::SetPaused {
            paused: true,
            nonce,
            signatures: vec![],
        })
    }

    #[test]
    fn a_transaction_is_accepted_once() {
        let mut pool = Mempool::new(10);
        assert!(pool.insert(tx(1)).is_ok());
        assert_eq!(pool.insert(tx(1)), Err(MempoolError::Duplicate));
        assert_eq!(pool.len(), 1);
    }

    #[test]
    fn conflicting_transactions_are_refused() {
        let mut pool = Mempool::new(10);
        pool.insert(tx(1)).unwrap();
        let conflicting = ChainTx::Bridge(BridgeTx::SetPaused {
            paused: false,
            nonce: 1,
            signatures: vec![],
        });
        assert_eq!(pool.insert(conflicting), Err(MempoolError::Conflict));
    }

    #[test]
    fn committed_transactions_are_dropped() {
        let mut pool = Mempool::new(10);
        pool.insert(tx(1)).unwrap();
        pool.insert(tx(2)).unwrap();
        pool.remove_committed(&[tx(1)]);
        assert_eq!(pool.len(), 1);
        assert!(!pool.contains(&tx(1).id()));
    }

    #[test]
    fn a_block_that_spends_the_same_input_evicts_the_pending_conflict() {
        let mut pool = Mempool::new(10);
        pool.insert(tx(1)).unwrap();
        let other_with_same_nonce = ChainTx::Bridge(BridgeTx::SetPaused {
            paused: false,
            nonce: 1,
            signatures: vec![],
        });
        pool.remove_committed(&[other_with_same_nonce]);
        assert!(pool.is_empty());
    }

    #[test]
    fn capacity_is_enforced() {
        let mut pool = Mempool::new(1);
        pool.insert(tx(1)).unwrap();
        assert_eq!(pool.insert(tx(2)), Err(MempoolError::Full));
    }
}
