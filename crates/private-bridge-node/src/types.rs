//! Blocks, votes, and genesis configuration.

use private_bridge_bridge::{ChainPolicy, OutflowPolicy, SignerSet, SignerSignature};
use private_bridge_core::{Encoder, ExternalChain, Transaction, TxId};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub type BlockHash = [u8; 32];

/// Bridge actions that change consensus state but are not shielded-pool
/// transactions.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum BridgeTx {
    /// The signer set commits to paying a pending withdrawal with a specific
    /// external transaction.
    AuthorizeWithdrawal {
        withdrawal: TxId,
        external_transaction: String,
        signatures: Vec<SignerSignature>,
    },
    /// The signer set reports that the external payout is final.
    SettleWithdrawal {
        withdrawal: TxId,
        signatures: Vec<SignerSignature>,
    },
    /// Emergency stop for new withdrawals.
    SetPaused {
        paused: bool,
        nonce: u64,
        signatures: Vec<SignerSignature>,
    },
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ChainTx {
    Ledger(Transaction),
    Bridge(BridgeTx),
}

impl ChainTx {
    pub fn id(&self) -> TxId {
        match self {
            Self::Ledger(tx) => tx.id(),
            Self::Bridge(tx) => {
                let mut encoder = Encoder::new("private-bridge/bridge-tx/v1");
                encoder.bytes(&serde_json::to_vec(tx).unwrap_or_default());
                TxId(encoder.digest())
            }
        }
    }

    /// The value a second transaction must not reuse: a nullifier, a deposit, a
    /// withdrawal, or the guard nonce. The mempool rejects duplicates on this
    /// key so two conflicting transactions never race into one block.
    pub fn conflict_key(&self) -> [u8; 32] {
        match self {
            Self::Ledger(tx) => tx.conflict_key(),
            Self::Bridge(BridgeTx::AuthorizeWithdrawal { withdrawal, .. }) => {
                Encoder::new("authorize").fixed(&withdrawal.0).digest()
            }
            Self::Bridge(BridgeTx::SettleWithdrawal { withdrawal, .. }) => {
                Encoder::new("settle").fixed(&withdrawal.0).digest()
            }
            Self::Bridge(BridgeTx::SetPaused { nonce, .. }) => {
                Encoder::new("guard").u64(*nonce).digest()
            }
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct BlockHeader {
    pub chain_id: String,
    pub height: u64,
    #[serde(with = "private_bridge_core::types::hex_bytes")]
    pub parent: BlockHash,
    pub timestamp_ms: u64,
    /// Index of the proposing validator in the genesis validator set.
    pub proposer: u16,
    #[serde(with = "private_bridge_core::types::hex_bytes")]
    pub tx_root: [u8; 32],
    /// State after executing this block's transactions. A validator recomputes
    /// it, so a proposer cannot lie about the result of execution.
    #[serde(with = "private_bridge_core::types::hex_bytes")]
    pub state_root: [u8; 32],
}

impl BlockHeader {
    pub fn hash(&self) -> BlockHash {
        let mut encoder = Encoder::new("private-bridge/block-header/v1");
        encoder
            .bytes(self.chain_id.as_bytes())
            .u64(self.height)
            .fixed(&self.parent)
            .u64(self.timestamp_ms)
            .u32(u32::from(self.proposer))
            .fixed(&self.tx_root)
            .fixed(&self.state_root);
        encoder.digest()
    }
}

/// A validator's signature over one block at one height.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Vote {
    pub height: u64,
    #[serde(with = "private_bridge_core::types::hex_bytes")]
    pub block: BlockHash,
    pub validator: u16,
    pub signature: String,
}

pub fn vote_payload(chain_id: &str, height: u64, block: &BlockHash) -> Vec<u8> {
    let mut encoder = Encoder::new("private-bridge/vote/v1");
    encoder.bytes(chain_id.as_bytes()).u64(height).fixed(block);
    encoder.finish()
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Block {
    pub header: BlockHeader,
    pub transactions: Vec<ChainTx>,
    /// Precommits proving more than two thirds of voting power accepted this
    /// block. Stored with the block so a restarting or syncing node can check
    /// the chain without replaying consensus.
    pub certificate: Vec<Vote>,
}

impl Block {
    pub fn hash(&self) -> BlockHash {
        self.header.hash()
    }

    pub fn transaction_root(transactions: &[ChainTx]) -> [u8; 32] {
        let mut encoder = Encoder::new("private-bridge/tx-root/v1");
        encoder.u64(transactions.len() as u64);
        for tx in transactions {
            encoder.fixed(&tx.id().0);
        }
        encoder.digest()
    }
}

/// A proposal is a block without its certificate; validators vote on it.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Proposal {
    pub header: BlockHeader,
    pub transactions: Vec<ChainTx>,
    /// The proposer's own signature over the block hash.
    pub signature: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ValidatorInfo {
    /// Hex-encoded Ed25519 public key.
    pub public_key: String,
    pub power: u64,
}

/// Chain parameters every node must agree on before the first block.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Genesis {
    pub chain_id: String,
    pub validators: Vec<ValidatorInfo>,
    pub block_time_ms: u64,
    /// Bridge observers and payout signers.
    pub signers: SignerSet,
    /// Ristretto public keys the withdrawal destination is sealed to, one per
    /// signer. A wallet seals its destination to all of them, because any
    /// threshold of signers may end up building the payout. Threshold
    /// decryption, so that no single signer ever learns a destination, is future
    /// work.
    pub signer_encryption_keys: Vec<String>,
    /// Per-chain deposit rules.
    pub chains: BTreeMap<ExternalChain, ChainPolicy>,
    /// Withdrawal circuit breakers.
    pub outflow: OutflowPolicy,
    /// Fingerprint of the verifying keys this chain accepts proofs against.
    pub verifier_fingerprint: String,
}

impl Genesis {
    pub fn hash(&self) -> [u8; 32] {
        let mut encoder = Encoder::new("private-bridge/genesis/v1");
        encoder.bytes(&serde_json::to_vec(self).unwrap_or_default());
        encoder.digest()
    }

    pub fn total_power(&self) -> u64 {
        self.validators.iter().map(|v| v.power).sum()
    }

    /// Power needed to commit a block: strictly more than two thirds.
    pub fn quorum_power(&self) -> u64 {
        self.total_power() * 2 / 3 + 1
    }

    /// Round-robin proposer for a height.
    pub fn proposer_for(&self, height: u64) -> u16 {
        (height % self.validators.len().max(1) as u64) as u16
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::SigningKey;
    use private_bridge_bridge::SignerSet;

    fn genesis(count: usize) -> Genesis {
        let keys: Vec<_> = (0..count)
            .map(|i| SigningKey::from_bytes(&[i as u8 + 1; 32]))
            .collect();
        Genesis {
            chain_id: "test".into(),
            validators: keys
                .iter()
                .map(|k| ValidatorInfo {
                    public_key: hex::encode(k.verifying_key().to_bytes()),
                    power: 1,
                })
                .collect(),
            block_time_ms: 1000,
            signers: SignerSet::new(vec![keys[0].verifying_key()], 1).unwrap(),
            signer_encryption_keys: Vec::new(),
            chains: BTreeMap::new(),
            outflow: OutflowPolicy::default(),
            verifier_fingerprint: "abc".into(),
        }
    }

    #[test]
    fn quorum_is_more_than_two_thirds() {
        assert_eq!(genesis(1).quorum_power(), 1);
        assert_eq!(genesis(3).quorum_power(), 3);
        assert_eq!(genesis(4).quorum_power(), 3);
        assert_eq!(genesis(7).quorum_power(), 5);
    }

    #[test]
    fn proposers_rotate_over_heights() {
        let genesis = genesis(3);
        assert_eq!(genesis.proposer_for(0), 0);
        assert_eq!(genesis.proposer_for(1), 1);
        assert_eq!(genesis.proposer_for(3), 0);
    }

    #[test]
    fn block_hashes_cover_every_header_field() {
        let header = BlockHeader {
            chain_id: "test".into(),
            height: 1,
            parent: [0; 32],
            timestamp_ms: 5,
            proposer: 0,
            tx_root: [1; 32],
            state_root: [2; 32],
        };
        let mut altered = header.clone();
        altered.state_root = [3; 32];
        assert_ne!(header.hash(), altered.hash());
        let mut altered = header.clone();
        altered.height = 2;
        assert_ne!(header.hash(), altered.hash());
        let mut altered = header.clone();
        altered.chain_id = "other".into();
        assert_ne!(header.hash(), altered.hash());
    }

    #[test]
    fn vote_payloads_are_chain_and_height_specific() {
        assert_ne!(
            vote_payload("a", 1, &[0; 32]),
            vote_payload("b", 1, &[0; 32])
        );
        assert_ne!(
            vote_payload("a", 1, &[0; 32]),
            vote_payload("a", 2, &[0; 32])
        );
    }
}
