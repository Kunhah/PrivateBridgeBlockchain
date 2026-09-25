//! Block authorship and voting.
//!
//! One proposer per height (round-robin), one precommit per validator per
//! height, and a block commits when more than two thirds of voting power has
//! precommitted it. Because a height has exactly one proposer and an honest
//! validator signs at most one block per height, two conflicting blocks cannot
//! both reach a quorum unless a third or more of the power is Byzantine — so
//! the chain cannot fork under the standard BFT assumption.
//!
//! The deliberate limitation is liveness, not safety: there is no round change.
//! If the proposer for a height is offline, that height stalls until it returns.
//! Adding Tendermint-style rounds with locking is the next consensus milestone.

use crate::types::{Block, BlockHeader, ChainTx, Genesis, Proposal, Vote, vote_payload};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use std::collections::BTreeMap;
use thiserror::Error;

#[derive(Clone, Debug, Error, Eq, PartialEq)]
pub enum ConsensusError {
    #[error("validator index {0} is not in the validator set")]
    UnknownValidator(u16),
    #[error("validator {0} has a malformed public key")]
    MalformedValidatorKey(u16),
    #[error("signature from validator {0} is invalid")]
    InvalidSignature(u16),
    #[error("validator {got} proposed at a height owned by validator {expected}")]
    WrongProposer { got: u16, expected: u16 },
    #[error("vote is for height {got}, expected {expected}")]
    WrongHeight { got: u64, expected: u64 },
    #[error("vote is for a different block")]
    WrongBlock,
    #[error("validator {0} voted twice")]
    DoubleVote(u16),
    #[error("certificate carries {got} of {needed} required voting power")]
    BelowQuorum { got: u64, needed: u64 },
}

/// This node's signing identity, if it is a validator.
pub struct Validator {
    pub index: u16,
    key: SigningKey,
}

impl Validator {
    pub fn new(index: u16, key: SigningKey) -> Self {
        Self { index, key }
    }

    pub fn public_key(&self) -> VerifyingKey {
        self.key.verifying_key()
    }

    pub fn sign(&self, payload: &[u8]) -> String {
        hex::encode(self.key.sign(payload).to_bytes())
    }
}

fn validator_key(genesis: &Genesis, index: u16) -> Result<VerifyingKey, ConsensusError> {
    let info = genesis
        .validators
        .get(index as usize)
        .ok_or(ConsensusError::UnknownValidator(index))?;
    let raw: [u8; 32] = hex::decode(&info.public_key)
        .map_err(|_| ConsensusError::MalformedValidatorKey(index))?
        .try_into()
        .map_err(|_| ConsensusError::MalformedValidatorKey(index))?;
    VerifyingKey::from_bytes(&raw).map_err(|_| ConsensusError::MalformedValidatorKey(index))
}

fn check_signature(
    genesis: &Genesis,
    index: u16,
    payload: &[u8],
    signature: &str,
) -> Result<(), ConsensusError> {
    let key = validator_key(genesis, index)?;
    let raw: [u8; 64] = hex::decode(signature)
        .map_err(|_| ConsensusError::InvalidSignature(index))?
        .try_into()
        .map_err(|_| ConsensusError::InvalidSignature(index))?;
    key.verify_strict(payload, &Signature::from_bytes(&raw))
        .map_err(|_| ConsensusError::InvalidSignature(index))
}

pub fn propose(
    genesis: &Genesis,
    validator: &Validator,
    header: BlockHeader,
    transactions: Vec<ChainTx>,
) -> Proposal {
    let payload = vote_payload(&genesis.chain_id, header.height, &header.hash());
    Proposal {
        signature: validator.sign(&payload),
        header,
        transactions,
    }
}

/// Checks that a proposal came from the validator who owns this height.
pub fn verify_proposal(genesis: &Genesis, proposal: &Proposal) -> Result<(), ConsensusError> {
    let expected = genesis.proposer_for(proposal.header.height);
    if proposal.header.proposer != expected {
        return Err(ConsensusError::WrongProposer {
            got: proposal.header.proposer,
            expected,
        });
    }
    let payload = vote_payload(
        &genesis.chain_id,
        proposal.header.height,
        &proposal.header.hash(),
    );
    check_signature(
        genesis,
        proposal.header.proposer,
        &payload,
        &proposal.signature,
    )
}

pub fn vote(genesis: &Genesis, validator: &Validator, height: u64, block: [u8; 32]) -> Vote {
    Vote {
        height,
        block,
        validator: validator.index,
        signature: validator.sign(&vote_payload(&genesis.chain_id, height, &block)),
    }
}

pub fn verify_vote(genesis: &Genesis, vote: &Vote) -> Result<(), ConsensusError> {
    check_signature(
        genesis,
        vote.validator,
        &vote_payload(&genesis.chain_id, vote.height, &vote.block),
        &vote.signature,
    )
}

/// Verifies a committed block's certificate: distinct, valid votes for this
/// exact block carrying more than two thirds of the voting power.
pub fn verify_certificate(genesis: &Genesis, block: &Block) -> Result<(), ConsensusError> {
    let hash = block.hash();
    let mut counted = BTreeMap::new();
    for vote in &block.certificate {
        if vote.height != block.header.height {
            return Err(ConsensusError::WrongHeight {
                got: vote.height,
                expected: block.header.height,
            });
        }
        if vote.block != hash {
            return Err(ConsensusError::WrongBlock);
        }
        if counted.contains_key(&vote.validator) {
            return Err(ConsensusError::DoubleVote(vote.validator));
        }
        verify_vote(genesis, vote)?;
        let power = genesis
            .validators
            .get(vote.validator as usize)
            .ok_or(ConsensusError::UnknownValidator(vote.validator))?
            .power;
        counted.insert(vote.validator, power);
    }
    let got: u64 = counted.values().sum();
    let needed = genesis.quorum_power();
    if got < needed {
        return Err(ConsensusError::BelowQuorum { got, needed });
    }
    Ok(())
}

/// Precommits collected for the height currently being decided.
#[derive(Debug, Default)]
pub struct VotePool {
    height: u64,
    votes: BTreeMap<[u8; 32], BTreeMap<u16, Vote>>,
}

impl VotePool {
    pub fn new(height: u64) -> Self {
        Self {
            height,
            votes: BTreeMap::new(),
        }
    }

    pub fn height(&self) -> u64 {
        self.height
    }

    /// Drops everything from the previous height; votes are only meaningful for
    /// the height they were cast at.
    pub fn reset(&mut self, height: u64) {
        self.height = height;
        self.votes.clear();
    }

    /// Adds a verified vote. Returns the certificate once the block has quorum.
    pub fn add(
        &mut self,
        genesis: &Genesis,
        vote: Vote,
    ) -> Result<Option<Vec<Vote>>, ConsensusError> {
        if vote.height != self.height {
            return Err(ConsensusError::WrongHeight {
                got: vote.height,
                expected: self.height,
            });
        }
        verify_vote(genesis, &vote)?;
        if genesis.validators.get(vote.validator as usize).is_none() {
            return Err(ConsensusError::UnknownValidator(vote.validator));
        }
        let block = vote.block;
        let entry = self.votes.entry(block).or_default();
        entry.insert(vote.validator, vote);
        let total: u64 = entry
            .keys()
            .filter_map(|index| genesis.validators.get(*index as usize).map(|v| v.power))
            .sum();
        if total >= genesis.quorum_power() {
            return Ok(Some(entry.values().cloned().collect()));
        }
        Ok(None)
    }

    pub fn votes_for(&self, block: &[u8; 32]) -> usize {
        self.votes.get(block).map(BTreeMap::len).unwrap_or_default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::ValidatorInfo;
    use private_bridge_bridge::{OutflowPolicy, SignerSet};
    use std::collections::BTreeMap;

    fn keys(count: usize) -> Vec<SigningKey> {
        (0..count)
            .map(|i| SigningKey::from_bytes(&[i as u8 + 1; 32]))
            .collect()
    }

    fn genesis(count: usize) -> Genesis {
        let keys = keys(count);
        Genesis {
            chain_id: "test".into(),
            validators: keys
                .iter()
                .map(|k| ValidatorInfo {
                    public_key: hex::encode(k.verifying_key().to_bytes()),
                    power: 1,
                })
                .collect(),
            block_time_ms: 100,
            signers: SignerSet::new(vec![keys[0].verifying_key()], 1).unwrap(),
            signer_encryption_keys: Vec::new(),
            chains: BTreeMap::new(),
            outflow: OutflowPolicy::default(),
            verifier_fingerprint: "abc".into(),
        }
    }

    fn header(height: u64, proposer: u16) -> BlockHeader {
        BlockHeader {
            chain_id: "test".into(),
            height,
            parent: [0; 32],
            timestamp_ms: 1,
            proposer,
            tx_root: [1; 32],
            state_root: [2; 32],
        }
    }

    #[test]
    fn a_proposal_from_the_wrong_validator_is_rejected() {
        let genesis = genesis(3);
        let keys = keys(3);
        // Height 1 belongs to validator 1; validator 2 tries to propose.
        let validator = Validator::new(2, keys[2].clone());
        let proposal = propose(&genesis, &validator, header(1, 2), vec![]);
        assert_eq!(
            verify_proposal(&genesis, &proposal),
            Err(ConsensusError::WrongProposer {
                got: 2,
                expected: 1
            })
        );
    }

    #[test]
    fn a_proposal_signed_by_an_impostor_is_rejected() {
        let genesis = genesis(3);
        let impostor = Validator::new(1, SigningKey::from_bytes(&[99; 32]));
        let proposal = propose(&genesis, &impostor, header(1, 1), vec![]);
        assert_eq!(
            verify_proposal(&genesis, &proposal),
            Err(ConsensusError::InvalidSignature(1))
        );
    }

    #[test]
    fn a_block_commits_only_with_more_than_two_thirds_of_the_power() {
        let genesis = genesis(4);
        let keys = keys(4);
        let block_header = header(1, 1);
        let hash = block_header.hash();
        let mut pool = VotePool::new(1);

        for index in 0..2u16 {
            let validator = Validator::new(index, keys[index as usize].clone());
            assert_eq!(
                pool.add(&genesis, vote(&genesis, &validator, 1, hash))
                    .unwrap(),
                None,
                "2 of 4 must not commit"
            );
        }
        let validator = Validator::new(2, keys[2].clone());
        let certificate = pool
            .add(&genesis, vote(&genesis, &validator, 1, hash))
            .unwrap()
            .expect("3 of 4 commits");
        assert_eq!(certificate.len(), 3);

        let block = Block {
            header: block_header,
            transactions: vec![],
            certificate,
        };
        assert_eq!(verify_certificate(&genesis, &block), Ok(()));
    }

    #[test]
    fn one_validator_cannot_fake_a_quorum_by_repeating_itself() {
        let genesis = genesis(4);
        let keys = keys(4);
        let block_header = header(1, 1);
        let hash = block_header.hash();
        let validator = Validator::new(0, keys[0].clone());
        let mut pool = VotePool::new(1);
        for _ in 0..5 {
            assert_eq!(
                pool.add(&genesis, vote(&genesis, &validator, 1, hash))
                    .unwrap(),
                None
            );
        }
        assert_eq!(pool.votes_for(&hash), 1);
    }

    #[test]
    fn a_certificate_with_duplicate_votes_is_rejected() {
        let genesis = genesis(4);
        let keys = keys(4);
        let block_header = header(1, 1);
        let hash = block_header.hash();
        let validator = Validator::new(0, keys[0].clone());
        let single = vote(&genesis, &validator, 1, hash);
        let block = Block {
            header: block_header,
            transactions: vec![],
            certificate: vec![single.clone(), single.clone(), single],
        };
        assert_eq!(
            verify_certificate(&genesis, &block),
            Err(ConsensusError::DoubleVote(0))
        );
    }

    #[test]
    fn a_certificate_for_another_block_is_rejected() {
        let genesis = genesis(1);
        let keys = keys(1);
        let validator = Validator::new(0, keys[0].clone());
        let block = Block {
            header: header(1, 0),
            transactions: vec![],
            certificate: vec![vote(&genesis, &validator, 1, [7; 32])],
        };
        assert_eq!(
            verify_certificate(&genesis, &block),
            Err(ConsensusError::WrongBlock)
        );
    }

    #[test]
    fn votes_from_a_stale_height_are_refused() {
        let genesis = genesis(1);
        let keys = keys(1);
        let validator = Validator::new(0, keys[0].clone());
        let mut pool = VotePool::new(5);
        assert_eq!(
            pool.add(&genesis, vote(&genesis, &validator, 4, [0; 32])),
            Err(ConsensusError::WrongHeight {
                got: 4,
                expected: 5
            })
        );
    }
}
