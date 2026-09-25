//! The bridge signer set.
//!
//! Deposits are minted, and withdrawals are paid, only on a threshold of
//! signatures from this set. Signatures are real Ed25519 signatures over a
//! canonical payload, and each signer counts at most once.
//!
//! What this is not: a light client, and not a threshold signature scheme.
//! Every member signs separately (an n-of-m multisig), and members are trusted
//! to have looked at the external chain honestly. Replacing this with per-chain
//! light-client verification, and the external-chain side with a DKG-generated
//! threshold key, is the largest remaining piece of bridge work.

use ed25519_dalek::{Signature, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct SignerSignature {
    /// Index into the signer set.
    pub signer: u16,
    /// Hex-encoded Ed25519 signature.
    pub signature: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct SignerSet {
    /// Hex-encoded Ed25519 public keys, in a fixed order.
    pub members: Vec<String>,
    /// Signatures required for an action to be authorized.
    pub threshold: usize,
}

#[derive(Clone, Debug, Error, Eq, PartialEq)]
pub enum SignerError {
    #[error("signer set is empty")]
    Empty,
    #[error("threshold {threshold} cannot be met by {members} signers")]
    ImpossibleThreshold { threshold: usize, members: usize },
    #[error("signer index {0} is not in the set")]
    UnknownSigner(u16),
    #[error("signer {0} signed twice")]
    DuplicateSigner(u16),
    #[error("signature from signer {0} is invalid")]
    InvalidSignature(u16),
    #[error("only {got} of {needed} required signatures")]
    BelowThreshold { got: usize, needed: usize },
    #[error("member key {0} is malformed")]
    MalformedKey(u16),
}

impl SignerSet {
    pub fn new(members: Vec<VerifyingKey>, threshold: usize) -> Result<Self, SignerError> {
        let set = Self {
            members: members.iter().map(|k| hex::encode(k.to_bytes())).collect(),
            threshold,
        };
        set.validate()?;
        Ok(set)
    }

    pub fn validate(&self) -> Result<(), SignerError> {
        if self.members.is_empty() {
            return Err(SignerError::Empty);
        }
        if self.threshold == 0 || self.threshold > self.members.len() {
            return Err(SignerError::ImpossibleThreshold {
                threshold: self.threshold,
                members: self.members.len(),
            });
        }
        for index in 0..self.members.len() {
            self.key(index as u16)?;
        }
        Ok(())
    }

    pub fn len(&self) -> usize {
        self.members.len()
    }

    pub fn is_empty(&self) -> bool {
        self.members.is_empty()
    }

    fn key(&self, index: u16) -> Result<VerifyingKey, SignerError> {
        let text = self
            .members
            .get(index as usize)
            .ok_or(SignerError::UnknownSigner(index))?;
        let raw: [u8; 32] = hex::decode(text)
            .map_err(|_| SignerError::MalformedKey(index))?
            .try_into()
            .map_err(|_| SignerError::MalformedKey(index))?;
        VerifyingKey::from_bytes(&raw).map_err(|_| SignerError::MalformedKey(index))
    }

    /// Verifies that a threshold of distinct members signed exactly `payload`.
    pub fn verify(
        &self,
        payload: &[u8],
        signatures: &[SignerSignature],
    ) -> Result<(), SignerError> {
        self.validate()?;
        let mut seen = Vec::new();
        for entry in signatures {
            if seen.contains(&entry.signer) {
                return Err(SignerError::DuplicateSigner(entry.signer));
            }
            self.verify_signature(payload, entry)?;
            seen.push(entry.signer);
        }
        if seen.len() < self.threshold {
            return Err(SignerError::BelowThreshold {
                got: seen.len(),
                needed: self.threshold,
            });
        }
        Ok(())
    }

    /// Verifies one identified source. Oracle reports use this rather than the
    /// threshold method because each source signs its own price payload.
    pub fn verify_signature(
        &self,
        payload: &[u8],
        entry: &SignerSignature,
    ) -> Result<(), SignerError> {
        self.validate()?;
        let key = self.key(entry.signer)?;
        let raw: [u8; 64] = hex::decode(&entry.signature)
            .map_err(|_| SignerError::InvalidSignature(entry.signer))?
            .try_into()
            .map_err(|_| SignerError::InvalidSignature(entry.signer))?;
        key.verify_strict(payload, &Signature::from_bytes(&raw))
            .map_err(|_| SignerError::InvalidSignature(entry.signer))
    }
}

/// Signs `payload` as member `index`. Used by observer/signer processes and by
/// tests; a real signer keeps this key in an HSM or an enclave.
pub fn sign(key: &SigningKey, index: u16, payload: &[u8]) -> SignerSignature {
    use ed25519_dalek::Signer;
    SignerSignature {
        signer: index,
        signature: hex::encode(key.sign(payload).to_bytes()),
    }
}

#[cfg(test)]
pub(crate) fn test_keys(count: usize) -> Vec<SigningKey> {
    (0..count)
        .map(|i| SigningKey::from_bytes(&[i as u8 + 1; 32]))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn set(count: usize, threshold: usize) -> (Vec<SigningKey>, SignerSet) {
        let keys = test_keys(count);
        let set =
            SignerSet::new(keys.iter().map(|k| k.verifying_key()).collect(), threshold).unwrap();
        (keys, set)
    }

    #[test]
    fn a_threshold_of_valid_signatures_is_accepted() {
        let (keys, set) = set(4, 3);
        let signatures: Vec<_> = keys
            .iter()
            .enumerate()
            .take(3)
            .map(|(i, key)| sign(key, i as u16, b"payload"))
            .collect();
        assert_eq!(set.verify(b"payload", &signatures), Ok(()));
    }

    #[test]
    fn too_few_signatures_are_rejected() {
        let (keys, set) = set(4, 3);
        let signatures = vec![sign(&keys[0], 0, b"payload"), sign(&keys[1], 1, b"payload")];
        assert_eq!(
            set.verify(b"payload", &signatures),
            Err(SignerError::BelowThreshold { got: 2, needed: 3 })
        );
    }

    #[test]
    fn one_signer_cannot_reach_the_threshold_alone() {
        let (keys, set) = set(4, 3);
        let signature = sign(&keys[0], 0, b"payload");
        let repeated = vec![signature.clone(), signature.clone(), signature];
        assert_eq!(
            set.verify(b"payload", &repeated),
            Err(SignerError::DuplicateSigner(0))
        );
    }

    #[test]
    fn a_signature_over_a_different_payload_is_rejected() {
        let (keys, set) = set(4, 3);
        let signatures: Vec<_> = keys
            .iter()
            .enumerate()
            .take(3)
            .map(|(i, key)| sign(key, i as u16, b"other payload"))
            .collect();
        assert_eq!(
            set.verify(b"payload", &signatures),
            Err(SignerError::InvalidSignature(0))
        );
    }

    #[test]
    fn a_non_member_cannot_sign() {
        let (_, set) = set(4, 1);
        let outsider = SigningKey::from_bytes(&[99; 32]);
        let signatures = vec![sign(&outsider, 0, b"payload")];
        assert_eq!(
            set.verify(b"payload", &signatures),
            Err(SignerError::InvalidSignature(0))
        );
        let signatures = vec![sign(&outsider, 9, b"payload")];
        assert_eq!(
            set.verify(b"payload", &signatures),
            Err(SignerError::UnknownSigner(9))
        );
    }

    #[test]
    fn impossible_thresholds_are_rejected_at_construction() {
        let keys = test_keys(2);
        let members: Vec<_> = keys.iter().map(|k| k.verifying_key()).collect();
        assert_eq!(
            SignerSet::new(members.clone(), 3),
            Err(SignerError::ImpossibleThreshold {
                threshold: 3,
                members: 2
            })
        );
        assert_eq!(SignerSet::new(vec![], 1), Err(SignerError::Empty));
    }
}
