//! Deposit attestation: turning an external-chain payment into permission to
//! mint one shielded note.
//!
//! Two rules matter more than the rest:
//!
//! * A deposit ID is derived from the chain, the contract, the transaction, and
//!   the log index. Nothing else can produce that ID, so one payment authorizes
//!   exactly one mint, and the ledger's replay check is meaningful.
//! * Confirmations are checked against a per-chain minimum. Minting before the
//!   source chain's reorg depth is what lets a reorg mint tokens that no longer
//!   have backing, so the mint waits even though it makes bridging slower.

use crate::signers::{SignerError, SignerSet, SignerSignature};
use private_bridge_core::{
    AssetId, DepositAuthority, DepositId, DepositRef, Encoder, ExternalChain,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use thiserror::Error;

/// An observed payment on an external chain.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ExternalDeposit {
    pub chain: ExternalChain,
    /// Contract, script, or program that received the payment.
    pub contract: String,
    /// Transaction hash on the external chain.
    pub transaction: String,
    /// Log/output index inside that transaction.
    pub event_index: u32,
    pub asset: AssetId,
    pub amount: u64,
    pub confirmations: u32,
}

impl ExternalDeposit {
    /// Deterministic, collision-free identity of this payment.
    pub fn id(&self) -> DepositId {
        let mut encoder = Encoder::new("private-bridge/deposit-id/v1");
        encoder
            .u8(self.chain.code())
            .bytes(self.contract.as_bytes())
            .bytes(self.transaction.as_bytes())
            .u32(self.event_index);
        DepositId(encoder.digest())
    }

    pub fn reference(&self) -> DepositRef {
        DepositRef {
            id: self.id(),
            chain: self.chain,
            asset: self.asset,
            amount: self.amount,
        }
    }

    /// The bytes observers sign. It covers the amount and the asset, so a
    /// signature for a small deposit cannot be replayed for a large one.
    pub fn signing_payload(&self) -> Vec<u8> {
        let mut encoder = Encoder::new("private-bridge/deposit-attestation/v1");
        encoder
            .fixed(&self.id().0)
            .u8(self.chain.code())
            .bytes(self.contract.as_bytes())
            .bytes(self.transaction.as_bytes())
            .u32(self.event_index)
            .fixed(&self.asset.0)
            .u64(self.amount)
            .u32(self.confirmations);
        encoder.finish()
    }
}

/// What a mint transaction carries in its `authorization` field.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DepositAttestation {
    pub deposit: ExternalDeposit,
    pub signatures: Vec<SignerSignature>,
}

impl DepositAttestation {
    pub fn encode(&self) -> Vec<u8> {
        serde_json::to_vec(self).expect("attestation is serializable")
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        serde_json::from_slice(bytes).ok()
    }
}

#[derive(Clone, Debug, Error, Eq, PartialEq)]
pub enum DepositError {
    #[error("authorization is not a valid attestation")]
    Malformed,
    #[error("attestation does not match the transaction's deposit reference")]
    Mismatched,
    #[error("chain {0:?} is not configured for deposits")]
    UnsupportedChain(ExternalChain),
    #[error("deposit has {observed} confirmations, {required} are required")]
    NotFinal { observed: u32, required: u32 },
    #[error("deposit amount is below the configured minimum")]
    BelowMinimum,
    #[error(transparent)]
    Signers(#[from] SignerError),
}

/// Per-chain rules a deposit must satisfy before it can be minted.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ChainPolicy {
    /// Confirmations to wait for. Should exceed the chain's practical reorg
    /// depth: 64+ blocks for Ethereum, 6+ for Bitcoin.
    pub required_confirmations: u32,
    /// Contract/script/program the payment must have been made to.
    pub contract: String,
    /// Smallest deposit the bridge accepts.
    pub minimum_amount: u64,
}

/// The `DepositAuthority` a node runs: attestations from the signer set, plus
/// per-chain finality and contract rules.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AttestedDeposits {
    pub signers: SignerSet,
    pub chains: BTreeMap<ExternalChain, ChainPolicy>,
}

impl AttestedDeposits {
    pub fn new(signers: SignerSet, chains: BTreeMap<ExternalChain, ChainPolicy>) -> Self {
        Self { signers, chains }
    }

    pub fn check(&self, deposit: &DepositRef, authorization: &[u8]) -> Result<(), DepositError> {
        let attestation =
            DepositAttestation::decode(authorization).ok_or(DepositError::Malformed)?;
        let observed = &attestation.deposit;
        if &observed.reference() != deposit {
            return Err(DepositError::Mismatched);
        }
        let policy = self
            .chains
            .get(&observed.chain)
            .ok_or(DepositError::UnsupportedChain(observed.chain))?;
        if observed.contract != policy.contract {
            return Err(DepositError::Mismatched);
        }
        if observed.amount < policy.minimum_amount {
            return Err(DepositError::BelowMinimum);
        }
        if observed.confirmations < policy.required_confirmations {
            return Err(DepositError::NotFinal {
                observed: observed.confirmations,
                required: policy.required_confirmations,
            });
        }
        self.signers
            .verify(&observed.signing_payload(), &attestation.signatures)?;
        Ok(())
    }
}

impl DepositAuthority for AttestedDeposits {
    fn authorize(&self, deposit: &DepositRef, authorization: &[u8]) -> bool {
        self.check(deposit, authorization).is_ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::signers::{sign, test_keys};
    use ed25519_dalek::SigningKey;

    fn deposit() -> ExternalDeposit {
        ExternalDeposit {
            chain: ExternalChain::Ethereum,
            contract: "0xbridge".into(),
            transaction: "0xabc".into(),
            event_index: 1,
            asset: AssetId([7; 32]),
            amount: 1_000,
            confirmations: 64,
        }
    }

    fn authority(keys: &[SigningKey]) -> AttestedDeposits {
        AttestedDeposits::new(
            SignerSet::new(keys.iter().map(|k| k.verifying_key()).collect(), 2).unwrap(),
            BTreeMap::from([(
                ExternalChain::Ethereum,
                ChainPolicy {
                    required_confirmations: 64,
                    contract: "0xbridge".into(),
                    minimum_amount: 100,
                },
            )]),
        )
    }

    fn attest(keys: &[SigningKey], deposit: &ExternalDeposit, count: usize) -> Vec<u8> {
        DepositAttestation {
            deposit: deposit.clone(),
            signatures: keys
                .iter()
                .enumerate()
                .take(count)
                .map(|(i, key)| sign(key, i as u16, &deposit.signing_payload()))
                .collect(),
        }
        .encode()
    }

    #[test]
    fn an_attested_final_deposit_is_authorized() {
        let keys = test_keys(3);
        let deposit = deposit();
        assert_eq!(
            authority(&keys).check(&deposit.reference(), &attest(&keys, &deposit, 2)),
            Ok(())
        );
    }

    #[test]
    fn a_deposit_below_the_confirmation_depth_is_refused() {
        let keys = test_keys(3);
        let deposit = ExternalDeposit {
            confirmations: 12,
            ..deposit()
        };
        assert_eq!(
            authority(&keys).check(&deposit.reference(), &attest(&keys, &deposit, 2)),
            Err(DepositError::NotFinal {
                observed: 12,
                required: 64
            })
        );
    }

    #[test]
    fn inflating_the_amount_after_signing_is_refused() {
        let keys = test_keys(3);
        let honest = deposit();
        let authorization = attest(&keys, &honest, 2);
        let mut attestation = DepositAttestation::decode(&authorization).unwrap();
        attestation.deposit.amount = 1_000_000;
        assert_eq!(
            authority(&keys).check(&attestation.deposit.reference(), &attestation.encode()),
            Err(DepositError::Signers(SignerError::InvalidSignature(0)))
        );
    }

    #[test]
    fn an_attestation_for_a_different_deposit_is_refused() {
        let keys = test_keys(3);
        let deposit = deposit();
        let other = ExternalDeposit {
            transaction: "0xdef".into(),
            ..deposit.clone()
        };
        assert_eq!(
            authority(&keys).check(&other.reference(), &attest(&keys, &deposit, 2)),
            Err(DepositError::Mismatched)
        );
    }

    #[test]
    fn a_payment_to_another_contract_is_refused() {
        let keys = test_keys(3);
        let deposit = ExternalDeposit {
            contract: "0xattacker".into(),
            ..deposit()
        };
        assert_eq!(
            authority(&keys).check(&deposit.reference(), &attest(&keys, &deposit, 2)),
            Err(DepositError::Mismatched)
        );
    }

    #[test]
    fn a_single_observer_cannot_authorize_a_mint() {
        let keys = test_keys(3);
        let deposit = deposit();
        assert_eq!(
            authority(&keys).check(&deposit.reference(), &attest(&keys, &deposit, 1)),
            Err(DepositError::Signers(SignerError::BelowThreshold {
                got: 1,
                needed: 2
            }))
        );
    }

    #[test]
    fn deposit_ids_are_unique_per_event() {
        let base = deposit();
        let same_tx_other_log = ExternalDeposit {
            event_index: 2,
            ..base.clone()
        };
        assert_ne!(base.id(), same_tx_other_log.id());
        assert_eq!(base.id(), deposit().id());
    }

    #[test]
    fn deposits_below_the_minimum_are_refused() {
        let keys = test_keys(3);
        let deposit = ExternalDeposit {
            amount: 5,
            ..deposit()
        };
        assert_eq!(
            authority(&keys).check(&deposit.reference(), &attest(&keys, &deposit, 2)),
            Err(DepositError::BelowMinimum)
        );
    }
}
