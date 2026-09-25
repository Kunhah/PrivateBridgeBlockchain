//! The bridge-out state machine.
//!
//! A withdrawal moves through exactly three states — pending, authorized,
//! settled — and every transition is part of consensus state, so validators
//! agree on what the signer set has been asked to pay and what it has paid.
//!
//! Two circuit breakers live here because they must be deterministic:
//!
//! * a per-asset outflow cap per epoch, so a bug that lets one transaction burn
//!   too much cannot drain the entire reserve in one block;
//! * a pause switch the signer set can flip, which stops new withdrawals from
//!   being registered while an incident is investigated.
//!
//! Both are checked *before* the ledger burns anything, so a rejected withdrawal
//! never destroys the user's note.

use crate::signers::{SignerError, SignerSet, SignerSignature};
use private_bridge_core::{AssetId, Encoder, TxId, WithdrawalRecord};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use thiserror::Error;

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "lowercase")]
pub enum WithdrawalStatus {
    /// Burned on this chain, waiting for the signer set to pay out.
    Pending,
    /// The signer set has authorized an external transaction.
    Authorized { external_transaction: String },
    /// The external transaction was observed as final.
    Settled { external_transaction: String },
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Withdrawal {
    pub record: WithdrawalRecord,
    pub status: WithdrawalStatus,
    pub height: u64,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct OutflowPolicy {
    /// Blocks per accounting epoch.
    pub epoch_blocks: u64,
    /// Maximum value that may leave the pool per asset per epoch. Assets with no
    /// entry cannot be withdrawn at all.
    pub per_epoch: BTreeMap<AssetId, u128>,
}

impl Default for OutflowPolicy {
    fn default() -> Self {
        Self {
            epoch_blocks: 1_000,
            per_epoch: BTreeMap::new(),
        }
    }
}

#[derive(Clone, Debug, Error, Eq, PartialEq)]
pub enum WithdrawalError {
    #[error("the bridge is paused")]
    Paused,
    #[error("withdrawal {0} is already registered")]
    Duplicate(TxId),
    #[error("withdrawal {0} is unknown")]
    Unknown(TxId),
    #[error("withdrawal {0} is not in the required state")]
    WrongState(TxId),
    #[error("asset has no configured outflow allowance")]
    AssetNotWithdrawable,
    #[error("withdrawal of {amount} exceeds the remaining {remaining} allowance this epoch")]
    OutflowCapExceeded { amount: u128, remaining: u128 },
    #[error("guard action nonce {got} is stale, expected {expected}")]
    StaleNonce { got: u64, expected: u64 },
    #[error(transparent)]
    Signers(#[from] SignerError),
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BridgeState {
    pub signers: SignerSet,
    pub policy: OutflowPolicy,
    paused: bool,
    /// Increments on every guard action, so a pause message cannot be replayed
    /// later to re-pause the chain.
    guard_nonce: u64,
    withdrawals: BTreeMap<TxId, Withdrawal>,
    outflow: BTreeMap<(AssetId, u64), u128>,
}

impl BridgeState {
    pub fn new(signers: SignerSet, policy: OutflowPolicy) -> Self {
        Self {
            signers,
            policy,
            paused: false,
            guard_nonce: 0,
            withdrawals: BTreeMap::new(),
            outflow: BTreeMap::new(),
        }
    }

    pub fn is_paused(&self) -> bool {
        self.paused
    }

    pub fn guard_nonce(&self) -> u64 {
        self.guard_nonce
    }

    pub fn withdrawal(&self, tx: TxId) -> Option<&Withdrawal> {
        self.withdrawals.get(&tx)
    }

    pub fn withdrawals(&self) -> &BTreeMap<TxId, Withdrawal> {
        &self.withdrawals
    }

    pub fn pending(&self) -> impl Iterator<Item = &Withdrawal> {
        self.withdrawals
            .values()
            .filter(|w| matches!(w.status, WithdrawalStatus::Pending))
    }

    fn epoch(&self, height: u64) -> u64 {
        height / self.policy.epoch_blocks.max(1)
    }

    pub fn spent_this_epoch(&self, asset: AssetId, height: u64) -> u128 {
        self.outflow
            .get(&(asset, self.epoch(height)))
            .copied()
            .unwrap_or_default()
    }

    /// Checks a withdrawal *before* the ledger burns the note.
    pub fn check(&self, record: &WithdrawalRecord, height: u64) -> Result<(), WithdrawalError> {
        if self.paused {
            return Err(WithdrawalError::Paused);
        }
        if self.withdrawals.contains_key(&record.tx) {
            return Err(WithdrawalError::Duplicate(record.tx));
        }
        let allowance = *self
            .policy
            .per_epoch
            .get(&record.asset)
            .ok_or(WithdrawalError::AssetNotWithdrawable)?;
        let spent = self.spent_this_epoch(record.asset, height);
        let remaining = allowance.saturating_sub(spent);
        if u128::from(record.amount) > remaining {
            return Err(WithdrawalError::OutflowCapExceeded {
                amount: u128::from(record.amount),
                remaining,
            });
        }
        Ok(())
    }

    /// Records a withdrawal that the ledger has now burned.
    pub fn register(
        &mut self,
        record: WithdrawalRecord,
        height: u64,
    ) -> Result<(), WithdrawalError> {
        self.check(&record, height)?;
        let epoch = self.epoch(height);
        *self.outflow.entry((record.asset, epoch)).or_default() += u128::from(record.amount);
        self.withdrawals.insert(
            record.tx,
            Withdrawal {
                record,
                status: WithdrawalStatus::Pending,
                height,
            },
        );
        Ok(())
    }

    /// Payload the signer set signs to authorize paying a withdrawal out.
    pub fn authorization_payload(&self, tx: TxId, external_transaction: &str) -> Option<Vec<u8>> {
        let withdrawal = self.withdrawals.get(&tx)?;
        let mut encoder = Encoder::new("private-bridge/withdrawal-authorization/v1");
        encoder
            .fixed(&tx.0)
            .fixed(&withdrawal.record.nullifier.0)
            .fixed(&withdrawal.record.asset.0)
            .u64(withdrawal.record.amount)
            .u8(withdrawal.record.chain.code())
            .bytes(&withdrawal.record.encrypted_recipient)
            .bytes(external_transaction.as_bytes());
        Some(encoder.finish())
    }

    pub fn authorize(
        &mut self,
        tx: TxId,
        external_transaction: &str,
        signatures: &[SignerSignature],
    ) -> Result<(), WithdrawalError> {
        let payload = self
            .authorization_payload(tx, external_transaction)
            .ok_or(WithdrawalError::Unknown(tx))?;
        let withdrawal = self
            .withdrawals
            .get_mut(&tx)
            .ok_or(WithdrawalError::Unknown(tx))?;
        if !matches!(withdrawal.status, WithdrawalStatus::Pending) {
            return Err(WithdrawalError::WrongState(tx));
        }
        self.signers.verify(&payload, signatures)?;
        withdrawal.status = WithdrawalStatus::Authorized {
            external_transaction: external_transaction.to_string(),
        };
        Ok(())
    }

    pub fn settlement_payload(&self, tx: TxId, external_transaction: &str) -> Vec<u8> {
        let mut encoder = Encoder::new("private-bridge/withdrawal-settlement/v1");
        encoder.fixed(&tx.0).bytes(external_transaction.as_bytes());
        encoder.finish()
    }

    pub fn settle(
        &mut self,
        tx: TxId,
        signatures: &[SignerSignature],
    ) -> Result<(), WithdrawalError> {
        let external_transaction = match self.withdrawals.get(&tx).map(|w| &w.status) {
            Some(WithdrawalStatus::Authorized {
                external_transaction,
            }) => external_transaction.clone(),
            Some(_) => return Err(WithdrawalError::WrongState(tx)),
            None => return Err(WithdrawalError::Unknown(tx)),
        };
        let payload = self.settlement_payload(tx, &external_transaction);
        self.signers.verify(&payload, signatures)?;
        self.withdrawals.get_mut(&tx).expect("checked above").status = WithdrawalStatus::Settled {
            external_transaction,
        };
        Ok(())
    }

    pub fn guard_payload(&self, paused: bool, nonce: u64) -> Vec<u8> {
        let mut encoder = Encoder::new("private-bridge/bridge-guard/v1");
        encoder.u8(u8::from(paused)).u64(nonce);
        encoder.finish()
    }

    /// Pauses or resumes the bridge on a threshold of signatures.
    pub fn set_paused(
        &mut self,
        paused: bool,
        nonce: u64,
        signatures: &[SignerSignature],
    ) -> Result<(), WithdrawalError> {
        if nonce != self.guard_nonce {
            return Err(WithdrawalError::StaleNonce {
                got: nonce,
                expected: self.guard_nonce,
            });
        }
        let payload = self.guard_payload(paused, nonce);
        self.signers.verify(&payload, signatures)?;
        self.paused = paused;
        self.guard_nonce += 1;
        Ok(())
    }

    /// Digest of the bridge's consensus state, folded into the block's state
    /// root.
    pub fn state_digest(&self) -> [u8; 32] {
        let mut encoder = Encoder::new("private-bridge/bridge-state/v1");
        encoder.u8(u8::from(self.paused)).u64(self.guard_nonce);
        encoder.u64(self.withdrawals.len() as u64);
        for (tx, withdrawal) in &self.withdrawals {
            encoder
                .fixed(&tx.0)
                .fixed(&withdrawal.record.asset.0)
                .u64(withdrawal.record.amount)
                .u64(withdrawal.height);
            match &withdrawal.status {
                WithdrawalStatus::Pending => {
                    encoder.u8(0);
                }
                WithdrawalStatus::Authorized {
                    external_transaction,
                } => {
                    encoder.u8(1).bytes(external_transaction.as_bytes());
                }
                WithdrawalStatus::Settled {
                    external_transaction,
                } => {
                    encoder.u8(2).bytes(external_transaction.as_bytes());
                }
            }
        }
        encoder.u64(self.outflow.len() as u64);
        for ((asset, epoch), amount) in &self.outflow {
            encoder.fixed(&asset.0).u64(*epoch).u128(*amount);
        }
        encoder.digest()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::signers::{sign, test_keys};
    use ed25519_dalek::SigningKey;
    use private_bridge_core::{ExternalChain, Nullifier};

    fn state(keys: &[SigningKey]) -> BridgeState {
        BridgeState::new(
            SignerSet::new(keys.iter().map(|k| k.verifying_key()).collect(), 2).unwrap(),
            OutflowPolicy {
                epoch_blocks: 100,
                per_epoch: BTreeMap::from([(AssetId([7; 32]), 1_000u128)]),
            },
        )
    }

    fn record(id: u8, amount: u64) -> WithdrawalRecord {
        WithdrawalRecord {
            tx: TxId([id; 32]),
            nullifier: Nullifier([id; 32]),
            chain: ExternalChain::Ethereum,
            asset: AssetId([7; 32]),
            amount,
            encrypted_recipient: vec![1, 2, 3],
        }
    }

    fn signatures(keys: &[SigningKey], payload: &[u8], count: usize) -> Vec<SignerSignature> {
        keys.iter()
            .enumerate()
            .take(count)
            .map(|(i, key)| sign(key, i as u16, payload))
            .collect()
    }

    #[test]
    fn a_withdrawal_moves_from_pending_to_authorized_to_settled() {
        let keys = test_keys(3);
        let mut state = state(&keys);
        state.register(record(1, 100), 1).unwrap();
        assert!(matches!(
            state.withdrawal(TxId([1; 32])).unwrap().status,
            WithdrawalStatus::Pending
        ));

        let payload = state
            .authorization_payload(TxId([1; 32]), "0xpayout")
            .unwrap();
        state
            .authorize(TxId([1; 32]), "0xpayout", &signatures(&keys, &payload, 2))
            .unwrap();
        assert!(matches!(
            state.withdrawal(TxId([1; 32])).unwrap().status,
            WithdrawalStatus::Authorized { .. }
        ));

        let payload = state.settlement_payload(TxId([1; 32]), "0xpayout");
        state
            .settle(TxId([1; 32]), &signatures(&keys, &payload, 2))
            .unwrap();
        assert!(matches!(
            state.withdrawal(TxId([1; 32])).unwrap().status,
            WithdrawalStatus::Settled { .. }
        ));
    }

    #[test]
    fn a_withdrawal_cannot_be_authorized_for_a_different_payout() {
        let keys = test_keys(3);
        let mut state = state(&keys);
        state.register(record(1, 100), 1).unwrap();
        let payload = state
            .authorization_payload(TxId([1; 32]), "0xpayout")
            .unwrap();
        let stolen = signatures(&keys, &payload, 2);
        assert!(matches!(
            state.authorize(TxId([1; 32]), "0xattacker-payout", &stolen),
            Err(WithdrawalError::Signers(SignerError::InvalidSignature(0)))
        ));
    }

    #[test]
    fn a_withdrawal_cannot_be_authorized_twice() {
        let keys = test_keys(3);
        let mut state = state(&keys);
        state.register(record(1, 100), 1).unwrap();
        let payload = state
            .authorization_payload(TxId([1; 32]), "0xpayout")
            .unwrap();
        state
            .authorize(TxId([1; 32]), "0xpayout", &signatures(&keys, &payload, 2))
            .unwrap();
        assert_eq!(
            state.authorize(TxId([1; 32]), "0xpayout", &signatures(&keys, &payload, 2)),
            Err(WithdrawalError::WrongState(TxId([1; 32])))
        );
    }

    #[test]
    fn settlement_requires_a_prior_authorization() {
        let keys = test_keys(3);
        let mut state = state(&keys);
        state.register(record(1, 100), 1).unwrap();
        let payload = state.settlement_payload(TxId([1; 32]), "0xpayout");
        assert_eq!(
            state.settle(TxId([1; 32]), &signatures(&keys, &payload, 2)),
            Err(WithdrawalError::WrongState(TxId([1; 32])))
        );
    }

    #[test]
    fn the_epoch_cap_bounds_how_much_can_leave() {
        let keys = test_keys(3);
        let mut state = state(&keys);
        state.register(record(1, 700), 1).unwrap();
        assert_eq!(
            state.check(&record(2, 400), 5),
            Err(WithdrawalError::OutflowCapExceeded {
                amount: 400,
                remaining: 300
            })
        );
        // The allowance refreshes in the next epoch.
        assert_eq!(state.check(&record(2, 400), 100), Ok(()));
    }

    #[test]
    fn an_unlisted_asset_cannot_be_withdrawn() {
        let keys = test_keys(3);
        let state = state(&keys);
        let mut unlisted = record(1, 10);
        unlisted.asset = AssetId([9; 32]);
        assert_eq!(
            state.check(&unlisted, 1),
            Err(WithdrawalError::AssetNotWithdrawable)
        );
    }

    #[test]
    fn pausing_stops_new_withdrawals_and_can_be_lifted() {
        let keys = test_keys(3);
        let mut state = state(&keys);
        let payload = state.guard_payload(true, 0);
        state
            .set_paused(true, 0, &signatures(&keys, &payload, 2))
            .unwrap();
        assert_eq!(state.check(&record(1, 10), 1), Err(WithdrawalError::Paused));

        let payload = state.guard_payload(false, 1);
        state
            .set_paused(false, 1, &signatures(&keys, &payload, 2))
            .unwrap();
        assert_eq!(state.check(&record(1, 10), 1), Ok(()));
    }

    #[test]
    fn a_pause_message_cannot_be_replayed() {
        let keys = test_keys(3);
        let mut state = state(&keys);
        let payload = state.guard_payload(true, 0);
        let approvals = signatures(&keys, &payload, 2);
        state.set_paused(true, 0, &approvals).unwrap();
        assert_eq!(
            state.set_paused(true, 0, &approvals),
            Err(WithdrawalError::StaleNonce {
                got: 0,
                expected: 1
            })
        );
    }

    #[test]
    fn one_signer_cannot_pause_the_bridge() {
        let keys = test_keys(3);
        let mut state = state(&keys);
        let payload = state.guard_payload(true, 0);
        assert!(matches!(
            state.set_paused(true, 0, &signatures(&keys, &payload, 1)),
            Err(WithdrawalError::Signers(SignerError::BelowThreshold { .. }))
        ));
        assert!(!state.is_paused());
    }

    #[test]
    fn the_state_digest_changes_with_every_transition() {
        let keys = test_keys(3);
        let mut state = state(&keys);
        let empty = state.state_digest();
        state.register(record(1, 100), 1).unwrap();
        let registered = state.state_digest();
        assert_ne!(empty, registered);
        let payload = state
            .authorization_payload(TxId([1; 32]), "0xpayout")
            .unwrap();
        state
            .authorize(TxId([1; 32]), "0xpayout", &signatures(&keys, &payload, 2))
            .unwrap();
        assert_ne!(registered, state.state_digest());
    }
}
