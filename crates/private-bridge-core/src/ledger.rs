//! The deterministic state machine.
//!
//! Everything a validator must agree on lives here: the note tree, the anchor
//! window, the nullifier set, the per-asset shielded supply, and the fee pot.
//! Proof checking and bridge authorization are injected as traits so that this
//! module stays deterministic and testable, and so a node can never accidentally
//! run with a stub verifier that was only meant for a test.

use crate::encoding::Encoder;
use crate::transaction::{DepositRef, MintTx, SpendTx, Transaction, WithdrawalIntent};
use crate::types::{
    Anchor, AssetId, CanonicalField, Commitment, DepositId, ExternalChain, Nullifier, TxId,
};
use private_bridge_crypto::{Field, NoteTree, TreeError};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use thiserror::Error;

/// How many past roots a proof may be made against. A wallet builds its proof
/// against the root it saw; without a window, every concurrent transaction but
/// one would fail. Too long a window would let a spender prove membership
/// against a state whose notes have since been reorganised away.
pub const ANCHOR_WINDOW: usize = 128;

/// Public inputs of the spend circuit, in the exact order the verifier expects.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SpendPublicInputs {
    pub anchor: Field,
    pub nullifier: Field,
    /// Recipient note, then change note.
    pub outputs: [Field; 2],
    pub asset: Field,
    pub fee: u64,
    pub public_value: u64,
    pub binding: Field,
}

/// Public inputs of the mint circuit.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MintPublicInputs {
    pub commitment: Field,
    pub asset: Field,
    pub value: u64,
    pub binding: Field,
}

pub trait SpendVerifier {
    fn verify_spend(&self, public: &SpendPublicInputs, proof: &[u8]) -> bool;
}

pub trait MintVerifier {
    fn verify_mint(&self, public: &MintPublicInputs, proof: &[u8]) -> bool;
}

/// Decides whether an external deposit really happened. A production
/// implementation verifies chain finality evidence; the shipped implementation
/// verifies a threshold of observer signatures.
pub trait DepositAuthority {
    fn authorize(&self, deposit: &DepositRef, authorization: &[u8]) -> bool;
}

/// Everything the verifiers a node needs, bundled so the ledger API stays small.
pub struct Verifiers<'a> {
    pub spend: &'a dyn SpendVerifier,
    pub mint: &'a dyn MintVerifier,
    pub deposits: &'a dyn DepositAuthority,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct WithdrawalRecord {
    pub tx: TxId,
    pub nullifier: Nullifier,
    pub chain: ExternalChain,
    pub asset: AssetId,
    pub amount: u64,
    #[serde(with = "crate::types::hex_vec")]
    pub encrypted_recipient: Vec<u8>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TxEffects {
    pub tx: TxId,
    /// Leaf indices of the notes this transaction appended, in order.
    pub appended: Vec<(Commitment, u64)>,
    pub root: Anchor,
    pub withdrawal: Option<WithdrawalRecord>,
}

#[derive(Clone, Debug, Error, Eq, PartialEq)]
pub enum LedgerError {
    #[error("external deposit was already minted")]
    DuplicateDeposit,
    #[error("bridge authorization for the deposit is invalid")]
    UnauthorizedDeposit,
    #[error("deposit amount must be non-zero")]
    ZeroDeposit,
    #[error("anchor is not a recent note-tree root")]
    UnknownAnchor,
    #[error("nullifier has already been spent")]
    DuplicateNullifier,
    #[error("proof verification failed")]
    InvalidProof,
    #[error("identifier is not a canonical field element")]
    NonCanonicalField,
    #[error("a withdrawal intent is required for a non-zero public value")]
    MissingWithdrawal,
    #[error("a withdrawal intent requires a non-zero public value")]
    UnexpectedWithdrawal,
    #[error("withdrawal recipient ciphertext is empty")]
    EmptyRecipientCiphertext,
    #[error("value leaving the pool exceeds the shielded supply of the asset")]
    SupplyUnderflow,
    #[error("shielded supply of the asset would overflow")]
    SupplyOverflow,
    #[error("note tree error: {0}")]
    Tree(#[from] TreeError),
}

#[derive(Clone, Debug)]
pub struct Ledger {
    tree: NoteTree,
    anchors: BTreeSet<Anchor>,
    anchor_order: VecDeque<Anchor>,
    nullifiers: BTreeSet<Nullifier>,
    minted_deposits: BTreeSet<DepositId>,
    supply: BTreeMap<AssetId, u128>,
    fees: BTreeMap<AssetId, u128>,
}

impl Default for Ledger {
    fn default() -> Self {
        Self::new()
    }
}

impl Ledger {
    pub fn new() -> Self {
        let tree = NoteTree::new();
        let anchor = Anchor(tree.root_bytes());
        Self {
            tree,
            anchors: BTreeSet::from([anchor]),
            anchor_order: VecDeque::from([anchor]),
            nullifiers: BTreeSet::new(),
            minted_deposits: BTreeSet::new(),
            supply: BTreeMap::new(),
            fees: BTreeMap::new(),
        }
    }

    pub fn root(&self) -> Anchor {
        Anchor(self.tree.root_bytes())
    }

    pub fn note_count(&self) -> u64 {
        self.tree.len()
    }

    pub fn tree(&self) -> &NoteTree {
        &self.tree
    }

    pub fn knows_anchor(&self, anchor: Anchor) -> bool {
        self.anchors.contains(&anchor)
    }

    pub fn is_spent(&self, nullifier: Nullifier) -> bool {
        self.nullifiers.contains(&nullifier)
    }

    pub fn is_deposit_minted(&self, deposit: DepositId) -> bool {
        self.minted_deposits.contains(&deposit)
    }

    pub fn shielded_supply(&self, asset: AssetId) -> u128 {
        self.supply.get(&asset).copied().unwrap_or_default()
    }

    pub fn collected_fees(&self, asset: AssetId) -> u128 {
        self.fees.get(&asset).copied().unwrap_or_default()
    }

    pub fn supplies(&self) -> &BTreeMap<AssetId, u128> {
        &self.supply
    }

    pub fn fee_pot(&self) -> &BTreeMap<AssetId, u128> {
        &self.fees
    }

    pub fn nullifier_count(&self) -> usize {
        self.nullifiers.len()
    }

    /// Digest of all consensus state. Blocks commit to this, so a node that
    /// diverges by even one nullifier cannot stay on the chain.
    pub fn state_root(&self) -> [u8; 32] {
        let mut encoder = Encoder::new("private-bridge/ledger-state/v1");
        encoder.fixed(&self.tree.root_bytes()).u64(self.tree.len());
        encoder.u64(self.nullifiers.len() as u64);
        for nullifier in &self.nullifiers {
            encoder.fixed(&nullifier.0);
        }
        encoder.u64(self.minted_deposits.len() as u64);
        for deposit in &self.minted_deposits {
            encoder.fixed(&deposit.0);
        }
        encoder.u64(self.supply.len() as u64);
        for (asset, amount) in &self.supply {
            encoder.fixed(&asset.0).u128(*amount);
        }
        encoder.u64(self.fees.len() as u64);
        for (asset, amount) in &self.fees {
            encoder.fixed(&asset.0).u128(*amount);
        }
        encoder.digest()
    }

    pub fn apply(
        &mut self,
        verifiers: &Verifiers<'_>,
        transaction: &Transaction,
    ) -> Result<TxEffects, LedgerError> {
        match transaction {
            Transaction::Mint(tx) => self.apply_mint(verifiers, tx),
            Transaction::Spend(tx) => self.apply_spend(verifiers, tx),
        }
    }

    fn apply_mint(
        &mut self,
        verifiers: &Verifiers<'_>,
        tx: &MintTx,
    ) -> Result<TxEffects, LedgerError> {
        if tx.deposit.amount == 0 {
            return Err(LedgerError::ZeroDeposit);
        }
        if self.minted_deposits.contains(&tx.deposit.id) {
            return Err(LedgerError::DuplicateDeposit);
        }
        let commitment = tx
            .commitment
            .to_field()
            .ok_or(LedgerError::NonCanonicalField)?;
        if !verifiers.deposits.authorize(&tx.deposit, &tx.authorization) {
            return Err(LedgerError::UnauthorizedDeposit);
        }
        let public = MintPublicInputs {
            commitment,
            asset: tx.deposit.asset.field(),
            value: tx.deposit.amount,
            binding: tx.binding(),
        };
        if !verifiers.mint.verify_mint(&public, &tx.proof) {
            return Err(LedgerError::InvalidProof);
        }
        let supply = self.supply.entry(tx.deposit.asset).or_default();
        *supply = supply
            .checked_add(u128::from(tx.deposit.amount))
            .ok_or(LedgerError::SupplyOverflow)?;
        self.minted_deposits.insert(tx.deposit.id);
        let index = self.tree.append(commitment)?;
        let root = self.record_root();
        Ok(TxEffects {
            tx: tx.id(),
            appended: vec![(tx.commitment, index)],
            root,
            withdrawal: None,
        })
    }

    fn apply_spend(
        &mut self,
        verifiers: &Verifiers<'_>,
        tx: &SpendTx,
    ) -> Result<TxEffects, LedgerError> {
        match (&tx.withdrawal, tx.public_value) {
            (None, 0) => {}
            (None, _) => return Err(LedgerError::MissingWithdrawal),
            (Some(_), 0) => return Err(LedgerError::UnexpectedWithdrawal),
            (
                Some(WithdrawalIntent {
                    encrypted_recipient,
                    ..
                }),
                _,
            ) if encrypted_recipient.is_empty() => {
                return Err(LedgerError::EmptyRecipientCiphertext);
            }
            (Some(_), _) => {}
        }
        if !self.anchors.contains(&tx.anchor) {
            return Err(LedgerError::UnknownAnchor);
        }
        if self.nullifiers.contains(&tx.nullifier) {
            return Err(LedgerError::DuplicateNullifier);
        }
        let (Some(anchor), Some(nullifier), Some(first), Some(second)) = (
            tx.anchor.to_field(),
            tx.nullifier.to_field(),
            tx.outputs[0].to_field(),
            tx.outputs[1].to_field(),
        ) else {
            return Err(LedgerError::NonCanonicalField);
        };
        let public = SpendPublicInputs {
            anchor,
            nullifier,
            outputs: [first, second],
            asset: tx.asset.field(),
            fee: tx.fee,
            public_value: tx.public_value,
            binding: tx.binding(),
        };
        if !verifiers.spend.verify_spend(&public, &tx.proof) {
            return Err(LedgerError::InvalidProof);
        }
        // The circuit already enforces `input = output + fee + public_value`, so
        // this is a redundant check. It is deliberate: if the circuit is ever
        // wrong, the pool still cannot pay out more than it took in.
        let leaving = u128::from(tx.fee) + u128::from(tx.public_value);
        let supply = self.supply.entry(tx.asset).or_default();
        *supply = supply
            .checked_sub(leaving)
            .ok_or(LedgerError::SupplyUnderflow)?;
        *self.fees.entry(tx.asset).or_default() += u128::from(tx.fee);
        self.nullifiers.insert(tx.nullifier);
        let appended = vec![
            (tx.outputs[0], self.tree.append(first)?),
            (tx.outputs[1], self.tree.append(second)?),
        ];
        let root = self.record_root();
        let withdrawal = tx.withdrawal.as_ref().map(|intent| WithdrawalRecord {
            tx: tx.id(),
            nullifier: tx.nullifier,
            chain: intent.chain,
            asset: tx.asset,
            amount: tx.public_value,
            encrypted_recipient: intent.encrypted_recipient.clone(),
        });
        Ok(TxEffects {
            tx: tx.id(),
            appended,
            root,
            withdrawal,
        })
    }

    fn record_root(&mut self) -> Anchor {
        let root = Anchor(self.tree.root_bytes());
        if self.anchors.insert(root) {
            self.anchor_order.push_back(root);
            while self.anchor_order.len() > ANCHOR_WINDOW {
                if let Some(expired) = self.anchor_order.pop_front() {
                    self.anchors.remove(&expired);
                }
            }
        }
        root
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transaction::{NoteCiphertext, WithdrawalIntent};
    use private_bridge_crypto::{Note, note::nullifier as note_nullifier, owner, to_bytes};

    struct AcceptAll;
    impl SpendVerifier for AcceptAll {
        fn verify_spend(&self, _: &SpendPublicInputs, proof: &[u8]) -> bool {
            proof == b"ok"
        }
    }
    impl MintVerifier for AcceptAll {
        fn verify_mint(&self, _: &MintPublicInputs, proof: &[u8]) -> bool {
            proof == b"ok"
        }
    }
    impl DepositAuthority for AcceptAll {
        fn authorize(&self, _: &DepositRef, authorization: &[u8]) -> bool {
            authorization == b"ok"
        }
    }

    fn verifiers() -> Verifiers<'static> {
        static ACCEPT: AcceptAll = AcceptAll;
        Verifiers {
            spend: &ACCEPT,
            mint: &ACCEPT,
            deposits: &ACCEPT,
        }
    }

    fn note(value: u64, salt: u64) -> Note {
        Note {
            owner: owner(Field::from(1u64)),
            asset: AssetId([7; 32]).field(),
            value,
            salt: Field::from(salt),
        }
    }

    fn mint(id: u8, amount: u64) -> MintTx {
        MintTx {
            deposit: DepositRef {
                id: DepositId([id; 32]),
                chain: ExternalChain::Ethereum,
                asset: AssetId([7; 32]),
                amount,
            },
            authorization: b"ok".to_vec(),
            commitment: Commitment(to_bytes(note(amount, u64::from(id)).commitment())),
            ciphertext: vec![1],
            proof: b"ok".to_vec(),
        }
    }

    fn spend(ledger: &Ledger, index: u64, fee: u64, public_value: u64) -> SpendTx {
        SpendTx {
            anchor: ledger.root(),
            nullifier: Nullifier(to_bytes(note_nullifier(Field::from(1u64), index))),
            outputs: [
                Commitment(to_bytes(note(1, 99).commitment())),
                Commitment(to_bytes(note(2, 98).commitment())),
            ],
            asset: AssetId([7; 32]),
            fee,
            public_value,
            withdrawal: (public_value > 0).then(|| WithdrawalIntent {
                chain: ExternalChain::Ethereum,
                encrypted_recipient: vec![4],
            }),
            ciphertexts: [NoteCiphertext(vec![2]), NoteCiphertext(vec![3])],
            proof: b"ok".to_vec(),
        }
    }

    #[test]
    fn a_deposit_can_only_be_minted_once() {
        let mut ledger = Ledger::new();
        assert!(
            ledger
                .apply(&verifiers(), &Transaction::Mint(mint(1, 100)))
                .is_ok()
        );
        assert_eq!(
            ledger.apply(&verifiers(), &Transaction::Mint(mint(1, 100))),
            Err(LedgerError::DuplicateDeposit)
        );
        assert_eq!(ledger.shielded_supply(AssetId([7; 32])), 100);
    }

    #[test]
    fn a_mint_without_bridge_authorization_is_rejected() {
        let mut ledger = Ledger::new();
        let mut tx = mint(1, 100);
        tx.authorization = b"forged".to_vec();
        assert_eq!(
            ledger.apply(&verifiers(), &Transaction::Mint(tx)),
            Err(LedgerError::UnauthorizedDeposit)
        );
        assert_eq!(ledger.note_count(), 0);
    }

    #[test]
    fn a_nullifier_is_accepted_once() {
        let mut ledger = Ledger::new();
        ledger
            .apply(&verifiers(), &Transaction::Mint(mint(1, 100)))
            .unwrap();
        let tx = spend(&ledger, 0, 1, 0);
        assert!(
            ledger
                .apply(&verifiers(), &Transaction::Spend(tx.clone()))
                .is_ok()
        );
        assert_eq!(
            ledger.apply(&verifiers(), &Transaction::Spend(tx)),
            Err(LedgerError::DuplicateNullifier)
        );
    }

    #[test]
    fn spending_against_an_unknown_anchor_is_rejected() {
        let mut ledger = Ledger::new();
        ledger
            .apply(&verifiers(), &Transaction::Mint(mint(1, 100)))
            .unwrap();
        let mut tx = spend(&ledger, 0, 1, 0);
        tx.anchor = Anchor(to_bytes(Field::from(12345u64)));
        assert_eq!(
            ledger.apply(&verifiers(), &Transaction::Spend(tx)),
            Err(LedgerError::UnknownAnchor)
        );
    }

    #[test]
    fn an_invalid_proof_leaves_the_state_untouched() {
        let mut ledger = Ledger::new();
        ledger
            .apply(&verifiers(), &Transaction::Mint(mint(1, 100)))
            .unwrap();
        let before = ledger.state_root();
        let mut tx = spend(&ledger, 0, 1, 0);
        tx.proof = b"forged".to_vec();
        assert_eq!(
            ledger.apply(&verifiers(), &Transaction::Spend(tx)),
            Err(LedgerError::InvalidProof)
        );
        assert_eq!(ledger.state_root(), before);
    }

    #[test]
    fn the_pool_cannot_pay_out_more_than_it_took_in() {
        let mut ledger = Ledger::new();
        ledger
            .apply(&verifiers(), &Transaction::Mint(mint(1, 100)))
            .unwrap();
        let tx = spend(&ledger, 0, 0, 101);
        assert_eq!(
            ledger.apply(&verifiers(), &Transaction::Spend(tx)),
            Err(LedgerError::SupplyUnderflow)
        );
        assert_eq!(ledger.shielded_supply(AssetId([7; 32])), 100);
    }

    #[test]
    fn a_withdrawal_is_reported_and_reduces_supply() {
        let mut ledger = Ledger::new();
        ledger
            .apply(&verifiers(), &Transaction::Mint(mint(1, 100)))
            .unwrap();
        let effects = ledger
            .apply(&verifiers(), &Transaction::Spend(spend(&ledger, 0, 2, 40)))
            .unwrap();
        let withdrawal = effects.withdrawal.expect("withdrawal record");
        assert_eq!(withdrawal.amount, 40);
        assert_eq!(ledger.shielded_supply(AssetId([7; 32])), 58);
        assert_eq!(ledger.collected_fees(AssetId([7; 32])), 2);
    }

    #[test]
    fn public_value_and_withdrawal_intent_must_agree() {
        let mut ledger = Ledger::new();
        ledger
            .apply(&verifiers(), &Transaction::Mint(mint(1, 100)))
            .unwrap();
        let mut tx = spend(&ledger, 0, 0, 10);
        tx.withdrawal = None;
        assert_eq!(
            ledger.apply(&verifiers(), &Transaction::Spend(tx)),
            Err(LedgerError::MissingWithdrawal)
        );
        let mut tx = spend(&ledger, 0, 0, 0);
        tx.withdrawal = Some(WithdrawalIntent {
            chain: ExternalChain::Ethereum,
            encrypted_recipient: vec![1],
        });
        assert_eq!(
            ledger.apply(&verifiers(), &Transaction::Spend(tx)),
            Err(LedgerError::UnexpectedWithdrawal)
        );
    }

    #[test]
    fn older_anchors_stay_valid_inside_the_window() {
        let mut ledger = Ledger::new();
        ledger
            .apply(&verifiers(), &Transaction::Mint(mint(1, 100)))
            .unwrap();
        let old_anchor = ledger.root();
        ledger
            .apply(&verifiers(), &Transaction::Mint(mint(2, 50)))
            .unwrap();
        let mut tx = spend(&ledger, 0, 1, 0);
        tx.anchor = old_anchor;
        assert!(ledger.apply(&verifiers(), &Transaction::Spend(tx)).is_ok());
    }

    #[test]
    fn the_state_root_changes_with_every_accepted_transaction() {
        let mut ledger = Ledger::new();
        let empty = ledger.state_root();
        ledger
            .apply(&verifiers(), &Transaction::Mint(mint(1, 100)))
            .unwrap();
        let after_mint = ledger.state_root();
        assert_ne!(empty, after_mint);
        ledger
            .apply(&verifiers(), &Transaction::Spend(spend(&ledger, 0, 1, 0)))
            .unwrap();
        assert_ne!(after_mint, ledger.state_root());
    }
}
