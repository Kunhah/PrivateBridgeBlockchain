//! Transaction formats and the digests that bind them.
//!
//! A proof only protects what it commits to. Every field a relayer could
//! otherwise rewrite in flight — the fee, the withdrawal destination, the note
//! ciphertext — is folded into a `binding` field element that is a public input
//! to the circuit, so rewriting any of it invalidates the proof.

use crate::encoding::Encoder;
use crate::types::{Anchor, AssetId, Commitment, DepositId, ExternalChain, Nullifier, TxId};
use private_bridge_crypto::{Field, field_from_bytes};
use serde::{Deserialize, Serialize};

/// The external deposit a mint consumes. `id` must be derived by the bridge from
/// the chain, contract, transaction, and event index, so one external event can
/// never be minted twice under two identifiers.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DepositRef {
    pub id: DepositId,
    pub chain: ExternalChain,
    pub asset: AssetId,
    pub amount: u64,
}

impl DepositRef {
    pub fn encode(&self, encoder: &mut Encoder) {
        encoder
            .fixed(&self.id.0)
            .u8(self.chain.code())
            .fixed(&self.asset.0)
            .u64(self.amount);
    }
}

/// Mints a shielded note for a confirmed external deposit.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct MintTx {
    pub deposit: DepositRef,
    /// Bridge authorization over the deposit. Opaque here: the ledger delegates
    /// it to a `DepositAuthority`, so consensus never trusts a bare claim.
    #[serde(with = "crate::types::hex_vec")]
    pub authorization: Vec<u8>,
    pub commitment: Commitment,
    /// Note plaintext encrypted to the recipient, for wallet scanning.
    #[serde(with = "crate::types::hex_vec")]
    pub ciphertext: Vec<u8>,
    /// Proves the commitment opens to exactly (asset, amount).
    #[serde(with = "crate::types::hex_vec")]
    pub proof: Vec<u8>,
}

impl MintTx {
    /// Public input binding the parts of the mint the proof does not otherwise
    /// cover.
    pub fn binding(&self) -> Field {
        let mut encoder = Encoder::new("private-bridge/mint-binding/v1");
        self.deposit.encode(&mut encoder);
        encoder.fixed(&self.commitment.0).bytes(&self.ciphertext);
        field_from_bytes(b"private-bridge/mint-binding/v1", &encoder.finish())
    }

    pub fn id(&self) -> TxId {
        let mut encoder = Encoder::new("private-bridge/mint-tx/v1");
        self.deposit.encode(&mut encoder);
        encoder
            .bytes(&self.authorization)
            .fixed(&self.commitment.0)
            .bytes(&self.ciphertext)
            .bytes(&self.proof);
        TxId(encoder.digest())
    }
}

/// Where a bridge-out should pay, encrypted to the signer set. The ledger never
/// learns the destination address; it only learns that an amount left the pool.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct WithdrawalIntent {
    pub chain: ExternalChain,
    #[serde(with = "crate::types::hex_vec")]
    pub encrypted_recipient: Vec<u8>,
}

/// An encrypted note plaintext, readable only by the note's owner.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct NoteCiphertext(#[serde(with = "crate::types::hex_vec")] pub Vec<u8>);

/// Spends one shielded note into two output notes — typically one for the
/// recipient and one for the sender's change — and may also move
/// `public_value` out of the pool to an external chain.
///
/// Both outputs always exist, even when one of them is worth nothing: a spend
/// that paid everything away and a spend that kept change must look the same on
/// chain, or the shape of a transaction would leak what it did.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct SpendTx {
    pub anchor: Anchor,
    pub nullifier: Nullifier,
    /// Recipient note first, change note second.
    pub outputs: [Commitment; 2],
    pub asset: AssetId,
    pub fee: u64,
    /// Amount leaving the shielded pool. Zero for a fully private transfer.
    pub public_value: u64,
    /// Required exactly when `public_value` is non-zero.
    pub withdrawal: Option<WithdrawalIntent>,
    /// One ciphertext per output, in the same order.
    pub ciphertexts: [NoteCiphertext; 2],
    #[serde(with = "crate::types::hex_vec")]
    pub proof: Vec<u8>,
}

impl SpendTx {
    /// Everything the proof must commit to beyond anchor/nullifier/output.
    pub fn binding(&self) -> Field {
        let mut encoder = Encoder::new("private-bridge/spend-binding/v1");
        encoder
            .fixed(&self.asset.0)
            .u64(self.fee)
            .u64(self.public_value);
        for ciphertext in &self.ciphertexts {
            encoder.bytes(&ciphertext.0);
        }
        match &self.withdrawal {
            None => {
                encoder.u8(0);
            }
            Some(intent) => {
                encoder
                    .u8(1)
                    .u8(intent.chain.code())
                    .bytes(&intent.encrypted_recipient);
            }
        }
        field_from_bytes(b"private-bridge/spend-binding/v1", &encoder.finish())
    }

    pub fn id(&self) -> TxId {
        let mut encoder = Encoder::new("private-bridge/spend-tx/v1");
        encoder
            .fixed(&self.anchor.0)
            .fixed(&self.nullifier.0)
            .fixed(&self.outputs[0].0)
            .fixed(&self.outputs[1].0)
            .fixed(&self.asset.0)
            .u64(self.fee)
            .u64(self.public_value)
            .bytes(&self.ciphertexts[0].0)
            .bytes(&self.ciphertexts[1].0)
            .bytes(&self.proof);
        match &self.withdrawal {
            None => {
                encoder.u8(0);
            }
            Some(intent) => {
                encoder
                    .u8(1)
                    .u8(intent.chain.code())
                    .bytes(&intent.encrypted_recipient);
            }
        }
        TxId(encoder.digest())
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "lowercase")]
pub enum Transaction {
    Mint(MintTx),
    Spend(SpendTx),
}

impl Transaction {
    pub fn id(&self) -> TxId {
        match self {
            Self::Mint(tx) => tx.id(),
            Self::Spend(tx) => tx.id(),
        }
    }

    pub fn asset(&self) -> AssetId {
        match self {
            Self::Mint(tx) => tx.deposit.asset,
            Self::Spend(tx) => tx.asset,
        }
    }

    /// Value that must not be replayed: the deposit for a mint, the nullifier
    /// for a spend. The mempool uses this to reject conflicting transactions
    /// before they reach a block.
    pub fn conflict_key(&self) -> [u8; 32] {
        match self {
            Self::Mint(tx) => tx.deposit.id.0,
            Self::Spend(tx) => tx.nullifier.0,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spend() -> SpendTx {
        SpendTx {
            anchor: Anchor([1; 32]),
            nullifier: Nullifier([2; 32]),
            outputs: [Commitment([3; 32]), Commitment([13; 32])],
            asset: AssetId([4; 32]),
            fee: 5,
            public_value: 0,
            withdrawal: None,
            ciphertexts: [NoteCiphertext(vec![9, 9]), NoteCiphertext(vec![8])],
            proof: vec![1],
        }
    }

    #[test]
    fn binding_changes_when_a_relayer_rewrites_the_fee() {
        let mut altered = spend();
        altered.fee = 6;
        assert_ne!(spend().binding(), altered.binding());
    }

    #[test]
    fn binding_changes_when_a_relayer_rewrites_the_destination() {
        let mut altered = spend();
        altered.public_value = 1;
        altered.withdrawal = Some(WithdrawalIntent {
            chain: ExternalChain::Ethereum,
            encrypted_recipient: vec![7],
        });
        let mut swapped = altered.clone();
        swapped.withdrawal = Some(WithdrawalIntent {
            chain: ExternalChain::Ethereum,
            encrypted_recipient: vec![8],
        });
        assert_ne!(altered.binding(), swapped.binding());
    }

    #[test]
    fn binding_changes_when_the_note_ciphertext_is_swapped() {
        let mut altered = spend();
        altered.ciphertexts[1] = NoteCiphertext(vec![7, 7]);
        assert_ne!(spend().binding(), altered.binding());
    }

    #[test]
    fn transaction_ids_cover_the_proof() {
        let mut altered = spend();
        altered.proof = vec![2];
        assert_ne!(spend().id(), altered.id());
    }
}
