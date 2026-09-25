//! Note format. The ledger only ever sees `commitment()` and `nullifier()`;
//! owner, value, and salt stay in the wallet and in the circuit witness.

use crate::field::{Field, FieldBytes, to_bytes};
use crate::poseidon::{Domain, hash};

/// Maximum note value. Values are constrained to 64 bits in the circuit so that
/// the field-arithmetic conservation check cannot be satisfied by wrapping.
pub const VALUE_BITS: usize = 64;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Note {
    /// `owner(ivk)` of the receiving wallet.
    pub owner: Field,
    /// Asset identifier as a field element.
    pub asset: Field,
    pub value: u64,
    /// Per-note randomness. Without it, two notes with the same owner, asset,
    /// and value would share a commitment and be publicly linkable.
    pub salt: Field,
}

impl Note {
    pub fn commitment(&self) -> Field {
        note_commitment(self.owner, self.asset, self.value, self.salt)
    }

    pub fn commitment_bytes(&self) -> FieldBytes {
        to_bytes(self.commitment())
    }
}

/// The note-tree leaf.
pub fn note_commitment(owner: Field, asset: Field, value: u64, salt: Field) -> Field {
    hash(Domain::Note, &[owner, asset, Field::from(value), salt])
}

/// Public owner key derived from the wallet's incoming viewing key. Spending
/// requires proving knowledge of `ivk`, so this doubles as the spend authority.
pub fn owner(ivk: Field) -> Field {
    hash(Domain::Owner, &[ivk])
}

/// Nullifier for the note stored at `leaf_index`.
///
/// Binding the position, not just the note contents, means two notes that are
/// otherwise identical still produce distinct nullifiers, and a note can only
/// ever produce one nullifier. Deriving it from `ivk` means only the owner can
/// compute it, so the nullifier reveals nothing until the note is spent.
pub fn nullifier(ivk: Field, leaf_index: u64) -> Field {
    hash(Domain::Nullifier, &[ivk, Field::from(leaf_index)])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn note(value: u64, salt: u64) -> Note {
        Note {
            owner: owner(Field::from(42u64)),
            asset: Field::from(7u64),
            value,
            salt: Field::from(salt),
        }
    }

    #[test]
    fn salt_hides_otherwise_identical_notes() {
        assert_ne!(note(10, 1).commitment(), note(10, 2).commitment());
    }

    #[test]
    fn value_is_bound_by_the_commitment() {
        assert_ne!(note(10, 1).commitment(), note(11, 1).commitment());
    }

    #[test]
    fn nullifiers_are_position_bound() {
        let ivk = Field::from(42u64);
        assert_ne!(nullifier(ivk, 0), nullifier(ivk, 1));
        assert_eq!(nullifier(ivk, 3), nullifier(ivk, 3));
    }
}
