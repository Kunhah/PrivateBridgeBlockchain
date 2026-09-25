//! The single hash function used by the ledger and by the circuit.
//!
//! Parameters are the arkworks Grain-LFSR defaults for a 255-bit field at rate
//! 3 (state width 4, alpha 5, 8 full rounds, 56 partial rounds). They are
//! derived deterministically at first use, so the native tree and the in-circuit
//! tree cannot drift apart. These are standard reference parameters, not
//! parameters from an audited ceremony.

use crate::field::Field;
use ark_crypto_primitives::sponge::{
    CryptographicSponge,
    poseidon::{PoseidonConfig, PoseidonSponge, find_poseidon_ark_and_mds},
};
use ark_ff::PrimeField;
use std::sync::OnceLock;

pub const RATE: usize = 3;
pub const CAPACITY: usize = 1;
pub const FULL_ROUNDS: usize = 8;
pub const PARTIAL_ROUNDS: usize = 56;
pub const ALPHA: u64 = 5;

/// Domain separators. Every hash in the protocol is prefixed with exactly one of
/// these, so a digest produced for one purpose can never be reinterpreted as a
/// digest for another.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u64)]
pub enum Domain {
    /// Leaf of the note tree: the note commitment.
    Note = 1,
    /// Internal note-tree node.
    TreeNode = 2,
    /// Empty note-tree leaf.
    EmptyLeaf = 3,
    /// Note nullifier.
    Nullifier = 4,
    /// Note owner key, derived from the incoming viewing key.
    Owner = 5,
    /// Binding digest over an external (bridge) payload.
    ExternalPayload = 6,
    /// Ledger state digest.
    LedgerState = 7,
}

impl Domain {
    pub fn tag(self) -> Field {
        Field::from(self as u64)
    }
}

pub fn config() -> &'static PoseidonConfig<Field> {
    static CONFIG: OnceLock<PoseidonConfig<Field>> = OnceLock::new();
    CONFIG.get_or_init(|| {
        let (ark, mds) = find_poseidon_ark_and_mds::<Field>(
            Field::MODULUS_BIT_SIZE as u64,
            RATE,
            FULL_ROUNDS as u64,
            PARTIAL_ROUNDS as u64,
            0,
        );
        PoseidonConfig {
            full_rounds: FULL_ROUNDS,
            partial_rounds: PARTIAL_ROUNDS,
            alpha: ALPHA,
            ark,
            mds,
            rate: RATE,
            capacity: CAPACITY,
        }
    })
}

/// Domain-separated Poseidon hash. The in-circuit gadget must absorb the same
/// sequence: the domain tag first, then the inputs in order.
pub fn hash(domain: Domain, inputs: &[Field]) -> Field {
    let mut sponge = PoseidonSponge::new(config());
    let mut absorbed = Vec::with_capacity(inputs.len() + 1);
    absorbed.push(domain.tag());
    absorbed.extend_from_slice(inputs);
    sponge.absorb(&absorbed);
    sponge.squeeze_field_elements::<Field>(1)[0]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn domains_separate_identical_inputs() {
        let inputs = [Field::from(1u64), Field::from(2u64)];
        assert_ne!(hash(Domain::Note, &inputs), hash(Domain::TreeNode, &inputs));
    }

    #[test]
    fn hashing_is_deterministic_across_calls() {
        let inputs = [Field::from(9u64)];
        assert_eq!(hash(Domain::Owner, &inputs), hash(Domain::Owner, &inputs));
    }
}
