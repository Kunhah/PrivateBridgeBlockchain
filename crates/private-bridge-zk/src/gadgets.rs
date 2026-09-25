//! In-circuit mirrors of the native primitives in `private-bridge-crypto`.
//!
//! These must stay byte-for-byte equivalent to the native versions; the
//! `matches_the_native_*` tests are what enforce that.

use ark_crypto_primitives::sponge::constraints::CryptographicSpongeVar;
use ark_crypto_primitives::sponge::poseidon::constraints::PoseidonSpongeVar;
use ark_r1cs_std::{fields::fp::FpVar, prelude::*};
use ark_relations::gr1cs::{ConstraintSystemRef, SynthesisError};
use private_bridge_crypto::{Field, poseidon};

/// Domain-separated Poseidon, absorbing the domain tag first, exactly as
/// `private_bridge_crypto::poseidon::hash` does.
pub fn hash(
    cs: ConstraintSystemRef<Field>,
    domain: poseidon::Domain,
    inputs: &[FpVar<Field>],
) -> Result<FpVar<Field>, SynthesisError> {
    let mut sponge = PoseidonSpongeVar::new(cs, poseidon::config());
    let mut absorbed = Vec::with_capacity(inputs.len() + 1);
    absorbed.push(FpVar::Constant(domain.tag()));
    absorbed.extend_from_slice(inputs);
    sponge.absorb(&absorbed)?;
    Ok(sponge.squeeze_field_elements(1)?[0].clone())
}

pub fn note_commitment(
    cs: ConstraintSystemRef<Field>,
    owner: &FpVar<Field>,
    asset: &FpVar<Field>,
    value: &FpVar<Field>,
    salt: &FpVar<Field>,
) -> Result<FpVar<Field>, SynthesisError> {
    hash(
        cs,
        poseidon::Domain::Note,
        &[owner.clone(), asset.clone(), value.clone(), salt.clone()],
    )
}

pub fn owner(
    cs: ConstraintSystemRef<Field>,
    ivk: &FpVar<Field>,
) -> Result<FpVar<Field>, SynthesisError> {
    hash(cs, poseidon::Domain::Owner, std::slice::from_ref(ivk))
}

pub fn nullifier(
    cs: ConstraintSystemRef<Field>,
    ivk: &FpVar<Field>,
    leaf_index: &FpVar<Field>,
) -> Result<FpVar<Field>, SynthesisError> {
    hash(
        cs,
        poseidon::Domain::Nullifier,
        &[ivk.clone(), leaf_index.clone()],
    )
}

pub fn hash_node(
    cs: ConstraintSystemRef<Field>,
    left: &FpVar<Field>,
    right: &FpVar<Field>,
) -> Result<FpVar<Field>, SynthesisError> {
    hash(
        cs,
        poseidon::Domain::TreeNode,
        &[left.clone(), right.clone()],
    )
}

/// Constrains `value` to `bits` bits and returns its bit decomposition.
///
/// Without this, a prover could satisfy `input = output + fee + public_value`
/// by choosing an "output" larger than the field modulus minus the input and
/// wrapping around — minting value from nothing.
pub fn enforce_range(value: &FpVar<Field>, bits: usize) -> Result<(), SynthesisError> {
    let decomposition = value.to_bits_le()?;
    for bit in decomposition.iter().skip(bits) {
        bit.enforce_equal(&Boolean::FALSE)?;
    }
    Ok(())
}

/// Ties a public input into the constraint system.
///
/// A Groth16 public input that appears in no constraint has an all-zero QAP
/// polynomial, which means the verifier's input commitment ignores it and it can
/// be changed freely after proving. Squaring it is the cheapest way to make the
/// proof actually depend on the value.
pub fn bind_public_input(
    cs: ConstraintSystemRef<Field>,
    value: &FpVar<Field>,
) -> Result<(), SynthesisError> {
    let squared = FpVar::new_witness(cs, || Ok(value.value()? * value.value()?))?;
    squared.enforce_equal(&(value * value))
}

#[cfg(test)]
mod tests {
    use super::*;
    use ark_relations::gr1cs::ConstraintSystem;
    use private_bridge_crypto::{hash_node as native_node, note, poseidon::Domain};

    fn witness(cs: &ConstraintSystemRef<Field>, value: u64) -> FpVar<Field> {
        FpVar::new_witness(cs.clone(), || Ok(Field::from(value))).unwrap()
    }

    #[test]
    fn matches_the_native_hash() {
        let cs = ConstraintSystem::<Field>::new_ref();
        let inputs = [witness(&cs, 3), witness(&cs, 5)];
        let in_circuit = hash(cs.clone(), Domain::Note, &inputs).unwrap();
        let native =
            private_bridge_crypto::hash(Domain::Note, &[Field::from(3u64), Field::from(5u64)]);
        assert_eq!(in_circuit.value().unwrap(), native);
        assert!(cs.is_satisfied().unwrap());
    }

    #[test]
    fn matches_the_native_note_commitment_and_nullifier() {
        let cs = ConstraintSystem::<Field>::new_ref();
        let ivk = witness(&cs, 42);
        let owner_var = owner(cs.clone(), &ivk).unwrap();
        assert_eq!(
            owner_var.value().unwrap(),
            private_bridge_crypto::owner(Field::from(42u64))
        );
        let commitment = note_commitment(
            cs.clone(),
            &owner_var,
            &witness(&cs, 7),
            &witness(&cs, 100),
            &witness(&cs, 9),
        )
        .unwrap();
        assert_eq!(
            commitment.value().unwrap(),
            note::note_commitment(
                private_bridge_crypto::owner(Field::from(42u64)),
                Field::from(7u64),
                100,
                Field::from(9u64)
            )
        );
        let nullifier_var = nullifier(cs.clone(), &ivk, &witness(&cs, 3)).unwrap();
        assert_eq!(
            nullifier_var.value().unwrap(),
            note::nullifier(Field::from(42u64), 3)
        );
    }

    #[test]
    fn matches_the_native_tree_node() {
        let cs = ConstraintSystem::<Field>::new_ref();
        let node = hash_node(cs.clone(), &witness(&cs, 1), &witness(&cs, 2)).unwrap();
        assert_eq!(
            node.value().unwrap(),
            native_node(Field::from(1u64), Field::from(2u64))
        );
    }

    #[test]
    fn range_checks_reject_oversized_values() {
        let cs = ConstraintSystem::<Field>::new_ref();
        let value = FpVar::new_witness(cs.clone(), || Ok(Field::from(1u128 << 65))).unwrap();
        enforce_range(&value, 64).unwrap();
        assert!(!cs.is_satisfied().unwrap());

        let cs = ConstraintSystem::<Field>::new_ref();
        let value = FpVar::new_witness(cs.clone(), || Ok(Field::from(u64::MAX))).unwrap();
        enforce_range(&value, 64).unwrap();
        assert!(cs.is_satisfied().unwrap());
    }
}
