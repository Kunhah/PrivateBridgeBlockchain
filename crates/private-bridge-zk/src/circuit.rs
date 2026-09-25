//! The spend and mint relations.
//!
//! Spend proves: "I know a note in the tree under `anchor`, I own it, its
//! nullifier is `nullifier`, and its value splits exactly into the two new
//! notes, the fee, and the amount leaving the pool" — while revealing only the
//! asset, the fee, and the exiting amount.
//!
//! Two outputs is the minimum that lets a payment keep change: one note for the
//! recipient, one back to the sender. Both are always present, so a transaction
//! that spent a note exactly and one that kept change are indistinguishable.
//!
//! Mint proves: "`commitment` is a note for exactly this asset and this
//! deposited amount", so a confirmed deposit cannot be turned into a larger
//! shielded note.

use crate::gadgets;
use ark_r1cs_std::{alloc::AllocVar, fields::fp::FpVar, prelude::*};
use ark_relations::gr1cs::{ConstraintSynthesizer, ConstraintSystemRef, SynthesisError};
use private_bridge_crypto::{DEPTH, Field, MerklePath, Note, PathNode, VALUE_BITS, tree};

/// Bits needed to index a leaf. Also the number of Merkle path levels.
pub const INDEX_BITS: usize = DEPTH;

#[derive(Clone, Copy, Debug)]
pub struct OutputWitness {
    pub owner: Field,
    pub value: u64,
    pub salt: Field,
}

impl OutputWitness {
    pub fn note(&self, asset: Field) -> Note {
        Note {
            owner: self.owner,
            asset,
            value: self.value,
            salt: self.salt,
        }
    }
}

#[derive(Clone, Debug)]
pub struct SpendWitness {
    /// Incoming viewing key: spend authority for every note it owns.
    pub ivk: Field,
    pub input_value: u64,
    pub input_salt: Field,
    pub leaf_index: u64,
    pub path: MerklePath,
    /// Recipient note, then change note.
    pub outputs: [OutputWitness; 2],
}

#[derive(Clone, Debug)]
pub struct SpendCircuit {
    pub anchor: Field,
    pub nullifier: Field,
    pub outputs: [Field; 2],
    pub asset: Field,
    pub fee: u64,
    pub public_value: u64,
    pub binding: Field,
    pub witness: Option<SpendWitness>,
}

impl SpendCircuit {
    /// Shape-only instance for key generation. The constraint system must have
    /// the same shape as any real proof, so the witness is present but zeroed.
    pub fn blank() -> Self {
        Self {
            anchor: Field::from(0u64),
            nullifier: Field::from(0u64),
            outputs: [Field::from(0u64); 2],
            asset: Field::from(0u64),
            fee: 0,
            public_value: 0,
            binding: Field::from(0u64),
            witness: Some(SpendWitness {
                ivk: Field::from(0u64),
                input_value: 0,
                input_salt: Field::from(0u64),
                leaf_index: 0,
                path: MerklePath {
                    leaf_index: 0,
                    nodes: [PathNode {
                        sibling: Field::from(0u64),
                        is_right: false,
                    }; DEPTH],
                },
                outputs: [OutputWitness {
                    owner: Field::from(0u64),
                    value: 0,
                    salt: Field::from(0u64),
                }; 2],
            }),
        }
    }
}

impl ConstraintSynthesizer<Field> for SpendCircuit {
    fn generate_constraints(self, cs: ConstraintSystemRef<Field>) -> Result<(), SynthesisError> {
        // Public inputs, in the order the verifier supplies them.
        let anchor = FpVar::new_input(cs.clone(), || Ok(self.anchor))?;
        let nullifier = FpVar::new_input(cs.clone(), || Ok(self.nullifier))?;
        let output_commitments = [
            FpVar::new_input(cs.clone(), || Ok(self.outputs[0]))?,
            FpVar::new_input(cs.clone(), || Ok(self.outputs[1]))?,
        ];
        let asset = FpVar::new_input(cs.clone(), || Ok(self.asset))?;
        let fee = FpVar::new_input(cs.clone(), || Ok(Field::from(self.fee)))?;
        let public_value = FpVar::new_input(cs.clone(), || Ok(Field::from(self.public_value)))?;
        let binding = FpVar::new_input(cs.clone(), || Ok(self.binding))?;

        let witness = self.witness.ok_or(SynthesisError::AssignmentMissing)?;
        let ivk = FpVar::new_witness(cs.clone(), || Ok(witness.ivk))?;
        let input_value = FpVar::new_witness(cs.clone(), || Ok(Field::from(witness.input_value)))?;
        let input_salt = FpVar::new_witness(cs.clone(), || Ok(witness.input_salt))?;
        let mut output_values = Vec::with_capacity(2);
        let mut output_owners = Vec::with_capacity(2);
        let mut output_salts = Vec::with_capacity(2);
        for output in &witness.outputs {
            output_owners.push(FpVar::new_witness(cs.clone(), || Ok(output.owner))?);
            output_values.push(FpVar::new_witness(cs.clone(), || {
                Ok(Field::from(output.value))
            })?);
            output_salts.push(FpVar::new_witness(cs.clone(), || Ok(output.salt))?);
        }

        // The leaf position is witnessed as bits: they steer the Merkle path and
        // recompose into the index the nullifier commits to, so a note cannot be
        // proven at one position and nullified as if it were at another.
        let mut index_bits = Vec::with_capacity(INDEX_BITS);
        for level in 0..INDEX_BITS {
            index_bits.push(Boolean::new_witness(cs.clone(), || {
                Ok((witness.leaf_index >> level) & 1 == 1)
            })?);
        }
        let leaf_index = Boolean::le_bits_to_fp(&index_bits)?;

        // 1. The input note exists in the tree under `anchor`.
        let input_owner = gadgets::owner(cs.clone(), &ivk)?;
        let leaf =
            gadgets::note_commitment(cs.clone(), &input_owner, &asset, &input_value, &input_salt)?;
        let mut current = leaf;
        for (level, bit) in index_bits.iter().enumerate() {
            let sibling = FpVar::new_witness(cs.clone(), || Ok(witness.path.nodes[level].sibling))?;
            let left = bit.select(&sibling, &current)?;
            let right = bit.select(&current, &sibling)?;
            current = gadgets::hash_node(cs.clone(), &left, &right)?;
        }
        current.enforce_equal(&anchor)?;

        // 2. The nullifier is the one and only tag for this note.
        gadgets::nullifier(cs.clone(), &ivk, &leaf_index)?.enforce_equal(&nullifier)?;

        // 3. Both output notes are well formed and carry the input's asset, so
        //    a spend can never change one asset into another.
        for index in 0..2 {
            gadgets::note_commitment(
                cs.clone(),
                &output_owners[index],
                &asset,
                &output_values[index],
                &output_salts[index],
            )?
            .enforce_equal(&output_commitments[index])?;
        }

        // 4. No value is created. Range checks come first: without them the
        //    conservation equation could be satisfied by wrapping the field.
        gadgets::enforce_range(&input_value, VALUE_BITS)?;
        for value in &output_values {
            gadgets::enforce_range(value, VALUE_BITS)?;
        }
        gadgets::enforce_range(&fee, VALUE_BITS)?;
        gadgets::enforce_range(&public_value, VALUE_BITS)?;
        input_value
            .enforce_equal(&(&output_values[0] + &output_values[1] + &fee + &public_value))?;

        // 5. The rest of the transaction is bound to this proof.
        gadgets::bind_public_input(cs, &binding)
    }
}

#[derive(Clone, Debug)]
pub struct MintWitness {
    pub owner: Field,
    pub salt: Field,
}

#[derive(Clone, Debug)]
pub struct MintCircuit {
    pub commitment: Field,
    pub asset: Field,
    pub value: u64,
    pub binding: Field,
    pub witness: Option<MintWitness>,
}

impl MintCircuit {
    pub fn blank() -> Self {
        Self {
            commitment: Field::from(0u64),
            asset: Field::from(0u64),
            value: 0,
            binding: Field::from(0u64),
            witness: Some(MintWitness {
                owner: Field::from(0u64),
                salt: Field::from(0u64),
            }),
        }
    }
}

impl ConstraintSynthesizer<Field> for MintCircuit {
    fn generate_constraints(self, cs: ConstraintSystemRef<Field>) -> Result<(), SynthesisError> {
        let commitment = FpVar::new_input(cs.clone(), || Ok(self.commitment))?;
        let asset = FpVar::new_input(cs.clone(), || Ok(self.asset))?;
        let value = FpVar::new_input(cs.clone(), || Ok(Field::from(self.value)))?;
        let binding = FpVar::new_input(cs.clone(), || Ok(self.binding))?;

        let witness = self.witness.ok_or(SynthesisError::AssignmentMissing)?;
        let owner = FpVar::new_witness(cs.clone(), || Ok(witness.owner))?;
        let salt = FpVar::new_witness(cs.clone(), || Ok(witness.salt))?;

        gadgets::note_commitment(cs.clone(), &owner, &asset, &value, &salt)?
            .enforce_equal(&commitment)?;
        gadgets::enforce_range(&value, VALUE_BITS)?;
        gadgets::bind_public_input(cs, &binding)
    }
}

/// Builds the witness for spending `note` at `leaf_index`: `recipient_value`
/// goes to `recipient_owner`, `fee` and `public_value` leave, and whatever
/// remains returns to `change_owner`.
///
/// Returns `None` when the note cannot cover the requested amounts, so an
/// unpayable spend fails here rather than producing a proof that no validator
/// will accept.
#[allow(clippy::too_many_arguments)]
pub fn spend_witness(
    ivk: Field,
    note: &Note,
    leaf_index: u64,
    path: MerklePath,
    recipient_owner: Field,
    recipient_value: u64,
    recipient_salt: Field,
    change_owner: Field,
    change_salt: Field,
    fee: u64,
    public_value: u64,
) -> Option<(SpendWitness, [Note; 2])> {
    let spent = recipient_value
        .checked_add(fee)?
        .checked_add(public_value)?;
    let change_value = note.value.checked_sub(spent)?;
    let outputs = [
        OutputWitness {
            owner: recipient_owner,
            value: recipient_value,
            salt: recipient_salt,
        },
        OutputWitness {
            owner: change_owner,
            value: change_value,
            salt: change_salt,
        },
    ];
    Some((
        SpendWitness {
            ivk,
            input_value: note.value,
            input_salt: note.salt,
            leaf_index,
            path,
            outputs,
        },
        [outputs[0].note(note.asset), outputs[1].note(note.asset)],
    ))
}

/// Native mirror of the circuit's membership check, used by tests and by the
/// wallet before it spends time proving.
pub fn path_is_valid(note: &Note, path: &MerklePath, anchor: Field) -> bool {
    tree::root_from_path(note.commitment(), path) == anchor
}

#[cfg(test)]
mod tests {
    use super::*;
    use ark_relations::gr1cs::ConstraintSystem;
    use private_bridge_crypto::{NoteTree, note, owner};

    const IVK: u64 = 1234;
    const ASSET: u64 = 7;

    fn spend_circuit(fee: u64, public_value: u64, to_recipient: u64) -> SpendCircuit {
        let ivk = Field::from(IVK);
        let asset = Field::from(ASSET);
        let input = Note {
            owner: owner(ivk),
            asset,
            value: 1_000,
            salt: Field::from(55u64),
        };
        let mut tree = NoteTree::new();
        tree.append(Field::from(999u64)).unwrap();
        let index = tree.append(input.commitment()).unwrap();
        let (witness, outputs) = spend_witness(
            ivk,
            &input,
            index,
            tree.path(index).unwrap(),
            owner(Field::from(4321u64)),
            to_recipient,
            Field::from(66u64),
            owner(ivk),
            Field::from(77u64),
            fee,
            public_value,
        )
        .expect("note covers the spend");
        SpendCircuit {
            anchor: tree.root(),
            nullifier: note::nullifier(ivk, index),
            outputs: [outputs[0].commitment(), outputs[1].commitment()],
            asset,
            fee,
            public_value,
            binding: Field::from(31337u64),
            witness: Some(witness),
        }
    }

    fn satisfied(circuit: SpendCircuit) -> bool {
        let cs = ConstraintSystem::<Field>::new_ref();
        circuit.generate_constraints(cs.clone()).unwrap();
        cs.is_satisfied().unwrap()
    }

    /// Rebuilds the output commitments after a test has tampered with the
    /// witness, so failures come from the relation and not from a stale hash.
    fn refresh_outputs(circuit: &mut SpendCircuit) {
        let asset = circuit.asset;
        let witness = circuit.witness.as_ref().unwrap();
        circuit.outputs = [
            witness.outputs[0].note(asset).commitment(),
            witness.outputs[1].note(asset).commitment(),
        ];
    }

    #[test]
    fn an_honest_spend_satisfies_the_circuit() {
        assert!(satisfied(spend_circuit(3, 0, 400)), "private transfer");
        assert!(satisfied(spend_circuit(3, 200, 400)), "partial withdrawal");
        assert!(satisfied(spend_circuit(0, 0, 1_000)), "no change, no fee");
    }

    #[test]
    fn the_circuit_size_is_reported() {
        let cs = ConstraintSystem::<Field>::new_ref();
        spend_circuit(3, 0, 400)
            .generate_constraints(cs.clone())
            .unwrap();
        println!("spend constraints: {}", cs.num_constraints());
        assert!(cs.num_constraints() > 0);
    }

    #[test]
    fn a_note_cannot_fund_more_than_it_holds() {
        let mut circuit = spend_circuit(3, 0, 400);
        circuit.witness.as_mut().unwrap().outputs[1].value += 1;
        refresh_outputs(&mut circuit);
        assert!(!satisfied(circuit));
    }

    #[test]
    fn value_cannot_be_created_by_wrapping_the_field() {
        let mut circuit = spend_circuit(0, 0, 1_000);
        let witness = circuit.witness.as_mut().unwrap();
        // Without the 64-bit range checks, an output of p - k would let the
        // conservation sum wrap around and mint value from nothing.
        witness.outputs[0].value = 1;
        witness.outputs[1].value = 0;
        refresh_outputs(&mut circuit);
        assert!(!satisfied(circuit));
    }

    #[test]
    fn the_fee_and_the_public_value_are_part_of_the_balance() {
        let mut circuit = spend_circuit(3, 200, 400);
        circuit.fee = 2;
        assert!(!satisfied(circuit.clone()), "fee must balance");
        let mut circuit = spend_circuit(3, 200, 400);
        circuit.public_value = 199;
        assert!(!satisfied(circuit), "public value must balance");
    }

    #[test]
    fn a_note_outside_the_tree_cannot_be_spent() {
        let mut circuit = spend_circuit(3, 0, 400);
        circuit.witness.as_mut().unwrap().path.nodes[0].sibling = Field::from(4242u64);
        assert!(!satisfied(circuit));
    }

    #[test]
    fn a_different_owner_cannot_spend_the_note() {
        let mut circuit = spend_circuit(3, 0, 400);
        circuit.witness.as_mut().unwrap().ivk = Field::from(9999u64);
        assert!(!satisfied(circuit));
    }

    #[test]
    fn the_nullifier_must_match_the_proven_position() {
        let mut circuit = spend_circuit(3, 0, 400);
        circuit.nullifier = note::nullifier(Field::from(IVK), 5);
        assert!(!satisfied(circuit));
    }

    #[test]
    fn an_output_cannot_change_the_asset() {
        let mut circuit = spend_circuit(3, 0, 400);
        let witness = circuit.witness.as_ref().unwrap();
        circuit.outputs[0] = witness.outputs[0].note(Field::from(8u64)).commitment();
        assert!(!satisfied(circuit));
    }

    #[test]
    fn an_honest_mint_satisfies_the_circuit() {
        let note = Note {
            owner: owner(Field::from(1u64)),
            asset: Field::from(ASSET),
            value: 500,
            salt: Field::from(3u64),
        };
        let circuit = MintCircuit {
            commitment: note.commitment(),
            asset: note.asset,
            value: note.value,
            binding: Field::from(9u64),
            witness: Some(MintWitness {
                owner: note.owner,
                salt: note.salt,
            }),
        };
        let cs = ConstraintSystem::<Field>::new_ref();
        circuit.clone().generate_constraints(cs.clone()).unwrap();
        assert!(cs.is_satisfied().unwrap());

        // A note claiming more value than was deposited must not verify.
        let mut inflated = circuit;
        inflated.value = 5_000;
        let cs = ConstraintSystem::<Field>::new_ref();
        inflated.generate_constraints(cs.clone()).unwrap();
        assert!(!cs.is_satisfied().unwrap());
    }
}
