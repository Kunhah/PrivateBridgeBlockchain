//! Groth16 proving and verification for the shielded pool.
//!
//! The verifier here is the one the ledger runs: `Verifier` implements the
//! `SpendVerifier` and `MintVerifier` traits from `private-bridge-core`, so a
//! node cannot be wired up with a stub by accident.
//!
//! # Setup
//!
//! `ProvingSystem::devnet()` derives both circuits' keys from a fixed seed. That
//! is reproducible, which is what a devnet needs, and insecure, which is what a
//! real network must never accept: anyone can re-derive the toxic waste and forge
//! proofs. A deployment needs a multi-party ceremony, or a proof system that does
//! not need one.

pub mod circuit;
pub mod gadgets;

use ark_bn254::Bn254;
use ark_groth16::{
    Groth16, PreparedVerifyingKey, Proof, ProvingKey, VerifyingKey, prepare_verifying_key,
};
use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};
use ark_snark::SNARK;
use ark_std::rand::{CryptoRng, RngCore, SeedableRng, rngs::StdRng};
use private_bridge_core::{MintPublicInputs, MintVerifier, SpendPublicInputs, SpendVerifier};
use private_bridge_crypto::Field;
use std::path::Path;
use thiserror::Error;

pub use circuit::{
    MintCircuit, MintWitness, OutputWitness, SpendCircuit, SpendWitness, spend_witness,
};

/// Seed for the reproducible development setup. Not a ceremony.
pub const DEVNET_SEED: [u8; 32] = *b"private-bridge-devnet-setup-v1\0\0";

#[derive(Debug, Error)]
pub enum ZkError {
    #[error("parameter generation failed")]
    Setup,
    #[error("proof generation failed")]
    Prove,
    #[error("serialization failed")]
    Encoding,
    #[error("key file error: {0}")]
    Io(String),
}

/// Verifying keys only: what a validator or a light client needs.
#[derive(Clone)]
pub struct Verifier {
    spend: PreparedVerifyingKey<Bn254>,
    mint: PreparedVerifyingKey<Bn254>,
}

impl Verifier {
    pub fn to_bytes(&self) -> Result<Vec<u8>, ZkError> {
        let mut bytes = Vec::new();
        self.spend
            .vk
            .serialize_compressed(&mut bytes)
            .map_err(|_| ZkError::Encoding)?;
        self.mint
            .vk
            .serialize_compressed(&mut bytes)
            .map_err(|_| ZkError::Encoding)?;
        Ok(bytes)
    }

    pub fn from_bytes(mut bytes: &[u8]) -> Result<Self, ZkError> {
        let spend = VerifyingKey::<Bn254>::deserialize_compressed(&mut bytes)
            .map_err(|_| ZkError::Encoding)?;
        let mint = VerifyingKey::<Bn254>::deserialize_compressed(&mut bytes)
            .map_err(|_| ZkError::Encoding)?;
        Ok(Self {
            spend: prepare_verifying_key(&spend),
            mint: prepare_verifying_key(&mint),
        })
    }

    /// Digest of both verifying keys. A node advertises it and a wallet checks
    /// it, so a wallet never wastes a proof against keys the chain will reject.
    pub fn fingerprint(&self) -> String {
        use sha2::{Digest, Sha256};
        let bytes = self.to_bytes().unwrap_or_default();
        hex::encode(&Sha256::digest(&bytes)[..8])
    }

    fn verify(prepared: &PreparedVerifyingKey<Bn254>, inputs: &[Field], proof: &[u8]) -> bool {
        let Ok(proof) = Proof::<Bn254>::deserialize_compressed(proof) else {
            return false;
        };
        Groth16::<Bn254>::verify_with_processed_vk(prepared, inputs, &proof).unwrap_or(false)
    }
}

impl SpendVerifier for Verifier {
    fn verify_spend(&self, public: &SpendPublicInputs, proof: &[u8]) -> bool {
        Verifier::verify(&self.spend, &spend_inputs(public), proof)
    }
}

impl MintVerifier for Verifier {
    fn verify_mint(&self, public: &MintPublicInputs, proof: &[u8]) -> bool {
        Verifier::verify(&self.mint, &mint_inputs(public), proof)
    }
}

/// Public inputs in the exact order `SpendCircuit` allocates them.
pub fn spend_inputs(public: &SpendPublicInputs) -> Vec<Field> {
    vec![
        public.anchor,
        public.nullifier,
        public.outputs[0],
        public.outputs[1],
        public.asset,
        Field::from(public.fee),
        Field::from(public.public_value),
        public.binding,
    ]
}

/// Public inputs in the exact order `MintCircuit` allocates them.
pub fn mint_inputs(public: &MintPublicInputs) -> Vec<Field> {
    vec![
        public.commitment,
        public.asset,
        Field::from(public.value),
        public.binding,
    ]
}

/// Proving keys plus the matching verifier.
#[derive(Clone)]
pub struct ProvingSystem {
    spend: ProvingKey<Bn254>,
    mint: ProvingKey<Bn254>,
    verifier: Verifier,
}

impl ProvingSystem {
    pub fn setup<R: RngCore + CryptoRng>(rng: &mut R) -> Result<Self, ZkError> {
        let (spend, spend_vk) =
            Groth16::<Bn254>::circuit_specific_setup(SpendCircuit::blank(), rng)
                .map_err(|_| ZkError::Setup)?;
        let (mint, mint_vk) = Groth16::<Bn254>::circuit_specific_setup(MintCircuit::blank(), rng)
            .map_err(|_| ZkError::Setup)?;
        Ok(Self {
            spend,
            mint,
            verifier: Verifier {
                spend: prepare_verifying_key(&spend_vk),
                mint: prepare_verifying_key(&mint_vk),
            },
        })
    }

    /// Reproducible development parameters. Every participant derives the same
    /// keys, and every participant could also derive the trapdoor: devnet only.
    pub fn devnet() -> Result<Self, ZkError> {
        Self::setup(&mut StdRng::from_seed(DEVNET_SEED))
    }

    /// Loads parameters from `path`, generating and caching the devnet
    /// parameters there if the file does not exist yet.
    pub fn devnet_cached(path: &Path) -> Result<Self, ZkError> {
        if path.exists() {
            return Self::load(path);
        }
        let system = Self::devnet()?;
        system.save(path)?;
        Ok(system)
    }

    pub fn verifier(&self) -> Verifier {
        self.verifier.clone()
    }

    pub fn prove_spend<R: RngCore + CryptoRng>(
        &self,
        circuit: SpendCircuit,
        rng: &mut R,
    ) -> Result<Vec<u8>, ZkError> {
        Self::encode(
            Groth16::<Bn254>::prove(&self.spend, circuit, rng).map_err(|_| ZkError::Prove)?,
        )
    }

    pub fn prove_mint<R: RngCore + CryptoRng>(
        &self,
        circuit: MintCircuit,
        rng: &mut R,
    ) -> Result<Vec<u8>, ZkError> {
        Self::encode(Groth16::<Bn254>::prove(&self.mint, circuit, rng).map_err(|_| ZkError::Prove)?)
    }

    pub fn save(&self, path: &Path) -> Result<(), ZkError> {
        let mut bytes = Vec::new();
        self.spend
            .serialize_compressed(&mut bytes)
            .map_err(|_| ZkError::Encoding)?;
        self.mint
            .serialize_compressed(&mut bytes)
            .map_err(|_| ZkError::Encoding)?;
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).map_err(|e| ZkError::Io(e.to_string()))?;
        }
        std::fs::write(path, bytes).map_err(|e| ZkError::Io(e.to_string()))
    }

    pub fn load(path: &Path) -> Result<Self, ZkError> {
        let bytes = std::fs::read(path).map_err(|e| ZkError::Io(e.to_string()))?;
        let mut cursor = bytes.as_slice();
        let spend = ProvingKey::<Bn254>::deserialize_compressed_unchecked(&mut cursor)
            .map_err(|_| ZkError::Encoding)?;
        let mint = ProvingKey::<Bn254>::deserialize_compressed_unchecked(&mut cursor)
            .map_err(|_| ZkError::Encoding)?;
        Ok(Self {
            verifier: Verifier {
                spend: prepare_verifying_key(&spend.vk),
                mint: prepare_verifying_key(&mint.vk),
            },
            spend,
            mint,
        })
    }

    fn encode(proof: Proof<Bn254>) -> Result<Vec<u8>, ZkError> {
        let mut bytes = Vec::new();
        proof
            .serialize_compressed(&mut bytes)
            .map_err(|_| ZkError::Encoding)?;
        Ok(bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use private_bridge_crypto::{Note, NoteTree, note, owner};
    use std::sync::OnceLock;

    /// Parameter generation is the slow part; every test shares one instance.
    fn system() -> &'static ProvingSystem {
        static SYSTEM: OnceLock<ProvingSystem> = OnceLock::new();
        SYSTEM.get_or_init(|| ProvingSystem::devnet().expect("devnet setup"))
    }

    struct Case {
        circuit: SpendCircuit,
        public: SpendPublicInputs,
    }

    fn spend_case(fee: u64, public_value: u64) -> Case {
        let ivk = Field::from(77u64);
        let asset = Field::from(7u64);
        let input = Note {
            owner: owner(ivk),
            asset,
            value: 1_000,
            salt: Field::from(5u64),
        };
        let mut tree = NoteTree::new();
        let index = tree.append(input.commitment()).unwrap();
        let (witness, outputs) = spend_witness(
            ivk,
            &input,
            index,
            tree.path(index).unwrap(),
            owner(Field::from(88u64)),
            300,
            Field::from(6u64),
            owner(ivk),
            Field::from(9u64),
            fee,
            public_value,
        )
        .unwrap();
        let binding = Field::from(4242u64);
        let commitments = [outputs[0].commitment(), outputs[1].commitment()];
        Case {
            circuit: SpendCircuit {
                anchor: tree.root(),
                nullifier: note::nullifier(ivk, index),
                outputs: commitments,
                asset,
                fee,
                public_value,
                binding,
                witness: Some(witness),
            },
            public: SpendPublicInputs {
                anchor: tree.root(),
                nullifier: note::nullifier(ivk, index),
                outputs: commitments,
                asset,
                fee,
                public_value,
                binding,
            },
        }
    }

    #[test]
    fn a_real_spend_proof_verifies() {
        let case = spend_case(3, 100);
        let mut rng = StdRng::from_seed([9; 32]);
        let proof = system().prove_spend(case.circuit, &mut rng).unwrap();
        assert!(system().verifier().verify_spend(&case.public, &proof));
    }

    #[test]
    fn tampering_with_any_public_input_invalidates_the_proof() {
        let case = spend_case(3, 100);
        let mut rng = StdRng::from_seed([9; 32]);
        let proof = system().prove_spend(case.circuit, &mut rng).unwrap();
        let verifier = system().verifier();

        let mut altered = case.public.clone();
        altered.public_value += 1;
        assert!(!verifier.verify_spend(&altered, &proof), "amount");

        let mut altered = case.public.clone();
        altered.fee += 1;
        assert!(!verifier.verify_spend(&altered, &proof), "fee");

        let mut altered = case.public.clone();
        altered.nullifier = Field::from(1u64);
        assert!(!verifier.verify_spend(&altered, &proof), "nullifier");

        let mut altered = case.public.clone();
        altered.anchor = Field::from(1u64);
        assert!(!verifier.verify_spend(&altered, &proof), "anchor");

        let mut altered = case.public.clone();
        altered.outputs[0] = Field::from(1u64);
        assert!(!verifier.verify_spend(&altered, &proof), "recipient output");

        let mut altered = case.public.clone();
        altered.outputs[1] = Field::from(1u64);
        assert!(!verifier.verify_spend(&altered, &proof), "change output");

        let mut altered = case.public.clone();
        altered.asset = Field::from(1u64);
        assert!(!verifier.verify_spend(&altered, &proof), "asset");

        // The binding is what stops a relayer rewriting the withdrawal address.
        let mut altered = case.public.clone();
        altered.binding = Field::from(1u64);
        assert!(!verifier.verify_spend(&altered, &proof), "binding");
    }

    #[test]
    fn the_two_outputs_cannot_be_swapped_after_proving() {
        let case = spend_case(1, 0);
        let mut rng = StdRng::from_seed([3; 32]);
        let proof = system().prove_spend(case.circuit, &mut rng).unwrap();
        let mut swapped = case.public.clone();
        swapped.outputs.swap(0, 1);
        assert!(!system().verifier().verify_spend(&swapped, &proof));
    }

    #[test]
    fn a_garbage_proof_is_rejected() {
        let case = spend_case(1, 0);
        assert!(
            !system()
                .verifier()
                .verify_spend(&case.public, b"not a proof")
        );
    }

    #[test]
    fn a_real_mint_proof_verifies_and_binds_the_amount() {
        let note = Note {
            owner: owner(Field::from(3u64)),
            asset: Field::from(7u64),
            value: 900,
            salt: Field::from(11u64),
        };
        let public = MintPublicInputs {
            commitment: note.commitment(),
            asset: note.asset,
            value: note.value,
            binding: Field::from(5u64),
        };
        let mut rng = StdRng::from_seed([4; 32]);
        let proof = system()
            .prove_mint(
                MintCircuit {
                    commitment: public.commitment,
                    asset: public.asset,
                    value: public.value,
                    binding: public.binding,
                    witness: Some(MintWitness {
                        owner: note.owner,
                        salt: note.salt,
                    }),
                },
                &mut rng,
            )
            .unwrap();
        assert!(system().verifier().verify_mint(&public, &proof));

        let mut inflated = public;
        inflated.value = 100_000;
        assert!(!system().verifier().verify_mint(&inflated, &proof));
    }

    #[test]
    fn verifying_keys_round_trip() {
        let verifier = system().verifier();
        let restored = Verifier::from_bytes(&verifier.to_bytes().unwrap()).unwrap();
        assert_eq!(restored.fingerprint(), verifier.fingerprint());

        let case = spend_case(1, 0);
        let mut rng = StdRng::from_seed([1; 32]);
        let proof = system().prove_spend(case.circuit, &mut rng).unwrap();
        assert!(restored.verify_spend(&case.public, &proof));
    }

    #[test]
    fn the_devnet_setup_is_reproducible() {
        assert_eq!(
            ProvingSystem::devnet().unwrap().verifier().fingerprint(),
            system().verifier().fingerprint()
        );
    }
}
