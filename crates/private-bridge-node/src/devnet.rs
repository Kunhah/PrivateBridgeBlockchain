//! Development network setup.
//!
//! Every key here is derived from the chain ID, so several nodes (and the
//! wallet, and the signer tooling) can independently produce the same validator
//! set and the same bridge signer set without a coordinator. That is exactly why
//! it is a development facility only: anybody who knows the chain ID holds every
//! secret key on the network.

use crate::types::{Genesis, ValidatorInfo};
use ed25519_dalek::SigningKey;
use private_bridge_bridge::{ChainPolicy, OutflowPolicy, SignerSet};
use private_bridge_core::{AssetId, ExternalChain};
use private_bridge_cryptonote::SecretKey as SealSecret;
use private_bridge_zk::ProvingSystem;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

/// Assets the development chain bridges.
pub const DEVNET_ASSETS: [&str; 2] = ["ETH", "BTC"];

fn derive_key(chain_id: &str, role: &str, index: usize) -> SigningKey {
    let mut hasher = Sha256::new();
    hasher.update(b"private-bridge/devnet-key/v1");
    hasher.update(chain_id.as_bytes());
    hasher.update(role.as_bytes());
    hasher.update((index as u64).to_le_bytes());
    SigningKey::from_bytes(&hasher.finalize().into())
}

pub fn validator_keys(chain_id: &str, count: usize) -> Vec<SigningKey> {
    (0..count)
        .map(|index| derive_key(chain_id, "validator", index))
        .collect()
}

pub fn signer_keys(chain_id: &str, count: usize) -> Vec<SigningKey> {
    (0..count)
        .map(|index| derive_key(chain_id, "signer", index))
        .collect()
}

/// Encryption keys signers use to open a withdrawal destination.
pub fn signer_encryption_keys(chain_id: &str, count: usize) -> Vec<SealSecret> {
    (0..count)
        .map(|index| {
            SealSecret::from_seed(
                b"private-bridge/devnet-signer-encryption/v1",
                &[chain_id.as_bytes(), &(index as u64).to_le_bytes()].concat(),
            )
        })
        .collect()
}

pub struct DevnetOptions {
    pub chain_id: String,
    pub validators: usize,
    pub signers: usize,
    /// Bridge signatures required to mint a deposit or pay a withdrawal.
    pub signer_threshold: usize,
    pub block_time_ms: u64,
    /// Confirmations required before a deposit may be minted.
    pub required_confirmations: u32,
    /// Maximum value per asset that may leave the pool per epoch.
    pub outflow_per_epoch: u128,
}

impl Default for DevnetOptions {
    fn default() -> Self {
        Self {
            chain_id: "private-bridge-devnet".into(),
            validators: 1,
            signers: 3,
            signer_threshold: 2,
            block_time_ms: 1_000,
            required_confirmations: 6,
            outflow_per_epoch: 1_000_000_000_000,
        }
    }
}

pub fn genesis(options: &DevnetOptions) -> Result<Genesis, String> {
    let validators = validator_keys(&options.chain_id, options.validators);
    let signers = signer_keys(&options.chain_id, options.signers);
    let signer_set = SignerSet::new(
        signers.iter().map(|key| key.verifying_key()).collect(),
        options.signer_threshold,
    )
    .map_err(|error| error.to_string())?;

    let mut chains = BTreeMap::new();
    for chain in [ExternalChain::Ethereum, ExternalChain::Bitcoin] {
        chains.insert(
            chain,
            ChainPolicy {
                required_confirmations: options.required_confirmations,
                contract: format!("devnet-vault-{chain:?}").to_lowercase(),
                minimum_amount: 1,
            },
        );
    }

    let mut per_epoch = BTreeMap::new();
    for symbol in DEVNET_ASSETS {
        per_epoch.insert(AssetId::from_symbol(symbol), options.outflow_per_epoch);
    }

    let fingerprint = ProvingSystem::devnet()
        .map_err(|error| error.to_string())?
        .verifier()
        .fingerprint();

    Ok(Genesis {
        chain_id: options.chain_id.clone(),
        validators: validators
            .iter()
            .map(|key| ValidatorInfo {
                public_key: hex::encode(key.verifying_key().to_bytes()),
                power: 1,
            })
            .collect(),
        block_time_ms: options.block_time_ms,
        signers: signer_set,
        signer_encryption_keys: signer_encryption_keys(&options.chain_id, options.signers)
            .iter()
            .map(|key| key.public().to_hex())
            .collect(),
        chains,
        outflow: OutflowPolicy {
            epoch_blocks: 1_000,
            per_epoch,
        },
        verifier_fingerprint: fingerprint,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_same_chain_id_produces_the_same_network() {
        let options = DevnetOptions {
            validators: 4,
            ..DevnetOptions::default()
        };
        let first = genesis(&options).unwrap();
        let second = genesis(&options).unwrap();
        assert_eq!(first, second);
        assert_eq!(first.validators.len(), 4);
        assert_eq!(first.quorum_power(), 3);
    }

    #[test]
    fn a_different_chain_id_produces_different_keys() {
        let a = genesis(&DevnetOptions::default()).unwrap();
        let b = genesis(&DevnetOptions {
            chain_id: "other".into(),
            ..DevnetOptions::default()
        })
        .unwrap();
        assert_ne!(a.validators, b.validators);
        assert_ne!(a.signers, b.signers);
    }
}
