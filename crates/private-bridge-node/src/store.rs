//! On-disk chain data.
//!
//! Blocks are the only durable state: the node rebuilds the ledger by replaying
//! them, which means a restarted node recomputes every proof-verified transition
//! rather than trusting a snapshot it wrote earlier.

use crate::types::{Block, Genesis};
use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum StoreError {
    #[error("{0}")]
    Io(String),
    #[error("chain data at {0} is corrupt")]
    Corrupt(String),
}

fn io<E: std::fmt::Display>(error: E) -> StoreError {
    StoreError::Io(error.to_string())
}

#[derive(Clone, Debug)]
pub struct Store {
    root: PathBuf,
}

impl Store {
    pub fn open(root: &Path) -> Result<Self, StoreError> {
        std::fs::create_dir_all(root).map_err(io)?;
        Ok(Self {
            root: root.to_path_buf(),
        })
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn genesis_path(&self) -> PathBuf {
        self.root.join("genesis.json")
    }

    pub fn blocks_path(&self) -> PathBuf {
        self.root.join("blocks.jsonl")
    }

    pub fn key_path(&self) -> PathBuf {
        self.root.join("validator.key")
    }

    pub fn parameters_path(&self) -> PathBuf {
        self.root.join("proving.params")
    }

    pub fn save_genesis(&self, genesis: &Genesis) -> Result<(), StoreError> {
        let json = serde_json::to_string_pretty(genesis).map_err(io)?;
        std::fs::write(self.genesis_path(), json).map_err(io)
    }

    pub fn load_genesis(&self) -> Result<Genesis, StoreError> {
        let text = std::fs::read_to_string(self.genesis_path()).map_err(io)?;
        serde_json::from_str(&text)
            .map_err(|_| StoreError::Corrupt(self.genesis_path().display().to_string()))
    }

    pub fn save_validator_key(&self, index: u16, key: &[u8; 32]) -> Result<(), StoreError> {
        std::fs::write(self.key_path(), format!("{index}:{}", hex::encode(key))).map_err(io)
    }

    pub fn load_validator_key(&self) -> Result<Option<(u16, [u8; 32])>, StoreError> {
        if !self.key_path().exists() {
            return Ok(None);
        }
        let text = std::fs::read_to_string(self.key_path()).map_err(io)?;
        let corrupt = || StoreError::Corrupt(self.key_path().display().to_string());
        let (index, key) = text.trim().split_once(':').ok_or_else(corrupt)?;
        let index: u16 = index.parse().map_err(|_| corrupt())?;
        let key: [u8; 32] = hex::decode(key)
            .map_err(|_| corrupt())?
            .try_into()
            .map_err(|_| corrupt())?;
        Ok(Some((index, key)))
    }

    pub fn append_block(&self, block: &Block) -> Result<(), StoreError> {
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(self.blocks_path())
            .map_err(io)?;
        let line = serde_json::to_string(block).map_err(io)?;
        writeln!(file, "{line}").map_err(io)?;
        file.sync_data().map_err(io)
    }

    pub fn load_blocks(&self) -> Result<Vec<Block>, StoreError> {
        if !self.blocks_path().exists() {
            return Ok(Vec::new());
        }
        let file = File::open(self.blocks_path()).map_err(io)?;
        let mut blocks = Vec::new();
        for line in BufReader::new(file).lines() {
            let line = line.map_err(io)?;
            if line.trim().is_empty() {
                continue;
            }
            blocks.push(
                serde_json::from_str(&line)
                    .map_err(|_| StoreError::Corrupt(self.blocks_path().display().to_string()))?,
            );
        }
        Ok(blocks)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{BlockHeader, ValidatorInfo};
    use ed25519_dalek::SigningKey;
    use private_bridge_bridge::{OutflowPolicy, SignerSet};
    use std::collections::BTreeMap;

    fn temp_dir(name: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("pbb-store-test-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        dir
    }

    fn genesis() -> Genesis {
        let key = SigningKey::from_bytes(&[1; 32]);
        Genesis {
            chain_id: "test".into(),
            validators: vec![ValidatorInfo {
                public_key: hex::encode(key.verifying_key().to_bytes()),
                power: 1,
            }],
            block_time_ms: 100,
            signers: SignerSet::new(vec![key.verifying_key()], 1).unwrap(),
            signer_encryption_keys: Vec::new(),
            chains: BTreeMap::new(),
            outflow: OutflowPolicy::default(),
            verifier_fingerprint: "abc".into(),
        }
    }

    fn block(height: u64) -> Block {
        Block {
            header: BlockHeader {
                chain_id: "test".into(),
                height,
                parent: [0; 32],
                timestamp_ms: 1,
                proposer: 0,
                tx_root: [1; 32],
                state_root: [2; 32],
            },
            transactions: vec![],
            certificate: vec![],
        }
    }

    #[test]
    fn genesis_and_blocks_survive_a_reopen() {
        let dir = temp_dir("reopen");
        let store = Store::open(&dir).unwrap();
        store.save_genesis(&genesis()).unwrap();
        store.append_block(&block(1)).unwrap();
        store.append_block(&block(2)).unwrap();

        let reopened = Store::open(&dir).unwrap();
        assert_eq!(reopened.load_genesis().unwrap(), genesis());
        let blocks = reopened.load_blocks().unwrap();
        assert_eq!(blocks.len(), 2);
        assert_eq!(blocks[1].header.height, 2);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn validator_keys_round_trip() {
        let dir = temp_dir("key");
        let store = Store::open(&dir).unwrap();
        assert_eq!(store.load_validator_key().unwrap(), None);
        store.save_validator_key(2, &[7; 32]).unwrap();
        assert_eq!(store.load_validator_key().unwrap(), Some((2, [7; 32])));
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
