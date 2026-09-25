//! Wallet file: the seed, the notes this wallet has detected, and how far it has
//! scanned.
//!
//! The seed is the whole wallet. It is written in the clear, which is fine for a
//! development network and unacceptable anywhere else — passphrase encryption at
//! rest is a prerequisite for real use.

use private_bridge_crypto::{Field, Note, from_bytes, to_bytes};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct StoredNote {
    pub index: u64,
    pub owner: String,
    pub asset: String,
    pub value: u64,
    pub salt: String,
    /// Set once the chain shows this note's nullifier as spent.
    #[serde(default)]
    pub spent: bool,
}

impl StoredNote {
    pub fn from_note(index: u64, note: &Note) -> Self {
        Self {
            index,
            owner: hex::encode(to_bytes(note.owner)),
            asset: hex::encode(to_bytes(note.asset)),
            value: note.value,
            salt: hex::encode(to_bytes(note.salt)),
            spent: false,
        }
    }

    pub fn note(&self) -> Option<Note> {
        Some(Note {
            owner: field(&self.owner)?,
            asset: field(&self.asset)?,
            value: self.value,
            salt: field(&self.salt)?,
        })
    }
}

fn field(text: &str) -> Option<Field> {
    let raw: [u8; 32] = hex::decode(text).ok()?.try_into().ok()?;
    from_bytes(&raw)
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct WalletFile {
    pub seed: String,
    #[serde(default)]
    pub notes: Vec<StoredNote>,
    /// Next note-tree index to scan from.
    #[serde(default)]
    pub scanned_to: u64,
    #[serde(default)]
    pub chain_id: String,
}

impl WalletFile {
    pub fn new(seed: [u8; 32]) -> Self {
        Self {
            seed: hex::encode(seed),
            notes: Vec::new(),
            scanned_to: 0,
            chain_id: String::new(),
        }
    }

    pub fn seed_bytes(&self) -> Result<[u8; 32], String> {
        hex::decode(&self.seed)
            .map_err(|_| "wallet seed is malformed".to_string())?
            .try_into()
            .map_err(|_| "wallet seed is malformed".to_string())
    }

    pub fn path(home: &Path) -> PathBuf {
        home.join("wallet.json")
    }

    pub fn load(home: &Path) -> Result<Self, String> {
        let path = Self::path(home);
        let text = std::fs::read_to_string(&path).map_err(|_| {
            format!(
                "no wallet at {}; run `pbb-wallet new --home {}`",
                path.display(),
                home.display()
            )
        })?;
        serde_json::from_str(&text).map_err(|error| format!("wallet file is corrupt: {error}"))
    }

    pub fn save(&self, home: &Path) -> Result<(), String> {
        std::fs::create_dir_all(home).map_err(|e| e.to_string())?;
        let text = serde_json::to_string_pretty(self).map_err(|e| e.to_string())?;
        std::fs::write(Self::path(home), text).map_err(|e| e.to_string())
    }

    pub fn unspent(&self) -> impl Iterator<Item = &StoredNote> {
        self.notes.iter().filter(|note| !note.spent)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use private_bridge_crypto::owner;

    #[test]
    fn notes_round_trip_through_the_wallet_file() {
        let note = Note {
            owner: owner(Field::from(1u64)),
            asset: Field::from(2u64),
            value: 30,
            salt: Field::from(4u64),
        };
        let stored = StoredNote::from_note(7, &note);
        assert_eq!(stored.note(), Some(note));
    }

    #[test]
    fn a_wallet_file_saves_and_loads() {
        let home = std::env::temp_dir().join(format!("pbb-wallet-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&home);
        let mut file = WalletFile::new([9; 32]);
        file.notes.push(StoredNote {
            index: 0,
            owner: "00".into(),
            asset: "01".into(),
            value: 5,
            salt: "02".into(),
            spent: false,
        });
        file.save(&home).unwrap();
        let loaded = WalletFile::load(&home).unwrap();
        assert_eq!(loaded.seed_bytes().unwrap(), [9; 32]);
        assert_eq!(loaded.notes.len(), 1);
        std::fs::remove_dir_all(&home).unwrap();
    }
}
