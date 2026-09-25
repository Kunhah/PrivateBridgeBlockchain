//! Wallet operations: scanning, spending, and bridging.
//!
//! Everything private happens here and nowhere else. The wallet is the only
//! component that knows a note's value or owner; the node it talks to learns
//! only commitments, nullifiers, and the amounts a user deliberately makes
//! public by bridging out.

use crate::client::Client;
use crate::store::{StoredNote, WalletFile};
use ark_std::rand::{SeedableRng, rngs::StdRng};
use private_bridge_bridge::{DepositAttestation, ExternalDeposit, SignerSignature, sign};
use private_bridge_core::{
    Anchor, AssetId, Commitment, DepositRef, ExternalChain, MintTx, NoteCiphertext, Nullifier,
    SpendTx, Transaction, WithdrawalIntent,
};
use private_bridge_crypto::{
    DEPTH, Field, MerklePath, Note, PathNode, field_from_bytes, from_bytes, root_from_path,
    to_bytes,
};
use private_bridge_cryptonote::{ShieldedAddress, WalletKeys, encrypt_note, seal};
use private_bridge_node::devnet;
use private_bridge_node::types::{BridgeTx, ChainTx, Genesis};
use private_bridge_zk::{MintCircuit, MintWitness, ProvingSystem, SpendCircuit, spend_witness};
use rand::RngCore;
use serde_json::{Value, json};
use std::path::{Path, PathBuf};

pub struct Wallet {
    home: PathBuf,
    file: WalletFile,
    keys: WalletKeys,
    client: Client,
    parameters: Option<ProvingSystem>,
}

impl Wallet {
    pub fn create(home: &Path, client: Client) -> Result<Self, String> {
        if WalletFile::path(home).exists() {
            return Err(format!(
                "a wallet already exists at {}",
                WalletFile::path(home).display()
            ));
        }
        let mut seed = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut seed);
        let file = WalletFile::new(seed);
        file.save(home)?;
        Self::from_file(home, file, client)
    }

    pub fn open(home: &Path, client: Client) -> Result<Self, String> {
        let file = WalletFile::load(home)?;
        Self::from_file(home, file, client)
    }

    fn from_file(home: &Path, file: WalletFile, client: Client) -> Result<Self, String> {
        let keys = WalletKeys::from_seed(file.seed_bytes()?);
        Ok(Self {
            home: home.to_path_buf(),
            file,
            keys,
            client,
            parameters: None,
        })
    }

    pub fn address(&self) -> ShieldedAddress {
        self.keys.address()
    }

    pub fn file(&self) -> &WalletFile {
        &self.file
    }

    pub fn client(&self) -> &Client {
        &self.client
    }

    /// Loads the proving parameters, generating them on first use.
    ///
    /// The node publishes the fingerprint of the keys it verifies against; if
    /// ours differ, every proof we make would be rejected, so we stop here
    /// instead of spending minutes proving.
    fn parameters(&mut self) -> Result<&ProvingSystem, String> {
        if self.parameters.is_none() {
            let expected = self
                .client
                .call("status", Value::Null)?
                .get("verifier_fingerprint")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string();
            let system = ProvingSystem::devnet_cached(&self.home.join("proving.params"))
                .map_err(|error| error.to_string())?;
            let local = system.verifier().fingerprint();
            if local != expected {
                return Err(format!(
                    "this wallet's proving parameters ({local}) do not match the chain's ({expected})"
                ));
            }
            self.parameters = Some(system);
        }
        Ok(self.parameters.as_ref().expect("set above"))
    }

    pub fn genesis(&self) -> Result<Genesis, String> {
        serde_json::from_value(self.client.call("genesis", Value::Null)?)
            .map_err(|error| format!("node returned an unreadable genesis: {error}"))
    }

    /// Reads new notes from the chain and keeps the ones this wallet can open.
    pub fn scan(&mut self) -> Result<usize, String> {
        let mut found = 0;
        loop {
            let response = self.client.call(
                "notes",
                json!({ "from": self.file.scanned_to, "limit": 500 }),
            )?;
            let records = response.as_array().cloned().unwrap_or_default();
            if records.is_empty() {
                break;
            }
            for record in &records {
                let index = record.get("index").and_then(Value::as_u64).unwrap_or(0);
                let commitment = record
                    .get("commitment")
                    .and_then(Value::as_str)
                    .and_then(Commitment::from_hex)
                    .and_then(|c| from_bytes(&c.0));
                let ciphertext = record
                    .get("ciphertext")
                    .and_then(Value::as_str)
                    .and_then(|text| hex::decode(text).ok())
                    .unwrap_or_default();
                self.file.scanned_to = self.file.scanned_to.max(index + 1);
                let Some(commitment) = commitment else {
                    continue;
                };
                if self.file.notes.iter().any(|note| note.index == index) {
                    continue;
                }
                if let Some(note) = self.keys.try_open_note(&ciphertext, commitment) {
                    self.file.notes.push(StoredNote::from_note(index, &note));
                    found += 1;
                }
            }
            if records.len() < 500 {
                break;
            }
        }
        self.refresh_spent()?;
        self.file.save(&self.home)?;
        Ok(found)
    }

    /// Marks notes whose nullifier the chain has seen. This catches notes spent
    /// from another copy of the same wallet.
    fn refresh_spent(&mut self) -> Result<(), String> {
        let unspent: Vec<(usize, u64)> = self
            .file
            .notes
            .iter()
            .enumerate()
            .filter(|(_, note)| !note.spent)
            .map(|(position, note)| (position, note.index))
            .collect();
        for (position, index) in unspent {
            let nullifier = Nullifier(to_bytes(self.keys.nullifier(index)));
            let spent = self
                .client
                .call("is_spent", json!({ "nullifier": nullifier.to_hex() }))?
                .get("spent")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            if spent {
                self.file.notes[position].spent = true;
            }
        }
        Ok(())
    }

    /// Unspent value per asset.
    pub fn balances(&self) -> Vec<(String, u64)> {
        let mut totals: std::collections::BTreeMap<String, u64> = std::collections::BTreeMap::new();
        for note in self.file.unspent() {
            *totals.entry(note.asset.clone()).or_default() += note.value;
        }
        totals.into_iter().collect()
    }

    /// Human label for an asset field element, when it is one of the known
    /// development assets.
    pub fn asset_label(asset_field: &str) -> String {
        for symbol in devnet::DEVNET_ASSETS {
            if hex::encode(to_bytes(AssetId::from_symbol(symbol).field())) == asset_field {
                return symbol.to_string();
            }
        }
        format!("{}…", &asset_field[..8.min(asset_field.len())])
    }

    fn random_field(domain: &[u8]) -> Field {
        let mut bytes = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut bytes);
        field_from_bytes(domain, &bytes)
    }

    fn rng() -> StdRng {
        StdRng::from_entropy()
    }

    /// Mints a shielded note for a deposit on an external chain.
    ///
    /// On this development network the wallet also produces the observers'
    /// signatures, because their keys are derived from the chain ID. On a real
    /// network the observers are separate processes watching the source chain,
    /// and a wallet cannot manufacture their attestation.
    pub fn deposit(
        &mut self,
        chain: ExternalChain,
        asset: AssetId,
        amount: u64,
        recipient: &ShieldedAddress,
        external_transaction: &str,
        event_index: u32,
    ) -> Result<String, String> {
        let genesis = self.genesis()?;
        let policy = genesis
            .chains
            .get(&chain)
            .ok_or_else(|| format!("chain {chain:?} does not accept deposits"))?
            .clone();
        let observed = ExternalDeposit {
            chain,
            contract: policy.contract.clone(),
            transaction: external_transaction.to_string(),
            event_index,
            asset,
            amount,
            confirmations: policy.required_confirmations,
        };
        let signatures = devnet_signatures(&genesis, &observed.signing_payload());

        let note = Note {
            owner: recipient.owner_field().map_err(|e| e.to_string())?,
            asset: asset.field(),
            value: amount,
            salt: Self::random_field(b"private-bridge/wallet-salt/v1"),
        };
        let ciphertext = encrypt_note(recipient, &note, &mut rand::rngs::OsRng)
            .map_err(|error| error.to_string())?;

        let mut tx = MintTx {
            deposit: DepositRef {
                id: observed.id(),
                chain,
                asset,
                amount,
            },
            authorization: DepositAttestation {
                deposit: observed,
                signatures,
            }
            .encode(),
            commitment: Commitment(to_bytes(note.commitment())),
            ciphertext,
            proof: Vec::new(),
        };
        let binding = tx.binding();
        let proof = self
            .parameters()?
            .prove_mint(
                MintCircuit {
                    commitment: note.commitment(),
                    asset: note.asset,
                    value: note.value,
                    binding,
                    witness: Some(MintWitness {
                        owner: note.owner,
                        salt: note.salt,
                    }),
                },
                &mut Self::rng(),
            )
            .map_err(|error| error.to_string())?;
        tx.proof = proof;
        self.submit(ChainTx::Ledger(Transaction::Mint(tx)))
    }

    /// Sends `amount` privately to `recipient`, keeping the change.
    pub fn send(
        &mut self,
        recipient: &ShieldedAddress,
        asset: AssetId,
        amount: u64,
        fee: u64,
    ) -> Result<String, String> {
        let recipient_owner = recipient.owner_field().map_err(|e| e.to_string())?;
        self.spend(asset, recipient, recipient_owner, amount, fee, 0, None)
    }

    /// Burns `amount` of a shielded balance and asks the signer set to pay it
    /// out on `chain`. The destination is sealed to the signers, so the chain
    /// records that value left, but not where it went.
    pub fn withdraw(
        &mut self,
        chain: ExternalChain,
        asset: AssetId,
        amount: u64,
        fee: u64,
        destination: &str,
    ) -> Result<String, String> {
        let genesis = self.genesis()?;
        if genesis.signer_encryption_keys.is_empty() {
            return Err("this chain has no signer encryption keys configured".into());
        }
        let mut sealed = Vec::new();
        for key in &genesis.signer_encryption_keys {
            let public = private_bridge_cryptonote::PublicKey::from_hex(key)
                .ok_or("a signer encryption key in genesis is malformed")?;
            sealed.push(hex::encode(
                seal(public, destination.as_bytes(), &mut rand::rngs::OsRng)
                    .map_err(|error| error.to_string())?,
            ));
        }
        let intent = WithdrawalIntent {
            chain,
            encrypted_recipient: serde_json::to_vec(&sealed).map_err(|e| e.to_string())?,
        };
        let own_address = self.address();
        self.spend(
            asset,
            &own_address,
            self.keys.owner(),
            0,
            fee,
            amount,
            Some(intent),
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn spend(
        &mut self,
        asset: AssetId,
        recipient_address: &ShieldedAddress,
        recipient_owner: Field,
        recipient_value: u64,
        fee: u64,
        public_value: u64,
        withdrawal: Option<WithdrawalIntent>,
    ) -> Result<String, String> {
        let required = recipient_value
            .checked_add(fee)
            .and_then(|total| total.checked_add(public_value))
            .ok_or("amount overflows")?;
        let asset_hex = hex::encode(to_bytes(asset.field()));
        let source = self
            .file
            .unspent()
            .filter(|note| note.asset == asset_hex && note.value >= required)
            .max_by_key(|note| note.value)
            .cloned()
            .ok_or_else(|| {
                format!(
                    "no single note holds {required}; the wallet has {} available (a spend uses one note)",
                    self.file
                        .unspent()
                        .filter(|note| note.asset == asset_hex)
                        .map(|note| note.value)
                        .max()
                        .unwrap_or(0)
                )
            })?;
        let input = source.note().ok_or("stored note is corrupt")?;

        let (anchor, path) = self.note_path(source.index)?;
        if root_from_path(input.commitment(), &path) != anchor {
            return Err(
                "the wallet's note does not match the chain's tree; run `scan` and retry".into(),
            );
        }

        let own_address = self.address();
        let (witness, outputs) = spend_witness(
            self.keys.ivk(),
            &input,
            source.index,
            path,
            recipient_owner,
            recipient_value,
            Self::random_field(b"private-bridge/wallet-salt/v1"),
            self.keys.owner(),
            Self::random_field(b"private-bridge/wallet-salt/v1"),
            fee,
            public_value,
        )
        .ok_or("the selected note cannot cover this spend")?;

        let ciphertexts = [
            NoteCiphertext(
                encrypt_note(recipient_address, &outputs[0], &mut rand::rngs::OsRng)
                    .map_err(|e| e.to_string())?,
            ),
            NoteCiphertext(
                encrypt_note(&own_address, &outputs[1], &mut rand::rngs::OsRng)
                    .map_err(|e| e.to_string())?,
            ),
        ];

        let mut tx = SpendTx {
            anchor: Anchor(to_bytes(anchor)),
            nullifier: Nullifier(to_bytes(self.keys.nullifier(source.index))),
            outputs: [
                Commitment(to_bytes(outputs[0].commitment())),
                Commitment(to_bytes(outputs[1].commitment())),
            ],
            asset,
            fee,
            public_value,
            withdrawal,
            ciphertexts,
            proof: Vec::new(),
        };
        let binding = tx.binding();
        let nullifier = self.keys.nullifier(source.index);
        let asset_field = asset.field();
        let proof = self
            .parameters()?
            .prove_spend(
                SpendCircuit {
                    anchor,
                    nullifier,
                    outputs: [outputs[0].commitment(), outputs[1].commitment()],
                    asset: asset_field,
                    fee,
                    public_value,
                    binding,
                    witness: Some(witness),
                },
                &mut Self::rng(),
            )
            .map_err(|error| error.to_string())?;
        tx.proof = proof;

        let id = self.submit(ChainTx::Ledger(Transaction::Spend(tx)))?;
        // The note is gone as soon as the chain accepts the transaction; record
        // that locally so the next spend does not try to use it again.
        if let Some(note) = self
            .file
            .notes
            .iter_mut()
            .find(|note| note.index == source.index)
        {
            note.spent = true;
        }
        self.file.save(&self.home)?;
        Ok(id)
    }

    fn note_path(&self, index: u64) -> Result<(Field, MerklePath), String> {
        let response = self.client.call("note_path", json!({ "index": index }))?;
        let anchor = response
            .get("anchor")
            .and_then(Value::as_str)
            .and_then(Anchor::from_hex)
            .and_then(|anchor| from_bytes(&anchor.0))
            .ok_or("node returned an unreadable anchor")?;
        let siblings = response
            .get("siblings")
            .and_then(Value::as_array)
            .ok_or("node returned no Merkle path")?;
        if siblings.len() != DEPTH {
            return Err(format!(
                "node returned a path of depth {}, this wallet expects {DEPTH}",
                siblings.len()
            ));
        }
        let mut nodes = [PathNode {
            sibling: Field::from(0u64),
            is_right: false,
        }; DEPTH];
        for (slot, value) in nodes.iter_mut().zip(siblings) {
            let raw: [u8; 32] = value
                .get("sibling")
                .and_then(Value::as_str)
                .and_then(|text| hex::decode(text).ok())
                .and_then(|bytes| bytes.try_into().ok())
                .ok_or("node returned a malformed Merkle path")?;
            *slot = PathNode {
                sibling: from_bytes(&raw).ok_or("node returned a malformed path element")?,
                is_right: value
                    .get("is_right")
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
            };
        }
        Ok((
            anchor,
            MerklePath {
                leaf_index: index,
                nodes,
            },
        ))
    }

    pub fn submit(&self, tx: ChainTx) -> Result<String, String> {
        let params = serde_json::to_value(&tx).map_err(|e| e.to_string())?;
        let response = self.client.call("submit_tx", params)?;
        Ok(response
            .get("tx_id")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string())
    }

    /// Signs a bridge action with the development signer keys and submits it.
    pub fn submit_bridge_action(&self, action: DevBridgeAction) -> Result<String, String> {
        let genesis = self.genesis()?;
        let tx = match action {
            DevBridgeAction::Authorize {
                withdrawal,
                external_transaction,
            } => {
                let payload = self.client.call(
                    "withdrawal_payload",
                    json!({
                        "withdrawal": withdrawal,
                        "external_transaction": external_transaction,
                    }),
                )?;
                let bytes = payload_bytes(&payload, "authorization")?;
                BridgeTx::AuthorizeWithdrawal {
                    withdrawal: parse_tx_id(&withdrawal)?,
                    external_transaction,
                    signatures: devnet_signatures(&genesis, &bytes),
                }
            }
            DevBridgeAction::Settle {
                withdrawal,
                external_transaction,
            } => {
                let payload = self.client.call(
                    "withdrawal_payload",
                    json!({
                        "withdrawal": withdrawal,
                        "external_transaction": external_transaction,
                    }),
                )?;
                let bytes = payload_bytes(&payload, "settlement")?;
                BridgeTx::SettleWithdrawal {
                    withdrawal: parse_tx_id(&withdrawal)?,
                    signatures: devnet_signatures(&genesis, &bytes),
                }
            }
            DevBridgeAction::SetPaused { paused } => {
                let payload = self
                    .client
                    .call("guard_payload", json!({ "paused": paused }))?;
                let nonce = payload
                    .get("nonce")
                    .and_then(Value::as_u64)
                    .ok_or("node returned no guard nonce")?;
                let bytes = payload_bytes(&payload, "payload")?;
                BridgeTx::SetPaused {
                    paused,
                    nonce,
                    signatures: devnet_signatures(&genesis, &bytes),
                }
            }
        };
        self.submit(ChainTx::Bridge(tx))
    }
}

pub enum DevBridgeAction {
    Authorize {
        withdrawal: String,
        external_transaction: String,
    },
    Settle {
        withdrawal: String,
        external_transaction: String,
    },
    SetPaused {
        paused: bool,
    },
}

fn parse_tx_id(text: &str) -> Result<private_bridge_core::TxId, String> {
    private_bridge_core::TxId::from_hex(text).ok_or_else(|| "malformed transaction id".to_string())
}

fn payload_bytes(response: &Value, field: &str) -> Result<Vec<u8>, String> {
    response
        .get(field)
        .and_then(Value::as_str)
        .and_then(|text| hex::decode(text).ok())
        .ok_or_else(|| format!("node returned no {field} payload"))
}

/// Signs a bridge payload with the development signer keys.
///
/// This exists so one machine can run an entire devnet. It is also precisely
/// what makes the devnet worthless as a security demonstration: the signer set's
/// secrets are derivable by anyone who knows the chain ID.
fn devnet_signatures(genesis: &Genesis, payload: &[u8]) -> Vec<SignerSignature> {
    devnet::signer_keys(&genesis.chain_id, genesis.signers.len())
        .iter()
        .enumerate()
        .take(genesis.signers.threshold)
        .map(|(index, key)| sign(key, index as u16, payload))
        .collect()
}
