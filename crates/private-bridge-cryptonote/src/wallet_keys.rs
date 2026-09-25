//! Wallet keys and shielded addresses.
//!
//! A wallet holds two secrets derived from one seed:
//!
//! * `ivk`, the field element the circuit uses. Knowing it proves ownership of a
//!   note and is what lets the owner compute a note's nullifier, so it is both
//!   the viewing key and the spend authority. Splitting those apart (separate
//!   view and spend keys, as Monero does) is future work.
//! * an ECDH secret, used only to receive the encrypted note plaintexts.
//!
//! The address published to senders contains `owner(ivk)` and the ECDH public
//! key. It never contains `ivk` itself.

use crate::sealed::{PublicKey, SealError, SecretKey, open, seal};
use private_bridge_crypto::{Field, Note, field_from_bytes, from_bytes, note, owner, to_bytes};
use rand::{CryptoRng, RngCore};
use serde::{Deserialize, Serialize};
use thiserror::Error;

const NOTE_PLAINTEXT_VERSION: u8 = 1;
const NOTE_PLAINTEXT_LEN: usize = 1 + 32 + 32 + 8 + 32;

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ShieldedAddress {
    /// `owner(ivk)`: what a note commitment binds the recipient to.
    pub owner: String,
    /// Ristretto public key the note ciphertext is sealed to.
    pub encryption: String,
}

#[derive(Debug, Error, Eq, PartialEq)]
pub enum AddressError {
    #[error("address is malformed")]
    Malformed,
}

impl ShieldedAddress {
    pub fn owner_field(&self) -> Result<Field, AddressError> {
        let raw: [u8; 32] = hex::decode(&self.owner)
            .map_err(|_| AddressError::Malformed)?
            .try_into()
            .map_err(|_| AddressError::Malformed)?;
        from_bytes(&raw).ok_or(AddressError::Malformed)
    }

    pub fn encryption_key(&self) -> Result<PublicKey, AddressError> {
        PublicKey::from_hex(&self.encryption).ok_or(AddressError::Malformed)
    }

    /// Single-string form, for pasting between wallets.
    pub fn encode(&self) -> String {
        format!("pbb1{}{}", self.owner, self.encryption)
    }

    pub fn decode(text: &str) -> Result<Self, AddressError> {
        let body = text.strip_prefix("pbb1").ok_or(AddressError::Malformed)?;
        if body.len() != 128 || hex::decode(body).is_err() {
            return Err(AddressError::Malformed);
        }
        Ok(Self {
            owner: body[..64].to_string(),
            encryption: body[64..].to_string(),
        })
    }
}

#[derive(Clone)]
pub struct WalletKeys {
    seed: [u8; 32],
    ivk: Field,
    encryption: SecretKey,
}

impl WalletKeys {
    pub fn from_seed(seed: [u8; 32]) -> Self {
        Self {
            seed,
            ivk: field_from_bytes(b"private-bridge/wallet-ivk/v1", &seed),
            encryption: SecretKey::from_seed(b"private-bridge/wallet-enc/v1", &seed),
        }
    }

    pub fn random<R: RngCore + CryptoRng>(rng: &mut R) -> Self {
        let mut seed = [0u8; 32];
        rng.fill_bytes(&mut seed);
        Self::from_seed(seed)
    }

    pub fn seed(&self) -> [u8; 32] {
        self.seed
    }

    pub fn ivk(&self) -> Field {
        self.ivk
    }

    pub fn owner(&self) -> Field {
        owner(self.ivk)
    }

    pub fn address(&self) -> ShieldedAddress {
        ShieldedAddress {
            owner: hex::encode(to_bytes(self.owner())),
            encryption: self.encryption.public().to_hex(),
        }
    }

    pub fn encryption_secret(&self) -> &SecretKey {
        &self.encryption
    }

    /// The nullifier for a note this wallet owns at `leaf_index`.
    pub fn nullifier(&self, leaf_index: u64) -> Field {
        note::nullifier(self.ivk, leaf_index)
    }

    /// Attempts to read a note addressed to this wallet.
    ///
    /// The decrypted plaintext is only trusted after it reproduces the on-chain
    /// commitment: a sender could otherwise hand the recipient a plaintext that
    /// does not match the note that was actually added to the tree, and the
    /// wallet would later fail to prove a spend.
    pub fn try_open_note(&self, ciphertext: &[u8], commitment: Field) -> Option<Note> {
        let plaintext = open(&self.encryption, ciphertext).ok()?;
        let note = decode_note(&plaintext)?;
        (note.owner == self.owner() && note.commitment() == commitment).then_some(note)
    }
}

/// Seals a note plaintext to its recipient.
pub fn encrypt_note<R: RngCore + CryptoRng>(
    address: &ShieldedAddress,
    note: &Note,
    rng: &mut R,
) -> Result<Vec<u8>, SealError> {
    seal(
        address
            .encryption_key()
            .map_err(|_| SealError::InvalidPublicKey)?,
        &encode_note(note),
        rng,
    )
}

pub fn encode_note(note: &Note) -> Vec<u8> {
    let mut out = Vec::with_capacity(NOTE_PLAINTEXT_LEN);
    out.push(NOTE_PLAINTEXT_VERSION);
    out.extend_from_slice(&to_bytes(note.owner));
    out.extend_from_slice(&to_bytes(note.asset));
    out.extend_from_slice(&note.value.to_le_bytes());
    out.extend_from_slice(&to_bytes(note.salt));
    out
}

pub fn decode_note(bytes: &[u8]) -> Option<Note> {
    if bytes.len() != NOTE_PLAINTEXT_LEN || bytes[0] != NOTE_PLAINTEXT_VERSION {
        return None;
    }
    let field_at = |offset: usize| from_bytes(&bytes[offset..offset + 32].try_into().ok()?);
    Some(Note {
        owner: field_at(1)?,
        asset: field_at(33)?,
        value: u64::from_le_bytes(bytes[65..73].try_into().ok()?),
        salt: field_at(73)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn note_for(keys: &WalletKeys, value: u64) -> Note {
        Note {
            owner: keys.owner(),
            asset: Field::from(7u64),
            value,
            salt: Field::from(99u64),
        }
    }

    #[test]
    fn a_wallet_detects_its_own_note_and_ignores_others() {
        let mut rng = rand::rngs::OsRng;
        let alice = WalletKeys::random(&mut rng);
        let bob = WalletKeys::random(&mut rng);
        let note = note_for(&bob, 500);
        let ciphertext = encrypt_note(&bob.address(), &note, &mut rng).unwrap();

        assert_eq!(
            bob.try_open_note(&ciphertext, note.commitment()),
            Some(note)
        );
        assert_eq!(alice.try_open_note(&ciphertext, note.commitment()), None);
    }

    #[test]
    fn a_plaintext_that_does_not_match_the_on_chain_note_is_refused() {
        let mut rng = rand::rngs::OsRng;
        let bob = WalletKeys::random(&mut rng);
        let note = note_for(&bob, 500);
        let ciphertext = encrypt_note(&bob.address(), &note, &mut rng).unwrap();
        let lie = Note { value: 501, ..note };
        assert_eq!(bob.try_open_note(&ciphertext, lie.commitment()), None);
    }

    #[test]
    fn addresses_round_trip() {
        let keys = WalletKeys::from_seed([3; 32]);
        let encoded = keys.address().encode();
        assert_eq!(ShieldedAddress::decode(&encoded), Ok(keys.address()));
        assert_eq!(
            ShieldedAddress::decode("nope"),
            Err(AddressError::Malformed)
        );
    }

    #[test]
    fn keys_are_deterministic_in_the_seed() {
        assert_eq!(
            WalletKeys::from_seed([1; 32]).address(),
            WalletKeys::from_seed([1; 32]).address()
        );
        assert_ne!(
            WalletKeys::from_seed([1; 32]).address(),
            WalletKeys::from_seed([2; 32]).address()
        );
    }

    #[test]
    fn note_plaintexts_round_trip() {
        let keys = WalletKeys::from_seed([5; 32]);
        let note = note_for(&keys, 42);
        assert_eq!(decode_note(&encode_note(&note)), Some(note));
        assert_eq!(decode_note(b"short"), None);
    }

    #[test]
    fn the_owner_field_in_an_address_matches_the_key() {
        let keys = WalletKeys::from_seed([8; 32]);
        assert_eq!(keys.address().owner_field(), Ok(keys.owner()));
    }
}
