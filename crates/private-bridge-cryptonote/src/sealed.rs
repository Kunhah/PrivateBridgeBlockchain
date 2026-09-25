//! One-shot public-key encryption on Ristretto255 (X25519-style ECDH plus
//! ChaCha20-Poly1305).
//!
//! Used for the two payloads that must reach exactly one reader: the note
//! plaintext a wallet needs to detect and later spend its notes, and the
//! withdrawal destination only the bridge signer set may open.
//!
//! Every message derives a fresh key from a fresh ephemeral scalar, so the
//! all-zero nonce is safe here — but only because the key is never reused. Do
//! not reuse `seal_with` with a fixed ephemeral secret.

use chacha20poly1305::{
    ChaCha20Poly1305, Nonce,
    aead::{Aead, KeyInit},
};
use curve25519_dalek::{
    constants::RISTRETTO_BASEPOINT_POINT,
    ristretto::{CompressedRistretto, RistrettoPoint},
    scalar::Scalar,
};
use rand::{CryptoRng, RngCore};
use sha3::{Digest, Sha3_256, Sha3_512};
use thiserror::Error;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PublicKey(pub [u8; 32]);

#[derive(Clone)]
pub struct SecretKey(pub(crate) Scalar);

#[derive(Debug, Error, Eq, PartialEq)]
pub enum SealError {
    #[error("invalid public key encoding")]
    InvalidPublicKey,
    #[error("ciphertext is malformed")]
    Malformed,
    #[error("ciphertext did not decrypt")]
    NotForUs,
}

impl PublicKey {
    pub fn to_hex(self) -> String {
        hex::encode(self.0)
    }

    pub fn from_hex(text: &str) -> Option<Self> {
        let raw = hex::decode(text.trim_start_matches("0x")).ok()?;
        Some(Self(raw.try_into().ok()?))
    }

    fn point(self) -> Result<RistrettoPoint, SealError> {
        CompressedRistretto(self.0)
            .decompress()
            .ok_or(SealError::InvalidPublicKey)
    }
}

impl SecretKey {
    pub fn random<R: RngCore + CryptoRng>(rng: &mut R) -> Self {
        Self(Scalar::random(rng))
    }

    /// Domain-separated derivation from a wallet seed.
    pub fn from_seed(domain: &[u8], seed: &[u8]) -> Self {
        let mut hasher = Sha3_512::new();
        hasher.update(domain);
        hasher.update(seed);
        let digest: [u8; 64] = hasher.finalize().into();
        Self(Scalar::from_bytes_mod_order_wide(&digest))
    }

    pub fn public(&self) -> PublicKey {
        PublicKey((self.0 * RISTRETTO_BASEPOINT_POINT).compress().to_bytes())
    }

    pub fn to_bytes(&self) -> [u8; 32] {
        self.0.to_bytes()
    }

    pub fn from_bytes(bytes: [u8; 32]) -> Option<Self> {
        Option::<Scalar>::from(Scalar::from_canonical_bytes(bytes)).map(Self)
    }
}

/// `ephemeral_public || ciphertext`.
pub fn seal<R: RngCore + CryptoRng>(
    recipient: PublicKey,
    plaintext: &[u8],
    rng: &mut R,
) -> Result<Vec<u8>, SealError> {
    seal_with(&SecretKey::random(rng), recipient, plaintext)
}

pub fn seal_with(
    ephemeral: &SecretKey,
    recipient: PublicKey,
    plaintext: &[u8],
) -> Result<Vec<u8>, SealError> {
    let ephemeral_public = ephemeral.public();
    let shared = ephemeral.0 * recipient.point()?;
    let cipher = ChaCha20Poly1305::new(
        &derive_key(
            &shared.compress().to_bytes(),
            &ephemeral_public.0,
            &recipient.0,
        )
        .into(),
    );
    let mut out = ephemeral_public.0.to_vec();
    out.extend(
        cipher
            .encrypt(Nonce::from_slice(&[0u8; 12]), plaintext)
            .map_err(|_| SealError::Malformed)?,
    );
    Ok(out)
}

/// Returns the plaintext if this ciphertext was addressed to `secret`.
pub fn open(secret: &SecretKey, sealed: &[u8]) -> Result<Vec<u8>, SealError> {
    if sealed.len() < 32 {
        return Err(SealError::Malformed);
    }
    let ephemeral_public: [u8; 32] = sealed[..32].try_into().expect("checked length");
    let shared = secret.0 * PublicKey(ephemeral_public).point()?;
    let cipher = ChaCha20Poly1305::new(
        &derive_key(
            &shared.compress().to_bytes(),
            &ephemeral_public,
            &secret.public().0,
        )
        .into(),
    );
    cipher
        .decrypt(Nonce::from_slice(&[0u8; 12]), &sealed[32..])
        .map_err(|_| SealError::NotForUs)
}

/// Binds the key to both public keys, not just the shared point, so a
/// ciphertext cannot be replayed towards a different recipient.
fn derive_key(shared: &[u8; 32], ephemeral: &[u8; 32], recipient: &[u8; 32]) -> [u8; 32] {
    let mut hasher = Sha3_256::new();
    hasher.update(b"private-bridge/sealed-box/v1");
    hasher.update(shared);
    hasher.update(ephemeral);
    hasher.update(recipient);
    hasher.finalize().into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_recipient_reads_the_message_and_nobody_else_does() {
        let mut rng = rand::rngs::OsRng;
        let recipient = SecretKey::random(&mut rng);
        let stranger = SecretKey::random(&mut rng);
        let sealed = seal(recipient.public(), b"destination address", &mut rng).unwrap();
        assert_eq!(open(&recipient, &sealed).unwrap(), b"destination address");
        assert_eq!(open(&stranger, &sealed), Err(SealError::NotForUs));
    }

    #[test]
    fn tampered_ciphertext_is_rejected() {
        let mut rng = rand::rngs::OsRng;
        let recipient = SecretKey::random(&mut rng);
        let mut sealed = seal(recipient.public(), b"payload", &mut rng).unwrap();
        let last = sealed.len() - 1;
        sealed[last] ^= 1;
        assert_eq!(open(&recipient, &sealed), Err(SealError::NotForUs));
    }

    #[test]
    fn every_message_uses_a_fresh_ephemeral_key() {
        let mut rng = rand::rngs::OsRng;
        let recipient = SecretKey::random(&mut rng);
        let first = seal(recipient.public(), b"same", &mut rng).unwrap();
        let second = seal(recipient.public(), b"same", &mut rng).unwrap();
        assert_ne!(first, second);
    }

    #[test]
    fn seeds_derive_stable_keys() {
        let key = SecretKey::from_seed(b"test", b"seed");
        assert_eq!(
            key.public(),
            SecretKey::from_seed(b"test", b"seed").public()
        );
        assert_ne!(
            key.public(),
            SecretKey::from_seed(b"other", b"seed").public()
        );
    }
}
