//! CryptoNote-style one-time (stealth) addresses on Ristretto255.
//!
//! These are kept as a working primitive for the planned CryptoNote-compatible
//! spend path. The shielded pool that ships today does not use them: it
//! authorizes spends with the ZK circuit and hides recipients with
//! [`crate::wallet_keys`] instead. This module is not Monero-wire-compatible and
//! implements neither CLSAG nor RingCT.

use curve25519_dalek::{
    constants::RISTRETTO_BASEPOINT_POINT,
    ristretto::{CompressedRistretto, RistrettoPoint},
    scalar::Scalar,
};
use rand::{CryptoRng, RngCore};
use sha3::{Digest, Sha3_512};
use thiserror::Error;

#[derive(Clone)]
pub struct SecretKey(Scalar);
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PublicKey(pub [u8; 32]);
#[derive(Clone)]
pub struct Address {
    pub view: PublicKey,
    pub spend: PublicKey,
}
#[derive(Clone)]
pub struct AddressSecrets {
    pub view: SecretKey,
    pub spend: SecretKey,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct KeyImage(pub [u8; 32]);
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StealthOutput {
    pub transaction_public: PublicKey,
    pub one_time_public: PublicKey,
}
#[derive(Debug, Error, Eq, PartialEq)]
pub enum CryptoNoteError {
    #[error("invalid public key")]
    InvalidPublicKey,
}

impl SecretKey {
    pub fn random<R: RngCore + CryptoRng>(rng: &mut R) -> Self {
        Self(Scalar::random(rng))
    }
    pub fn public(&self) -> PublicKey {
        point_bytes(self.0 * RISTRETTO_BASEPOINT_POINT)
    }
}
impl AddressSecrets {
    pub fn random<R: RngCore + CryptoRng>(rng: &mut R) -> Self {
        Self {
            view: SecretKey::random(rng),
            spend: SecretKey::random(rng),
        }
    }
    pub fn address(&self) -> Address {
        Address {
            view: self.view.public(),
            spend: self.spend.public(),
        }
    }
}

pub fn create_stealth_output<R: RngCore + CryptoRng>(
    recipient: &Address,
    output_index: u64,
    rng: &mut R,
) -> Result<(SecretKey, StealthOutput), CryptoNoteError> {
    let transaction_secret = SecretKey::random(rng);
    let shared = transaction_secret.0 * decode(recipient.view)?;
    let tweak = hash_to_scalar(&[shared.compress().as_bytes(), &output_index.to_le_bytes()]);
    let one_time_public = point_bytes(tweak * RISTRETTO_BASEPOINT_POINT + decode(recipient.spend)?);
    Ok((
        transaction_secret.clone(),
        StealthOutput {
            transaction_public: transaction_secret.public(),
            one_time_public,
        },
    ))
}
pub fn recover_one_time_secret(
    secrets: &AddressSecrets,
    transaction_public: PublicKey,
    output_index: u64,
) -> Result<SecretKey, CryptoNoteError> {
    let shared = secrets.view.0 * decode(transaction_public)?;
    let tweak = hash_to_scalar(&[shared.compress().as_bytes(), &output_index.to_le_bytes()]);
    Ok(SecretKey(secrets.spend.0 + tweak))
}
pub fn key_image(one_time_secret: &SecretKey) -> KeyImage {
    KeyImage(point_bytes(one_time_secret.0 * hash_to_point(&one_time_secret.public().0)).0)
}
fn decode(key: PublicKey) -> Result<RistrettoPoint, CryptoNoteError> {
    CompressedRistretto(key.0)
        .decompress()
        .ok_or(CryptoNoteError::InvalidPublicKey)
}
fn point_bytes(point: RistrettoPoint) -> PublicKey {
    PublicKey(point.compress().to_bytes())
}
fn hash_to_scalar(parts: &[&[u8]]) -> Scalar {
    let mut h = Sha3_512::new();
    for p in parts {
        h.update(p);
    }
    let digest: [u8; 64] = h.finalize().into();
    Scalar::from_bytes_mod_order_wide(&digest)
}
fn hash_to_point(bytes: &[u8]) -> RistrettoPoint {
    let digest: [u8; 64] = Sha3_512::digest(bytes).into();
    RistrettoPoint::from_uniform_bytes(&digest)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn recipient_recovers_the_one_time_key_and_key_image() {
        let mut rng = rand::rngs::OsRng;
        let recipient = AddressSecrets::random(&mut rng);
        let (_, output) = create_stealth_output(&recipient.address(), 4, &mut rng).unwrap();
        let secret = recover_one_time_secret(&recipient, output.transaction_public, 4).unwrap();
        assert_eq!(secret.public(), output.one_time_public);
        assert_ne!(key_image(&secret), KeyImage([0; 32]));
    }
}
