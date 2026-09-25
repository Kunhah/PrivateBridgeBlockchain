//! Canonical, length-prefixed byte encoding.
//!
//! Every digest that consensus or a signature covers is taken over this
//! encoding, never over a serde representation. Two different values can never
//! encode to the same bytes, so a transaction ID, a proof binding, and a signer
//! payload all commit to exactly one interpretation.

use sha2::{Digest, Sha256};

#[derive(Debug, Default)]
pub struct Encoder {
    buffer: Vec<u8>,
}

impl Encoder {
    pub fn new(domain: &str) -> Self {
        let mut encoder = Self::default();
        encoder.bytes(domain.as_bytes());
        encoder
    }

    pub fn u8(&mut self, value: u8) -> &mut Self {
        self.buffer.push(value);
        self
    }

    pub fn u32(&mut self, value: u32) -> &mut Self {
        self.buffer.extend_from_slice(&value.to_le_bytes());
        self
    }

    pub fn u64(&mut self, value: u64) -> &mut Self {
        self.buffer.extend_from_slice(&value.to_le_bytes());
        self
    }

    pub fn u128(&mut self, value: u128) -> &mut Self {
        self.buffer.extend_from_slice(&value.to_le_bytes());
        self
    }

    pub fn fixed(&mut self, value: &[u8; 32]) -> &mut Self {
        self.buffer.extend_from_slice(value);
        self
    }

    /// Length-prefixed, so concatenation is unambiguous.
    pub fn bytes(&mut self, value: &[u8]) -> &mut Self {
        self.buffer
            .extend_from_slice(&(value.len() as u64).to_le_bytes());
        self.buffer.extend_from_slice(value);
        self
    }

    pub fn finish(&self) -> Vec<u8> {
        self.buffer.clone()
    }

    pub fn digest(&self) -> [u8; 32] {
        Sha256::digest(&self.buffer).into()
    }
}

pub fn digest(domain: &str, parts: &[&[u8]]) -> [u8; 32] {
    let mut encoder = Encoder::new(domain);
    for part in parts {
        encoder.bytes(part);
    }
    encoder.digest()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn length_prefixing_prevents_field_shifting() {
        let mut left = Encoder::new("test");
        left.bytes(b"ab").bytes(b"c");
        let mut right = Encoder::new("test");
        right.bytes(b"a").bytes(b"bc");
        assert_ne!(left.digest(), right.digest());
    }

    #[test]
    fn domains_separate_identical_payloads() {
        assert_ne!(digest("a", &[b"x"]), digest("b", &[b"x"]));
    }
}
