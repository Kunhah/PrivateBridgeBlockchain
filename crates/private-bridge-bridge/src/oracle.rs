//! Multi-source oracle guard for a future USD conversion path.
//!
//! A signer is a source, and signs its own price—not a shared statement. The
//! consensus median resists fewer than half the configured sources being bad;
//! delayed settlement uses a bounded TWAP and a deviation automatically halts
//! the asset before a price can be used to release reserve liquidity.

use crate::{SignerError, SignerSet, SignerSignature};
use private_bridge_core::{AssetId, Encoder};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use thiserror::Error;

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct OraclePolicy {
    pub min_sources: usize,
    pub max_age_blocks: u64,
    pub twap_blocks: u64,
    pub settlement_delay_blocks: u64,
    pub max_deviation_bps: u16,
    pub max_quote_microusd: u128,
}
impl Default for OraclePolicy {
    fn default() -> Self {
        Self {
            min_sources: 3,
            max_age_blocks: 20,
            twap_blocks: 20,
            settlement_delay_blocks: 10,
            max_deviation_bps: 500,
            max_quote_microusd: 1_000_000_000_000,
        }
    }
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct SignedPrice {
    pub signer: SignerSignature,
    pub price_microusd: u128,
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct OracleReport {
    pub asset: AssetId,
    pub observed_height: u64,
    pub prices: Vec<SignedPrice>,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct PriceSample {
    pub height: u64,
    pub price_microusd: u128,
}
#[derive(Debug, Error, Eq, PartialEq)]
pub enum OracleError {
    #[error("asset oracle is halted")]
    Halted,
    #[error("oracle report is stale or from the future")]
    Stale,
    #[error("price must be nonzero")]
    Zero,
    #[error("not enough distinct valid sources")]
    InsufficientSources,
    #[error("price moved beyond the circuit breaker")]
    CircuitBreaker,
    #[error(transparent)]
    Signer(#[from] SignerError),
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct OracleBook {
    pub policy: OraclePolicy,
    latest: BTreeMap<(AssetId, u16), PriceSample>,
    samples: BTreeMap<AssetId, Vec<PriceSample>>,
    last: BTreeMap<AssetId, u128>,
    halted: BTreeSet<AssetId>,
}
impl OracleBook {
    pub fn new(policy: OraclePolicy) -> Self {
        Self {
            policy,
            latest: BTreeMap::new(),
            samples: BTreeMap::new(),
            last: BTreeMap::new(),
            halted: BTreeSet::new(),
        }
    }
    pub fn is_halted(&self, asset: AssetId) -> bool {
        self.halted.contains(&asset)
    }
    pub fn price_payload(asset: AssetId, height: u64, price: u128) -> Vec<u8> {
        let mut e = Encoder::new("private-bridge/oracle-price/v1");
        e.fixed(&asset.0).u64(height).u128(price);
        e.finish()
    }
    pub fn record(
        &mut self,
        height: u64,
        signers: &SignerSet,
        report: OracleReport,
    ) -> Result<u128, OracleError> {
        if self.is_halted(report.asset) {
            return Err(OracleError::Halted);
        }
        if report.observed_height > height
            || height - report.observed_height > self.policy.max_age_blocks
        {
            return Err(OracleError::Stale);
        }
        let mut seen = BTreeSet::new();
        for p in &report.prices {
            if p.price_microusd == 0 {
                return Err(OracleError::Zero);
            };
            if !seen.insert(p.signer.signer) {
                return Err(OracleError::InsufficientSources);
            };
            signers.verify_signature(
                &Self::price_payload(report.asset, report.observed_height, p.price_microusd),
                &p.signer,
            )?;
            self.latest.insert(
                (report.asset, p.signer.signer),
                PriceSample {
                    height: report.observed_height,
                    price_microusd: p.price_microusd,
                },
            );
        }
        let mut values: Vec<u128> = self
            .latest
            .iter()
            .filter(|((a, _), s)| {
                *a == report.asset
                    && height >= s.height
                    && height - s.height <= self.policy.max_age_blocks
            })
            .map(|(_, s)| s.price_microusd)
            .collect();
        if values.len() < self.policy.min_sources {
            return Err(OracleError::InsufficientSources);
        };
        values.sort_unstable();
        let median = values[values.len() / 2];
        if let Some(old) = self.last.get(&report.asset)
            && old.abs_diff(median).saturating_mul(10_000) / (*old).max(1)
                > self.policy.max_deviation_bps as u128
        {
            self.halted.insert(report.asset);
            return Err(OracleError::CircuitBreaker);
        }
        self.last.insert(report.asset, median);
        self.samples
            .entry(report.asset)
            .or_default()
            .push(PriceSample {
                height,
                price_microusd: median,
            });
        Ok(median)
    }
    pub fn delayed_twap(
        &self,
        asset: AssetId,
        created: u64,
        height: u64,
    ) -> Result<u128, OracleError> {
        if self.is_halted(asset) {
            return Err(OracleError::Halted);
        };
        if height < created.saturating_add(self.policy.settlement_delay_blocks) {
            return Err(OracleError::Stale);
        };
        let start = height.saturating_sub(self.policy.twap_blocks).max(created);
        let v: Vec<u128> = self
            .samples
            .get(&asset)
            .into_iter()
            .flatten()
            .filter(|s| s.height >= start && s.height <= height)
            .map(|s| s.price_microusd)
            .collect();
        if v.is_empty() {
            return Err(OracleError::InsufficientSources);
        };
        Ok(v.iter().sum::<u128>() / v.len() as u128)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::signers::{sign, test_keys};

    fn policy() -> OraclePolicy {
        OraclePolicy {
            min_sources: 3,
            max_age_blocks: 10,
            twap_blocks: 10,
            settlement_delay_blocks: 3,
            max_deviation_bps: 500,
            max_quote_microusd: 1_000_000,
        }
    }
    fn report(
        keys: &[ed25519_dalek::SigningKey],
        asset: AssetId,
        height: u64,
        prices: &[u128],
    ) -> OracleReport {
        OracleReport {
            asset,
            observed_height: height,
            prices: prices
                .iter()
                .enumerate()
                .map(|(i, price)| SignedPrice {
                    signer: sign(
                        &keys[i],
                        i as u16,
                        &OracleBook::price_payload(asset, height, *price),
                    ),
                    price_microusd: *price,
                })
                .collect(),
        }
    }
    #[test]
    fn median_twap_delay_and_circuit_breaker_are_enforced() {
        let keys = test_keys(4);
        let signers =
            SignerSet::new(keys.iter().map(|key| key.verifying_key()).collect(), 2).unwrap();
        let asset = AssetId([7; 32]);
        let mut oracle = OracleBook::new(policy());
        assert_eq!(
            oracle
                .record(
                    10,
                    &signers,
                    report(&keys, asset, 10, &[99, 100, 101, 10_000])
                )
                .unwrap(),
            101
        );
        assert_eq!(oracle.delayed_twap(asset, 10, 12), Err(OracleError::Stale));
        assert_eq!(oracle.delayed_twap(asset, 10, 13).unwrap(), 101);
        assert_eq!(
            oracle
                .record(14, &signers, report(&keys, asset, 14, &[200, 201, 202]))
                .unwrap_err(),
            OracleError::CircuitBreaker
        );
        assert!(oracle.is_halted(asset));
    }
}
