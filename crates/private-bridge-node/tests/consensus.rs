//! Multi-validator consensus, driven in-process.
//!
//! Messages are relayed by hand instead of over TCP so the test is
//! deterministic: it asserts on what the protocol does, not on timing.

use ed25519_dalek::SigningKey;
use private_bridge_bridge::sign;
use private_bridge_node::consensus::{Validator, verify_certificate};
use private_bridge_node::devnet::{self, DevnetOptions};
use private_bridge_node::net::now_ms;
use private_bridge_node::types::{BridgeTx, ChainTx, Genesis};
use private_bridge_node::{Block, Node, Store};
use private_bridge_zk::ProvingSystem;
use std::path::PathBuf;
use std::sync::OnceLock;

fn devnet_genesis(validators: usize) -> Genesis {
    devnet::genesis(&DevnetOptions {
        chain_id: "consensus-test".into(),
        validators,
        ..DevnetOptions::default()
    })
    .expect("genesis")
}

/// The verifying keys, derived once and shared by every node in the test.
fn verifier_bytes() -> &'static Vec<u8> {
    static BYTES: OnceLock<Vec<u8>> = OnceLock::new();
    BYTES.get_or_init(|| {
        ProvingSystem::devnet()
            .expect("devnet parameters")
            .verifier()
            .to_bytes()
            .expect("verifier bytes")
    })
}

struct Network {
    nodes: Vec<Node>,
    directory: PathBuf,
}

impl Network {
    fn start(validators: usize) -> Self {
        let genesis = devnet_genesis(validators);
        let directory = std::env::temp_dir().join(format!(
            "pbb-consensus-{validators}-{}-{:?}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or_default()
        ));
        let keys = devnet::validator_keys(&genesis.chain_id, validators);
        let nodes = (0..validators)
            .map(|index| {
                let home = directory.join(format!("node{index}"));
                let store = Store::open(&home).expect("store");
                std::fs::write(home.join("verifier.key"), verifier_bytes()).expect("verifier");
                Node::open(
                    store,
                    genesis.clone(),
                    Some(Validator::new(
                        index as u16,
                        SigningKey::from_bytes(&keys[index].to_bytes()),
                    )),
                )
                .expect("node")
            })
            .collect();
        Self { nodes, directory }
    }

    /// Delivers every queued message until the network goes quiet.
    fn settle(&mut self) {
        for _ in 0..20 {
            let mut traffic = Vec::new();
            for (source, node) in self.nodes.iter_mut().enumerate() {
                for message in node.drain_outbox() {
                    traffic.push((source, message));
                }
            }
            if traffic.is_empty() {
                return;
            }
            for (source, message) in traffic {
                for (target, node) in self.nodes.iter_mut().enumerate() {
                    if target != source {
                        node.handle(message.clone());
                    }
                }
            }
        }
    }

    fn tick(&mut self) {
        let now = now_ms();
        for node in &mut self.nodes {
            node.tick(now).expect("tick");
        }
        self.settle();
    }
}

impl Drop for Network {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.directory);
    }
}

/// A transaction every validator can validate without a proof: a signed pause.
fn pause_transaction(genesis: &Genesis, paused: bool, nonce: u64) -> ChainTx {
    let payload = {
        let mut encoder = private_bridge_core::Encoder::new("private-bridge/bridge-guard/v1");
        encoder.u8(u8::from(paused)).u64(nonce);
        encoder.finish()
    };
    let signatures = devnet::signer_keys(&genesis.chain_id, genesis.signers.len())
        .iter()
        .enumerate()
        .take(genesis.signers.threshold)
        .map(|(index, key)| sign(key, index as u16, &payload))
        .collect();
    ChainTx::Bridge(BridgeTx::SetPaused {
        paused,
        nonce,
        signatures,
    })
}

#[test]
fn four_validators_agree_on_every_block() {
    let mut network = Network::start(4);
    let genesis = network.nodes[0].genesis.clone();

    // Height 1 is proposed by validator 1; submit through validator 3 to force
    // the transaction to travel before it can be included.
    network.nodes[3]
        .submit_transaction(pause_transaction(&genesis, true, 0))
        .expect("submit");
    network.settle();
    network.tick();

    for node in &network.nodes {
        assert_eq!(node.height(), 1, "every node commits height 1");
        assert!(node.state.bridge.is_paused(), "state applied everywhere");
    }
    let roots: Vec<_> = network
        .nodes
        .iter()
        .map(|node| node.state.state_root())
        .collect();
    assert!(
        roots.windows(2).all(|pair| pair[0] == pair[1]),
        "state roots agree"
    );

    // A second block, proposed by a different validator.
    network.nodes[0]
        .submit_transaction(pause_transaction(&genesis, false, 1))
        .expect("submit");
    network.settle();
    network.tick();
    for node in &network.nodes {
        assert_eq!(node.height(), 2);
        assert!(!node.state.bridge.is_paused());
    }
}

#[test]
fn committed_blocks_carry_a_verifiable_quorum_certificate() {
    let mut network = Network::start(4);
    let genesis = network.nodes[0].genesis.clone();
    network.nodes[0]
        .submit_transaction(pause_transaction(&genesis, true, 0))
        .expect("submit");
    network.settle();
    network.tick();

    let blocks = network.nodes[0].blocks().expect("blocks");
    assert_eq!(blocks.len(), 1);
    let block = &blocks[0];
    assert_eq!(verify_certificate(&genesis, block), Ok(()));
    assert!(
        block.certificate.len() as u64 >= genesis.quorum_power(),
        "certificate carries a quorum"
    );
}

#[test]
fn a_block_without_a_quorum_is_not_adopted() {
    let mut network = Network::start(4);
    let genesis = network.nodes[0].genesis.clone();
    network.nodes[0]
        .submit_transaction(pause_transaction(&genesis, true, 0))
        .expect("submit");
    network.settle();
    network.tick();
    let block = network.nodes[0].blocks().expect("blocks").remove(0);

    // A fresh node must refuse the same block once its certificate is stripped.
    let mut fresh = Network::start(4);
    let stripped = Block {
        certificate: block.certificate[..1].to_vec(),
        ..block.clone()
    };
    assert!(
        fresh.nodes[2].on_block(stripped).is_err(),
        "one vote is not a quorum"
    );
    assert_eq!(fresh.nodes[2].height(), 0);

    // With the real certificate it syncs.
    assert!(fresh.nodes[2].on_block(block).expect("adopt"));
    assert_eq!(fresh.nodes[2].height(), 1);
}

#[test]
fn a_block_whose_state_root_lies_is_rejected() {
    let mut network = Network::start(4);
    let genesis = network.nodes[0].genesis.clone();
    network.nodes[0]
        .submit_transaction(pause_transaction(&genesis, true, 0))
        .expect("submit");
    network.settle();
    network.tick();
    let mut block = network.nodes[0].blocks().expect("blocks").remove(0);
    block.header.state_root = [9; 32];

    let mut fresh = Network::start(4);
    // The certificate no longer matches the altered header, and even if it did,
    // execution would not reproduce the claimed root.
    assert!(fresh.nodes[1].on_block(block).is_err());
    assert_eq!(fresh.nodes[1].height(), 0);
}

#[test]
fn a_restarted_node_replays_its_blocks_and_keeps_its_state() {
    let mut network = Network::start(1);
    let genesis = network.nodes[0].genesis.clone();
    network.nodes[0]
        .submit_transaction(pause_transaction(&genesis, true, 0))
        .expect("submit");
    network.tick();
    assert_eq!(network.nodes[0].height(), 1);
    let root = network.nodes[0].state.state_root();

    let home = network.directory.join("node0");
    let store = Store::open(&home).expect("store");
    let keys = devnet::validator_keys(&genesis.chain_id, 1);
    let restarted = Node::open(
        store,
        genesis,
        Some(Validator::new(
            0,
            SigningKey::from_bytes(&keys[0].to_bytes()),
        )),
    )
    .expect("reopen");
    assert_eq!(restarted.height(), 1);
    assert_eq!(restarted.state.state_root(), root);
    assert!(restarted.state.bridge.is_paused());
}

#[test]
fn a_node_with_the_wrong_verifying_keys_refuses_to_start() {
    let genesis = devnet_genesis(1);
    let home = std::env::temp_dir().join(format!("pbb-wrong-vk-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&home);
    let store = Store::open(&home).expect("store");
    std::fs::write(home.join("verifier.key"), verifier_bytes()).expect("verifier");
    let mismatched = Genesis {
        verifier_fingerprint: "0000000000000000".into(),
        ..genesis
    };
    assert!(Node::open(store, mismatched, None).is_err());
    let _ = std::fs::remove_dir_all(&home);
}
