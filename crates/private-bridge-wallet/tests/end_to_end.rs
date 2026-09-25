//! The whole system, end to end, with real proofs: a node with its RPC server,
//! two wallets, a deposit, a private transfer, and a bridge-out.
//!
//! This is the test that would catch a mismatch between the ledger's note tree
//! and the circuit's, or between what a wallet proves and what a validator
//! checks. Every proof here is generated and verified for real.

use ed25519_dalek::SigningKey;
use private_bridge_core::{AssetId, ExternalChain};
use private_bridge_node::consensus::Validator;
use private_bridge_node::devnet::{self, DevnetOptions};
use private_bridge_node::net::now_ms;
use private_bridge_node::{Node, Store, rpc};
use private_bridge_wallet::{Client, DevBridgeAction, Wallet};
use private_bridge_zk::ProvingSystem;
use serde_json::{Value, json};
use std::net::TcpListener;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

struct Harness {
    directory: PathBuf,
    client: Client,
}

/// Proving parameters, generated once for the whole test binary and copied into
/// each node and wallet directory. Generating them per wallet would dominate the
/// runtime without testing anything extra.
fn shared_parameters() -> &'static PathBuf {
    static PARAMETERS: OnceLock<PathBuf> = OnceLock::new();
    PARAMETERS.get_or_init(|| {
        let path = std::env::temp_dir().join(format!("pbb-e2e-params-{}", std::process::id()));
        let system = ProvingSystem::devnet_cached(&path).expect("parameters");
        std::fs::write(
            path.with_extension("vk"),
            system.verifier().to_bytes().expect("verifier"),
        )
        .expect("verifier key");
        path
    })
}

impl Harness {
    fn start(name: &str) -> Self {
        let genesis = devnet::genesis(&DevnetOptions {
            chain_id: "wallet-e2e".into(),
            validators: 1,
            block_time_ms: 200,
            required_confirmations: 3,
            ..DevnetOptions::default()
        })
        .expect("genesis");

        let directory = std::env::temp_dir().join(format!("pbb-e2e-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&directory);
        let home = directory.join("node");
        let store = Store::open(&home).expect("store");
        std::fs::copy(
            shared_parameters().with_extension("vk"),
            home.join("verifier.key"),
        )
        .expect("verifier key");
        let key = devnet::validator_keys(&genesis.chain_id, 1).remove(0);
        let node = Node::open(
            store,
            genesis,
            Some(Validator::new(0, SigningKey::from_bytes(&key.to_bytes()))),
        )
        .expect("node");
        let node = Arc::new(Mutex::new(node));

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let address = listener.local_addr().expect("address").to_string();
        let rpc_node = Arc::clone(&node);
        std::thread::spawn(move || rpc::serve(listener, rpc_node));

        // Produce blocks on a timer, as the real node does.
        let block_node = Arc::clone(&node);
        std::thread::spawn(move || {
            loop {
                std::thread::sleep(Duration::from_millis(50));
                let mut node = block_node.lock().expect("node lock");
                let _ = node.tick(now_ms());
                node.drain_outbox();
            }
        });

        Self {
            directory,
            client: Client::new(&address),
        }
    }

    fn wallet(&self, name: &str) -> Wallet {
        let home = self.directory.join(name);
        std::fs::create_dir_all(&home).expect("wallet directory");
        std::fs::copy(shared_parameters(), home.join("proving.params")).expect("parameters");
        Wallet::create(&home, self.client.clone()).expect("wallet")
    }

    fn height(&self) -> u64 {
        self.client
            .call("status", Value::Null)
            .ok()
            .and_then(|status| status.get("height").and_then(Value::as_u64))
            .unwrap_or(0)
    }

    /// Waits until the mempool is empty, i.e. everything submitted so far has
    /// been included in a block. `submit_tx` inserts under the node's lock
    /// before it returns, so a pending transaction is always visible here first.
    fn settle(&self) {
        let deadline = Instant::now() + Duration::from_secs(60);
        while Instant::now() < deadline {
            let pending = self
                .client
                .call("status", Value::Null)
                .ok()
                .and_then(|status| status.get("mempool").and_then(Value::as_u64))
                .unwrap_or(1);
            if pending == 0 {
                return;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        panic!(
            "chain did not include the pending transactions; status = {:?}",
            self.client.call("status", Value::Null)
        );
    }

    /// Every transaction in every committed block.
    fn transactions(&self) -> Vec<Value> {
        let height = self.height();
        (1..=height)
            .filter_map(|height| self.client.call("block", json!({ "height": height })).ok())
            .flat_map(|block| {
                block["transactions"]
                    .as_array()
                    .cloned()
                    .unwrap_or_default()
            })
            .collect()
    }
}

impl Drop for Harness {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.directory);
    }
}

#[test]
fn deposit_transfer_and_withdraw_work_end_to_end() {
    let harness = Harness::start("full");
    let asset = AssetId::from_symbol("ETH");
    let mut alice = harness.wallet("alice");
    let mut bob = harness.wallet("bob");
    let bob_address = bob.address();

    // 1. A deposit on an external chain mints a shielded note for Alice.
    alice
        .deposit(
            ExternalChain::Ethereum,
            asset,
            1_000,
            &alice.address(),
            "0xdeposit",
            0,
        )
        .expect("deposit");
    harness.settle();
    alice.scan().expect("scan");
    assert_eq!(alice.balances(), vec![(asset_hex(asset), 1_000)]);
    assert_eq!(bob.scan().expect("scan"), 0, "Bob cannot see Alice's note");

    // 2. Alice pays Bob privately and keeps the change.
    alice
        .send(&bob_address, asset, 400, 10)
        .expect("private transfer");
    harness.settle();
    alice.scan().expect("scan");
    bob.scan().expect("scan");
    assert_eq!(alice.balances(), vec![(asset_hex(asset), 590)]);
    assert_eq!(bob.balances(), vec![(asset_hex(asset), 400)]);

    // The chain sees the fee and the note count, and nothing else.
    let supply = harness.client.call("supply", Value::Null).expect("supply");
    let entry = &supply["assets"][0];
    assert_eq!(entry["shielded"], "990");
    assert_eq!(entry["fees"], "10");

    // 3. Bob bridges out. The chain learns the amount, not the destination.
    bob.withdraw(ExternalChain::Ethereum, asset, 150, 5, "0xbob-on-ethereum")
        .expect("withdraw");
    harness.settle();
    bob.scan().expect("scan");
    assert_eq!(bob.balances(), vec![(asset_hex(asset), 245)]);

    let withdrawals = harness
        .client
        .call("withdrawals", Value::Null)
        .expect("withdrawals");
    let pending = &withdrawals["withdrawals"][0];
    assert_eq!(pending["record"]["amount"], 150);
    assert_eq!(pending["status"]["state"], "pending");
    let recipient = pending["record"]["encrypted_recipient"]
        .as_str()
        .expect("ciphertext");
    assert!(
        !hex::decode(recipient)
            .map(|bytes| String::from_utf8_lossy(&bytes).contains("0xbob-on-ethereum"))
            .unwrap_or(false),
        "the destination must not appear in the clear"
    );

    // 4. The signer set authorizes and settles the payout.
    let id = pending["record"]["tx"].as_str().expect("tx id").to_string();
    bob.submit_bridge_action(DevBridgeAction::Authorize {
        withdrawal: id.clone(),
        external_transaction: "0xpayout".into(),
    })
    .expect("authorize");
    harness.settle();
    bob.submit_bridge_action(DevBridgeAction::Settle {
        withdrawal: id,
        external_transaction: "0xpayout".into(),
    })
    .expect("settle");
    harness.settle();

    let withdrawals = harness
        .client
        .call("withdrawals", Value::Null)
        .expect("withdrawals");
    assert_eq!(withdrawals["withdrawals"][0]["status"]["state"], "settled");

    // Accounting closes: 1000 in, 150 out, 15 in fees.
    let supply = harness.client.call("supply", Value::Null).expect("supply");
    assert_eq!(supply["assets"][0]["shielded"], "835");
    assert_eq!(supply["assets"][0]["fees"], "15");
}

#[test]
fn a_note_cannot_be_spent_twice() {
    let harness = Harness::start("double-spend");
    let asset = AssetId::from_symbol("ETH");
    let mut alice = harness.wallet("double-spender");
    let victim = harness.wallet("victim");

    alice
        .deposit(
            ExternalChain::Ethereum,
            asset,
            500,
            &alice.address(),
            "0xdeposit-double",
            0,
        )
        .expect("deposit");
    harness.settle();
    alice.scan().expect("scan");

    // Spend the note once.
    alice
        .send(&victim.address(), asset, 100, 0)
        .expect("first spend");
    harness.settle();

    // Replaying the very same transaction must fail on the nullifier.
    let transactions = harness.transactions();
    let spend = transactions
        .iter()
        .find(|tx| tx["kind"] == "spend")
        .expect("the spend transaction");
    let error = harness
        .client
        .call("submit_tx", spend.clone())
        .expect_err("replay must be rejected");
    assert!(
        error.contains("nullifier"),
        "expected a nullifier rejection, got: {error}"
    );
}

#[test]
fn a_deposit_cannot_be_minted_twice() {
    let harness = Harness::start("replay");
    let asset = AssetId::from_symbol("ETH");
    let mut alice = harness.wallet("replayer");

    alice
        .deposit(
            ExternalChain::Ethereum,
            asset,
            700,
            &alice.address(),
            "0xdeposit-replay",
            0,
        )
        .expect("deposit");
    harness.settle();

    // The same external payment, claimed a second time.
    let error = alice
        .deposit(
            ExternalChain::Ethereum,
            asset,
            700,
            &alice.address(),
            "0xdeposit-replay",
            0,
        )
        .expect_err("the second mint must be rejected");
    assert!(
        error.contains("already minted") || error.contains("deposit"),
        "expected a duplicate-deposit rejection, got: {error}"
    );
}

fn asset_hex(asset: AssetId) -> String {
    hex::encode(private_bridge_crypto::to_bytes(asset.field()))
}
