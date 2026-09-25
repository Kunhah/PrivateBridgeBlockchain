//! `pbb-node`: initialise and run a private-bridge node.

use clap::{Parser, Subcommand};
use private_bridge_node::consensus::Validator;
use private_bridge_node::devnet::{self, DevnetOptions};
use private_bridge_node::net::{self, Network};
use private_bridge_node::{Node, Store, rpc};
use std::net::TcpListener;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

#[derive(Parser)]
#[command(
    name = "pbb-node",
    about = "A node for the private bridge chain (development network only)"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Write a development genesis and this node's validator key.
    Init {
        #[arg(long, default_value = "./devnet/node0")]
        home: PathBuf,
        #[arg(long, default_value = "private-bridge-devnet")]
        chain_id: String,
        /// Number of validators in the network.
        #[arg(long, default_value_t = 1)]
        validators: usize,
        /// Which validator this node is.
        #[arg(long, default_value_t = 0)]
        index: u16,
        /// Number of bridge observers/signers.
        #[arg(long, default_value_t = 3)]
        signers: usize,
        /// Bridge signatures required to mint or pay out.
        #[arg(long, default_value_t = 2)]
        threshold: usize,
        #[arg(long, default_value_t = 1000)]
        block_time_ms: u64,
        /// External-chain confirmations required before a deposit is minted.
        #[arg(long, default_value_t = 6)]
        confirmations: u32,
        /// Run as a non-validating full node.
        #[arg(long)]
        no_validator: bool,
    },
    /// Run the node.
    Run {
        #[arg(long, default_value = "./devnet/node0")]
        home: PathBuf,
        #[arg(long, default_value = "127.0.0.1:8545")]
        rpc: String,
        #[arg(long, default_value = "127.0.0.1:9545")]
        p2p: String,
        /// Address of another node; repeat for several peers.
        #[arg(long = "peer")]
        peers: Vec<String>,
    },
    /// Print the development keys derived from a chain ID.
    Keys {
        #[arg(long, default_value = "private-bridge-devnet")]
        chain_id: String,
        #[arg(long, default_value_t = 1)]
        validators: usize,
        #[arg(long, default_value_t = 3)]
        signers: usize,
    },
}

fn main() {
    if let Err(error) = run() {
        eprintln!("error: {error}");
        std::process::exit(1);
    }
}

fn run() -> Result<(), String> {
    match Cli::parse().command {
        Command::Init {
            home,
            chain_id,
            validators,
            index,
            signers,
            threshold,
            block_time_ms,
            confirmations,
            no_validator,
        } => {
            let options = DevnetOptions {
                chain_id: chain_id.clone(),
                validators,
                signers,
                signer_threshold: threshold,
                block_time_ms,
                required_confirmations: confirmations,
                ..DevnetOptions::default()
            };
            let genesis = devnet::genesis(&options)?;
            let store = Store::open(&home).map_err(|e| e.to_string())?;
            store.save_genesis(&genesis).map_err(|e| e.to_string())?;
            if !no_validator {
                let key = devnet::validator_keys(&chain_id, validators)
                    .into_iter()
                    .nth(index as usize)
                    .ok_or("validator index is outside the validator set")?;
                store
                    .save_validator_key(index, &key.to_bytes())
                    .map_err(|e| e.to_string())?;
            }
            // Derive and cache the verifying keys now, so the first block does
            // not stall while parameters are generated.
            let verifier =
                private_bridge_node::node::load_verifier(&store).map_err(|e| e.to_string())?;
            println!("initialised {}", home.display());
            println!("  chain id:    {}", genesis.chain_id);
            println!("  validators:  {}", genesis.validators.len());
            println!(
                "  quorum:      {} of {}",
                genesis.quorum_power(),
                genesis.total_power()
            );
            println!(
                "  bridge:      {} of {} signers",
                genesis.signers.threshold,
                genesis.signers.len()
            );
            println!("  verifier:    {}", verifier.fingerprint());
            if no_validator {
                println!("  role:        full node (not voting)");
            } else {
                println!("  role:        validator {index}");
            }
            println!(
                "\nDevelopment network: every key is derived from the chain ID and the\nproving parameters have a publicly derivable trapdoor. Do not put value on it."
            );
            Ok(())
        }
        Command::Run {
            home,
            rpc: rpc_address,
            p2p,
            peers,
        } => {
            let store = Store::open(&home).map_err(|e| e.to_string())?;
            let genesis = store.load_genesis().map_err(|e| e.to_string())?;
            let block_time = Duration::from_millis(genesis.block_time_ms.max(100));
            let validator =
                store
                    .load_validator_key()
                    .map_err(|e| e.to_string())?
                    .map(|(index, key)| {
                        Validator::new(index, ed25519_dalek::SigningKey::from_bytes(&key))
                    });
            let node = Node::open(store, genesis, validator).map_err(|e| e.to_string())?;
            println!(
                "chain {} at height {} ({} notes)",
                node.genesis.chain_id,
                node.height(),
                node.state.ledger.note_count()
            );
            match node.validator_index() {
                Some(index) => println!("validator {index}"),
                None => println!("full node (not voting)"),
            }
            let node = Arc::new(Mutex::new(node));

            let rpc_listener = TcpListener::bind(&rpc_address)
                .map_err(|error| format!("cannot bind RPC on {rpc_address}: {error}"))?;
            let p2p_listener = TcpListener::bind(&p2p)
                .map_err(|error| format!("cannot bind P2P on {p2p}: {error}"))?;
            println!("rpc  http://{rpc_address}");
            println!("p2p  {p2p} ({} peers)", peers.len());

            let rpc_node = Arc::clone(&node);
            std::thread::spawn(move || rpc::serve(rpc_listener, rpc_node));
            let p2p_node = Arc::clone(&node);
            std::thread::spawn(move || net::serve(p2p_listener, p2p_node));

            let network = Network::new(peers);
            let height = node.lock().map_err(|_| "node lock")?.height();
            network.request_sync(height + 1);
            net::run_consensus_loop(node, network, block_time);
            Ok(())
        }
        Command::Keys {
            chain_id,
            validators,
            signers,
        } => {
            println!("development keys for chain '{chain_id}' (secret — devnet only)");
            for (index, key) in devnet::validator_keys(&chain_id, validators)
                .iter()
                .enumerate()
            {
                println!(
                    "  validator {index}: secret {} public {}",
                    hex::encode(key.to_bytes()),
                    hex::encode(key.verifying_key().to_bytes())
                );
            }
            for (index, key) in devnet::signer_keys(&chain_id, signers).iter().enumerate() {
                println!(
                    "  signer    {index}: secret {} public {}",
                    hex::encode(key.to_bytes()),
                    hex::encode(key.verifying_key().to_bytes())
                );
            }
            Ok(())
        }
    }
}
