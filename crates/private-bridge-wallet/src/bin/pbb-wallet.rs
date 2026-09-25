//! `pbb-wallet`: a shielded wallet and development bridge tool.

use clap::{Parser, Subcommand};
use private_bridge_core::{AssetId, ExternalChain};
use private_bridge_cryptonote::ShieldedAddress;
use private_bridge_wallet::{Client, DevBridgeAction, Wallet};
use rand::RngCore;
use serde_json::Value;
use std::path::PathBuf;

#[derive(Parser)]
#[command(
    name = "pbb-wallet",
    about = "Shielded wallet for the private bridge chain (development network only)"
)]
struct Cli {
    /// Wallet directory.
    #[arg(long, global = true, default_value = "./devnet/wallet")]
    home: PathBuf,
    /// Node RPC address.
    #[arg(long, global = true, default_value = "127.0.0.1:8545")]
    rpc: String,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Create a new wallet and print its shielded address.
    New,
    /// Print this wallet's shielded address.
    Address,
    /// Fetch new notes from the chain and detect the ones addressed to us.
    Scan,
    /// Scan, then show unspent balances.
    Balance,
    /// Show the chain's status.
    Status,
    /// Mint a shielded note for a deposit on an external chain.
    ///
    /// On the development network this also produces the observers' signatures.
    Deposit {
        #[arg(long, default_value = "ETH")]
        asset: String,
        #[arg(long)]
        amount: u64,
        /// Recipient address; defaults to this wallet.
        #[arg(long)]
        to: Option<String>,
        #[arg(long, default_value = "ethereum")]
        chain: String,
        /// Transaction hash on the external chain.
        #[arg(long)]
        external_tx: Option<String>,
        #[arg(long, default_value_t = 0)]
        event_index: u32,
    },
    /// Send shielded value to another address.
    Send {
        #[arg(long)]
        to: String,
        #[arg(long, default_value = "ETH")]
        asset: String,
        #[arg(long)]
        amount: u64,
        #[arg(long, default_value_t = 0)]
        fee: u64,
    },
    /// Burn shielded value and request a payout on an external chain.
    Withdraw {
        #[arg(long, default_value = "ETH")]
        asset: String,
        #[arg(long)]
        amount: u64,
        /// Destination address on the external chain. Sealed to the signer set.
        #[arg(long)]
        destination: String,
        #[arg(long, default_value = "ethereum")]
        chain: String,
        #[arg(long, default_value_t = 0)]
        fee: u64,
    },
    /// List withdrawals and their states.
    Withdrawals,
    /// Development signer tool: authorize a payout.
    Authorize {
        #[arg(long)]
        withdrawal: String,
        #[arg(long)]
        external_tx: String,
    },
    /// Development signer tool: mark a payout as final.
    Settle {
        #[arg(long)]
        withdrawal: String,
        #[arg(long)]
        external_tx: String,
    },
    /// Development signer tool: stop new withdrawals.
    Pause,
    /// Development signer tool: allow withdrawals again.
    Resume,
}

fn main() {
    if let Err(error) = run() {
        eprintln!("error: {error}");
        std::process::exit(1);
    }
}

fn run() -> Result<(), String> {
    let cli = Cli::parse();
    let client = Client::new(&cli.rpc);
    match cli.command {
        Command::New => {
            let wallet = Wallet::create(&cli.home, client)?;
            println!("wallet created at {}", cli.home.display());
            println!("address {}", wallet.address().encode());
            println!(
                "\nThe seed in {} is stored in the clear. Development network only.",
                cli.home.join("wallet.json").display()
            );
        }
        Command::Address => {
            println!("{}", Wallet::open(&cli.home, client)?.address().encode());
        }
        Command::Scan => {
            let mut wallet = Wallet::open(&cli.home, client)?;
            let found = wallet.scan()?;
            println!(
                "scanned to note {}, {found} new note(s)",
                wallet.file().scanned_to
            );
        }
        Command::Balance => {
            let mut wallet = Wallet::open(&cli.home, client)?;
            wallet.scan()?;
            let balances = wallet.balances();
            if balances.is_empty() {
                println!("no unspent notes");
            }
            for (asset, amount) in balances {
                println!("{:<6} {amount}", Wallet::asset_label(&asset));
            }
            let notes = wallet.file().unspent().count();
            println!("({notes} unspent note(s))");
        }
        Command::Status => {
            let status = client.call("status", Value::Null)?;
            println!(
                "{}",
                serde_json::to_string_pretty(&status).unwrap_or_default()
            );
        }
        Command::Deposit {
            asset,
            amount,
            to,
            chain,
            external_tx,
            event_index,
        } => {
            let mut wallet = Wallet::open(&cli.home, client)?;
            let recipient = match to {
                Some(text) => ShieldedAddress::decode(&text).map_err(|e| e.to_string())?,
                None => wallet.address(),
            };
            let external_tx = external_tx.unwrap_or_else(random_hash);
            let id = wallet.deposit(
                parse_chain(&chain)?,
                AssetId::from_symbol(&asset),
                amount,
                &recipient,
                &external_tx,
                event_index,
            )?;
            println!("deposit submitted");
            println!("  external tx {external_tx}");
            println!("  chain tx    {id}");
        }
        Command::Send {
            to,
            asset,
            amount,
            fee,
        } => {
            let mut wallet = Wallet::open(&cli.home, client)?;
            wallet.scan()?;
            let recipient = ShieldedAddress::decode(&to).map_err(|e| e.to_string())?;
            let id = wallet.send(&recipient, AssetId::from_symbol(&asset), amount, fee)?;
            println!("sent {amount} {asset} (fee {fee})");
            println!("  chain tx {id}");
        }
        Command::Withdraw {
            asset,
            amount,
            destination,
            chain,
            fee,
        } => {
            let mut wallet = Wallet::open(&cli.home, client)?;
            wallet.scan()?;
            let id = wallet.withdraw(
                parse_chain(&chain)?,
                AssetId::from_symbol(&asset),
                amount,
                fee,
                &destination,
            )?;
            println!("withdrawal requested: {amount} {asset} to {chain}");
            println!("  chain tx {id}");
            println!("  the destination is sealed to the signer set; the chain does not see it");
        }
        Command::Withdrawals => {
            let response = client.call("withdrawals", Value::Null)?;
            println!(
                "{}",
                serde_json::to_string_pretty(&response).unwrap_or_default()
            );
        }
        Command::Authorize {
            withdrawal,
            external_tx,
        } => {
            let wallet = Wallet::open(&cli.home, client)?;
            let id = wallet.submit_bridge_action(DevBridgeAction::Authorize {
                withdrawal,
                external_transaction: external_tx,
            })?;
            println!("authorization submitted: {id}");
        }
        Command::Settle {
            withdrawal,
            external_tx,
        } => {
            let wallet = Wallet::open(&cli.home, client)?;
            let id = wallet.submit_bridge_action(DevBridgeAction::Settle {
                withdrawal,
                external_transaction: external_tx,
            })?;
            println!("settlement submitted: {id}");
        }
        Command::Pause | Command::Resume => {
            let paused = matches!(cli.command, Command::Pause);
            let wallet = Wallet::open(&cli.home, client)?;
            let id = wallet.submit_bridge_action(DevBridgeAction::SetPaused { paused })?;
            println!(
                "{} submitted: {id}",
                if paused { "pause" } else { "resume" }
            );
        }
    }
    Ok(())
}

fn parse_chain(name: &str) -> Result<ExternalChain, String> {
    match name.to_ascii_lowercase().as_str() {
        "ethereum" | "eth" => Ok(ExternalChain::Ethereum),
        "bitcoin" | "btc" => Ok(ExternalChain::Bitcoin),
        "solana" | "sol" => Ok(ExternalChain::Solana),
        other => Err(format!("unknown chain: {other}")),
    }
}

fn random_hash() -> String {
    let mut bytes = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    format!("0x{}", hex::encode(bytes))
}
