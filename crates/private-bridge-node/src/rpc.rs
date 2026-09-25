//! A small JSON-over-HTTP interface for wallets and operators.
//!
//! Only chain-public data is served: commitments, note ciphertexts (which only
//! their owner can open), anchors, and withdrawal states. There is no endpoint
//! that reveals a note's value or owner, because the node does not know them.

use crate::node::{NetMessage, Node};
use crate::types::ChainTx;
use private_bridge_core::TxId;
use private_bridge_crypto::{to_bytes, tree};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};

#[derive(Debug, Deserialize)]
struct Request {
    method: String,
    #[serde(default)]
    params: Value,
}

#[derive(Debug, Serialize)]
#[serde(untagged)]
enum Response {
    Ok { result: Value },
    Error { error: String },
}

pub fn serve(listener: TcpListener, node: Arc<Mutex<Node>>) {
    for stream in listener.incoming().flatten() {
        let node = Arc::clone(&node);
        std::thread::spawn(move || {
            let _ = handle_connection(stream, node);
        });
    }
}

fn handle_connection(mut stream: TcpStream, node: Arc<Mutex<Node>>) -> std::io::Result<()> {
    let mut reader = BufReader::new(stream.try_clone()?);
    let mut request_line = String::new();
    reader.read_line(&mut request_line)?;
    let mut content_length = 0usize;
    loop {
        let mut header = String::new();
        if reader.read_line(&mut header)? == 0 || header.trim().is_empty() {
            break;
        }
        if let Some(value) = header.to_ascii_lowercase().strip_prefix("content-length:") {
            content_length = value.trim().parse().unwrap_or(0);
        }
    }

    let response = if request_line.starts_with("GET") {
        dispatch(
            &node,
            Request {
                method: "status".into(),
                params: Value::Null,
            },
        )
    } else {
        let mut body = vec![0u8; content_length];
        reader.read_exact(&mut body)?;
        match serde_json::from_slice::<Request>(&body) {
            Ok(request) => dispatch(&node, request),
            Err(error) => Response::Error {
                error: format!("malformed request: {error}"),
            },
        }
    };

    let body = serde_json::to_string(&response).unwrap_or_else(|_| "{\"error\":\"encode\"}".into());
    write!(
        stream,
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )?;
    stream.flush()
}

fn dispatch(node: &Arc<Mutex<Node>>, request: Request) -> Response {
    match handle(node, &request.method, &request.params) {
        Ok(result) => Response::Ok { result },
        Err(error) => Response::Error { error },
    }
}

fn handle(node: &Arc<Mutex<Node>>, method: &str, params: &Value) -> Result<Value, String> {
    let mut node = node.lock().map_err(|_| "node lock poisoned".to_string())?;
    match method {
        "status" => Ok(json!({
            "chain_id": node.genesis.chain_id,
            "height": node.height(),
            "head": hex::encode(node.state.head),
            "anchor": node.state.ledger.root().to_hex(),
            "note_count": node.state.ledger.note_count(),
            "nullifier_count": node.state.ledger.nullifier_count(),
            "mempool": node.mempool.len(),
            "validator": node.validator_index(),
            "paused": node.state.bridge.is_paused(),
            "verifier_fingerprint": node.verifier().fingerprint(),
        })),
        "genesis" => serde_json::to_value(&node.genesis).map_err(|e| e.to_string()),
        "submit_tx" => {
            let tx: ChainTx = serde_json::from_value(params.clone())
                .map_err(|error| format!("malformed transaction: {error}"))?;
            let id = node.submit_transaction(tx).map_err(|e| e.to_string())?;
            Ok(json!({ "tx_id": id.to_hex() }))
        }
        "notes" => {
            let from = params.get("from").and_then(Value::as_u64).unwrap_or(0);
            let limit = params
                .get("limit")
                .and_then(Value::as_u64)
                .unwrap_or(500)
                .min(2_000) as usize;
            serde_json::to_value(node.notes_from(from, limit)).map_err(|e| e.to_string())
        }
        "note_path" => {
            let index = params
                .get("index")
                .and_then(Value::as_u64)
                .ok_or("index is required")?;
            let path = node
                .state
                .ledger
                .tree()
                .path(index)
                .map_err(|error| error.to_string())?;
            Ok(json!({
                "anchor": node.state.ledger.root().to_hex(),
                "leaf_index": path.leaf_index,
                "siblings": path
                    .nodes
                    .iter()
                    .map(|node| json!({
                        "sibling": hex::encode(to_bytes(node.sibling)),
                        "is_right": node.is_right,
                    }))
                    .collect::<Vec<_>>(),
                "depth": tree::DEPTH,
            }))
        }
        "anchor" => Ok(json!({
            "anchor": node.state.ledger.root().to_hex(),
            "note_count": node.state.ledger.note_count(),
        })),
        "is_spent" => {
            let nullifier = params
                .get("nullifier")
                .and_then(Value::as_str)
                .and_then(private_bridge_core::Nullifier::from_hex)
                .ok_or("nullifier is required")?;
            Ok(json!({ "spent": node.state.ledger.is_spent(nullifier) }))
        }
        "supply" => {
            let supplies: Vec<Value> = node
                .state
                .ledger
                .supplies()
                .iter()
                .map(|(asset, amount)| {
                    json!({
                        "asset": asset.to_hex(),
                        "shielded": amount.to_string(),
                        "fees": node.state.ledger.collected_fees(*asset).to_string(),
                    })
                })
                .collect();
            Ok(json!({ "assets": supplies }))
        }
        "withdrawals" => {
            let withdrawals: Vec<Value> = node
                .state
                .bridge
                .withdrawals()
                .values()
                .map(|withdrawal| serde_json::to_value(withdrawal).unwrap_or(Value::Null))
                .collect();
            Ok(json!({
                "paused": node.state.bridge.is_paused(),
                "guard_nonce": node.state.bridge.guard_nonce(),
                "withdrawals": withdrawals,
            }))
        }
        "withdrawal_payload" => {
            let tx = params
                .get("withdrawal")
                .and_then(Value::as_str)
                .and_then(TxId::from_hex)
                .ok_or("withdrawal is required")?;
            let external = params
                .get("external_transaction")
                .and_then(Value::as_str)
                .ok_or("external_transaction is required")?;
            let authorization = node
                .state
                .bridge
                .authorization_payload(tx, external)
                .ok_or("unknown withdrawal")?;
            Ok(json!({
                "authorization": hex::encode(authorization),
                "settlement": hex::encode(node.state.bridge.settlement_payload(tx, external)),
            }))
        }
        "guard_payload" => {
            let paused = params
                .get("paused")
                .and_then(Value::as_bool)
                .ok_or("paused is required")?;
            let nonce = node.state.bridge.guard_nonce();
            Ok(json!({
                "nonce": nonce,
                "payload": hex::encode(node.state.bridge.guard_payload(paused, nonce)),
            }))
        }
        "block" => {
            let height = params
                .get("height")
                .and_then(Value::as_u64)
                .ok_or("height is required")?;
            let blocks = node.blocks().map_err(|e| e.to_string())?;
            let block = blocks
                .into_iter()
                .find(|block| block.header.height == height)
                .ok_or("unknown block")?;
            serde_json::to_value(block).map_err(|e| e.to_string())
        }
        "verifier_key" => Ok(json!({
            "fingerprint": node.verifier().fingerprint(),
            "key": hex::encode(node.verifier().to_bytes().map_err(|e| e.to_string())?),
        })),
        "sync" => {
            let from = params
                .get("from_height")
                .and_then(Value::as_u64)
                .unwrap_or(1);
            let blocks = node.handle(NetMessage::SyncRequest { from_height: from });
            Ok(json!({ "blocks": blocks.len() }))
        }
        other => Err(format!("unknown method: {other}")),
    }
}
