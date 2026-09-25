//! Peer-to-peer transport: newline-delimited JSON over TCP.
//!
//! Deliberately simple, and deliberately not private: peers see each other's IP
//! addresses and message timing. Transport privacy (Noise handshakes, Dandelion++
//! style relay, or Tor) is a separate milestone — see `docs/PROTOCOL.md`. What
//! this transport does provide is that nothing it delivers is trusted: every
//! block still has to carry a quorum certificate and re-execute locally.

use crate::node::{NetMessage, Node};
use std::io::{BufRead, BufReader, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// A peer this node dials and keeps a connection to.
struct PeerLink {
    address: String,
    stream: Option<TcpStream>,
}

impl PeerLink {
    fn new(address: String) -> Self {
        Self {
            address,
            stream: None,
        }
    }

    fn send(&mut self, line: &str) {
        if self.stream.is_none() {
            self.stream = TcpStream::connect(&self.address).ok().inspect(|stream| {
                let _ = stream.set_nodelay(true);
            });
        }
        let Some(stream) = self.stream.as_mut() else {
            return;
        };
        if writeln!(stream, "{line}").is_err() || stream.flush().is_err() {
            // Drop the connection; the next broadcast redials.
            self.stream = None;
        }
    }
}

#[derive(Clone)]
pub struct Network {
    peers: Arc<Mutex<Vec<PeerLink>>>,
}

impl Network {
    pub fn new(addresses: Vec<String>) -> Self {
        Self {
            peers: Arc::new(Mutex::new(
                addresses.into_iter().map(PeerLink::new).collect(),
            )),
        }
    }

    pub fn broadcast(&self, message: &NetMessage) {
        let Ok(line) = serde_json::to_string(message) else {
            return;
        };
        let mut peers = self.peers.lock().expect("peer list");
        for peer in peers.iter_mut() {
            peer.send(&line);
        }
    }

    /// Asks peers for anything this node is missing.
    pub fn request_sync(&self, from_height: u64) {
        self.broadcast(&NetMessage::SyncRequest { from_height });
    }
}

/// Accepts peer connections and feeds their messages to the node.
pub fn serve(listener: TcpListener, node: Arc<Mutex<Node>>) {
    for stream in listener.incoming().flatten() {
        let node = Arc::clone(&node);
        std::thread::spawn(move || handle_peer(stream, node));
    }
}

fn handle_peer(stream: TcpStream, node: Arc<Mutex<Node>>) {
    let _ = stream.set_nodelay(true);
    let Ok(mut writer) = stream.try_clone() else {
        return;
    };
    for line in BufReader::new(stream).lines().map_while(Result::ok) {
        let Ok(message) = serde_json::from_str::<NetMessage>(&line) else {
            continue;
        };
        let replies = {
            let mut node = node.lock().expect("node lock");
            node.handle(message)
        };
        for reply in replies {
            let Ok(text) = serde_json::to_string(&reply) else {
                continue;
            };
            if writeln!(writer, "{text}").is_err() {
                return;
            }
        }
        let _ = writer.flush();
    }
}

/// Drives block production and pushes queued messages to peers.
pub fn run_consensus_loop(node: Arc<Mutex<Node>>, network: Network, block_time: Duration) {
    let mut last_proposal = std::time::Instant::now();
    loop {
        std::thread::sleep(Duration::from_millis(20));
        let outbox = {
            let mut node = node.lock().expect("node lock");
            if last_proposal.elapsed() >= block_time {
                last_proposal = std::time::Instant::now();
                let _ = node.tick(now_ms());
            }
            node.drain_outbox()
        };
        for message in &outbox {
            network.broadcast(message);
        }
    }
}

pub fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or_default()
}
