//! A small blocking JSON-over-HTTP client for the node RPC.

use serde_json::{Value, json};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::Duration;

#[derive(Clone, Debug)]
pub struct Client {
    address: String,
}

impl Client {
    pub fn new(address: &str) -> Self {
        Self {
            address: address
                .trim_start_matches("http://")
                .trim_end_matches('/')
                .to_string(),
        }
    }

    pub fn address(&self) -> &str {
        &self.address
    }

    pub fn call(&self, method: &str, params: Value) -> Result<Value, String> {
        let body = json!({ "method": method, "params": params }).to_string();
        let mut stream = TcpStream::connect(&self.address)
            .map_err(|error| format!("cannot reach node at {}: {error}", self.address))?;
        stream
            .set_read_timeout(Some(Duration::from_secs(120)))
            .map_err(|e| e.to_string())?;
        write!(
            stream,
            "POST / HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            self.address,
            body.len()
        )
        .map_err(|e| e.to_string())?;
        stream.flush().map_err(|e| e.to_string())?;

        let mut response = String::new();
        stream
            .read_to_string(&mut response)
            .map_err(|e| e.to_string())?;
        let body = response
            .split_once("\r\n\r\n")
            .map(|(_, body)| body)
            .ok_or("malformed response from node")?;
        let value: Value = serde_json::from_str(body)
            .map_err(|error| format!("malformed response from node: {error}"))?;
        if let Some(error) = value.get("error").and_then(Value::as_str) {
            return Err(error.to_string());
        }
        value
            .get("result")
            .cloned()
            .ok_or_else(|| "response had no result".to_string())
    }
}
