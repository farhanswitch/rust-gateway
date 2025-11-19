use serde::Deserialize;
use std::collections::HashMap;
use std::net::SocketAddr;

#[derive(Debug, Clone)]
pub struct TlsFingerprint {
    pub cipher_suite: String,
    pub protocol_version: String,
    pub extensions: Vec<String>,
    pub curve_groups: Vec<String>,
    pub signature_algorithms: Vec<String>,
}

impl TlsFingerprint {
    pub fn to_ja3_string(&self) -> String {
        format!(
            "{},{},{},{},{}",
            self.protocol_version,
            self.cipher_suite,
            self.extensions.join("-"),
            self.curve_groups.join("-"),
            self.signature_algorithms.join("-"),
        )
    }

    pub fn to_ja3_hash(&self) -> String {
        let ja3_str = self.to_ja3_string();
        let digest = md5::compute(ja3_str.as_bytes());
        format!("{:x}", digest)
    }
}

#[derive(Debug, Clone)]
pub struct GatewayRequest {
    pub method: String,
    pub path: String,
    pub headers: HashMap<String, String>,
    pub body: Vec<u8>,
    pub client_addr: SocketAddr,
    pub tls_fingerprint: Option<TlsFingerprint>,
}

#[derive(Debug, Clone)]
pub struct GatewayResponse {
    pub status_code: u16,
    pub status_text: String,
    pub headers: HashMap<String, String>,
    pub body: Vec<u8>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ServiceConfig {
    pub name: String,
    pub host: String,
    pub port: u16,
    pub routes: Vec<RouteConfig>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct RouteConfig {
    pub pattern: String,
    pub method: String,
    pub is_websocket: bool,
}

#[derive(Debug, Deserialize)]
pub struct AppConfig {
    pub services: Vec<ServiceConfig>,
}
