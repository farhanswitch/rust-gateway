use rustls::{Certificate, PrivateKey, ServerConfig};
use rustls_pemfile::{certs, pkcs8_private_keys};
use std::fs::File;
use std::io::BufReader;
use tokio_rustls::server::TlsStream;
use tokio::net::TcpStream;
use super::models::TlsFingerprint;

pub fn load_tls_config() -> Result<ServerConfig, Box<dyn std::error::Error + Send + Sync>> {
    let cert_file = "server.crt";
    let key_file = "server.key";

    let cert_file = File::open(cert_file)?;
    let mut cert_reader = BufReader::new(cert_file);
    let cert_chain = certs(&mut cert_reader)?
        .into_iter()
        .map(Certificate)
        .collect();

    let key_file = File::open(key_file)?;
    let mut key_reader = BufReader::new(key_file);
    let mut keys = pkcs8_private_keys(&mut key_reader)?;

    let key = match keys.len() {
        0 => return Err("No private key found".into()),
        1 => PrivateKey(keys.remove(0)),
        _ => return Err("Multiple private keys found".into()),
    };

    let config = ServerConfig::builder()
        .with_safe_defaults()
        .with_no_client_auth()
        .with_single_cert(cert_chain, key)
        .map_err(|e| format!("TLS config error: {}", e))?;

    Ok(config)
}

pub fn extract_tls_fingerprint(stream: &TlsStream<TcpStream>) -> TlsFingerprint {
    let connection_info = stream.get_ref().1;

    let cipher_suite = connection_info
        .negotiated_cipher_suite()
        .map(|cs| format!("{:?}", cs.suite()))
        .unwrap_or_else(|| "Unknown".to_string());

    let protocol_version = connection_info
        .protocol_version()
        .map(|pv| format!("{:?}", pv))
        .unwrap_or_else(|| "Unknown".to_string());

    TlsFingerprint {
        cipher_suite,
        protocol_version,
        extensions: vec![],
        curve_groups: vec![],
        signature_algorithms: vec![],
    }
}
