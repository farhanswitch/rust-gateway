use log::{error, info, warn};
use reqwest::header::{HeaderMap, HeaderName, HeaderValue};
use reqwest::Client;
use std::collections::HashMap;
use std::str::FromStr;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use tokio_rustls::server::TlsStream;

use super::models::{GatewayRequest, GatewayResponse};

pub async fn forward_to_upstream(
    http_client: &Client,
    request: &GatewayRequest,
    host: &str,
    port: u16,
) -> Result<GatewayResponse, Box<dyn std::error::Error + Send + Sync>> {
    let upstream_url = format!("http://{}:{}{}", host, port, request.path);
    info!("Forwarding request to: {}", upstream_url);

    let mut upstream_headers = HeaderMap::new();
    for (key, value) in &request.headers {
        if key == "host" || key == "connection" {
            continue;
        }
        if let (Ok(header_name), Ok(header_value)) = 
            (HeaderName::from_str(key), HeaderValue::from_str(value))
        {
            upstream_headers.insert(header_name, header_value);
        } else {
            warn!("Invalid header skipped: {} = {}", key, value);
        }
    }

    let upstream_request = http_client
        .request(request.method.parse()?,
                 &upstream_url)
        .headers(upstream_headers)
        .body(request.body.clone());

    let upstream_response = upstream_request.send().await?;

    let status_code = upstream_response.status().as_u16();
    let status_text = upstream_response
        .status()
        .canonical_reason()
        .unwrap_or("Unknown")
        .to_string();

    let mut headers = HashMap::new();
    for (key, value) in upstream_response.headers().iter() {
        if let Ok(value_str) = value.to_str() {
            headers.insert(key.to_string(), value_str.to_string());
        }
    }

    let body = upstream_response.bytes().await?.to_vec();

    info!(
        "Upstream response - Status: {}, Body size: {} bytes",
        status_code,
        body.len()
    );

    Ok(GatewayResponse {
        status_code,
        status_text,
        headers,
        body,
    })
}

pub async fn proxy_websocket(
    mut client_stream: TlsStream<TcpStream>,
    request: &GatewayRequest,
    host: &str,
    port: u16,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    info!("Attempting to proxy WebSocket for path: {}", request.path);

    let upstream_addr = format!("{}:{}", host, port);

    let mut upstream_stream = match TcpStream::connect(&upstream_addr).await {
        Ok(stream) => {
            info!(
                "Successfully connected to upstream WebSocket server: {}",
                upstream_addr
            );
            stream
        }
        Err(e) => {
            error!(
                "Failed to connect to upstream WebSocket server {}: {}",
                upstream_addr, e
            );
            return Err(e.into());
        }
    };

    let mut initial_request = format!("{} {} HTTP/1.1\r\n", request.method, request.path);
    for (key, value) in &request.headers {
        initial_request.push_str(&format!("{}: {}\r\n", key, value));
    }
    initial_request.push_str("\r\n");

    upstream_stream
        .write_all(initial_request.as_bytes())
        .await?;
    info!(
        "Forwarded WebSocket handshake request to upstream: {}",
        upstream_addr
    );

    match tokio::io::copy_bidirectional(&mut client_stream, &mut upstream_stream).await {
        Ok((from_client, from_upstream)) => {
            info!(
                "WebSocket connection closed. Bytes copied: {} from client, {} from upstream.",
                from_client,
                from_upstream
            );
        }
        Err(e) => {
            warn!("Error during WebSocket proxying: {}", e);
        }
    }

    Ok(())
}
