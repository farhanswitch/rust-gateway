use flate2::write::GzEncoder;
use flate2::Compression;
use log::{error, info, warn};
use reqwest::header::{HeaderMap, HeaderName, HeaderValue};
use reqwest::Client;
use rustls::{Certificate, PrivateKey, ServerConfig};
use rustls_pemfile::{certs, pkcs8_private_keys};
use std::collections::HashMap;
use std::fs::File;
use std::io::BufReader;
use std::io::Write;
use std::net::SocketAddr;
use std::str::FromStr;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::{server::TlsStream, TlsAcceptor};

async fn extract_path(stream: &mut tokio::net::TcpStream) -> String {
    let mut buffer = [0; 1024];
    if let Ok(n) = stream.read(&mut buffer).await {
        let request = String::from_utf8_lossy(&buffer[..n]);
        if let Some(first_line) = request.lines().next() {
            let parts: Vec<&str> = first_line.split_whitespace().collect();
            if parts.len() >= 2 {
                return parts[1].to_string();
            }
        }
    }
    "".to_string()
}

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

#[derive(Debug, Clone)]
pub struct ServiceConfig {
    pub name: String,
    pub host: String,
    pub port: u16,
    pub routes: Vec<RouteConfig>,
}

#[derive(Debug, Clone)]
pub struct RouteConfig {
    pub pattern: String,
    pub method: String,
    pub is_websocket: bool,
}

#[derive(Debug, Clone)]
struct RateLimitInfo {
    requests: Vec<std::time::Instant>,
    ban_expires_at: Option<std::time::Instant>,
    ban_level: u32,
    abuse_count_during_ban: u32,
}

impl RateLimitInfo {
    fn new() -> Self {
        Self {
            requests: Vec::new(),
            ban_expires_at: None,
            ban_level: 0,
            abuse_count_during_ban: 0,
        }
    }

    fn calculate_ban_duration(&self) -> std::time::Duration {
        match self.ban_level {
            0 => std::time::Duration::from_secs(60),
            1 => std::time::Duration::from_secs(300),
            2 => std::time::Duration::from_secs(900),
            3 => std::time::Duration::from_secs(1800),
            4 => std::time::Duration::from_secs(3600),
            _ => std::time::Duration::from_secs(7200),
        }
    }
}

#[derive(Clone)]
pub struct ApiGateway {
    services: Arc<Vec<ServiceConfig>>,
    rate_limits: Arc<tokio::sync::Mutex<HashMap<String, RateLimitInfo>>>,
    http_client: Arc<Client>,
}

impl ApiGateway {
    pub fn new() -> Self {
        Self {
            http_client: Arc::new(Client::new()),
            services: Arc::new(vec![
                ServiceConfig {
                    name: "websocket-service".to_string(),
                    host: "127.0.0.1".to_string(),
                    port: 9911,
                    routes: vec![RouteConfig {
                        pattern: "/ws/chat".to_string(),
                        method: "GET".to_string(),
                        is_websocket: true,
                    }],
                },
                ServiceConfig {
                    name: "socketio-service".to_string(),
                    host: "127.0.0.1".to_string(),
                    port: 9912,
                    routes: vec![RouteConfig {
                        pattern: "/sio/server/".to_string(),
                        method: "GET".to_string(),
                        is_websocket: true,
                    }],
                },
                ServiceConfig {
                    name: "auth-service".to_string(),
                    host: "127.0.0.1".to_string(),
                    port: 8081,
                    routes: vec![
                        RouteConfig {
                            pattern: "/auth/login".to_string(),
                            method: "POST".to_string(),
                            is_websocket: false,
                        },
                        RouteConfig {
                            pattern: "/auth/validate".to_string(),
                            method: "GET".to_string(),
                            is_websocket: false,
                        },
                    ],
                },
                ServiceConfig {
                    name: "user-service".to_string(),
                    host: "127.0.0.1".to_string(),
                    port: 8082,
                    routes: vec![
                        RouteConfig {
                            pattern: "/users".to_string(),
                            method: "GET".to_string(),
                            is_websocket: false,
                        },
                        RouteConfig {
                            pattern: "/users/:id".to_string(),
                            method: "GET".to_string(),
                            is_websocket: false,
                        },
                        RouteConfig {
                            pattern: "/users".to_string(),
                            method: "POST".to_string(),
                            is_websocket: false,
                        },
                    ],
                },
                ServiceConfig {
                    name: "crypto-service".to_string(),
                    host: "127.0.0.1".to_string(),
                    port: 8883,
                    routes: vec![RouteConfig {
                        pattern: "/wallet-tracker/wallet/list-chain".to_string(),
                        method: "GET".to_string(),
                        is_websocket: false,
                    }],
                },
            ]),
            rate_limits: Arc::new(tokio::sync::Mutex::new(HashMap::new())),
        }
    }

    fn get_mime_type(path: &str) -> String {
        mime_guess::from_path(path)
            .first_or_octet_stream()
            .to_string()
    }

    async fn proxy_websocket(
        &self,
        mut client_stream: TlsStream<TcpStream>,
        request: &GatewayRequest,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        info!("Attempting to proxy WebSocket for path: {}", request.path);

        let (host, port) = self.upstream_peer(request).await?;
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
                    from_client, from_upstream
                );
            }
            Err(e) => {
                warn!("Error during WebSocket proxying: {}", e);
            }
        }

        Ok(())
    }

    fn compress_gzip(data: &[u8]) -> Result<Vec<u8>, std::io::Error> {
        let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(data)?;
        encoder.finish()
    }

    async fn handle_static_file(
        &self,
        path: &str,
    ) -> Result<GatewayResponse, Box<dyn std::error::Error + Send + Sync>> {
        let file_path = if let Some(stripped) = path.strip_prefix("/static") {
            format!("./data{}", stripped)
        } else {
            return Err("Invalid static path".into());
        };

        info!("Attempting to serve static file: {}", file_path);

        let file_content = match tokio::fs::read(&file_path).await {
            Ok(content) => content,
            Err(e) => {
                warn!("File not found: {} - Error: {}", file_path, e);
                return Err("File not found".into());
            }
        };

        let compressed_content =
            Self::compress_gzip(&file_content).map_err(|e| format!("Compression failed: {}", e))?;

        let mime_type = Self::get_mime_type(&file_path);

        let mut headers = HashMap::new();
        headers.insert("content-type".to_string(), mime_type);
        headers.insert("content-encoding".to_string(), "gzip".to_string());
        headers.insert(
            "cache-control".to_string(),
            "public, max-age=86400".to_string(),
        );

        info!(
            "Serving static file: {} ({} bytes -> {} bytes compressed)",
            file_path,
            file_content.len(),
            compressed_content.len()
        );

        Ok(GatewayResponse {
            status_text: "OK".to_string(),
            status_code: 200,
            headers,
            body: compressed_content,
        })
    }

    fn extract_tls_fingerprint(&self, stream: &TlsStream<TcpStream>) -> TlsFingerprint {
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

    async fn parse_request(
        &self,
        stream: &mut TlsStream<TcpStream>,
    ) -> Result<GatewayRequest, Box<dyn std::error::Error + Send + Sync>> {
        let mut buffer = vec![0; 16384];
        let bytes_read = stream.read(&mut buffer).await?;
        buffer.truncate(bytes_read);

        let body = if let Some(pos) = buffer.windows(4).position(|w| w == b"\r\n\r\n") {
            let body_bytes = &buffer[pos + 4..];
            body_bytes.to_vec()
        } else {
            return Err("Invalid HTTP request (no header-body separator)".into());
        };

        let request_str = String::from_utf8_lossy(&buffer);
        let lines: Vec<&str> = request_str.lines().collect();

        if lines.is_empty() {
            return Err("Empty request".into());
        }

        let first_line_parts: Vec<&str> = lines[0].split_whitespace().collect();
        if first_line_parts.len() < 3 {
            return Err("Invalid request line".into());
        }

        let method = first_line_parts[0].to_string();
        let path = first_line_parts[1].to_string();

        let mut headers = HashMap::new();
        for line in lines.iter().skip(1) {
            if line.is_empty() {
                break;
            }
            if let Some(colon_pos) = line.find(':') {
                let key = line[..colon_pos].trim().to_lowercase();
                let value = line[colon_pos + 1..].trim().to_string();
                headers.insert(key, value);
            }
        }

        let client_addr = stream.get_ref().0.peer_addr()?;
        let tls_fingerprint = Some(self.extract_tls_fingerprint(stream));

        Ok(GatewayRequest {
            method,
            path,
            headers,
            body,
            client_addr,
            tls_fingerprint,
        })
    }

    pub async fn filter_request(&self, request: &mut GatewayRequest) -> Result<bool, String> {
        let mut client_ip = request.client_addr.ip().to_string();
        let request_user_agent = request
            .headers
            .get("user-agent")
            .map_or("UA", |ua| ua.as_str());

        if let Some(ref fingerprint) = request.tls_fingerprint {
            let ja3_hash = fingerprint.to_ja3_hash();
            client_ip = format!(
                "{}-{}-{}",
                request.client_addr.ip(),
                request_user_agent,
                &ja3_hash
            );
            if fingerprint.cipher_suite.contains("WEAK") {
                return Err("Weak cipher suite not allowed".to_string());
            }
        }

        {
            let mut rate_limits = self.rate_limits.lock().await;
            let rate_info = rate_limits
                .entry(client_ip.clone())
                .or_insert_with(RateLimitInfo::new);

            let now = std::time::Instant::now();

            if let Some(ban_expires_at) = rate_info.ban_expires_at {
                if now < ban_expires_at {
                    rate_info.abuse_count_during_ban += 1;
                    let remaining = ban_expires_at.duration_since(now).as_secs();

                    if rate_info.abuse_count_during_ban % 50 == 0 {
                        rate_info.ban_level = std::cmp::min(rate_info.ban_level + 1, 5);
                        let additional_ban_duration = rate_info.calculate_ban_duration();
                        rate_info.ban_expires_at = Some(now + additional_ban_duration);
                        let new_remaining = additional_ban_duration.as_secs();
                        warn!(
                            "IP {} escalated to ban level {} for continued abuse. New ban duration: {}s",
                            client_ip, rate_info.ban_level, new_remaining
                        );
                        return Err(format!(
                            "IP {} ban escalated to level {} ({}s). Stop abusing the system!",
                            client_ip, rate_info.ban_level, new_remaining
                        ));
                    }
                    return Err(format!(
                        "IP {} is banned ({}s remaining, {} abuses during ban)",
                        client_ip, remaining, rate_info.abuse_count_during_ban
                    ));
                } else {
                    info!("IP {} ban expired, resetting stats", client_ip);
                    rate_info.ban_expires_at = None;
                    rate_info.requests.clear();
                    rate_info.abuse_count_during_ban = 0;
                }
            }

            let cutoff = now - std::time::Duration::from_secs(5);
            rate_info.requests.retain(|&time| time > cutoff);
            rate_info.requests.push(now);

            if rate_info.requests.len() > 10 {
                let ban_duration = rate_info.calculate_ban_duration();
                rate_info.ban_expires_at = Some(now + ban_duration);
                rate_info.abuse_count_during_ban = 0;

                warn!(
                    "IP {} banned at level {} for {}s due to rate limit violation",
                    client_ip,
                    rate_info.ban_level,
                    ban_duration.as_secs()
                );
                return Err(format!(
                    "Rate limit exceeded! Banned for {}s (level {})",
                    ban_duration.as_secs(),
                    rate_info.ban_level
                ));
            }
        }

        if request.path.starts_with("/users") && request.method != "GET" {
            if !request.headers.contains_key("authorization") {
                return Err("Missing authorization header".to_string());
            }
        }

        info!(
            "Request from {}: {} {}",
            client_ip, request.method, request.path
        );
        Ok(true)
    }

    fn match_route(&self, path: &str, method: &str) -> Option<(&ServiceConfig, &RouteConfig)> {
        for service in &*self.services {
            for route in &service.routes {
                let method_matches = if route.is_websocket {
                    method == "GET"
                } else {
                    &route.method == method
                };

                if self.is_route_match(&route.pattern, path) && method_matches {
                    return Some((service, route));
                }
            }
        }
        None
    }

    fn is_route_match(&self, pattern: &str, path: &str) -> bool {
        if pattern.ends_with('/') {
            return path.starts_with(pattern);
        }

        let pattern_parts: Vec<&str> = pattern.split('/').collect();
        let path_parts: Vec<&str> = path.split('/').collect();

        if pattern_parts.len() != path_parts.len() {
            return false;
        }

        for (pattern_part, path_part) in pattern_parts.iter().zip(path_parts.iter()) {
            if !pattern_part.starts_with(':') && pattern_part != path_part {
                return false;
            }
        }

        true
    }

    pub async fn upstream_peer(&self, request: &GatewayRequest) -> Result<(String, u16), String> {
        match request.path.as_str() {
            "/health" => Err("HEALTH_CHECK".to_string()),
            path if path.starts_with("/wallet-tracker") => Ok(("localhost".to_string(), 8883)),
            path if path.starts_with("/ipass/api") => Ok(("localhost".to_string(), 7111)),
            path if path.starts_with("/api/webservice") => Ok(("localhost".to_string(), 10011)),
            path => {
                if let Some((service, _)) = self.match_route(path, &request.method) {
                    Ok((service.host.clone(), service.port))
                } else {
                    Err("No matching service found".to_string())
                }
            }
        }
    }

    async fn forward_to_upstream(
        &self,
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

        let upstream_request = self
            .http_client
            .request(request.method.parse()?, &upstream_url)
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

    pub async fn filter_response(
        &self,
        request: &GatewayRequest,
        response: &mut GatewayResponse,
    ) -> Result<(), String> {
        response
            .headers
            .insert("access-control-allow-origin".to_string(), "*".to_string());
        response.headers.insert(
            "access-control-allow-methods".to_string(),
            "GET, POST, PUT, DELETE, OPTIONS".to_string(),
        );
        response
            .headers
            .insert("access-control-allow-headers".to_string(), "*".to_string());
        response
            .headers
            .insert("x-content-type-options".to_string(), "nosniff".to_string());
        response
            .headers
            .insert("x-frame-options".to_string(), "DENY".to_string());
        response
            .headers
            .insert("x-xss-protection".to_string(), "1; mode=block".to_string());
        response
            .headers
            .insert("x-gateway".to_string(), "RustApiGateway/1.0".to_string());

        response.headers.remove("server");
        response.headers.remove("x-powered-by");
        response.headers.remove("alt-svc");
        response.headers.remove("transfer-encoding");
        // response.headers.remove("content-encoding");

        response.headers.insert(
            "content-length".to_string(),
            response.body.len().to_string(),
        );

        info!(
            "Response to {}: {} - Status: {}, Body size: {} bytes",
            request.client_addr.ip(),
            request.path,
            response.status_code,
            response.body.len()
        );

        Ok(())
    }

    async fn send_response(
        &self,
        stream: &mut TlsStream<TcpStream>,
        response: &GatewayResponse,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let status_text = if response.status_text.is_empty() {
            match response.status_code {
                200 => "OK",
                404 => "Not Found",
                500 => "Internal Server Error",
                502 => "Bad Gateway",
                429 => "Too Many Requests",
                _ => "Unknown",
            }
        } else {
            &response.status_text
        };

        let mut http_response = format!("HTTP/1.1 {} {}\r\n", response.status_code, status_text);

        for (key, value) in &response.headers {
            http_response.push_str(&format!("{}: {}\r\n", key, value));
        }
        http_response.push_str("\r\n");

        stream.write_all(http_response.as_bytes()).await?;

        if !response.body.is_empty() {
            stream.write_all(&response.body).await?;
        }

        stream.flush().await?;
        Ok(())
    }

    async fn send_error(
        &self,
        stream: &mut TlsStream<TcpStream>,
        status_code: u16,
        message: &str,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let error_body = format!(r#"{{"error": "{}", "status": {}}}"#, message, status_code);
        let mut response = GatewayResponse {
            status_code,
            status_text: "Error".to_string(),
            headers: HashMap::new(),
            body: error_body.into_bytes(),
        };

        response
            .headers
            .insert("content-type".to_string(), "application/json".to_string());
        response.headers.insert(
            "content-length".to_string(),
            response.body.len().to_string(),
        );

        self.send_response(stream, &response).await
    }

    async fn handle_connection(&self, mut stream: TlsStream<TcpStream>) {
        // Handle Result secara eksplisit
        let mut request = match self.parse_request(&mut stream).await {
            Ok(req) => req,
            Err(e) => {
                warn!("Failed to parse request, closing connection: {}", e);
                return;
            }
        };

        if request.path.starts_with("/static") {
            info!("Static file request detected: {}", request.path);
            match self.handle_static_file(&request.path).await {
                Ok(mut response) => {
                    if let Err(e) = self.filter_response(&request, &mut response).await {
                        error!("Error filtering static file response: {}", e);
                        let _ = self
                            .send_error(&mut stream, 500, "Internal Server Error")
                            .await;
                        return;
                    }
                    if let Err(e) = self.send_response(&mut stream, &response).await {
                        error!("Failed to send static file response: {}", e);
                    }
                    self.log_transaction(&request, &response).await;
                }
                Err(_) => {
                    if let Err(e) = self
                        .send_error(&mut stream, 404, "Static file not found")
                        .await
                    {
                        error!("Failed to send 404 error for static file: {}", e);
                    }
                }
            }
            return;
        }

        let matched_route = self.match_route(&request.path, &request.method);
        let is_upgrade_request = request
            .headers
            .get("upgrade")
            .map_or(false, |v| v.eq_ignore_ascii_case("websocket"))
            && request
                .headers
                .get("connection")
                .map_or(false, |v| v.to_lowercase().contains("upgrade"));

        if let Some((_service, route)) = matched_route {
            if route.is_websocket && is_upgrade_request {
                info!(
                    "Detected WebSocket upgrade request for route pattern '{}', handing over to proxy.",
                    route.pattern
                );
                if let Err(e) = self.proxy_websocket(stream, &request).await {
                    error!("WebSocket proxy error: {}", e);
                }
                return;
            }
        }

        let result = async {
            if let Err(error_msg) = self.filter_request(&mut request).await {
                self.send_error(&mut stream, 429, &error_msg).await?;
                return Ok::<(), Box<dyn std::error::Error + Send + Sync>>(());
            }

            if request.path == "/health" {
                let health_response = GatewayResponse {
                    status_code: 200,
                    status_text: "OK".to_string(),
                    headers: {
                        let mut headers = HashMap::new();
                        headers.insert("content-type".to_string(), "application/json".to_string());
                        headers
                    },
                    body: r#"{"status": "healthy", "gateway": "RustApiGateway"}"#.into(),
                };
                self.send_response(&mut stream, &health_response).await?;
                return Ok(());
            } else if request.method == "OPTIONS" {
                let options_response = GatewayResponse {
                    status_code: 200,
                    status_text: "OK".to_string(),
                    headers: {
                        let mut headers = HashMap::new();
                        headers.insert("access-control-allow-origin".to_string(), "*".to_string());
                        headers.insert(
                            "access-control-allow-methods".to_string(),
                            "GET, POST, PUT, DELETE, OPTIONS".to_string(),
                        );
                        headers.insert(
                            "access-control-allow-headers".to_string(),
                            "Content-Type, Authorization, Accept-Encoding, User-Agent".to_string(),
                        );
                        headers.insert("access-control-max-age".to_string(), "86400".to_string());
                        headers.insert("content-length".to_string(), "0".to_string());
                        headers
                    },
                    body: Vec::new(),
                };
                self.send_response(&mut stream, &options_response).await?;
                return Ok(());
            }

            let (host, port) = match self.upstream_peer(&request).await {
                Ok((host, port)) => (host, port),
                Err(error_msg) => {
                    if error_msg != "HEALTH_CHECK" {
                        self.send_error(&mut stream, 404, &error_msg).await?;
                    }
                    return Ok(());
                }
            };

            let mut response = match self.forward_to_upstream(&request, &host, port).await {
                Ok(response) => response,
                Err(e) => {
                    error!("Upstream error: {}", e);
                    self.send_error(&mut stream, 502, "Upstream service unavailable")
                        .await?;
                    return Ok(());
                }
            };

            self.filter_response(&request, &mut response).await?;
            self.send_response(&mut stream, &response).await?;
            self.log_transaction(&request, &response).await;

            Ok(())
        }
        .await;

        if let Err(e) = result {
            error!("Error handling HTTP connection: {}", e);
        }
    }

    pub async fn log_transaction(&self, request: &GatewayRequest, response: &GatewayResponse) {
        info!(
            "Transaction - {} {} from {} -> Status: {} | TLS: {:?}",
            request.method,
            request.path,
            request.client_addr.ip(),
            response.status_code,
            request.tls_fingerprint.as_ref().map(|fp| &fp.cipher_suite)
        );
    }

    fn load_tls_config() -> Result<ServerConfig, Box<dyn std::error::Error + Send + Sync>> {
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

    pub async fn start(
        self,
        port: u16,
        port_tls: u16,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let tls_config = Self::load_tls_config()?;
        let tls_acceptor = TlsAcceptor::from(Arc::new(tls_config));

        let http_listener = TcpListener::bind(format!("0.0.0.0:{}", port)).await?;
        info!("API Gateway HTTP server listening on port {}", port);

        let https_listener = TcpListener::bind(format!("0.0.0.0:{}", port_tls)).await?;
        info!("API Gateway HTTPS server listening on port {}", port_tls);

        let gateway_clone = Arc::new(self);
        let tls_acceptor_clone = tls_acceptor.clone();

        tokio::spawn(async move {
            loop {
                match https_listener.accept().await {
                    Ok((stream, addr)) => {
                        info!("New HTTPS connection from: {}", addr);
                        let tls_acceptor = tls_acceptor_clone.clone();
                        let gateway = gateway_clone.clone();

                        tokio::spawn(async move {
                            match tls_acceptor.accept(stream).await {
                                Ok(tls_stream) => {
                                    gateway.handle_connection(tls_stream).await;
                                }
                                Err(e) => {
                                    error!("TLS handshake failed: {}", e);
                                }
                            }
                        });
                    }
                    Err(e) => {
                        error!("Failed to accept HTTPS connection: {}", e);
                    }
                }
            }
        });

        loop {
            match http_listener.accept().await {
                Ok((mut stream, addr)) => {
                    info!("New HTTP connection from: {}, redirecting to HTTPS", addr);
                    tokio::spawn(async move {
                        let destination_path = extract_path(&mut stream).await;
                        let response = if let Ok(local_addr) = stream.local_addr() {
                            format!(
                                "HTTP/1.1 301 Moved Permanently\r\nLocation: https://{}:{}{}\r\nContent-Length: 0\r\n\r\n",
                                local_addr.ip(),
                                port_tls,
                                destination_path
                            )
                        } else {
                            "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\n\r\n"
                                .to_string()
                        };

                        if let Err(e) = stream.write_all(response.as_bytes()).await {
                            error!("Failed to send redirect response: {}", e);
                        }
                    });
                }
                Err(e) => {
                    error!("Failed to accept HTTP connection: {}", e);
                }
            }
        }
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    env_logger::init();
    let gateway = ApiGateway::new();
    info!("Starting Rust API Gateway with Progressive Ban System...");
    let _ = gateway.start(80, 443).await;
    Ok(())
}
