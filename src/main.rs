use log::{error, info, warn};
// use regex::Regex;
use rustls::{Certificate, PrivateKey, ServerConfig};
use rustls_pemfile::{certs, pkcs8_private_keys};
// use serde_json::Value;
use flate2::write::GzEncoder;
use flate2::Compression;
use reqwest::header::{HeaderMap, HeaderName, HeaderValue};
use reqwest::Client;
use std::collections::HashMap;
use std::fs::File;
use std::io::BufReader;
use std::io::Write;
use std::net::SocketAddr;
use std::str::FromStr;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::{server::TlsStream, TlsAcceptor}; // Diperlukan untuk HeaderName::from_str

async fn extract_path(mut stream: &mut tokio::net::TcpStream) -> String {
    let mut buffer = [0; 1024];

    // Async read
    let n = stream.read(&mut buffer).await.unwrap();

    // Convert ke String hanya bagian yang terbaca
    let request = String::from_utf8_lossy(&buffer[..n]);

    // Ambil baris pertama (request line)
    if let Some(first_line) = request.lines().next() {
        // Format: GET /path?query HTTP/1.1
        let parts: Vec<&str> = first_line.split_whitespace().collect();
        if parts.len() >= 2 {
            let path = parts[1];
            return path.to_string();
        }
    }
    "".to_string()
}
// TLS Fingerprint structure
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

// Request structure
#[derive(Debug, Clone)]
pub struct GatewayRequest {
    pub method: String,
    pub path: String,
    pub headers: HashMap<String, String>,
    pub body: Vec<u8>,
    pub client_addr: SocketAddr,
    pub tls_fingerprint: Option<TlsFingerprint>,
}

// Response structure
#[derive(Debug, Clone)]
pub struct GatewayResponse {
    pub status_code: u16,
    pub status_text: String, // Tambahkan status text
    pub headers: HashMap<String, String>,
    pub body: Vec<u8>,
}

// Service configuration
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
    ban_level: u32,              // Level ban untuk progressive punishment
    abuse_count_during_ban: u32, // Counter abuse selama ban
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

    // Hitung durasi ban berdasarkan level
    fn calculate_ban_duration(&self) -> std::time::Duration {
        match self.ban_level {
            0 => std::time::Duration::from_secs(60),   // 1 menit
            1 => std::time::Duration::from_secs(300),  // 5 menit
            2 => std::time::Duration::from_secs(900),  // 15 menit
            3 => std::time::Duration::from_secs(1800), // 30 menit
            4 => std::time::Duration::from_secs(3600), // 1 jam
            _ => std::time::Duration::from_secs(7200), // 2 jam (maksimum)
        }
    }
}

// Main Gateway struct
#[derive(Clone)]
pub struct ApiGateway {
    services: Arc<Vec<ServiceConfig>>,
    rate_limits: Arc<tokio::sync::Mutex<HashMap<String, RateLimitInfo>>>,
    max_requests_per_minute: usize,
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
                    port: 9911, // Port untuk WebSocket biasa
                    routes: vec![RouteConfig {
                        pattern: "/ws/chat".to_string(), // Path untuk websocket biasa
                        method: "GET".to_string(),
                        is_websocket: true, // Tandai sebagai rute websocket
                    }],
                },
                ServiceConfig {
                    name: "socketio-service".to_string(),
                    host: "127.0.0.1".to_string(),
                    port: 9912, // Ganti dengan port server Socket.IO Anda
                    routes: vec![RouteConfig {
                        pattern: "/sio/server/".to_string(), // Path untuk Socket.IO
                        method: "GET".to_string(),
                        is_websocket: true, // Tandai juga sebagai rute websocket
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
            max_requests_per_minute: 60,
        }
    }
    // Deteksi MIME type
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

        // Dapatkan alamat upstream server WebSocket dari routing yang sudah ada
        let (host, port) = self.upstream_peer(request).await?;
        let upstream_addr = format!("{}:{}", host, port);

        // Buka koneksi TCP baru ke server WebSocket tujuan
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

        // Rekonstruksi permintaan HTTP upgrade awal untuk diteruskan ke server tujuan
        // Ini penting untuk proses handshake WebSocket
        let mut initial_request = format!("{} {} HTTP/1.1\r\n", request.method, request.path);
        for (key, value) in &request.headers {
            initial_request.push_str(&format!("{}: {}\r\n", key, value));
        }
        initial_request.push_str("\r\n");

        // Kirim permintaan handshake ke upstream
        upstream_stream
            .write_all(initial_request.as_bytes())
            .await?;
        info!(
            "Forwarded WebSocket handshake request to upstream: {}",
            upstream_addr
        );

        // Setelah handshake, salin data secara dua arah antara klien dan server
        // Ini adalah inti dari fungsi proxy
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
    // Compress dengan gzip
    fn compress_gzip(data: &[u8]) -> Result<Vec<u8>, std::io::Error> {
        let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(data)?;
        encoder.finish()
    }

    // Handle static file requests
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
        headers.insert("Content-Encoding".to_string(), "gzip".to_string());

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
    // Extract TLS fingerprint from connection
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
            extensions: vec![], // Would need deeper TLS inspection
            curve_groups: vec![],
            signature_algorithms: vec![],
        }
    }

    // Parse HTTP request dengan buffer yang lebih besar
    async fn parse_request(
        &self,
        stream: &mut TlsStream<TcpStream>,
    ) -> Result<GatewayRequest, Box<dyn std::error::Error + Send + Sync>> {
        let mut buffer = vec![0; 16384];
        let bytes_read = stream.read(&mut buffer).await?;
        buffer.truncate(bytes_read);

        let header_end = buffer.windows(4).position(|w| w == b"\r\n\r\n");

        if let Some(pos) = header_end {
            let header_bytes = &buffer[..pos];
            let body_bytes = &buffer[pos + 4..];

            let header_str = String::from_utf8_lossy(header_bytes);
            // lanjut parse header pakai header_str
            let body = body_bytes.to_vec();
        } else {
            return Err("Invalid HTTP request (no header-body separator)".into());
        }

        let request_str = String::from_utf8_lossy(&buffer);
        let lines: Vec<&str> = request_str.lines().collect();

        if lines.is_empty() {
            return Err("Empty request".into());
        }

        // Parse request line
        let first_line_parts: Vec<&str> = lines[0].split_whitespace().collect();
        if first_line_parts.len() < 3 {
            return Err("Invalid request line".into());
        }

        let method = first_line_parts[0].to_string();
        let path = first_line_parts[1].to_string();

        // Parse headers
        let mut headers = HashMap::new();
        let mut body_start = 0;

        for (i, line) in lines.iter().enumerate().skip(1) {
            if line.is_empty() {
                body_start = i + 1;
                break;
            }
            if let Some(colon_pos) = line.find(':') {
                let key = line[..colon_pos].trim().to_lowercase();
                let value = line[colon_pos + 1..].trim().to_string();
                headers.insert(key, value);
            }
        }

        // Parse body
        let body = if body_start < lines.len() {
            lines[body_start..].join("\n").into_bytes()
        } else {
            Vec::new()
        };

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

    // Enhanced filter request with progressive ban system
    pub async fn filter_request(&self, request: &mut GatewayRequest) -> Result<bool, String> {
        let mut client_ip = request.client_addr.ip().to_string();

        let mut request_user_agent = "UA";
        if let Some(ua) = request.headers.get("user-agent") {
            request_user_agent = &ua;
        };
        // TLS Fingerprint validation (example)
        let mut ja3_str: String = request.client_addr.ip().to_string();
        let mut ja3_hash: String = "".to_string();
        if let Some(ref fingerprint) = request.tls_fingerprint {
            ja3_str = fingerprint.to_ja3_string();
            ja3_hash = fingerprint.to_ja3_hash();

            info!(
                "TLS Fingerprint (JA3) - String: {}, Hash: {}, String Identifier: {}",
                ja3_str,
                ja3_hash,
                request.client_addr.ip().to_string() + request_user_agent + &ja3_hash
            );
            client_ip =
                request.client_addr.ip().to_string() + "-" + request_user_agent + "-" + &ja3_hash;
            // You can add custom logic here to block/allow based on TLS fingerprint
            if fingerprint.cipher_suite.contains("WEAK") {
                return Err("Weak cipher suite not allowed".to_string());
            }
        }
        // Rate limiting dengan progressive ban
        {
            let mut rate_limits = self.rate_limits.lock().await;
            let rate_info = rate_limits
                .entry(client_ip.clone())
                .or_insert_with(RateLimitInfo::new);

            let now = std::time::Instant::now();

            // Cek apakah masih dalam periode ban
            if let Some(ban_expires_at) = rate_info.ban_expires_at {
                if now < ban_expires_at {
                    // Masih dibanned - hitung abuse selama ban
                    rate_info.abuse_count_during_ban += 1;

                    let remaining = ban_expires_at.duration_since(now).as_secs();

                    // Jika abuse count mencapai threshold (misalnya setiap 50 request)
                    // maka perpanjang ban dengan level yang lebih tinggi
                    if rate_info.abuse_count_during_ban % 50 == 0 {
                        rate_info.ban_level = std::cmp::min(rate_info.ban_level + 1, 5);
                        let additional_ban_duration = rate_info.calculate_ban_duration();
                        rate_info.ban_expires_at = Some(now + additional_ban_duration);

                        let new_remaining = additional_ban_duration.as_secs();
                        warn!(
                            "IP {} escalated to ban level {} for continued abuse ({} requests during ban). New ban duration: {}s",
                            client_ip, rate_info.ban_level, rate_info.abuse_count_during_ban, new_remaining
                        );

                        return Err(format!(
                            "IP {} ban escalated to level {} ({}s). Stop abusing the system!",
                            client_ip, rate_info.ban_level, new_remaining
                        ));
                    }

                    info!(
                        "IP {} is still banned for {}s (abuse count during ban: {})",
                        client_ip, remaining, rate_info.abuse_count_during_ban
                    );
                    return Err(format!(
                        "IP {} is banned ({}s remaining, {} abuses during ban)",
                        client_ip, remaining, rate_info.abuse_count_during_ban
                    ));
                } else {
                    // Ban sudah berakhir - reset statistik
                    info!("IP {} ban expired, resetting stats", client_ip);
                    rate_info.ban_expires_at = None;
                    rate_info.requests.clear();
                    rate_info.abuse_count_during_ban = 0;
                    // Ban level tidak di-reset agar ada efek jera
                }
            }

            // Bersihkan request lebih tua dari 5 detik
            let cutoff = now - std::time::Duration::from_secs(5);
            rate_info.requests.retain(|&time| time > cutoff);

            // Tambahkan request baru
            rate_info.requests.push(now);

            // Cek rate limit - kalau lebih dari 10 request dalam 5 detik
            if rate_info.requests.len() > 10 {
                // Tentukan durasi ban berdasarkan level saat ini
                let ban_duration = rate_info.calculate_ban_duration();
                rate_info.ban_expires_at = Some(now + ban_duration);
                rate_info.abuse_count_during_ban = 0; // Reset abuse counter untuk ban baru

                warn!(
                    "IP {} banned at level {} for {}s due to rate limit violation ({} requests in 5s)",
                    client_ip, rate_info.ban_level, ban_duration.as_secs(), rate_info.requests.len()
                );

                return Err(format!(
                    "Rate limit exceeded! Banned for {}s (level {})",
                    ban_duration.as_secs(),
                    rate_info.ban_level
                ));
            }
        }

        // Authentication check for protected routes
        if request.path.starts_with("/users") && request.method != "GET" {
            if !request.headers.contains_key("authorization") {
                return Err("Missing authorization header".to_string());
            }
        }

        // Log request details
        info!(
            "Request from {}: {} {}",
            client_ip, request.method, request.path
        );

        Ok(true) // Allow request to continue
    }

    // Route matching
    fn match_route(&self, path: &str, method: &str) -> Option<(&ServiceConfig, &RouteConfig)> {
        for service in &*self.services {
            for route in &service.routes {
                // Kita hanya mencocokkan metode jika bukan rute websocket
                // karena handshake websocket selalu GET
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

    // Simple route matching (supports :param patterns)
    fn is_route_match(&self, pattern: &str, path: &str) -> bool {
        // Jika pattern diakhiri dengan '/', anggap sebagai pencocokan awalan (prefix match)
        if pattern.ends_with('/') {
            return path.starts_with(pattern);
        }

        // Logika pencocokan yang sudah ada untuk path dengan parameter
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

    // Upstream peer selection - custom logic for service routing
    pub async fn upstream_peer(&self, request: &GatewayRequest) -> Result<(String, u16), String> {
        // Custom routing logic based on path and other criteria
        match request.path.as_str() {
            "/health" => {
                // Health check - return gateway status
                return Err("HEALTH_CHECK".to_string()); // Special case
            }
            // path if path.starts_with("/api/v1") => {
            //     // Remove API version prefix and route normally
            //     let clean_path = path.strip_prefix("/api/v1").unwrap_or(path);
            //     if let Some(service) = self.match_route(clean_path, &request.method) {
            //         return Ok((service.host.clone(), service.port, service.is_websocket));
            //     }
            // }
            // path if path.starts_with("/ws/chat") => {
            //     return Ok(("localhost".to_string(), 9911));
            // }
            // path if path.starts_with("/sio/server") => {
            //     return Ok(("localhost".to_string(), 9912));
            // }
            path if path.starts_with("/wallet-tracker") => {
                return Ok(("localhost".to_string(), 8883));
            }
            path if path.starts_with("/ipass/api") => {
                return Ok(("localhost".to_string(), 7111));
            }
            path if path.starts_with("/api/webservice") => {
                return Ok(("localhost".to_string(), 10011));
            }
            path => {
                if let Some((service, _)) = self.match_route(path, &request.method) {
                    return Ok((service.host.clone(), service.port));
                }
            }
        }

        Err("No matching service found".to_string())
    }

    async fn forward_to_upstream(
        &self,
        request: &GatewayRequest,
        host: &str,
        port: u16,
    ) -> Result<GatewayResponse, Box<dyn std::error::Error + Send + Sync>> {
        let upstream_url = format!("http://{}:{}{}", host, port, request.path);
        info!("Forwarding request to: {}", upstream_url);

        // 1. Buat HeaderMap kosong untuk reqwest.
        let mut upstream_headers = HeaderMap::new();

        // 2. Iterasi melalui header dari request asli.
        for (key, value) in &request.headers {
            // Skip header yang dikelola oleh reqwest atau tidak relevan.
            if key == "host" || key == "connection" {
                continue;
            }

            // 3. Coba parse key dan value menjadi tipe header yang valid.
            if let (Ok(header_name), Ok(header_value)) =
                (HeaderName::from_str(key), HeaderValue::from_str(value))
            {
                upstream_headers.insert(header_name, header_value);
            } else {
                warn!("Invalid header skipped: {} = {}", key, value);
            }
        }

        // Membuat request baru ke upstream menggunakan HeaderMap yang sudah kita buat
        let upstream_request = self
            .http_client
            .request(request.method.parse()?, &upstream_url)
            .headers(upstream_headers) // Gunakan HeaderMap yang sudah valid
            .body(request.body.clone());

        // Mengirim request dan menunggu response
        let upstream_response = upstream_request.send().await?;

        // Mendapatkan status dan headers dari response upstream
        let status_code = upstream_response.status().as_u16();
        let status_text = upstream_response
            .status()
            .canonical_reason()
            .unwrap_or("Unknown")
            .to_string();

        let mut headers = HashMap::new();
        for (key, value) in upstream_response.headers().iter() {
            // Perlu konversi balik dari HeaderMap reqwest ke HashMap<String, String>
            if let Ok(value_str) = value.to_str() {
                headers.insert(key.to_string(), value_str.to_string());
            }
        }

        // Mendapatkan body sebagai bytes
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

    // Helper function to decompress gzip data
    fn decompress_gzip(
        &self,
        data: &[u8],
    ) -> Result<Vec<u8>, Box<dyn std::error::Error + Send + Sync>> {
        use flate2::read::GzDecoder;
        use std::io::Read;

        let mut decoder = GzDecoder::new(data);
        let mut decompressed = Vec::new();
        decoder.read_to_end(&mut decompressed)?;
        Ok(decompressed)
    }

    // Helper function to decompress deflate data
    fn decompress_deflate(
        &self,
        data: &[u8],
    ) -> Result<Vec<u8>, Box<dyn std::error::Error + Send + Sync>> {
        use flate2::read::DeflateDecoder;
        use std::io::Read;

        let mut decoder = DeflateDecoder::new(data);
        let mut decompressed = Vec::new();
        decoder.read_to_end(&mut decompressed)?;
        Ok(decompressed)
    }

    // Response filter - modify response before sending to client
    pub async fn filter_response(
        &self,
        request: &GatewayRequest,
        response: &mut GatewayResponse,
    ) -> Result<(), String> {
        // Add CORS headers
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

        // Add security headers
        response
            .headers
            .insert("x-content-type-options".to_string(), "nosniff".to_string());
        response
            .headers
            .insert("x-frame-options".to_string(), "DENY".to_string());
        response
            .headers
            .insert("x-xss-protection".to_string(), "1; mode=block".to_string());

        // Add custom gateway header
        response
            .headers
            .insert("x-gateway".to_string(), "RustApiGateway/1.0".to_string());

        // Remove problematic headers that might cause encoding issues
        response.headers.remove("server");
        response.headers.remove("x-powered-by");
        response.headers.remove("alt-svc");
        response.headers.remove("transfer-encoding"); // Remove chunked encoding
        response.headers.remove("content-encoding"); // Remove compression encoding

        // Ensure Content-Length is set correctly
        response.headers.insert(
            "content-length".to_string(),
            response.body.len().to_string(),
        );

        // Log response
        info!(
            "Response to {}: {} - Status: {}, Body size: {} bytes",
            request.client_addr.ip(),
            request.path,
            response.status_code,
            response.body.len()
        );

        Ok(())
    }

    // FIXED: Send response to client dengan proper HTTP format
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

        // Add all headers
        for (key, value) in &response.headers {
            http_response.push_str(&format!("{}: {}\r\n", key, value));
        }

        http_response.push_str("\r\n");

        // Send headers first
        stream.write_all(http_response.as_bytes()).await?;

        // Then send body
        if !response.body.is_empty() {
            stream.write_all(&response.body).await?;
        }

        stream.flush().await?;
        Ok(())
    }

    // Send error response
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

    // Handle client connection
    async fn handle_connection(&self, mut stream: TlsStream<TcpStream>) {
        let request_result = self.parse_request(&mut stream).await;

        if request_result.is_err() {
            warn!(
                "Failed to parse request, closing connection: {}",
                request_result.err().unwrap()
            );
            return;
        }
        let mut request = request_result.unwrap();
        // Prioritaskan penanganan untuk file statis sebelum routing lainnya.
        if request.path.starts_with("/static") {
            info!("Static file request detected: {}", request.path);
            match self.handle_static_file(&request.path).await {
                Ok(mut response) => {
                    // Jalankan filter respons (untuk menambahkan header, dll)
                    if let Err(e) = self.filter_response(&request, &mut response).await {
                        error!("Error filtering static file response: {}", e);
                        // Kirim error jika filter gagal, meskipun jarang terjadi
                        let _ = self
                            .send_error(&mut stream, 500, "Internal Server Error")
                            .await;
                        return;
                    }
                    // Kirim respons file statis ke klien
                    if let Err(e) = self.send_response(&mut stream, &response).await {
                        error!("Failed to send static file response: {}", e);
                    }
                    self.log_transaction(&request, &response).await;
                }
                Err(_) => {
                    // Jika file tidak ditemukan, kirim error 404
                    if let Err(e) = self
                        .send_error(&mut stream, 404, "Static file not found")
                        .await
                    {
                        error!("Failed to send 404 error for static file: {}", e);
                    }
                }
            }
            return; // Penting: Hentikan eksekusi lebih lanjut untuk koneksi ini
        }
        // =================== PERUBAHAN SELESAI DI SINI ===================

        // Cek apakah ada rute yang cocok untuk WebSocket atau API
        let matched_route = self.match_route(&request.path, &request.method);

        // Cek header untuk permintaan upgrade WebSocket
        let is_upgrade_request = request
            .headers
            .get("upgrade")
            .map_or(false, |v| v.eq_ignore_ascii_case("websocket"))
            && request
                .headers
                .get("connection")
                .map_or(false, |v| v.to_lowercase().contains("upgrade"));

        // KONDISI WEBSOCKET: Jika rute ditemukan, rute itu untuk websocket, DAN header-nya benar
        if let Some((_service, route)) = matched_route {
            if route.is_websocket && is_upgrade_request {
                info!("Detected WebSocket upgrade request for route pattern '{}', handing over to proxy.", route.pattern);
                if let Err(e) = self.proxy_websocket(stream, &request).await {
                    error!("WebSocket proxy error: {}", e);
                }
                return; // Selesai, koneksi ini ditangani oleh proxy
            }
        }

        // Cek apakah ada rute yang cocok
        let matched_route = self.match_route(&request.path, &request.method);

        // Cek header untuk permintaan upgrade WebSocket
        let is_upgrade_request = request
            .headers
            .get("upgrade")
            .map_or(false, |v| v.eq_ignore_ascii_case("websocket"))
            && request
                .headers
                .get("connection")
                .map_or(false, |v| v.to_lowercase().contains("upgrade"));

        // KONDISI BARU: Jika rute ditemukan, rute itu untuk websocket, DAN header-nya benar
        if let Some((_service, route)) = matched_route {
            if route.is_websocket && is_upgrade_request {
                info!("Detected WebSocket upgrade request for route pattern '{}', handing over to proxy.", route.pattern);
                if let Err(e) = self.proxy_websocket(stream, &request).await {
                    error!("WebSocket proxy error: {}", e);
                }
                return; // Selesai, koneksi ini ditangani oleh proxy
            }
        }

        // --- ALUR HTTP NORMAL (TIDAK BERUBAH) ---
        // Jika tidak cocok dengan kondisi di atas, lanjutkan sebagai permintaan HTTP biasa
        let result = async {
            if let Err(error_msg) = self.filter_request(&mut request).await {
                self.send_error(&mut stream, 429, &error_msg).await?;
                return Ok::<(), Box<dyn std::error::Error + Send + Sync>>(());
            }

            // ... (Sisa kode di dalam blok `async` ini SAMA PERSIS seperti sebelumnya)
            // ... (handle_static_file, /health, /hello, OPTIONS, dll.)

            // Get upstream peer
            let (host, port) = match self.upstream_peer(&request).await {
                Ok((host, port)) => (host, port),
                Err(error_msg) => {
                    if error_msg != "HEALTH_CHECK" {
                        // Pastikan tidak error log untuk health check
                        self.send_error(&mut stream, 404, &error_msg).await?;
                    }
                    return Ok(());
                }
            };

            // Forward to upstream
            let mut response = match self.forward_to_upstream(&request, &host, port).await {
                Ok(response) => response,
                Err(e) => {
                    error!("Upstream error: {}", e);
                    self.send_error(&mut stream, 502, "Upstream service unavailable")
                        .await?;
                    return Ok(());
                }
            };

            // Filter response
            self.filter_response(&request, &mut response).await?;
            // Send response to client
            self.send_response(&mut stream, &response).await?;
            // Logging
            self.log_transaction(&request, &response).await;

            Ok(())
        }
        .await;

        if let Err(e) = result {
            error!("Error handling HTTP connection: {}", e);
        }
    }

    // Logging method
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

    // Load TLS configuration
    fn load_tls_config() -> Result<ServerConfig, Box<dyn std::error::Error + Send + Sync>> {
        // In a real implementation, you'd load actual certificate files
        // For this example, we'll create a self-signed certificate

        let cert_file = "server.crt";
        let key_file = "server.key";

        // Read certificate
        let cert_file = File::open(cert_file)?;
        let mut cert_reader = BufReader::new(cert_file);
        let cert_chain = certs(&mut cert_reader)?
            .into_iter()
            .map(Certificate)
            .collect();

        // Read private key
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

    // Start the gateway server
    pub async fn start(
        self,
        port: u16,
        port_tls: u16,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        // Setup TLS
        let tls_config = Self::load_tls_config()?;
        let tls_acceptor = TlsAcceptor::from(Arc::new(tls_config));

        // Start HTTP server (port 80)
        let http_listener = TcpListener::bind(format!("0.0.0.0:{}", port)).await?;
        info!("API Gateway HTTP server listening on port {}", port);

        // Start HTTPS server (port 443)
        let https_listener = TcpListener::bind(format!("0.0.0.0:{}", port_tls)).await?;
        info!("API Gateway HTTPS server listening on port {}", port_tls);

        // Handle HTTPS connections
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

        // Handle HTTP connections (main loop)
        loop {
            match http_listener.accept().await {
                Ok((mut stream, addr)) => {
                    // Tambahkan `mut` pada stream
                    info!("New HTTP connection from: {}, redirecting to HTTPS", addr);
                    // Jalankan di thread terpisah agar tidak memblokir loop utama
                    tokio::spawn(async move {
                        let destination_path = extract_path(&mut stream).await;
                        info!("Host: {:?}", stream.local_addr().unwrap().ip());
                        // contoh redirect
                        let response = format!(
                            "HTTP/1.1 301 Moved Permanently\r\nLocation: https://{}:{}{}\r\nContent-Length: 0\r\n\r\n",
                            stream.local_addr().unwrap().ip(),
                            port_tls,
                            destination_path
                        );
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

// Main function
#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    env_logger::init();

    let gateway = ApiGateway::new();

    info!("Starting Rust API Gateway with Progressive Ban System...");
    let _ = gateway.start(80, 443).await;

    Ok(())
}
