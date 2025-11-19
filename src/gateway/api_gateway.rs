use super::models::{AppConfig, GatewayRequest, GatewayResponse, RouteConfig, ServiceConfig};
use super::rate_limiter::{self, RateLimitInfo};
use log::{error, info};
use reqwest::Client;
use std::collections::HashMap;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsAcceptor;

#[derive(Clone)]
pub struct ApiGateway {
    pub services: Arc<Vec<ServiceConfig>>,
    pub rate_limits: Arc<tokio::sync::Mutex<HashMap<String, RateLimitInfo>>>,
    pub http_client: Arc<Client>,
}

impl ApiGateway {
    pub fn new() -> Self {
        let config_path = "config.yml";
        let config_file = std::fs::File::open(config_path)
            .expect(&format!("Could not open file {}", config_path));
        let app_config: AppConfig =
            serde_yaml::from_reader(config_file).expect("Could not read values from config file.");

        Self {
            http_client: Arc::new(Client::new()),
            services: Arc::new(app_config.services),
            rate_limits: Arc::new(tokio::sync::Mutex::new(HashMap::new())),
        }
    }

    pub async fn filter_request(&self, request: &mut GatewayRequest) -> Result<bool, String> {
        let mut client_ip = request.client_addr.ip().to_string();
        let request_user_agent = request
            .headers
            .get("user-agent")
            .map_or("UA", |ua| ua.as_str());

        let is_weak_cipher = if let Some(ref fingerprint) = request.tls_fingerprint {
            let ja3_hash = fingerprint.to_ja3_hash();
            client_ip = format!(
                "{}-{}-{}",
                request.client_addr.ip(),
                request_user_agent,
                &ja3_hash
            );
            fingerprint.cipher_suite.contains("WEAK")
        } else {
            false
        };

        rate_limiter::filter_request(&self.rate_limits, &client_ip, is_weak_cipher).await?;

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

    pub fn match_route(&self, path: &str, method: &str) -> Option<(&ServiceConfig, &RouteConfig)> {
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
            path => {
                if let Some((service, _)) = self.match_route(path, &request.method) {
                    Ok((service.host.clone(), service.port))
                } else {
                    Err("No matching service found".to_string())
                }
            }
        }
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

    pub async fn start(
        self,
        port: u16,
        port_tls: u16,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let tls_config = super::tls::load_tls_config()?;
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
                                    super::request_handler::handle_connection(&gateway, tls_stream)
                                        .await;
                                }
                                Err(e) => {
                                    if e.to_string() == "tls handshake eof" {
                                        info!("TLS handshake EOF from: {}", addr);
                                        return;
                                    } else if e.to_string()
                                        == "received fatal alert: CertificateUnknown"
                                    {
                                        info!("TLS handshake failed due to unknown certificate from: {}", addr);
                                        return;
                                    }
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

pub async fn extract_path(stream: &mut TcpStream) -> String {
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
