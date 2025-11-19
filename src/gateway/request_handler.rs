use super::api_gateway::ApiGateway;
use log::{error, info, warn};
use std::collections::HashMap;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_rustls::server::TlsStream;
use tokio::net::TcpStream;

use super::models::{GatewayRequest, GatewayResponse};

pub async fn parse_request(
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
    let tls_fingerprint = Some(super::tls::extract_tls_fingerprint(stream));

    Ok(GatewayRequest {
        method,
        path,
        headers,
        body,
        client_addr,
        tls_fingerprint,
    })
}

pub async fn send_response(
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

pub async fn send_error(
    stream: &mut TlsStream<TcpStream>,
    status_code: u16,
    message: &str,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let error_body = format!(r#"{{\"error\": \"{}\", \"status\": {}}}"#, message, status_code);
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

    send_response(stream, &response).await
}

pub async fn handle_connection(gateway: &ApiGateway, mut stream: TlsStream<TcpStream>) {
    let mut request = match parse_request(&mut stream).await {
        Ok(req) => req,
        Err(e) => {
            warn!("Failed to parse request, closing connection: {}", e);
            return;
        }
    };

    if request.path.starts_with("/static") {
        info!("Static file request detected: {}", request.path);
        match super::static_files::handle_static_file(&request.path).await {
            Ok(mut response) => {
                if let Err(e) = gateway.filter_response(&request, &mut response).await {
                    error!("Error filtering static file response: {}", e);
                    let _ = send_error(&mut stream, 500, "Internal Server Error").await;
                    return;
                }
                if let Err(e) = send_response(&mut stream, &response).await {
                    error!("Failed to send static file response: {}", e);
                }
                gateway.log_transaction(&request, &response).await;
            }
            Err(_) => {
                if let Err(e) = send_error(&mut stream, 404, "Static file not found").await {
                    error!("Failed to send 404 error for static file: {}", e);
                }
            }
        }
        return;
    }

    let matched_route = gateway.match_route(&request.path, &request.method);
    let is_upgrade_request = request
        .headers
        .get("upgrade")
        .map_or(false, |v| v.eq_ignore_ascii_case("websocket"))
        && request
            .headers
            .get("connection")
            .map_or(false, |v| v.to_lowercase().contains("upgrade"));

    if let Some((service, route)) = matched_route {
        if route.is_websocket && is_upgrade_request {
            info!(
                "Detected WebSocket upgrade request for route pattern '{}', handing over to proxy.",
                route.pattern
            );
            if let Err(e) = 
                super::proxy::proxy_websocket(stream, &request, &service.host, service.port).await
            {
                error!("WebSocket proxy error: {}", e);
            }
            return;
        }
    }

    let result = async {
        if let Err(error_msg) = gateway.filter_request(&mut request).await {
            send_error(&mut stream, 429, &error_msg).await?;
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
                body: r#"{{\"status\": \"healthy\", \"gateway\": \"RustApiGateway\"}}"#.into(),
            };
            send_response(&mut stream, &health_response).await?;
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
            send_response(&mut stream, &options_response).await?;
            return Ok(());
        }

        let (host, port) = match gateway.upstream_peer(&request).await {
            Ok((host, port)) => (host, port),
            Err(error_msg) => {
                if error_msg != "HEALTH_CHECK" {
                    send_error(&mut stream, 404, &error_msg).await?;
                }
                return Ok(());
            }
        };

        let mut response = match super::proxy::forward_to_upstream(&gateway.http_client, &request, &host, port).await {
            Ok(response) => response,
            Err(e) => {
                error!("Upstream error: {}", e);
                send_error(&mut stream, 502, "Upstream service unavailable").await?;
                return Ok(());
            }
        };

        gateway.filter_response(&request, &mut response).await?;
        send_response(&mut stream, &response).await?;
        gateway.log_transaction(&request, &response).await;

        Ok(())
    }
    .await;

    if let Err(e) = result {
        error!("Error handling HTTP connection: {}", e);
    }
}
