use flate2::write::GzEncoder;
use flate2::Compression;
use log::{info, warn};
use std::collections::HashMap;
use std::io::Write;

use super::models::GatewayResponse;

fn get_mime_type(path: &str) -> String {
    mime_guess::from_path(path)
        .first_or_octet_stream()
        .to_string()
}

fn compress_gzip(data: &[u8]) -> Result<Vec<u8>, std::io::Error> {
    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(data)?;
    encoder.finish()
}

pub async fn handle_static_file(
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
        compress_gzip(&file_content).map_err(|e| format!("Compression failed: {}", e))?;

    let mime_type = get_mime_type(&file_path);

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
