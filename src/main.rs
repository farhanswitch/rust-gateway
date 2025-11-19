mod gateway;

use gateway::api_gateway::ApiGateway;
use log::info;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    env_logger::init();
    let gateway = ApiGateway::new();
    info!("Starting Rust API Gateway with Progressive Ban System...");
    let _ = gateway.start(80, 443).await;
    Ok(())
}