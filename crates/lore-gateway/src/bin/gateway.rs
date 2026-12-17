use lore_gateway::{Result, relay};
use std::{env, path::PathBuf};

#[tokio::main]
async fn main() -> Result<()> {
    let address = env::var("GATEWAY_BIND").unwrap_or_else(|_| "127.0.0.1:8080".to_owned());
    let db = PathBuf::from(env::var("GATEWAY_DB").unwrap_or_else(|_| "gateway.sqlite".to_owned()));
    let admin_token =
        env::var("GATEWAY_ADMIN_TOKEN").map_err(|_| "GATEWAY_ADMIN_TOKEN is required")?;
    let app = relay::router(&db, &admin_token)?;
    let listener = tokio::net::TcpListener::bind(&address).await?;
    eprintln!("Lore Gateway ready");
    axum::serve(listener, app)
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .await?;
    Ok(())
}
