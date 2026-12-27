use std::{net::SocketAddr, path::PathBuf, sync::Arc};

use anyhow::{Context, Result};
use clap::Parser;
use proto::sign::PublicKey;
use relay::{Limits, Relay, link};
use tokio::net::TcpListener;

/// Passes on connections between computers that can only dial out. It cannot read them.
#[derive(Parser)]
#[command(version)]
struct Cli {
    #[arg(long, default_value = "0.0.0.0:443")]
    listen: SocketAddr,
    /// TLS certificate chain, as PEM.
    #[arg(long)]
    tls_cert: PathBuf,
    #[arg(long)]
    tls_key: PathBuf,
    /// What `allowlist-server show-key` prints. Only computers that this server vouches
    /// for can use the relay.
    #[arg(long)]
    server_key: String,
    /// Most connections to hold open. Each call takes two.
    #[arg(long, default_value_t = Limits::default().connections)]
    connections: usize,
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    let key = hex::decode(cli.server_key.trim()).context("read the server's key")?;
    let key = PublicKey::from_der(&key).context("read the server's key")?;
    let read =
        |path: &PathBuf| std::fs::read(path).with_context(|| format!("read {}", path.display()));
    let tls = link::as_relay(&read(&cli.tls_cert)?, &read(&cli.tls_key)?)?;
    let listener = TcpListener::bind(cli.listen)
        .await
        .with_context(|| format!("listen on {}", cli.listen))?;
    let limits = Limits {
        connections: cli.connections,
        ..Limits::default()
    };
    eprintln!("listening on {}", listener.local_addr()?);
    Arc::new(Relay::new(key, limits)).serve(listener, tls).await;
    Ok(())
}
