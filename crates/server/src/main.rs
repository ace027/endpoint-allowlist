use std::{
    net::SocketAddr,
    path::PathBuf,
    sync::Arc,
    time::{Duration, Instant},
};

use anyhow::{Context, Result, anyhow, bail};
use axum_server::{Handle, tls_rustls::RustlsConfig};
use clap::{Args, Parser, Subcommand};
use proto::sign::PrivateKey;
use server::{App, dangers::Dangers, sorter::Sorter, store::Store};

/// The central service for the endpoint allowlist.
#[derive(Parser)]
#[command(version)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Args)]
struct Common {
    /// File that holds the policy signing key.
    #[arg(long, default_value = "policy-signing.key")]
    key: PathBuf,
    /// Address of the PostgreSQL database.
    #[arg(long, env = "DATABASE_URL", hide_env_values = true)]
    database: String,
}

#[derive(Subcommand)]
enum Command {
    /// Create the policy signing key.
    InitKey {
        #[arg(long, default_value = "policy-signing.key")]
        key: PathBuf,
    },
    /// Print the public half of the signing key, which a relay needs.
    ShowKey {
        #[arg(long, default_value = "policy-signing.key")]
        key: PathBuf,
    },
    /// Create an admin, or replace their access token.
    SetAdmin {
        #[command(flatten)]
        common: Common,
        #[arg(long)]
        name: String,
        /// viewer, approver or admin
        #[arg(long, default_value = "admin")]
        role: String,
    },
    /// Run the service.
    Serve {
        #[command(flatten)]
        common: Common,
        #[arg(long, default_value = "127.0.0.1:8443")]
        listen: SocketAddr,
        /// TLS certificate chain, as PEM.
        #[arg(long, requires = "tls_key")]
        tls_cert: Option<PathBuf>,
        #[arg(long, requires = "tls_cert")]
        tls_key: Option<PathBuf>,
        /// Seconds between check-ins.
        #[arg(long, default_value_t = 300, value_parser = clap::value_parser!(u64).range(1..=86400))]
        poll: u64,
        /// Most database connections to hold open.
        #[arg(long, default_value_t = 20, value_parser = clap::value_parser!(u32).range(1..))]
        connections: u32,
        /// Forget which computers ran a file when none of them reported it for this many
        /// days. 0 keeps everything.
        #[arg(long, default_value_t = 180, value_parser = clap::value_parser!(u32).range(..=36500))]
        keep_files_days: u32,
        /// Have websites sorted into categories by this Claude model. That costs
        /// money, and needs the key of an account in ANTHROPIC_API_KEY. Without it
        /// sites stay unsorted.
        #[arg(long)]
        sort_sites_with: Option<String>,
        /// Most sites to send out for sorting in a day.
        #[arg(long, default_value_t = 5000, value_parser = clap::value_parser!(i64).range(1..))]
        sort_per_day: i64,
        /// Most sites that one client may bring in for sorting in a day.
        #[arg(long, default_value_t = 1000, value_parser = clap::value_parser!(i64).range(1..))]
        sort_per_client: i64,
        /// Address of a list of dangerous sites, with one name on each line. May be given
        /// more than once. Read the list's terms first. Without any, no site counts as
        /// dangerous. All servers on one database need the same ones.
        #[arg(long, value_parser = list_address)]
        dangerous_sites: Vec<String>,
        /// Host and port of a relay for access without a VPN. May be given more than
        /// once. Without any, nobody can connect that way.
        #[arg(long, value_parser = relay_address)]
        relay: Vec<String>,
    },
}

fn relay_address(text: &str) -> Result<String, String> {
    let (host, port) = text.rsplit_once(':').unwrap_or((text, ""));
    if proto::web::host(host).as_deref() == Some(host)
        && port.parse().is_ok_and(|port: u16| port > 0)
    {
        Ok(text.into())
    } else {
        Err("write it like relay.example.com:443".into())
    }
}

fn list_address(text: &str) -> Result<String, String> {
    if text.starts_with("https://") {
        Ok(text.into())
    } else {
        Err("it has to start with https://".into())
    }
}

async fn open(common: &Common, connections: u32) -> Result<Store> {
    let key = PrivateKey::load(&common.key).context("load the signing key")?;
    Store::open(&common.database, key, connections).await
}

/// The same, but gives a database that starts together with the computer ten minutes to
/// answer.
async fn open_patiently(common: &Common, connections: u32) -> Result<Store> {
    let started = Instant::now();
    loop {
        let error = match open(common, connections).await {
            Ok(store) => return Ok(store),
            Err(error) => error,
        };
        let silent = matches!(
            error.downcast_ref(),
            Some(sqlx::Error::PoolTimedOut | sqlx::Error::Io(_))
        );
        if !silent || started.elapsed() > Duration::from_secs(600) {
            return Err(error);
        }
        tracing::warn!("no answer from the database yet: {error:#}");
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .json()
        .with_env_filter("info,sqlx::postgres::notice=warn")
        .with_writer(std::io::stderr)
        .init();
    match Cli::parse().command {
        Command::InitKey { key: path } => {
            let key = PrivateKey::generate();
            key.save_new(&path)?;
            println!(
                "created signing key {} in {}",
                key.public().id()?,
                path.display()
            );
            Ok(())
        }
        Command::ShowKey { key } => {
            let key = PrivateKey::load(&key).context("load the signing key")?;
            println!("{}", hex::encode(key.public().to_der()?));
            Ok(())
        }
        Command::SetAdmin { common, name, role } => {
            let store = open(&common, 1).await?;
            let token = store
                .set_admin("local-console", &name, &role)
                .await
                .map_err(|error| anyhow!("{error:?}"))?;
            println!("{token}");
            Ok(())
        }
        Command::Serve {
            common,
            listen,
            tls_cert,
            tls_key,
            poll,
            connections,
            keep_files_days,
            sort_sites_with,
            sort_per_day,
            sort_per_client,
            dangerous_sites,
            relay,
        } => {
            let tls = tls_cert.zip(tls_key);
            if tls.is_none() && !listen.ip().is_loopback() {
                bail!(
                    "without TLS the server only listens on this computer; set --tls-cert and --tls-key"
                );
            }
            let app = Arc::new(App {
                store: open_patiently(&common, connections).await?,
                poll_seconds: poll,
                secure_cookies: tls.is_some(),
                sites_per_client: sort_per_client,
                keep_files_days,
                relays: relay,
            });
            let cleaner = app.clone();
            tokio::spawn(async move {
                loop {
                    if let Err(error) = cleaner.store.forget_old_events().await {
                        tracing::warn!(?error, "old events were not removed");
                    }
                    if keep_files_days > 0
                        && let Err(error) = cleaner.store.forget_old_files(keep_files_days).await
                    {
                        tracing::warn!(?error, "old files were not removed");
                    }
                    tokio::time::sleep(Duration::from_secs(3600)).await;
                }
            });
            if let Some(model) = sort_sites_with {
                let sorter = Sorter {
                    db: app.store.db.clone(),
                    ai: anthropic::Client::from_env().context("set up the sorting of sites")?,
                    model,
                    per_day: sort_per_day,
                };
                tokio::spawn(async move { sorter.run().await });
            }
            let dangers = Dangers::new(app.store.db.clone(), dangerous_sites, true)?;
            tokio::spawn(async move { dangers.run().await });
            let service = server::router(app).into_make_service();
            let handle = Handle::new();
            tokio::spawn(stop_on_signal(handle.clone()));
            tracing::info!(address = %listen, tls = tls.is_some(), "listening");
            match tls {
                Some((cert, key)) => {
                    rustls::crypto::aws_lc_rs::default_provider()
                        .install_default()
                        .map_err(|_| anyhow!("TLS is already set up"))?;
                    let config = RustlsConfig::from_pem_file(cert, key)
                        .await
                        .context("load the TLS certificate")?;
                    axum_server::bind_rustls(listen, config)
                        .handle(handle)
                        .serve(service)
                        .await?;
                }
                None => {
                    axum_server::bind(listen)
                        .handle(handle)
                        .serve(service)
                        .await?
                }
            }
            Ok(())
        }
    }
}

async fn stop_on_signal(handle: Handle) {
    let interrupt = tokio::signal::ctrl_c();
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        match signal(SignalKind::terminate()) {
            Ok(mut terminate) => {
                tokio::select! { _ = interrupt => {}, _ = terminate.recv() => {} }
            }
            Err(_) => drop(interrupt.await),
        }
    }
    #[cfg(not(unix))]
    drop(interrupt.await);
    handle.graceful_shutdown(Some(Duration::from_secs(15)));
}
