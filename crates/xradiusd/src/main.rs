use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{Context, bail};
use clap::{Parser, Subcommand};
use xradius_core::static_policy::StaticPolicyFactory;
use xradius_core::{ClientTable, Config};
use xradius_proto::Dictionary;

#[derive(Debug, Parser)]
#[command(name = "xradiusd", version, about = "Lua-scriptable RADIUS server")]
struct Cli {
    /// Configuration file.
    #[arg(
        short,
        long,
        global = true,
        default_value = "/etc/xradius/xradius.toml"
    )]
    config: PathBuf,
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Run the server.
    Run {
        /// Log as JSON.
        #[arg(long)]
        json: bool,
    },
    /// Validate the configuration and exit.
    Check,
}

struct Loaded {
    cfg: Config,
    dict: Arc<Dictionary>,
    clients: Arc<ClientTable>,
    factory: Arc<StaticPolicyFactory>,
}

fn load(path: &Path) -> anyhow::Result<Loaded> {
    let cfg = Config::load(path)?;
    let mut dict = Dictionary::embedded().context("embedded dictionary")?;
    for d in &cfg.server.dictionaries {
        dict.load_file(d)
            .with_context(|| format!("dictionary {}", d.display()))?;
    }
    let clients = ClientTable::from_config(&cfg.clients)?;
    let factory =
        StaticPolicyFactory::from_config(&dict, &cfg.policies).map_err(anyhow::Error::msg)?;
    for name in cfg.policies.keys() {
        if !factory.handles(name) {
            bail!("policy {name}: only preset = \"static\" is available in this build");
        }
    }
    Ok(Loaded {
        cfg,
        dict: Arc::new(dict),
        clients: Arc::new(clients),
        factory: Arc::new(factory),
    })
}

fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Command::Check => {
            let l = load(&cli.config)?;
            println!(
                "configuration OK: {} listener(s), {} client network(s), {} policies",
                l.cfg.listeners.len(),
                l.clients.len(),
                l.cfg.policies.len()
            );
            Ok(())
        }
        Command::Run { json } => {
            init_logging(json);
            let l = load(&cli.config)?;
            let rt = tokio::runtime::Builder::new_multi_thread()
                .thread_name("xradius-io")
                .enable_all()
                .build()?;
            rt.block_on(async move {
                let handle = xradius_core::start(&l.cfg, l.dict, l.clients, l.factory).await?;
                wait_for_shutdown().await;
                tracing::info!("shutting down");
                handle.shutdown().await;
                anyhow::Ok(())
            })
        }
    }
}

fn init_logging(json: bool) {
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));
    let builder = tracing_subscriber::fmt().with_env_filter(filter);
    if json {
        builder.json().init();
    } else {
        builder.init();
    }
}

async fn wait_for_shutdown() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        if let Ok(mut term) = signal(SignalKind::terminate()) {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {}
                _ = term.recv() => {}
            }
            return;
        }
    }
    let _ = tokio::signal::ctrl_c().await;
}
