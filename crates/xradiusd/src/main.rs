mod clients;
mod control;
mod netbox_clients;
mod tools;

use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::bail;
use clap::{Parser, Subcommand};
use xradius_core::dictionary::DictionaryReport;
use xradius_core::static_policy::StaticPolicyFactory;
use xradius_core::{Config, PolicyFactory, PolicyRouter};

use crate::clients::ClientManager;
use xradius_lua::LuaPolicyFactory;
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
    /// Overrides server.state_dir, e.g. ./data for development.
    #[arg(long, global = true, env = "XRADIUS_STATE_DIR")]
    state_dir: Option<PathBuf>,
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
    /// Run Lua policy tests (`*_test.lua` in lua.path, or the given files).
    Test { files: Vec<PathBuf> },
    /// Send one Access-Request through a policy without a switch, and show the result.
    TestAuth {
        /// MAC authentication bypass for this MAC.
        #[arg(long, conflicts_with = "user")]
        mac: Option<String>,
        /// PAP with this user name (and --password).
        #[arg(long)]
        user: Option<String>,
        #[arg(long)]
        password: Option<String>,
        /// Pretend to be this configured client (switch).
        #[arg(long)]
        client: Option<String>,
        /// NAS profile to render for (fs, huawei, juniper, ...).
        #[arg(long)]
        nas_type: Option<String>,
        /// Policy to use; default: the client's, else the first auth listener's.
        #[arg(long)]
        policy: Option<String>,
    },
    /// Print switch configuration for MAB against this server.
    Snippet {
        /// fs, huawei or juniper.
        #[arg(long)]
        nas: String,
        /// Address the switches use to reach this server.
        #[arg(long, default_value = "<radius-server-ip>")]
        server: String,
        #[arg(long, default_value = "<interface>")]
        interface: String,
    },
    /// Write a starter configuration for NetBox MAB (asks for URL and token).
    Init {
        /// Directory for xradius.toml and secrets/.
        #[arg(long, default_value = "/etc/xradius")]
        dir: PathBuf,
        #[arg(long)]
        netbox_url: Option<String>,
        /// NetBox tag of the switches that may use this server.
        #[arg(long)]
        tag: Option<String>,
        #[arg(long)]
        force: bool,
    },
}

pub(crate) struct Loaded {
    report: DictionaryReport,
    cfg: Config,
    dict: Arc<Dictionary>,
    clients: Arc<ClientManager>,
    factory: Arc<PolicyRouter>,
    lua: LuaPolicyFactory,
}

/// `--state-dir`, set once at startup; reloads keep it.
static STATE_DIR: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();

fn load(path: &Path) -> anyhow::Result<Loaded> {
    let mut cfg = Config::load(path)?;
    if let Some(dir) = STATE_DIR.get() {
        cfg.server.state_dir = dir.clone();
    }
    let (dict, report) = xradius_core::dictionary::load(&cfg.server)?;
    let clients = ClientManager::new(&cfg)?;
    xradius_core::proxy::validate(&cfg.proxy).map_err(anyhow::Error::msg)?;
    if let Some(c) = &cfg.control {
        control_token(&cfg.base_dir, &c.token_file)?;
    }
    let statics =
        StaticPolicyFactory::from_config(&dict, &cfg.policies).map_err(anyhow::Error::msg)?;
    let lua = LuaPolicyFactory::from_config(&cfg).map_err(anyhow::Error::msg)?;
    let mut factory = PolicyRouter::default();
    let static_names: Vec<String> = cfg
        .policies
        .keys()
        .filter(|n| statics.handles(n))
        .cloned()
        .collect();
    factory.add(static_names, Arc::new(statics));
    factory.add(lua.policy_names(), Arc::new(lua.clone()));
    for (name, table) in &cfg.policies {
        if !factory.handles(name) {
            let preset = table.get("preset").and_then(|v| v.as_str()).unwrap_or("");
            bail!(
                "policy {name}: unknown preset {preset:?} (available: static, lua, netbox-mab, static-mab, freeradius-sql, isp-pppoe, isp-ipoe-opt82, proxy-realm, or presets/<name>.lua in lua.path)"
            );
        }
    }
    // Compile and initialise every policy once, so errors surface before serving.
    factory.create(0).map_err(anyhow::Error::msg)?;
    Ok(Loaded {
        report,
        cfg,
        dict: Arc::new(dict),
        clients: Arc::new(clients),
        factory: Arc::new(factory),
        lua,
    })
}

fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    if let Some(dir) = &cli.state_dir {
        // Relative to the working directory, unlike paths in the configuration.
        let dir = std::path::absolute(dir)?;
        std::fs::create_dir_all(&dir)?;
        STATE_DIR.set(dir).ok();
    }
    match cli.command {
        Command::Check => {
            let l = load(&cli.config)?;
            println!(
                "configuration OK: {} listener(s), {} static client(s), {} policies",
                l.cfg.listeners.len(),
                l.clients.static_count(),
                l.cfg.policies.len()
            );
            print_dictionary(&l.report, true);
            if !l.clients.source_names().is_empty() {
                init_logging(false);
                let rt = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()?;
                let table = rt.block_on(l.clients.sync())?;
                println!(
                    "client sources {:?}: {} client(s) in total",
                    l.clients.source_names(),
                    table.clients().len()
                );
            }
            Ok(())
        }
        Command::TestAuth {
            mac,
            user,
            password,
            client,
            nas_type,
            policy,
        } => {
            let filter = tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("warn,xradius::lua=debug"));
            tracing_subscriber::fmt().with_env_filter(filter).init();
            let l = load(&cli.config)?;
            tools::test_auth(
                &l,
                tools::TestAuth {
                    mac,
                    user,
                    password,
                    client,
                    nas_type,
                    policy,
                },
            )
        }
        Command::Snippet {
            nas,
            server,
            interface,
        } => {
            print!("{}", tools::snippet(&nas, &server, &interface)?);
            Ok(())
        }
        Command::Init {
            dir,
            netbox_url,
            tag,
            force,
        } => tools::init(&dir, netbox_url, tag, force),
        Command::Test { files } => {
            init_logging(false);
            let l = load(&cli.config)?;
            run_tests(&l, files)
        }
        Command::Run { json } => {
            init_logging(json);
            let l = load(&cli.config)?;
            print_dictionary(&l.report, false);
            let rt = tokio::runtime::Builder::new_multi_thread()
                .thread_name("xradius-io")
                .enable_all()
                .build()?;
            let path = cli.config.clone();
            rt.block_on(async move {
                let table = Arc::new(l.clients.sync().await?);
                let handle =
                    Arc::new(xradius_core::start(&l.cfg, l.dict, table, l.factory).await?);
                let refresher = l.clients.refresh_interval().map(|every| {
                    let (h, c) = (handle.clone(), l.clients.clone());
                    tokio::spawn(async move {
                        loop {
                            tokio::time::sleep(every).await;
                            match c.sync().await {
                                Ok(t) => h.set_clients(t),
                                Err(e) => tracing::error!(error = %format!("{e:#}"), "client refresh failed"),
                            }
                        }
                    })
                });
                let sessions = xradius_core::sessions::store();
                sessions.attach(&l.cfg.server.state_dir);
                tokio::spawn(async {
                    loop {
                        tokio::time::sleep(std::time::Duration::from_secs(60)).await;
                        tokio::task::spawn_blocking(|| xradius_core::sessions::store().flush());
                    }
                });
                if let Some(c) = &l.cfg.control {
                    let token = control_token(&l.cfg.base_dir, &c.token_file)?;
                    let state = control::ControlState {
                        token: Arc::new(token),
                        stats: handle.live_stats(),
                    };
                    let addr = c.bind;
                    tokio::spawn(async move {
                        if let Err(e) = control::serve(addr, state).await {
                            tracing::error!(%addr, error = %e, "control API failed");
                        }
                    });
                }
                if let Some(addr) = l.cfg.observability.metrics_bind {
                    let stats = handle.live_stats();
                    tokio::spawn(async move {
                        if let Err(e) = xradius_core::metrics::serve(addr, stats).await {
                            tracing::error!(%addr, error = %e, "metrics endpoint failed");
                        }
                    });
                }
                let mut signals = Signals::new();
                loop {
                    match signals.next().await {
                        Signal::Stop => break,
                        Signal::Reload => reload(&handle, &l.clients, &path).await,
                    }
                }
                tracing::info!("shutting down");
                if let Some(r) = refresher {
                    r.abort();
                    let _ = r.await;
                }
                if let Ok(h) = Arc::try_unwrap(handle) {
                    h.shutdown().await;
                }
                xradius_lua::flush_caches();
                sessions.flush();
                anyhow::Ok(())
            })
        }
    }
}

fn run_tests(l: &Loaded, files: Vec<PathBuf>) -> anyhow::Result<()> {
    let files = if files.is_empty() {
        l.lua.test_files()
    } else {
        files
    };
    if files.is_empty() {
        bail!("no *_test.lua files found in lua.path");
    }
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let local = tokio::task::LocalSet::new();
    let (passed, failed) = local.block_on(&rt, async {
        let policy: std::rc::Rc<dyn xradius_core::Policy> =
            std::rc::Rc::from(l.factory.create(0).map_err(anyhow::Error::msg)?);
        let (mut passed, mut failed) = (0usize, 0usize);
        for f in &files {
            println!("{}", f.display());
            let results = match l.lua.run_test_file(policy.clone(), l.dict.clone(), f).await {
                Ok(r) => r,
                Err(e) => {
                    println!("  FAIL (load) {e}");
                    failed += 1;
                    continue;
                }
            };
            for r in results {
                match r.error {
                    None => {
                        passed += 1;
                        println!("  ok   {}", r.name);
                    }
                    Some(e) => {
                        failed += 1;
                        println!("  FAIL {}\n       {}", r.name, e.replace('\n', "\n       "));
                    }
                }
            }
        }
        anyhow::Ok((passed, failed))
    })?;
    println!("{passed} passed, {failed} failed");
    if failed > 0 {
        bail!("{failed} test(s) failed");
    }
    Ok(())
}

/// Reloads policies and clients. Listener and dictionary changes need a restart.
async fn reload(handle: &xradius_core::ServerHandle, clients: &ClientManager, path: &Path) {
    tracing::info!("reloading");
    let p = path.to_path_buf();
    let loaded = match tokio::task::spawn_blocking(move || load(&p)).await {
        Ok(Ok(l)) => l,
        Ok(Err(e)) => {
            tracing::error!(error = %format!("{e:#}"), "reload failed; keeping the running configuration");
            return;
        }
        Err(e) => {
            tracing::error!(error = %e, "reload failed");
            return;
        }
    };
    if let Some(live) = xradius_core::coa::live()
        && let Err(e) = xradius_core::proxy::configure(&loaded.cfg.proxy, live.dict.clone())
    {
        tracing::error!(error = %e, "reload failed; keeping the running proxy pools");
        return;
    }
    if let Err(e) = handle.reload(loaded.factory).await {
        tracing::error!(error = %e, "reload failed; keeping the running configuration");
        return;
    }
    if let Err(e) = clients.replace(&loaded.cfg) {
        tracing::error!(error = %format!("{e:#}"), "client reload failed; keeping the running clients");
        return;
    }
    match clients.sync().await {
        Ok(t) => {
            handle.set_clients(t);
            tracing::info!("reloaded (listener and dictionary changes need a restart)");
        }
        Err(e) => tracing::error!(error = %format!("{e:#}"), "client reload failed"),
    }
}

fn control_token(base: &Path, file: &Path) -> anyhow::Result<String> {
    let p = if file.is_relative() {
        base.join(file)
    } else {
        file.to_path_buf()
    };
    let t = std::fs::read_to_string(&p)
        .map_err(|e| anyhow::anyhow!("control token_file {}: {e}", p.display()))?;
    let t = t.trim().to_string();
    if t.len() < 16 {
        bail!(
            "control token in {} must be at least 16 characters",
            p.display()
        );
    }
    Ok(t)
}

fn print_dictionary(r: &DictionaryReport, verbose: bool) {
    let fr = r
        .freeradius
        .as_ref()
        .map_or_else(|| "none".to_string(), |p| p.display().to_string());
    if verbose {
        println!(
            "dictionaries: embedded, FreeRADIUS: {fr}, site files: {}, skipped definitions: {}",
            r.site_files.len(),
            r.skipped
        );
        for e in &r.skipped_examples {
            println!("  skipped {e}");
        }
    } else {
        tracing::info!(freeradius = %fr, site_files = r.site_files.len(), skipped = r.skipped, "dictionaries loaded");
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

enum Signal {
    Stop,
    Reload,
}

/// SIGTERM/ctrl-c stop, SIGHUP reloads. Created once so no signal is missed between waits.
struct Signals {
    #[cfg(unix)]
    streams: Option<(tokio::signal::unix::Signal, tokio::signal::unix::Signal)>,
}

impl Signals {
    fn new() -> Self {
        #[cfg(unix)]
        {
            use tokio::signal::unix::{SignalKind, signal};
            let streams = signal(SignalKind::terminate())
                .and_then(|t| Ok((t, signal(SignalKind::hangup())?)))
                .ok();
            Self { streams }
        }
        #[cfg(not(unix))]
        Self {}
    }

    async fn next(&mut self) -> Signal {
        #[cfg(unix)]
        if let Some((term, hup)) = self.streams.as_mut() {
            return tokio::select! {
                _ = tokio::signal::ctrl_c() => Signal::Stop,
                _ = term.recv() => Signal::Stop,
                _ = hup.recv() => Signal::Reload,
            };
        }
        let _ = tokio::signal::ctrl_c().await;
        Signal::Stop
    }
}
