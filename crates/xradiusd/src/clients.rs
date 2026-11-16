//! Static `[[client]]` entries plus dynamic sources, combined into one table.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::Duration;

use xradius_core::config::ClientConfig;
use xradius_core::{ClientTable, Config};

use crate::netbox_clients::{Device, NetBoxSource};

#[derive(Debug)]
struct Setup {
    statics: Vec<ClientConfig>,
    sources: Vec<NetBoxSource>,
    state_dir: PathBuf,
}

#[derive(Debug)]
pub struct ClientManager {
    setup: Mutex<Setup>,
    /// Last good device list per source name.
    last: Mutex<HashMap<String, Vec<Device>>>,
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn setup(cfg: &Config) -> anyhow::Result<Setup> {
    // Validates static secrets early.
    ClientTable::from_config(&cfg.clients)?;
    let sources = cfg
        .client_sources
        .iter()
        .map(|t| NetBoxSource::parse(t, &cfg.base_dir))
        .collect::<anyhow::Result<Vec<_>>>()?;
    Ok(Setup {
        statics: cfg.clients.clone(),
        sources,
        state_dir: cfg.server.state_dir.clone(),
    })
}

impl ClientManager {
    pub fn new(cfg: &Config) -> anyhow::Result<Self> {
        Ok(Self {
            setup: Mutex::new(setup(cfg)?),
            last: Mutex::new(HashMap::new()),
        })
    }

    /// Takes static clients and sources from a reloaded configuration.
    pub fn replace(&self, cfg: &Config) -> anyhow::Result<()> {
        *lock(&self.setup) = setup(cfg)?;
        Ok(())
    }

    pub fn static_count(&self) -> usize {
        lock(&self.setup).statics.len()
    }

    pub fn source_names(&self) -> Vec<String> {
        lock(&self.setup)
            .sources
            .iter()
            .map(|s| s.name.clone())
            .collect()
    }

    pub fn refresh_interval(&self) -> Option<Duration> {
        lock(&self.setup)
            .sources
            .iter()
            .map(|s| Duration::from_secs(s.refresh_secs.max(10)))
            .min()
    }

    /// Fetches every source and builds the combined table. A source that fails keeps
    /// its last good list (from memory, or on startup from the state directory).
    pub async fn sync(&self) -> anyhow::Result<ClientTable> {
        let Setup {
            statics,
            sources,
            state_dir,
        } = {
            let s = lock(&self.setup);
            Setup {
                statics: s.statics.clone(),
                sources: s.sources.clone(),
                state_dir: s.state_dir.clone(),
            }
        };
        let mut all = statics;
        for src in &sources {
            let devices = match src.fetch().await {
                Ok(d) => {
                    tracing::info!(source = %src.name, devices = d.len(), "client source synced");
                    src.save(&state_dir, &d);
                    lock(&self.last).insert(src.name.clone(), d.clone());
                    d
                }
                Err(e) => {
                    let known = lock(&self.last).get(&src.name).cloned();
                    let fallback = known.or_else(|| src.load_saved(&state_dir));
                    match fallback {
                        Some(d) => {
                            tracing::warn!(source = %src.name, error = %format!("{e:#}"), devices = d.len(), "client source failed; keeping the last known devices");
                            lock(&self.last).insert(src.name.clone(), d.clone());
                            d
                        }
                        None => {
                            tracing::error!(source = %src.name, error = %format!("{e:#}"), "client source failed and no earlier list is known");
                            Vec::new()
                        }
                    }
                }
            };
            all.extend(src.clients(&devices)?);
        }
        Ok(ClientTable::from_config(&all)?)
    }
}
