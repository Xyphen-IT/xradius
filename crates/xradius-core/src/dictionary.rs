//! Assembles the dictionary: embedded core set, then an installed FreeRADIUS
//! dictionary, then site files. Later definitions override earlier ones.

use std::path::{Path, PathBuf};

use xradius_proto::Dictionary;

use crate::config::{ConfigError, ServerConfig};

/// Where distributions install the FreeRADIUS v3 dictionaries.
pub const FREERADIUS_PATHS: &[&str] = &[
    "/usr/share/freeradius/dictionary",
    "/usr/local/share/freeradius/dictionary",
    "/opt/homebrew/share/freeradius/dictionary",
];

/// What was loaded, for `xradiusd check` and startup logging.
#[derive(Debug, Clone, Default)]
pub struct DictionaryReport {
    pub freeradius: Option<PathBuf>,
    pub site_files: Vec<PathBuf>,
    pub skipped: usize,
    pub skipped_examples: Vec<String>,
}

pub fn load(cfg: &ServerConfig) -> Result<(Dictionary, DictionaryReport), ConfigError> {
    let mut dict = Dictionary::embedded()
        .map_err(|e| ConfigError::Invalid(format!("embedded dictionary: {e}")))?;
    let mut report = DictionaryReport::default();

    match cfg.freeradius_dictionary.as_str() {
        "off" => {}
        "auto" => {
            if let Some(p) = FREERADIUS_PATHS.iter().map(Path::new).find(|p| p.is_file()) {
                // Auto-detection must never stop the server: fall back to the embedded set.
                let mut candidate = dict.clone();
                match candidate.load_file(p) {
                    Ok(()) => {
                        dict = candidate;
                        report.freeradius = Some(p.to_path_buf());
                    }
                    Err(e) => {
                        tracing::warn!(path = %p.display(), error = %e, "ignoring FreeRADIUS dictionary")
                    }
                }
            }
        }
        path => {
            let p = Path::new(path);
            dict.load_file(p)
                .map_err(|e| ConfigError::Invalid(format!("FreeRADIUS dictionary {path}: {e}")))?;
            report.freeradius = Some(p.to_path_buf());
        }
    }

    for p in &cfg.dictionaries {
        dict.load_file(p)
            .map_err(|e| ConfigError::Invalid(format!("dictionary {}: {e}", p.display())))?;
        report.site_files.push(p.clone());
    }
    report.skipped = dict.skipped();
    report.skipped_examples = dict.skipped_examples().to_vec();
    Ok((dict, report))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn explicit_path_and_site_files_override() {
        let dir = std::env::temp_dir().join(format!("xradius-dict-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("dictionary"), "$INCLUDE dictionary.extra\n").unwrap();
        std::fs::write(
            dir.join("dictionary.extra"),
            "VENDOR Acme 99999\nBEGIN-VENDOR Acme\nATTRIBUTE Acme-Vlan 1 integer\nEND-VENDOR Acme\n",
        )
        .unwrap();
        std::fs::write(dir.join("site"), "ATTRIBUTE Site-Local 3000 string\n").unwrap();

        let cfg = ServerConfig {
            freeradius_dictionary: dir.join("dictionary").to_string_lossy().into(),
            dictionaries: vec![dir.join("site")],
            ..ServerConfig::default()
        };
        let (d, r) = load(&cfg).unwrap();
        assert!(d.attr("Acme-Vlan").is_some());
        assert!(d.attr("Site-Local").is_some());
        assert!(d.attr("User-Name").is_some());
        assert_eq!(r.site_files.len(), 1);

        let missing = ServerConfig {
            freeradius_dictionary: dir.join("nope").to_string_lossy().into(),
            ..ServerConfig::default()
        };
        assert!(load(&missing).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
