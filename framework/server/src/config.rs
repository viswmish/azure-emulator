// SPDX-License-Identifier: CC0-1.0

//! Settings from the environment and the configuration file.
//!
//! The file is `~/.azure/emulator/config.toml` (`%USERPROFILE%\.azure\emulator` on
//! Windows), or the path in `EMULATOR_CONFIG`. The home folder itself can be moved
//! with `EMULATOR_HOME`.
//!
//! ```toml
//! [telemetry]
//! enabled = false
//!
//! [server]
//! port = 9298
//! bind = "127.0.0.1"
//! auth = true
//! compat_ports = true
//! ```

use serde::Deserialize;
use std::net::IpAddr;
use std::path::PathBuf;

pub const DATA_PORT_ENV: &str = "EMULATOR_DATA_PORT";
pub const BIND_ADDRESS_ENV: &str = "EMULATOR_BIND_ADDRESS";
pub const TELEMETRY_ENV: &str = "EMULATOR_TELEMETRY";
pub const CONFIG_ENV: &str = "EMULATOR_CONFIG";
pub const HOME_ENV: &str = "EMULATOR_HOME";
pub const COMPAT_ENV: &str = "EMULATOR_COMPAT_PORTS";

#[derive(Debug, Default, Deserialize)]
pub struct FileConfig {
    #[serde(default)]
    pub telemetry: TelemetrySection,
    #[serde(default)]
    pub server: ServerSection,
}

#[derive(Debug, Default, Deserialize)]
pub struct TelemetrySection {
    pub enabled: Option<bool>,
}

#[derive(Debug, Default, Deserialize)]
pub struct ServerSection {
    pub port: Option<u16>,
    pub bind: Option<IpAddr>,
    pub auth: Option<bool>,
    pub compat_ports: Option<bool>,
}

/// The emulator's home folder.
pub fn home_dir() -> PathBuf {
    if let Ok(dir) = std::env::var(HOME_ENV) {
        if !dir.trim().is_empty() {
            return PathBuf::from(dir);
        }
    }
    let base = std::env::var("HOME")
        .or_else(|_| std::env::var("USERPROFILE"))
        .map(PathBuf::from)
        .unwrap_or_else(|_| std::env::temp_dir());
    base.join(".azure").join("emulator")
}

pub fn config_path() -> PathBuf {
    std::env::var(CONFIG_ENV).map(PathBuf::from).unwrap_or_else(|_| home_dir().join("config.toml"))
}

/// Load the file; a missing file is the default, a malformed one is reported.
pub fn load_file() -> (FileConfig, Option<String>) {
    let path = config_path();
    match std::fs::read_to_string(&path) {
        Ok(text) => match toml::from_str(&text) {
            Ok(cfg) => (cfg, None),
            Err(e) => (FileConfig::default(), Some(format!("ignoring {}: {e}", path.display()))),
        },
        Err(_) => (FileConfig::default(), None),
    }
}

/// `on`/`true`/`1` and `off`/`false`/`0`, case-insensitive. Anything else is off with
/// a warning, as in the AWS emulator.
pub fn parse_env_switch(name: &str) -> (Option<bool>, Option<String>) {
    match std::env::var(name) {
        Err(_) => (None, None),
        Ok(v) => match v.trim().to_ascii_lowercase().as_str() {
            "on" | "true" | "1" => (Some(true), None),
            "off" | "false" | "0" => (Some(false), None),
            other => (Some(false), Some(format!("{name}={other:?} is not on/off; treating it as off"))),
        },
    }
}

/// The effective settings of one run.
#[derive(Debug, Clone)]
pub struct Settings {
    pub bind: IpAddr,
    pub port: u16,
    pub authentication: bool,
    pub telemetry: bool,
    pub compat_ports: bool,
    pub idle_timeout: Option<std::time::Duration>,
    pub warnings: Vec<String>,
}

/// The warning printed when the emulator listens beyond this machine.
///
/// Authentication checks that requests carry valid credentials, the way Azure
/// does; it is not access control. Anyone who can reach the port can get a token
/// from the managed-identity endpoint or the request console, and the storage,
/// Cosmos DB and Service Bus development keys are published.
pub fn exposure_warning(bind: IpAddr, authentication: bool) -> Option<String> {
    if bind.is_loopback() {
        return None;
    }
    Some(format!(
        "listening on {bind}, not only on this machine: anyone who can reach the port can read and change every emulated \
         resource, Key Vault secrets included. Authentication (now {}) does not prevent that: the managed-identity endpoint \
         and the request console issue tokens to any caller, and the development keys are public. Bind to 127.0.0.1 unless \
         the network is yours alone (inside a container, publish the port to 127.0.0.1 only).",
        if authentication { "on" } else { "off" }
    ))
}

pub fn resolve(options: &crate::cli::RunOptions) -> Settings {
    let (file, file_warning) = load_file();
    let mut warnings: Vec<String> = file_warning.into_iter().collect();
    let env_port = std::env::var(DATA_PORT_ENV).ok().and_then(|p| match p.parse::<u16>() {
        Ok(p) => Some(p),
        Err(_) => {
            warnings.push(format!("{DATA_PORT_ENV}={p:?} is not a port; ignoring it"));
            None
        }
    });
    let env_bind = std::env::var(BIND_ADDRESS_ENV).ok().and_then(|b| match b.parse::<IpAddr>() {
        Ok(ip) => Some(ip),
        Err(_) => {
            warnings.push(format!("{BIND_ADDRESS_ENV}={b:?} is not an IP address; ignoring it"));
            None
        }
    });
    let (env_telemetry, w) = parse_env_switch(TELEMETRY_ENV);
    warnings.extend(w);
    let (env_compat, w) = parse_env_switch(COMPAT_ENV);
    warnings.extend(w);
    // Telemetry: off from any source wins.
    let telemetry = ![options.telemetry, env_telemetry, file.telemetry.enabled].contains(&Some(false));
    let bind = options.bind_address.or(env_bind).or(file.server.bind).unwrap_or(IpAddr::from([127, 0, 0, 1]));
    let authentication = options.authentication.or(file.server.auth).unwrap_or(true);
    warnings.extend(exposure_warning(bind, authentication));
    Settings {
        bind,
        port: options.port.or(env_port).or(file.server.port).unwrap_or(crate::DEFAULT_DATA_PORT),
        authentication,
        telemetry,
        compat_ports: options.compat_ports.or(env_compat).or(file.server.compat_ports).unwrap_or(true),
        idle_timeout: options.idle_timeout,
        warnings,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn warns_when_exposed() {
        assert!(exposure_warning("127.0.0.1".parse().unwrap(), true).is_none());
        assert!(exposure_warning("::1".parse().unwrap(), true).is_none());
        assert!(exposure_warning("0.0.0.0".parse().unwrap(), true).unwrap().contains("0.0.0.0"));
        assert!(exposure_warning("192.168.1.5".parse().unwrap(), false).is_some());
    }
}
