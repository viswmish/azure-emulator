// SPDX-License-Identifier: CC0-1.0

//! The command line: `-b`, `-p`, `-h`, `-v`, `-t on|off`, `-a on|off`,
//! `--compat on|off`, `--idle-timeout <seconds>`.

use std::net::IpAddr;
use std::time::Duration;

#[derive(Debug, Clone, Copy, Default)]
pub struct BuildInfo {
    pub version: Option<&'static str>,
    pub release_date: Option<&'static str>,
    pub commit: Option<&'static str>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RunOptions {
    /// `-t on|off`; `None` leaves it to `EMULATOR_TELEMETRY` and the config file.
    pub telemetry: Option<bool>,
    pub idle_timeout: Option<Duration>,
    /// `-a on|off`; `None` = config file / default (on).
    pub authentication: Option<bool>,
    pub bind_address: Option<IpAddr>,
    pub port: Option<u16>,
    /// `--compat on|off`: the Azurite / Cosmos DB emulator compatibility ports.
    pub compat_ports: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    Run(RunOptions),
    Print(String),
}

pub const USAGE: &str = "\
Usage: azure-emulator [OPTIONS]
  Starts an instance of the Azure Emulator.

Global options:
  -b, --bind <ip>            Address to bind. Default: 127.0.0.1 (EMULATOR_BIND_ADDRESS).
  -p, --port <port>          Port of the main endpoint; 0 picks a free one. Default: 9298
                             (EMULATOR_DATA_PORT). It serves HTTPS and HTTP, and is also an
                             HTTPS proxy for real Azure host names (HTTPS_PROXY).
  -h, --help                 Display this help.
  -v, --version              Display the emulator version, release date and commit.
  -t, --telemetry on|off     Local usage statistics for this run (never sent anywhere).
                             Default: on; off always wins over EMULATOR_TELEMETRY and the
                             config file, on cannot override them.
  -a, --auth on|off          Verify every request's credential (Entra tokens, shared keys,
                             SAS). This run's client secret is written to
                             <home>/<port>/emulator_credentials. Default: on.
  --compat on|off            Also listen on the Azurite (10000-10002) and Cosmos DB emulator
                             (8081) ports. Default: on (EMULATOR_COMPAT_PORTS).
  --idle-timeout <seconds>   Emulator exits after <seconds> without an API call.

Admin routes:
  GET  /__admin/health   200 when the emulator is serving.
  GET  /__admin/info     Endpoints, credentials, connection strings and the CA path.
  GET  /__admin/ca.pem   The certificate authority to trust.
  GET  /__admin/stats    Local per-service usage counts.
  POST /__admin/reset    Drop every emulated resource.";

pub fn parse_command_line(args: impl IntoIterator<Item = String>, build: BuildInfo) -> Result<Command, String> {
    let mut options = RunOptions::default();
    let mut args = args.into_iter();
    while let Some(arg) = args.next() {
        let (flag, inline) = match arg.split_once('=') {
            Some((f, v)) if f.starts_with("--") => (f.to_string(), Some(v.to_string())),
            _ => (arg, None),
        };
        let mut value = || inline.clone().or_else(|| args.next()).ok_or(format!("{flag} needs a value"));
        match flag.as_str() {
            "-h" | "--help" => return Ok(Command::Print(USAGE.to_string())),
            "-v" | "--version" => return Ok(Command::Print(version_text(build))),
            "-t" | "--telemetry" => options.telemetry = Some(parse_switch("--telemetry", &value()?)?),
            "-a" | "--auth" => options.authentication = Some(parse_switch("--auth", &value()?)?),
            "--compat" => options.compat_ports = Some(parse_switch("--compat", &value()?)?),
            "-b" | "--bind" => {
                let raw = value()?;
                options.bind_address = Some(raw.parse().map_err(|_| format!("--bind takes an IP address, not {raw:?}"))?);
            }
            "-p" | "--port" => {
                let raw = value()?;
                options.port = Some(raw.parse().map_err(|_| format!("--port takes 0 to 65535, not {raw:?}"))?);
            }
            "--idle-timeout" => {
                let raw = value()?;
                match raw.parse::<u64>() {
                    Ok(s) if (1..=365 * 24 * 3600).contains(&s) => options.idle_timeout = Some(Duration::from_secs(s)),
                    _ => return Err(format!("--idle-timeout takes a whole number of seconds from 1 to 31536000, not {raw:?}")),
                }
            }
            unknown => return Err(format!("unknown argument {unknown:?}; run with --help to list the options")),
        }
    }
    Ok(Command::Run(options))
}

pub fn version_text(build: BuildInfo) -> String {
    format!(
        "Version: {}\nRelease date: {}\nCommit: {}",
        build.version.unwrap_or("unreleased"),
        build.release_date.unwrap_or("unreleased"),
        build.commit.unwrap_or("unknown")
    )
}

fn parse_switch(flag: &str, raw: &str) -> Result<bool, String> {
    match raw {
        "on" => Ok(true),
        "off" => Ok(false),
        _ => Err(format!("{flag} takes on or off, not {raw:?}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(args: &[&str]) -> Result<Command, String> {
        parse_command_line(args.iter().map(|s| s.to_string()), BuildInfo::default())
    }

    #[test]
    fn options() {
        let Command::Run(o) = parse(&["-p", "0", "-a", "off", "--idle-timeout=60", "-t", "off"]).unwrap() else { panic!() };
        assert_eq!(o.port, Some(0));
        assert_eq!(o.authentication, Some(false));
        assert_eq!(o.idle_timeout, Some(Duration::from_secs(60)));
        assert_eq!(o.telemetry, Some(false));
        assert!(parse(&["-a", "maybe"]).is_err());
        assert!(parse(&["--nope"]).is_err());
        assert!(matches!(parse(&["-h"]).unwrap(), Command::Print(t) if t.contains("/__admin/health")));
    }
}
