// SPDX-License-Identifier: CC0-1.0

#![forbid(unsafe_code)]
//! The `azure-emulator` binary.
//!
//! Serves every emulated Azure service on one endpoint (`:9298`, HTTPS and HTTP,
//! plus the HTTPS proxy mode) and the compatibility ports. `--help` lists the
//! options.

use emulator_server::cli::{BuildInfo, Command};
use std::io::Write;
use std::sync::Arc;

const PROJECT_VERSION: &str = match option_env!("EMULATOR_VERSION") {
    Some(v) => v,
    None => concat!(env!("CARGO_PKG_VERSION"), "-dev"),
};

const BUILD_INFO: BuildInfo = BuildInfo {
    version: Some(PROJECT_VERSION),
    release_date: option_env!("EMULATOR_RELEASE_DATE"),
    commit: option_env!("EMULATOR_COMMIT"),
};

const WORKER_STACK_SIZE: usize = 8 * 1024 * 1024;

fn main() {
    let options = match emulator_server::cli::parse_command_line(std::env::args().skip(1), BUILD_INFO) {
        Ok(Command::Run(options)) => options,
        Ok(Command::Print(text)) => {
            let _ = writeln!(std::io::stdout(), "{text}");
            return;
        }
        Err(message) => {
            eprintln!("{message}");
            std::process::exit(2);
        }
    };
    let settings = emulator_server::config::resolve(&options);
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .thread_stack_size(WORKER_STACK_SIZE)
        .build()
        .expect("build the tokio runtime");
    let outcome = runtime.block_on(async move {
        tracing_subscriber::fmt()
            .with_env_filter(
                tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "warn".into()),
            )
            .with_writer(std::io::stderr)
            .init();
        let home = emulator_server::config::home_dir();
        let ca = Arc::new(emulator_server::tls::CertificateAuthority::load_or_create(&home));
        let engine = azure_emulator_router::new_engine();
        let mut router = azure_emulator_router::build_router_with_ca(engine, ca);
        router.set_request_authentication(settings.authentication);
        router.stats().set_enabled(settings.telemetry);
        emulator_server::listen::serve_until_shutdown(Arc::new(router), settings).await
    });
    if let Err(error) = outcome {
        eprintln!("emulator serve failed: {error}");
        std::process::exit(1);
    }
}
