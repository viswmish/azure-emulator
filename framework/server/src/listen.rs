// SPDX-License-Identifier: CC0-1.0

//! Listeners and the serve loop.
//!
//! The main port speaks three things, told apart by the first bytes a client sends:
//!
//! * **HTTPS** (a TLS ClientHello) — the emulator API, any SNI;
//! * **HTTP** — the emulator API in plaintext (connection strings with `http://`);
//! * **an HTTP proxy** — `CONNECT <azure-host>:443` opens a tunnel in which the
//!   emulator terminates TLS for that host with a certificate from its own CA, then
//!   serves the request as if it were that host. Set `HTTPS_PROXY` to the main
//!   endpoint and trust the CA, and unmodified code that talks to
//!   `*.blob.core.windows.net`, `management.azure.com` or `login.microsoftonline.com`
//!   reaches the emulator. A tunnel to any host that is not Azure's is refused:
//!   nothing reaches the real cloud or the internet through the emulator.
//!
//! Compatibility listeners on the Azurite (`10000`-`10002`) and Cosmos DB emulator
//! (`8081`) ports serve one service each; a port that is taken is skipped. When a
//! service registered an AMQP broker (Service Bus), `5672` (plain, as Microsoft's
//! Service Bus emulator) and `5671` (TLS) speak AMQP 1.0; the main port also takes
//! plain AMQP connections and AMQP over WebSocket at `/$servicebus/websocket`.

use crate::config::Settings;
use crate::router::{ConnInfo, Endpoints, MultiServiceRouter};
use crate::routing::{self, ListenerRole, RouteKey};
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsAcceptor;

type HyperResponse = http::Response<Full<Bytes>>;

/// Shared by every connection.
#[derive(Clone)]
pub struct ServeContext {
    pub router: Arc<MultiServiceRouter>,
    pub tls: Arc<rustls::ServerConfig>,
    /// AMQP listeners bound by `bind_all`, started by `start_listeners`.
    amqp_listeners: Arc<parking_lot::Mutex<Vec<TcpListener>>>,
}

impl ServeContext {
    pub fn new(router: Arc<MultiServiceRouter>) -> Self {
        let tls = crate::tls::server_config(router.certificate_authority().clone());
        ServeContext { router, tls, amqp_listeners: Arc::default() }
    }
}

/// Accept connections on `listener` forever.
pub async fn accept_loop(listener: TcpListener, role: ListenerRole, ctx: ServeContext) {
    loop {
        match listener.accept().await {
            Ok((stream, _peer)) => {
                let ctx = ctx.clone();
                tokio::spawn(async move {
                    let _ = stream.set_nodelay(true);
                    handle_connection(stream, role, ctx).await;
                });
            }
            Err(e) => {
                tracing::warn!(error = %e, "accept failed");
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            }
        }
    }
}

async fn handle_connection(stream: TcpStream, role: ListenerRole, ctx: ServeContext) {
    let mut first = [0u8; 1];
    let is_tls = match stream.peek(&mut first).await {
        Ok(0) | Err(_) => return,
        Ok(_) => first[0] == 0x16,
    };
    if !is_tls && first[0] == b'A' && role == ListenerRole::Main {
        if let Some(broker) = crate::streams::amqp_broker(ctx.router.engine()) {
            let mut head = [0u8; 4];
            if matches!(stream.peek(&mut head).await, Ok(4)) && &head == b"AMQP" {
                amqp::serve(stream, broker, amqp::ConnInfo::default()).await;
                return;
            }
        }
    }
    if is_tls {
        match TlsAcceptor::from(ctx.tls.clone()).accept(stream).await {
            Ok(tls) => serve_http(tls, ConnInfo { role, scheme: "https", tunnel_authority: None }, ctx).await,
            Err(e) => tracing::debug!(error = %e, "TLS handshake failed"),
        }
    } else {
        serve_http(stream, ConnInfo { role, scheme: "http", tunnel_authority: None }, ctx).await;
    }
}

/// Accept AMQP connections (plain or TLS) on a dedicated port.
async fn amqp_accept_loop(listener: TcpListener, broker: Arc<dyn amqp::Broker>, ctx: ServeContext) {
    loop {
        let Ok((stream, _)) = listener.accept().await else {
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            continue;
        };
        let broker = broker.clone();
        let tls = ctx.tls.clone();
        tokio::spawn(async move {
            let _ = stream.set_nodelay(true);
            serve_amqp_stream(stream, broker, tls).await;
        });
    }
}

/// Serve AMQP on a connection that may start with a TLS handshake.
async fn serve_amqp_stream<I>(io: I, broker: Arc<dyn amqp::Broker>, tls: Arc<rustls::ServerConfig>)
where
    I: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let mut io = tokio::io::BufReader::new(io);
    let first = match tokio::io::AsyncBufReadExt::fill_buf(&mut io).await {
        Ok([]) | Err(_) => return,
        Ok(b) => b[0],
    };
    if first == 0x16 {
        match TlsAcceptor::from(tls).accept(io).await {
            Ok(stream) => {
                let host = stream.get_ref().1.server_name().map(str::to_string);
                amqp::serve(stream, broker, amqp::ConnInfo { host, tls: true, websocket: false }).await;
            }
            Err(e) => tracing::debug!(error = %e, "AMQP TLS handshake failed"),
        }
    } else {
        amqp::serve(io, broker, amqp::ConnInfo::default()).await;
    }
}

/// Answer a WebSocket upgrade for AMQP and serve the connection.
fn amqp_websocket(req: http::Request<Incoming>, conn: &ConnInfo, broker: Arc<dyn amqp::Broker>) -> HyperResponse {
    let Some(key) = req.headers().get("sec-websocket-key").and_then(|v| v.to_str().ok()).map(str::to_string) else {
        return plain(http::StatusCode::BAD_REQUEST, "missing Sec-WebSocket-Key");
    };
    let host = conn
        .tunnel_authority
        .clone()
        .or_else(|| req.headers().get(http::header::HOST).and_then(|v| v.to_str().ok()).map(str::to_string))
        .map(|h| routing::host_only(&h));
    let tls = conn.scheme == "https";
    tokio::spawn(async move {
        match hyper::upgrade::on(req).await {
            Ok(upgraded) => {
                let stream = amqp::ws::bridge(TokioIo::new(upgraded));
                amqp::serve(stream, broker, amqp::ConnInfo { host, tls, websocket: true }).await;
            }
            Err(e) => tracing::debug!(error = %e, "WebSocket upgrade failed"),
        }
    });
    http::Response::builder()
        .status(http::StatusCode::SWITCHING_PROTOCOLS)
        .header("upgrade", "websocket")
        .header("connection", "Upgrade")
        .header("sec-websocket-accept", amqp::ws::accept_key(&key))
        .header("sec-websocket-protocol", "AMQPWSB10")
        .body(Full::new(Bytes::new()))
        .expect("static response")
}

async fn serve_http<I>(io: I, conn: ConnInfo, ctx: ServeContext)
where
    I: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let service = service_fn(move |req: http::Request<Incoming>| {
        let ctx = ctx.clone();
        let conn = conn.clone();
        async move { Ok::<_, Infallible>(handle_request(req, conn, ctx).await) }
    });
    let result = hyper::server::conn::http1::Builder::new()
        .keep_alive(true)
        .serve_connection(TokioIo::new(io), service)
        .with_upgrades()
        .await;
    if let Err(e) = result {
        tracing::debug!(error = %e, "connection ended with an error");
    }
}

fn plain(status: http::StatusCode, text: &str) -> HyperResponse {
    http::Response::builder()
        .status(status)
        .header("content-type", "text/plain; charset=utf-8")
        .body(Full::new(Bytes::from(text.to_string())))
        .expect("static response")
}

async fn handle_request(req: http::Request<Incoming>, conn: ConnInfo, ctx: ServeContext) -> HyperResponse {
    if req.method() == http::Method::CONNECT {
        return open_tunnel(req, ctx);
    }
    let mut conn = conn;
    // Absolute-form request line: a plain-HTTP proxy request (`GET http://host/...`).
    if let Some(authority) = req.uri().authority().map(|a| a.to_string()) {
        if req.uri().scheme().is_some() {
            let host = routing::host_only(&authority);
            if !routing::is_emulated_host(&host) {
                return refused_host(&host);
            }
            conn.tunnel_authority = Some(authority);
        }
    }
    let wants_websocket = req.headers().get(http::header::UPGRADE).and_then(|v| v.to_str().ok()).is_some_and(|v| v.eq_ignore_ascii_case("websocket"));
    if wants_websocket && crate::streams::is_amqp_websocket_path(req.uri().path()) {
        if let Some(broker) = crate::streams::amqp_broker(ctx.router.engine()) {
            return amqp_websocket(req, &conn, broker);
        }
    }
    let is_head = req.method() == http::Method::HEAD;
    let (parts, body) = req.into_parts();
    let limit = max_body_bytes();
    let body = match http_body_util::Limited::new(body, limit).collect().await {
        Ok(collected) => collected.to_bytes(),
        Err(e) if e.is::<http_body_util::LengthLimitError>() => {
            return plain(
                http::StatusCode::PAYLOAD_TOO_LARGE,
                &format!("The request body is larger than {limit} bytes, the most the emulator reads. Set {MAX_BODY_ENV} (in MiB) to raise it."),
            )
        }
        Err(e) => return plain(http::StatusCode::BAD_REQUEST, &format!("could not read the request body: {e}")),
    };
    let resp = ctx.router.dispatch(http::Request::from_parts(parts, body), &conn).await;
    let (mut parts, body) = resp.into_parts();
    if is_head {
        // Keep the Content-Length the service reported for the resource.
        if !parts.headers.contains_key(http::header::CONTENT_LENGTH) {
            if let Ok(v) = body.len().to_string().parse() {
                parts.headers.insert(http::header::CONTENT_LENGTH, v);
            }
        }
        return http::Response::from_parts(parts, Full::new(Bytes::new()));
    }
    http::Response::from_parts(parts, Full::new(body))
}

/// Environment variable setting the largest request body read, in MiB.
pub const MAX_BODY_ENV: &str = "EMULATOR_MAX_BODY_MB";
/// The default: more than any single request Azure's SDKs send by default (they
/// split large uploads into blocks), while every body is held in memory.
const DEFAULT_MAX_BODY_MB: usize = 512;

/// The largest request body the emulator reads, in bytes.
pub fn max_body_bytes() -> usize {
    static LIMIT: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    *LIMIT.get_or_init(|| {
        let mb = std::env::var(MAX_BODY_ENV).ok().and_then(|v| v.trim().parse::<usize>().ok()).filter(|v| *v > 0).unwrap_or(DEFAULT_MAX_BODY_MB);
        mb.saturating_mul(1024 * 1024)
    })
}

fn refused_host(host: &str) -> HyperResponse {
    plain(
        http::StatusCode::FORBIDDEN,
        &format!(
            "The Azure emulator only serves Azure endpoints; it refuses to reach '{host}'. \
             Exclude that host from HTTPS_PROXY (NO_PROXY) if your code needs it."
        ),
    )
}

fn open_tunnel(req: http::Request<Incoming>, ctx: ServeContext) -> HyperResponse {
    let Some(authority) = req.uri().authority().map(|a| a.to_string()) else {
        return plain(http::StatusCode::BAD_REQUEST, "CONNECT needs a host:port target");
    };
    let host = routing::host_only(&authority);
    if !routing::is_emulated_host(&host) {
        return refused_host(&host);
    }
    let port: u16 = authority.rsplit(':').next().and_then(|p| p.parse().ok()).unwrap_or(443);
    let shown = if port == 443 || port == 80 { host.clone() } else { authority.clone() };
    tokio::spawn(async move {
        match hyper::upgrade::on(req).await {
            Ok(upgraded) => {
                let io = TokioIo::new(upgraded);
                let conn = ConnInfo {
                    role: ListenerRole::Main,
                    scheme: if port == 80 { "http" } else { "https" },
                    tunnel_authority: Some(shown),
                };
                let broker = if port == 5671 || port == 5672 { crate::streams::amqp_broker(ctx.router.engine()) } else { None };
                if let Some(broker) = broker {
                    serve_amqp_stream(io, broker, ctx.tls.clone()).await;
                } else if port == 80 {
                    serve_http(io, conn, ctx).await;
                } else {
                    match TlsAcceptor::from(ctx.tls.clone()).accept(io).await {
                        Ok(tls) => serve_http(tls, conn, ctx).await,
                        Err(e) => tracing::debug!(error = %e, host = %host, "TLS handshake in tunnel failed"),
                    }
                }
            }
            Err(e) => tracing::debug!(error = %e, "CONNECT upgrade failed"),
        }
    });
    http::Response::builder().status(200).body(Full::new(Bytes::new())).expect("static response")
}

/// What `serve` bound.
#[derive(Debug, Clone)]
pub struct Bound {
    pub main: SocketAddr,
    pub endpoints: Endpoints,
}

/// Bind every listener and publish the endpoints to the router.
pub async fn bind_all(
    ctx: &ServeContext,
    settings: &Settings,
) -> std::io::Result<(Bound, Vec<(TcpListener, ListenerRole)>)> {
    let mut main = bind_loopback_pair(settings.bind, settings.port).await?;
    let main_addr = main[0].local_addr()?;
    let mut listeners: Vec<(TcpListener, ListenerRole)> = main.drain(..).map(|l| (l, ListenerRole::Main)).collect();
    let host = if settings.bind.is_unspecified() { "127.0.0.1".to_string() } else { settings.bind.to_string() };
    let mut endpoints = Endpoints { main_authority: format!("{host}:{}", main_addr.port()), ..Default::default() };
    if settings.compat_ports {
        for (port, key) in [(10000u16, RouteKey::Blob), (10001, RouteKey::Queue), (10002, RouteKey::Table), (8081, RouteKey::Cosmos)] {
            match bind_loopback_pair(settings.bind, port).await {
                Ok(ls) => {
                    match key {
                        RouteKey::Blob => endpoints.blob_port = Some(port),
                        RouteKey::Queue => endpoints.queue_port = Some(port),
                        RouteKey::Table => endpoints.table_port = Some(port),
                        _ => endpoints.cosmos_port = Some(port),
                    }
                    listeners.extend(ls.into_iter().map(|l| (l, ListenerRole::Dedicated(key))));
                }
                Err(e) => tracing::warn!(port, service = key.as_str(), error = %e, "compatibility port unavailable; skipping it"),
            }
        }
    }
    let mut amqp_listeners = vec![];
    if settings.compat_ports && crate::streams::amqp_broker(ctx.router.engine()).is_some() {
        for port in [5672u16, 5671] {
            match bind_loopback_pair(settings.bind, port).await {
                Ok(ls) => {
                    if port == 5672 {
                        endpoints.amqp_port = Some(port);
                    } else {
                        endpoints.amqps_port = Some(port);
                    }
                    amqp_listeners.extend(ls);
                }
                Err(e) => tracing::warn!(port, error = %e, "AMQP port unavailable; skipping it"),
            }
        }
    }
    ctx.router.set_endpoints(endpoints.clone());
    *ctx.amqp_listeners.lock() = amqp_listeners;
    Ok((Bound { main: main_addr, endpoints }, listeners))
}

/// Bind `addr:port`; for the IPv4 loopback also `[::1]` on the same port, so
/// clients that resolve `localhost` to IPv6 first (Windows, macOS) connect at
/// once instead of waiting for the IPv6 attempt to fail. The IPv6 twin is
/// best-effort: a machine without IPv6 keeps the IPv4 listener alone.
async fn bind_loopback_pair(addr: std::net::IpAddr, port: u16) -> std::io::Result<Vec<TcpListener>> {
    let first = TcpListener::bind((addr, port)).await?;
    let bound_port = first.local_addr()?.port();
    let mut out = vec![first];
    if addr == std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST) {
        match TcpListener::bind((std::net::Ipv6Addr::LOCALHOST, bound_port)).await {
            Ok(l) => out.push(l),
            Err(e) => tracing::debug!(port = bound_port, error = %e, "no IPv6 loopback listener"),
        }
    }
    Ok(out)
}

/// Start accepting on everything `bind_all` bound.
pub fn start_listeners(listeners: Vec<(TcpListener, ListenerRole)>, ctx: &ServeContext) {
    for (listener, role) in listeners {
        tokio::spawn(accept_loop(listener, role, ctx.clone()));
    }
    let amqp = std::mem::take(&mut *ctx.amqp_listeners.lock());
    if let Some(broker) = crate::streams::amqp_broker(ctx.router.engine()) {
        for l in amqp {
            tokio::spawn(amqp_accept_loop(l, broker.clone(), ctx.clone()));
        }
    }
}

/// Write `<home>/<port>/emulator_credentials`: environment-variable lines that
/// `EnvironmentCredential` / `DefaultAzureCredential` read as they are.
pub fn write_credentials_file(router: &MultiServiceRouter, port: u16) -> Option<std::path::PathBuf> {
    let dir = crate::config::home_dir().join(port.to_string());
    std::fs::create_dir_all(&dir).ok()?;
    let creds = router.authenticator().client_credentials();
    let ep = router.endpoints();
    let ca = crate::config::home_dir().join("ca.pem");
    let text = format!(
        "# Azure Emulator credentials for the emulator on port {port}. Valid for this run only.\n\
         AZURE_TENANT_ID={}\nAZURE_CLIENT_ID={}\nAZURE_CLIENT_SECRET={}\nAZURE_AUTHORITY_HOST=https://{}\n\
         AZURE_SUBSCRIPTION_ID={}\nAZURE_EMULATOR_ENDPOINT=https://{}\nREQUESTS_CA_BUNDLE={}\nSSL_CERT_FILE={}\n",
        creds.tenant_id,
        creds.client_id,
        creds.client_secret,
        ep.main_authority,
        crate::EMULATOR_SUBSCRIPTION_ID,
        ep.main_authority,
        ca.display(),
        ca.display(),
    );
    let path = dir.join("emulator_credentials");
    std::fs::write(&path, text).ok()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
    }
    Some(path)
}

/// Serve until Ctrl-C / SIGTERM or the idle timeout.
pub async fn serve_until_shutdown(router: Arc<MultiServiceRouter>, settings: Settings) -> Result<(), String> {
    crate::internal::set_router(&router);
    let ctx = ServeContext::new(router.clone());
    let (bound, listeners) = bind_all(&ctx, &settings)
        .await
        .map_err(|e| format!("could not bind {}:{}: {e}", settings.bind, settings.port))?;
    let creds_path = write_credentials_file(&router, bound.main.port());
    for w in &settings.warnings {
        eprintln!("warning: {w}");
    }
    print_banner(&router, &bound, &settings, creds_path.as_deref());
    start_listeners(listeners, &ctx);
    let idle = router.idle_clock().clone();
    let idle_wait = async move {
        match settings.idle_timeout {
            Some(limit) => loop {
                let idle_for = idle.idle();
                if idle_for >= limit {
                    eprintln!("no API call for {}s; exiting (--idle-timeout)", limit.as_secs());
                    return;
                }
                tokio::time::sleep(limit - idle_for).await;
            },
            None => std::future::pending::<()>().await,
        }
    };
    tokio::select! {
        _ = shutdown_signal() => {}
        _ = idle_wait => {}
    }
    router.stats().write_to_home();
    Ok(())
}

async fn shutdown_signal() {
    #[cfg(unix)]
    {
        let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).expect("SIGTERM handler");
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = term.recv() => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

fn print_banner(router: &MultiServiceRouter, bound: &Bound, settings: &Settings, creds: Option<&std::path::Path>) {
    let ep = &bound.endpoints;
    let ca = crate::config::home_dir().join("ca.pem");
    let mut lines = vec![
        "Azure Emulator is ready.".to_string(),
        format!("  Endpoint:        https://{} (also plain http)", ep.main_authority),
        format!("  Proxy mode:      HTTPS_PROXY=http://{}", ep.main_authority),
        format!("  Trust this CA:   {}", ca.display()),
        format!("  Authentication:  {}", if settings.authentication { "on" } else { "off" }),
    ];
    if let Some(path) = creds {
        lines.push(format!("  Credentials:     {} (source it, then use DefaultAzureCredential)", path.display()));
    }
    for (name, port) in [("Blob", ep.blob_port), ("Queue", ep.queue_port), ("Table", ep.table_port), ("Cosmos DB", ep.cosmos_port), ("AMQP", ep.amqp_port), ("AMQP (TLS)", ep.amqps_port)] {
        if let Some(p) = port {
            lines.push(format!("  {name:<16} port {p} (compatibility)"));
        }
    }
    lines.push(format!("  Services:        {}", router.service_names().join(", ")));
    lines.push(format!(
        "  Usage stats:     {} (kept locally, never transmitted; -t off to disable)",
        if settings.telemetry { "on" } else { "off" }
    ));
    lines.push("  Admin:           GET /__admin/health, /__admin/info".to_string());
    lines.push(format!("  Request console: http://{}/__admin/console (open in a browser)", ep.main_authority));
    eprintln!("{}", lines.join("\n"));
}
