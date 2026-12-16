// SPDX-License-Identifier: CC0-1.0

//! Where webhook calls may go, and the HTTP clients that make them.
//!
//! Event Grid calls webhooks over the network (the validation handshake and
//! every delivery), so a subscription's URL decides where the emulator sends a
//! request. These rules keep that from reaching what it should not:
//!
//! * the host is resolved once; link-local addresses (the cloud instance
//!   metadata endpoints, `169.254.0.0/16`, `fe80::/10`, `fd00:ec2::254`),
//!   unspecified, broadcast and multicast addresses are refused, and the
//!   request then goes to exactly the addresses that were checked, so a second
//!   DNS answer cannot redirect it;
//! * redirects are not followed (Event Grid does not follow them either);
//! * TLS certificates are verified, except for hosts on loopback or a private
//!   network, where local test servers use self-signed certificates.

use std::net::{IpAddr, SocketAddr, ToSocketAddrs};
use std::time::Duration;

/// A checked webhook destination.
#[derive(Debug, Clone)]
pub struct Target {
    host: String,
    addrs: Vec<SocketAddr>,
    /// Every address is on loopback or a private network.
    local: bool,
    /// The host is an IP literal: nothing to pin.
    literal: bool,
}

/// Addresses a webhook may never reach.
pub fn forbidden(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(v4) => v4.is_link_local() || v4.is_unspecified() || v4.is_broadcast() || v4.is_multicast(),
        IpAddr::V6(v6) => {
            let s = v6.segments();
            (s[0] & 0xffc0) == 0xfe80 // link-local
                || v6.is_unspecified()
                || v6.is_multicast()
                || v6 == std::net::Ipv6Addr::new(0xfd00, 0xec2, 0, 0, 0, 0, 0, 0x254) // AWS instance metadata
        }
    }
}

fn local(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(v4) => v4.is_loopback() || v4.is_private(),
        IpAddr::V6(v6) => v6.is_loopback() || (v6.segments()[0] & 0xfe00) == 0xfc00,
    }
}

/// Resolve and check `url` (blocking: it may query DNS).
pub fn check(url: &url::Url) -> Result<Target, String> {
    if url.scheme() != "http" && url.scheme() != "https" {
        return Err(format!("A webhook URL must be http or https, not '{}'.", url.scheme()));
    }
    let host = url.host_str().ok_or("The webhook URL has no host.")?.trim_start_matches('[').trim_end_matches(']').to_string();
    let port = url.port_or_known_default().unwrap_or(443);
    let literal = host.parse::<IpAddr>().is_ok();
    let addrs: Vec<SocketAddr> = (host.as_str(), port)
        .to_socket_addrs()
        .map_err(|e| format!("The webhook host '{host}' could not be resolved: {e}"))?
        .collect();
    if addrs.is_empty() {
        return Err(format!("The webhook host '{host}' has no addresses."));
    }
    if let Some(bad) = addrs.iter().find(|a| forbidden(a.ip())) {
        return Err(format!(
            "The webhook host '{host}' resolves to {}, a link-local or metadata address the emulator does not call.",
            bad.ip()
        ));
    }
    let local = addrs.iter().all(|a| local(a.ip()));
    Ok(Target { host, addrs, local, literal })
}

/// The async client for one checked target.
pub fn client(t: &Target) -> Result<reqwest::Client, String> {
    let mut b = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(30))
        .redirect(reqwest::redirect::Policy::none())
        .danger_accept_invalid_certs(t.local);
    if !t.literal {
        b = b.resolve_to_addrs(&t.host, &t.addrs);
    }
    b.build().map_err(|e| e.to_string())
}

/// The blocking client for one checked target (the validation handshake).
pub fn blocking_client(t: &Target) -> Result<reqwest::blocking::Client, String> {
    let mut b = reqwest::blocking::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(30))
        .redirect(reqwest::redirect::Policy::none())
        .danger_accept_invalid_certs(t.local);
    if !t.literal {
        b = b.resolve_to_addrs(&t.host, &t.addrs);
    }
    b.build().map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn check_str(u: &str) -> Result<Target, String> {
        check(&url::Url::parse(u).unwrap())
    }

    #[test]
    fn metadata_and_link_local_are_refused() {
        for u in [
            "http://169.254.169.254/metadata/instance",
            "http://169.254.10.1/x",
            "http://[fe80::1]/x",
            "http://[fd00:ec2::254]/latest",
            "http://[::ffff:169.254.169.254]/x",
            "http://0.0.0.0/x",
        ] {
            assert!(check_str(u).unwrap_err().contains("link-local"), "{u}");
        }
        assert!(check_str("ftp://127.0.0.1/x").is_err());
    }

    #[test]
    fn local_servers_are_allowed_without_certificate_checks() {
        for u in ["http://127.0.0.1:8080/hook", "https://localhost:8443/hook", "http://10.0.0.5/hook", "http://[::1]:9000/hook"] {
            let t = check_str(u).unwrap();
            assert!(t.local, "{u}");
        }
        assert!(!check_str("https://8.8.8.8/hook").unwrap().local);
    }
}
