//! Pinned DNS resolution for requests to user-supplied URLs.
use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs};
use std::sync::Arc;
use tokio::sync::Semaphore;

pub struct CheckedResolver {
    private_hosts: Vec<String>,
    lookups: Arc<Semaphore>,
}

impl CheckedResolver {
    pub fn new(private_hosts: Vec<String>) -> Self {
        Self {
            private_hosts,
            lookups: Arc::new(Semaphore::new(4)),
        }
    }
}

impl Resolve for CheckedResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let slots = self.lookups.clone();
        let host = name.as_str().to_owned();
        let private = host_allowlisted(&host, &self.private_hosts);
        Box::pin(async move {
            let permit = slots.acquire_owned().await?;
            // Native resolution preserves split DNS on macOS and Linux. A cancelled
            // request cannot interrupt getaddrinfo, so the resolver thread owns its
            // permit until exit and never occupies the auth store's blocking pool.
            let (send, recv) = tokio::sync::oneshot::channel();
            std::thread::Builder::new()
                .name("rex-dns".into())
                .spawn(move || {
                    let _permit = permit;
                    let result = (host.as_str(), 0).to_socket_addrs().and_then(|addresses| {
                        let addresses: Vec<SocketAddr> = addresses.collect();
                        if addresses.is_empty()
                            || !addresses
                                .iter()
                                .all(|a| permitted_ip(a.ip(), &host, private))
                        {
                            return Err(io::Error::new(
                                io::ErrorKind::PermissionDenied,
                                "no permitted destination",
                            ));
                        }
                        Ok(addresses)
                    });
                    let _ = send.send(result);
                })?;
            let addresses = recv.await??;
            Ok(Box::new(addresses.into_iter()) as Addrs)
        })
    }
}

pub fn host_allowlisted(host: &str, allowed: &[String]) -> bool {
    let clean = |s: &str| {
        s.trim()
            .trim_end_matches('.')
            .trim_matches(['[', ']'])
            .to_ascii_lowercase()
    };
    allowed
        .iter()
        .any(|entry| clean(entry.strip_prefix("http://").unwrap_or(entry)) == clean(host))
}

pub fn permitted_ip(ip: IpAddr, host: &str, allow_private: bool) -> bool {
    if !is_blocked_ip(ip) {
        return true;
    }
    if !allow_private {
        return false;
    }
    let ip = match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(ip),
        v4 => v4,
    };
    if ip.is_loopback() {
        return host.trim_end_matches('.').eq_ignore_ascii_case("localhost")
            || host
                .trim_matches(['[', ']'])
                .parse::<IpAddr>()
                .is_ok_and(|ip| ip.is_loopback());
    }
    match ip {
        IpAddr::V4(ip) => {
            ip.is_private() || (ip.octets()[0] == 100 && (64..128).contains(&ip.octets()[1]))
        }
        IpAddr::V6(ip) => ip.segments()[0] & 0xfe00 == 0xfc00,
    }
}

/// Returns `true` if `ip` is loopback, private, link-local, CGNAT, multicast, unspecified, or reserved.
pub fn is_blocked_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_blocked_v4(v4),
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_blocked_v4(mapped);
            }
            is_blocked_v6(v6)
        }
    }
}

fn is_blocked_v4(v4: Ipv4Addr) -> bool {
    let o = v4.octets();
    let is_cgnat = o[0] == 100 && (64..=127).contains(&o[1]);
    let is_benchmark = o[0] == 198 && (o[1] == 18 || o[1] == 19);
    v4.is_loopback()
        || v4.is_private()
        || v4.is_link_local()
        || v4.is_unspecified()
        || v4.is_broadcast()
        || v4.is_multicast()
        || v4.is_documentation()
        || is_cgnat
        || is_benchmark
        || matches!(o, [192, 0, 0, _] | [192, 88, 99, _])
        || o[0] == 0
        || o[0] >= 240
}

fn is_blocked_v6(v6: Ipv6Addr) -> bool {
    // Accept ordinary global unicast. Special-use, transitional and documentation
    // prefixes in the IANA IPv6 registry require explicit operator opt-in.
    let [first, second, ..] = v6.segments();
    !(0x2000..0x4000).contains(&first)
        || (first == 0x2001 && (second <= 0x01ff || second == 0x0db8))
        || first == 0x2002
        || (first == 0x3fff && second < 0x1000)
}
