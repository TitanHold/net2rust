use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, ToSocketAddrs, UdpSocket};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use net2rust_core::{NetError, NetResult};

/// Maximum WHOIS TCP:43 response payload (512 KiB).
const MAX_WHOIS_BYTES: u64 = 512 * 1024;
/// Maximum HTTP RDAP JSON payload (2 MiB).
const MAX_RDAP_BYTES: usize = 2 * 1024 * 1024;

/// Returns `true` only if `ip` is a globally routable public IP address (blocking loopback,
/// RFC 1918 private, CGNAT, link-local/IMDS, ULA, multicast, reserved, IPv4-mapped, and NAT64 non-public IPs).
pub fn is_public_routable_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_public_ipv4(v4),
        IpAddr::V6(v6) => is_public_ipv6(v6),
    }
}

fn is_public_ipv4(v4: Ipv4Addr) -> bool {
    let [a, b, c, _d] = v4.octets();
    if a == 0 // 0.0.0.0/8 unspecified/current network
        || a == 10 // 10.0.0.0/8 private
        || (a == 100 && (64..=127).contains(&b)) // 100.64.0.0/10 CGNAT
        || a == 127 // 127.0.0.0/8 loopback
        || (a == 169 && b == 254) // 169.254.0.0/16 link-local & cloud IMDS
        || (a == 172 && (16..=31).contains(&b)) // 172.16.0.0/12 private
        || (a == 192 && b == 0 && c == 0) // 192.0.0.0/24 IETF protocol assignments
        || (a == 192 && b == 0 && c == 2) // 192.0.2.0/24 TEST-NET-1
        || (a == 192 && b == 168) // 192.168.0.0/16 private
        || (a == 198 && (b == 18 || b == 19)) // 198.18.0.0/15 benchmarking
        || (a == 198 && b == 51 && c == 100) // 198.51.100.0/24 TEST-NET-2
        || (a == 203 && b == 0 && c == 113) // 203.0.113.0/24 TEST-NET-3
        || a >= 224
    // 224.0.0.0/4 multicast + 240.0.0.0/4 reserved/broadcast
    {
        return false;
    }
    true
}

fn is_public_ipv6(v6: Ipv6Addr) -> bool {
    if v6.is_unspecified() || v6.is_loopback() {
        return false;
    }
    if let Some(mapped) = v6.to_ipv4_mapped() {
        return is_public_ipv4(mapped);
    }
    let segs = v6.segments();
    // IPv4-compatible ::/96
    if segs[0..6] == [0, 0, 0, 0, 0, 0] {
        let embedded = Ipv4Addr::new(
            (segs[6] >> 8) as u8,
            (segs[6] & 0xff) as u8,
            (segs[7] >> 8) as u8,
            (segs[7] & 0xff) as u8,
        );
        return is_public_ipv4(embedded);
    }
    // NAT64 well-known (64:ff9b::/96) and local-use (64:ff9b:1::/48)
    if segs[0] == 0x0064 && segs[1] == 0xff9b && (segs[2..6] == [0, 0, 0, 0] || segs[2] == 0x0001) {
        let embedded = Ipv4Addr::new(
            (segs[6] >> 8) as u8,
            (segs[6] & 0xff) as u8,
            (segs[7] >> 8) as u8,
            (segs[7] & 0xff) as u8,
        );
        return is_public_ipv4(embedded);
    }
    // ULA fc00::/7, link-local fe80::/10, deprecated site-local fec0::/10, multicast ff00::/8
    if (segs[0] & 0xfe00) == 0xfc00
        || (segs[0] & 0xffc0) == 0xfe80
        || (segs[0] & 0xffc0) == 0xfec0
        || (segs[0] & 0xff00) == 0xff00
    {
        return false;
    }
    // Documentation 2001:db8::/32 and discard 100::/64
    if (segs[0] == 0x2001 && segs[1] == 0x0db8) || (segs[0] == 0x0100 && segs[1..4] == [0, 0, 0]) {
        return false;
    }
    true
}

fn validate_public_hostname_or_ip(raw_host: &str) -> NetResult<()> {
    let trimmed = raw_host.trim();
    if trimmed.is_empty()
        || trimmed.len() > 253
        || trimmed
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || matches!(c, '/' | '\\' | '@' | '?' | '#'))
    {
        return Err(NetError::InvalidInput(format!(
            "SSRF refusal: invalid referral host '{raw_host}'"
        )));
    }

    let unbracketed = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed);
    if let Ok(ip) = unbracketed.parse::<IpAddr>() {
        if !is_public_routable_ip(ip) {
            return Err(NetError::InvalidInput(format!(
                "SSRF refusal: non-public IP referral target '{ip}'"
            )));
        }
        return Ok(());
    }

    let lower = unbracketed.trim_end_matches('.').to_ascii_lowercase();
    if lower.is_empty()
        || lower == "localhost"
        || lower.ends_with(".localhost")
        || lower.ends_with(".local")
        || lower.ends_with(".internal")
        || lower.ends_with(".home.arpa")
        || !lower.contains('.')
    {
        return Err(NetError::InvalidInput(format!(
            "SSRF refusal: disallowed internal or unqualified referral host '{raw_host}'"
        )));
    }
    // Reject non-canonical numeric/octal/hex IPv4 shorthands (e.g. 0177.0.0.1, 0x7f.1)
    let all_numeric_labels = lower.split('.').all(|lbl| {
        !lbl.is_empty()
            && (lbl.chars().all(|c| c.is_ascii_digit())
                || lbl
                    .strip_prefix("0x")
                    .is_some_and(|hex| !hex.is_empty() && hex.chars().all(|c| c.is_ascii_hexdigit())))
    });
    if all_numeric_labels {
        return Err(NetError::InvalidInput(format!(
            "SSRF refusal: non-canonical numeric IP referral host '{raw_host}'"
        )));
    }
    Ok(())
}

/// Validates a WHOIS referral target (`host`, `port`) against SSRF and arbitrary port probing.
pub fn validate_whois_referral_target(host: &str, port: u16) -> NetResult<()> {
    if port != 43 {
        return Err(NetError::InvalidInput(format!(
            "SSRF refusal: WHOIS referral port must be 43 (got {port} for '{host}')"
        )));
    }
    validate_public_hostname_or_ip(host)
}

/// Validates an RDAP referral URL against SSRF (scheme, userinfo, port, and host/IP checks).
pub fn validate_rdap_referral_url(url: &str) -> NetResult<()> {
    let trimmed = url.trim();
    let rest = if let Some(r) = trimmed.strip_prefix("https://") {
        r
    } else if let Some(r) = trimmed.strip_prefix("http://") {
        r
    } else {
        return Err(NetError::InvalidInput(format!(
            "SSRF refusal: RDAP referral URL must use http:// or https:// ('{url}')"
        )));
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return Err(NetError::InvalidInput(format!(
            "SSRF refusal: invalid RDAP referral authority in '{url}'"
        )));
    }
    let (host, port_opt) = if let Some(after_open) = authority.strip_prefix('[') {
        let Some((ipv6, remainder)) = after_open.split_once(']') else {
            return Err(NetError::InvalidInput(format!(
                "SSRF refusal: malformed IPv6 host in RDAP URL '{url}'"
            )));
        };
        let port = if remainder.is_empty() {
            None
        } else if let Some(p_str) = remainder.strip_prefix(':') {
            let p = p_str
                .parse::<u16>()
                .map_err(|_| NetError::InvalidInput(format!("SSRF refusal: invalid port in RDAP URL '{url}'")))?;
            Some(p)
        } else {
            return Err(NetError::InvalidInput(format!(
                "SSRF refusal: malformed authority in RDAP URL '{url}'"
            )));
        };
        (format!("[{ipv6}]"), port)
    } else if let Some((h, p_str)) = authority.rsplit_once(':') {
        let p = p_str
            .parse::<u16>()
            .map_err(|_| NetError::InvalidInput(format!("SSRF refusal: invalid port in RDAP URL '{url}'")))?;
        (h.to_string(), Some(p))
    } else {
        (authority.to_string(), None)
    };

    if let Some(p) = port_opt
        && p != 80
        && p != 443
    {
        return Err(NetError::InvalidInput(format!(
            "SSRF refusal: RDAP referral port {p} is not permitted in '{url}'"
        )));
    }
    validate_public_hostname_or_ip(&host)
}

struct PublicOnlyResolver;

impl ureq::Resolver for PublicOnlyResolver {
    fn resolve(&self, netloc: &str) -> std::io::Result<Vec<SocketAddr>> {
        let addrs: Vec<SocketAddr> = netloc.to_socket_addrs()?.collect();
        if addrs.is_empty() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                format!("no addresses resolved for '{netloc}'"),
            ));
        }
        let mut public_addrs = Vec::with_capacity(addrs.len());
        for addr in addrs {
            if !is_public_routable_ip(addr.ip()) {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    format!("SSRF refusal: '{netloc}' resolved to non-public IP {}", addr.ip()),
                ));
            }
            public_addrs.push(addr);
        }
        Ok(public_addrs)
    }
}

/// Synchronous TCP:43 WHOIS transport abstraction.
pub trait WhoisTransport: Send + Sync {
    fn query_whois(&self, server: &str, port: u16, query: &str, timeout: Duration) -> NetResult<String>;
}

/// Synchronous HTTP/HTTPS RDAP JSON transport abstraction.
pub trait RdapTransport: Send + Sync {
    fn get_rdap_json(&self, url: &str, timeout: Duration) -> NetResult<RdapHttpResponse>;
}

#[derive(Debug, Clone)]
pub struct RdapHttpResponse {
    pub final_url: String,
    pub status: u16,
    pub body: serde_json::Value,
}

/// Synchronous UDP/TCP RFC 1035 DNS wire transport abstraction.
pub trait DnsTransport: Send + Sync {
    fn exchange(&self, server: SocketAddr, query_packet: &[u8], use_tcp: bool, timeout: Duration)
    -> NetResult<Vec<u8>>;
}

/// Standard TCP:43 WHOIS client using `std::net::TcpStream` with optional localhost overrides.
#[derive(Debug, Clone, Default)]
pub struct StdWhoisTransport {
    pub endpoint_overrides: HashMap<String, SocketAddr>,
}

impl StdWhoisTransport {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_override(mut self, host_or_host_port: impl Into<String>, addr: SocketAddr) -> Self {
        self.endpoint_overrides
            .insert(host_or_host_port.into().to_ascii_lowercase(), addr);
        self
    }

    fn resolve_target(&self, server: &str, port: u16) -> NetResult<SocketAddr> {
        let host_port = format!("{}:{}", server.to_ascii_lowercase(), port);
        if let Some(addr) = self.endpoint_overrides.get(&host_port) {
            return Ok(*addr);
        }
        let host_only = server.to_ascii_lowercase();
        if let Some(addr) = self.endpoint_overrides.get(&host_only) {
            return Ok(*addr);
        }
        validate_whois_referral_target(server, port)?;
        let addrs: Vec<SocketAddr> = (server, port)
            .to_socket_addrs()
            .map_err(|e| NetError::NetworkError(format!("WHOIS DNS resolution failed for {server}:{port}: {e}")))?
            .collect();
        if addrs.is_empty() {
            return Err(NetError::NetworkError(format!(
                "no socket addresses resolved for {server}:{port}"
            )));
        }
        for addr in &addrs {
            if !is_public_routable_ip(addr.ip()) {
                return Err(NetError::InvalidInput(format!(
                    "SSRF refusal: WHOIS target {server}:{port} resolved to non-public IP {}",
                    addr.ip()
                )));
            }
        }
        Ok(addrs[0])
    }
}

impl WhoisTransport for StdWhoisTransport {
    fn query_whois(&self, server: &str, port: u16, query: &str, timeout: Duration) -> NetResult<String> {
        let addr = self.resolve_target(server, port)?;
        let mut stream = TcpStream::connect_timeout(&addr, timeout)
            .map_err(|e| NetError::NetworkError(format!("WHOIS connect {server}:{port} ({addr}) failed: {e}")))?;
        stream.set_read_timeout(Some(timeout))?;
        stream.set_write_timeout(Some(timeout))?;

        let line = format!("{query}\r\n");
        stream.write_all(line.as_bytes())?;
        stream.flush()?;

        let mut buf = Vec::new();
        stream.take(MAX_WHOIS_BYTES).read_to_end(&mut buf)?;
        Ok(String::from_utf8_lossy(&buf).into_owned())
    }
}

/// Standard HTTP/HTTPS RDAP client built on `ureq 2.12` with optional base-URL overrides.
#[derive(Debug, Clone, Default)]
pub struct UreqRdapTransport {
    pub base_url_overrides: HashMap<String, String>,
}

impl UreqRdapTransport {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_base_override(
        mut self,
        original_prefix: impl Into<String>,
        replacement_prefix: impl Into<String>,
    ) -> Self {
        self.base_url_overrides
            .insert(original_prefix.into(), replacement_prefix.into());
        self
    }

    fn rewrite_url(&self, url: &str) -> (String, bool) {
        for (prefix, replacement) in &self.base_url_overrides {
            if let Some(rest) = url.strip_prefix(prefix.as_str()) {
                return (format!("{replacement}{rest}"), true);
            }
        }
        (url.to_string(), false)
    }
}

impl RdapTransport for UreqRdapTransport {
    fn get_rdap_json(&self, url: &str, timeout: Duration) -> NetResult<RdapHttpResponse> {
        let (target_url, overridden) = self.rewrite_url(url);
        let mut builder = ureq::AgentBuilder::new()
            .timeout(timeout)
            .redirects(5)
            .user_agent("net2rust-osint/0.1");
        if !overridden {
            validate_rdap_referral_url(&target_url)?;
            builder = builder.resolver(PublicOnlyResolver);
        }
        let agent = builder.build();

        let resp = agent
            .get(&target_url)
            .set("Accept", "application/rdap+json, application/json")
            .call()
            .map_err(|e| NetError::NetworkError(format!("RDAP request '{target_url}' failed: {e}")))?;

        let status = resp.status();
        let final_url = resp.get_url().to_string();
        let mut raw = Vec::new();
        resp.into_reader()
            .take((MAX_RDAP_BYTES + 1) as u64)
            .read_to_end(&mut raw)?;
        if raw.len() > MAX_RDAP_BYTES {
            return Err(NetError::ParseError(format!(
                "RDAP response from '{final_url}' exceeded {MAX_RDAP_BYTES} bytes"
            )));
        }

        let body: serde_json::Value = serde_json::from_slice(&raw)
            .map_err(|e| NetError::ParseError(format!("invalid RDAP JSON from '{final_url}': {e}")))?;

        Ok(RdapHttpResponse {
            final_url,
            status,
            body,
        })
    }
}

/// Standard UDP/TCP DNS wire transport using `std::net`.
#[derive(Debug, Clone, Default)]
pub struct StdDnsTransport {
    pub server_overrides: HashMap<SocketAddr, SocketAddr>,
}

impl StdDnsTransport {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_override(mut self, logical: SocketAddr, actual: SocketAddr) -> Self {
        self.server_overrides.insert(logical, actual);
        self
    }

    fn effective_server(&self, server: SocketAddr) -> SocketAddr {
        self.server_overrides.get(&server).copied().unwrap_or(server)
    }
}

impl DnsTransport for StdDnsTransport {
    fn exchange(
        &self,
        server: SocketAddr,
        query_packet: &[u8],
        use_tcp: bool,
        timeout: Duration,
    ) -> NetResult<Vec<u8>> {
        let target = self.effective_server(server);
        if use_tcp {
            let mut stream = TcpStream::connect_timeout(&target, timeout)
                .map_err(|e| NetError::NetworkError(format!("DNS TCP connect {target} failed: {e}")))?;
            stream.set_read_timeout(Some(timeout))?;
            stream.set_write_timeout(Some(timeout))?;

            let len_u16 = u16::try_from(query_packet.len())
                .map_err(|_| NetError::InvalidInput("DNS TCP query exceeds 65535 bytes".into()))?;
            stream.write_all(&len_u16.to_be_bytes())?;
            stream.write_all(query_packet)?;
            stream.flush()?;

            let mut len_buf = [0u8; 2];
            stream.read_exact(&mut len_buf)?;
            let resp_len = u16::from_be_bytes(len_buf) as usize;
            let mut resp = vec![0u8; resp_len];
            stream.read_exact(&mut resp)?;
            Ok(resp)
        } else {
            let bind_addr = if target.is_ipv6() { "[::]:0" } else { "0.0.0.0:0" };
            let sock = UdpSocket::bind(bind_addr)?;
            sock.set_read_timeout(Some(timeout))?;
            sock.set_write_timeout(Some(timeout))?;
            sock.connect(target)?;
            sock.send(query_packet)?;

            let mut buf = [0u8; 4096];
            let n = sock.recv(&mut buf)?;
            Ok(buf[..n].to_vec())
        }
    }
}

/// Deterministic in-memory mock WHOIS transport for offline fixtures and unit tests.
#[derive(Debug, Clone, Default)]
pub struct MockWhoisTransport {
    exact_responses: HashMap<(String, String), String>,
    server_defaults: HashMap<String, String>,
    recorded_queries: Arc<Mutex<Vec<(String, u16, String)>>>,
}

impl MockWhoisTransport {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&mut self, server: impl Into<String>, query: impl Into<String>, response: impl Into<String>) {
        self.exact_responses.insert(
            (server.into().to_ascii_lowercase(), query.into().to_ascii_lowercase()),
            response.into(),
        );
    }

    pub fn insert_server_default(&mut self, server: impl Into<String>, response: impl Into<String>) {
        self.server_defaults
            .insert(server.into().to_ascii_lowercase(), response.into());
    }

    pub fn recorded_queries(&self) -> Vec<(String, u16, String)> {
        self.recorded_queries
            .lock()
            .map(|guard| guard.clone())
            .unwrap_or_default()
    }
}

impl WhoisTransport for MockWhoisTransport {
    fn query_whois(&self, server: &str, port: u16, query: &str, _timeout: Duration) -> NetResult<String> {
        if let Ok(mut guard) = self.recorded_queries.lock() {
            guard.push((server.to_string(), port, query.to_string()));
        }
        let srv_key = server.to_ascii_lowercase();
        let qry_key = query.trim().to_ascii_lowercase();
        if let Some(resp) = self.exact_responses.get(&(srv_key.clone(), qry_key)) {
            return Ok(resp.clone());
        }
        if let Some(resp) = self.server_defaults.get(&srv_key) {
            return Ok(resp.clone());
        }
        Err(NetError::NetworkError(format!(
            "no offline WHOIS fixture for server='{server}' query='{query}'"
        )))
    }
}

/// Deterministic in-memory mock RDAP transport for offline fixtures and unit tests.
#[derive(Debug, Clone, Default)]
pub struct MockRdapTransport {
    responses: HashMap<String, serde_json::Value>,
}

impl MockRdapTransport {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&mut self, url: impl Into<String>, body: serde_json::Value) {
        self.responses.insert(url.into().to_ascii_lowercase(), body);
    }
}

impl RdapTransport for MockRdapTransport {
    fn get_rdap_json(&self, url: &str, _timeout: Duration) -> NetResult<RdapHttpResponse> {
        let key = url.to_ascii_lowercase();
        let body = self
            .responses
            .get(&key)
            .cloned()
            .ok_or_else(|| NetError::NetworkError(format!("no offline RDAP fixture for '{url}'")))?;
        Ok(RdapHttpResponse {
            final_url: url.to_string(),
            status: 200,
            body,
        })
    }
}

/// Deterministic in-memory mock DNS transport for offline fixtures and unit tests.
pub type MockDnsHandler = Arc<dyn Fn(SocketAddr, &[u8], bool) -> NetResult<Vec<u8>> + Send + Sync>;

#[derive(Clone)]
pub struct MockDnsTransport {
    handler: MockDnsHandler,
}

impl MockDnsTransport {
    pub fn new<F>(handler: F) -> Self
    where
        F: Fn(SocketAddr, &[u8], bool) -> NetResult<Vec<u8>> + Send + Sync + 'static,
    {
        Self {
            handler: Arc::new(handler),
        }
    }
}

impl DnsTransport for MockDnsTransport {
    fn exchange(
        &self,
        server: SocketAddr,
        query_packet: &[u8],
        use_tcp: bool,
        _timeout: Duration,
    ) -> NetResult<Vec<u8>> {
        (self.handler)(server, query_packet, use_tcp)
    }
}

#[cfg(test)]
mod ssrf_tests {
    use super::*;

    #[test]
    fn blocks_non_public_ips_and_ssrf_referrals() {
        for blocked in [
            "127.0.0.1",
            "10.0.0.1",
            "100.64.0.1",
            "169.254.169.254",
            "172.16.0.1",
            "192.168.1.1",
            "0.0.0.0",
            "::1",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
            "64:ff9b::127.0.0.1",
            "fc00::1",
            "fe80::1",
        ] {
            let ip: IpAddr = blocked.parse().unwrap();
            assert!(!is_public_routable_ip(ip), "expected {ip} to be blocked");
        }

        for allowed in ["1.1.1.1", "8.8.8.8", "199.71.0.46", "2606:4700:4700::1111"] {
            let ip: IpAddr = allowed.parse().unwrap();
            assert!(is_public_routable_ip(ip), "expected {ip} to be allowed");
        }

        assert!(validate_whois_referral_target("whois.ripe.net", 43).is_ok());
        assert!(validate_whois_referral_target("whois.ripe.net", 22).is_err());
        assert!(validate_whois_referral_target("127.0.0.1", 43).is_err());
        assert!(validate_whois_referral_target("169.254.169.254", 43).is_err());
        assert!(validate_whois_referral_target("localhost", 43).is_err());
        assert!(validate_whois_referral_target("metadata.google.internal", 43).is_err());
        assert!(validate_whois_referral_target("0177.0.0.1", 43).is_err());

        assert!(validate_rdap_referral_url("https://rdap.ripe.net/ip/1.1.1.1").is_ok());
        assert!(validate_rdap_referral_url("http://169.254.169.254/latest/meta-data/").is_err());
        assert!(validate_rdap_referral_url("http://[::ffff:127.0.0.1]/admin").is_err());
        assert!(validate_rdap_referral_url("https://rdap.ripe.net:8443/ip/1.1.1.1").is_err());
        assert!(validate_rdap_referral_url("file:///etc/passwd").is_err());
        assert!(validate_rdap_referral_url("https://user@rdap.ripe.net/ip/1.1.1.1").is_err());
    }
}
