use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs, UdpSocket};
use std::sync::{Arc, Mutex};
use std::time::Duration;

pub use net2rust_core::ssrf::is_public_routable_ip;
use net2rust_core::ssrf::{
    resolve_public_socket_addrs, resolve_redirect_url, url_shares_origin, validate_public_hostname_or_ip,
    validate_public_http_url,
};
use net2rust_core::{NetError, NetResult};

/// Maximum WHOIS TCP:43 response payload (512 KiB).
const MAX_WHOIS_BYTES: u64 = 512 * 1024;
/// Maximum HTTP RDAP JSON payload (2 MiB).
const MAX_RDAP_BYTES: usize = 2 * 1024 * 1024;

/// Validates a WHOIS referral target (`host`, `port`) against SSRF and arbitrary port probing.
pub fn validate_whois_referral_target(host: &str, port: u16) -> NetResult<()> {
    if port != 43 {
        return Err(NetError::InvalidInput(format!(
            "SSRF refusal: WHOIS referral port must be 43 (got {port} for '{host}')"
        )));
    }
    validate_public_hostname_or_ip(host)
}

/// Validates an RDAP referral URL against SSRF (scheme, control chars, userinfo, port, and host/IP checks).
pub fn validate_rdap_referral_url(url: &str) -> NetResult<()> {
    validate_public_http_url(url, "RDAP referral URL")
}

struct PublicOnlyResolver;

impl ureq::Resolver for PublicOnlyResolver {
    fn resolve(&self, netloc: &str) -> std::io::Result<Vec<SocketAddr>> {
        resolve_public_socket_addrs(netloc)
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
        if query.chars().any(|c| matches!(c, '\r' | '\n' | '\0')) {
            return Err(NetError::InvalidInput(
                "WHOIS query must not contain CR, LF, or NUL characters".to_string(),
            ));
        }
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

    fn matches_override_target(&self, url: &str) -> bool {
        self.base_url_overrides
            .values()
            .any(|replacement| url_shares_origin(url, replacement))
    }
}

/// Maximum number of HTTP redirects followed by `UreqRdapTransport`.
const MAX_RDAP_REDIRECTS: usize = 5;

impl RdapTransport for UreqRdapTransport {
    fn get_rdap_json(&self, url: &str, timeout: Duration) -> NetResult<RdapHttpResponse> {
        let (mut current_url, mut overridden) = self.rewrite_url(url);

        for hop in 0..=MAX_RDAP_REDIRECTS {
            let mut builder = ureq::AgentBuilder::new()
                .timeout(timeout)
                .redirects(0)
                .try_proxy_from_env(false)
                .user_agent("net2rust-osint/0.1");
            if !overridden {
                validate_rdap_referral_url(&current_url)?;
                builder = builder.resolver(PublicOnlyResolver);
            }
            let agent = builder.build();

            let resp = agent
                .get(&current_url)
                .set("Accept", "application/rdap+json, application/json")
                .call()
                .map_err(|e| NetError::NetworkError(format!("RDAP request '{current_url}' failed: {e}")))?;

            let status = resp.status();
            if matches!(status, 301 | 302 | 303 | 307 | 308) {
                if hop == MAX_RDAP_REDIRECTS {
                    return Err(NetError::NetworkError(format!(
                        "RDAP request exceeded {MAX_RDAP_REDIRECTS} redirects at '{current_url}'"
                    )));
                }
                let location = resp.header("Location").ok_or_else(|| {
                    NetError::NetworkError(format!(
                        "RDAP redirect {status} from '{current_url}' missing Location header"
                    ))
                })?;
                let next_raw = resolve_redirect_url(&current_url, location, "RDAP redirect Location")?;
                let (rewritten, matched_prefix) = self.rewrite_url(&next_raw);
                overridden = matched_prefix || (overridden && self.matches_override_target(&rewritten));
                current_url = rewritten;
                continue;
            }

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

            return Ok(RdapHttpResponse {
                final_url,
                status,
                body,
            });
        }

        Err(NetError::NetworkError(format!(
            "RDAP request exceeded {MAX_RDAP_REDIRECTS} redirects"
        )))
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
    use std::net::IpAddr;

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
            "::ffff:0:127.0.0.1",
            "::ffff:0:169.254.169.254",
            "2002:7f00:0001::1",
            "2002:a9fe:a9fe::1",
            "2002:0a00:0001::1",
            "2001::1",
            "2001:10::1",
            "2001:20::1",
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
        assert!(validate_rdap_referral_url("HTTPS://rdap.ripe.net/ip/1.1.1.1").is_ok());
        assert!(validate_rdap_referral_url("http://169.254.169.254/latest/meta-data/").is_err());
        assert!(validate_rdap_referral_url("http://[::ffff:127.0.0.1]/admin").is_err());
        assert!(validate_rdap_referral_url("http://[2002:7f00:0001::1]/admin").is_err());
        assert!(validate_rdap_referral_url("https://rdap.ripe.net:8443/ip/1.1.1.1").is_err());
        assert!(validate_rdap_referral_url("file:///etc/passwd").is_err());
        assert!(validate_rdap_referral_url("https://user@rdap.ripe.net/ip/1.1.1.1").is_err());
        assert!(validate_rdap_referral_url("https://rdap.ripe.net/ip/1.1.1.1\r\nX-Injected: 1").is_err());

        // PublicOnlyResolver enforces both public IP and port 80/443
        let resolver = PublicOnlyResolver;
        assert!(ureq::Resolver::resolve(&resolver, "1.1.1.1:443").is_ok());
        assert!(ureq::Resolver::resolve(&resolver, "1.1.1.1:80").is_ok());
        assert!(ureq::Resolver::resolve(&resolver, "1.1.1.1:6379").is_err());
        assert!(ureq::Resolver::resolve(&resolver, "127.0.0.1:443").is_err());

        // StdWhoisTransport rejects CRLF/NUL query injection before connecting
        let whois = StdWhoisTransport::new();
        assert!(matches!(
            whois.query_whois("whois.ripe.net", 43, "1.1.1.1\r\nevil", Duration::from_secs(1)),
            Err(NetError::InvalidInput(_))
        ));
        assert!(matches!(
            whois.query_whois("whois.ripe.net", 43, "1.1.1.1\0", Duration::from_secs(1)),
            Err(NetError::InvalidInput(_))
        ));
    }

    #[test]
    fn rdap_transport_validates_every_redirect_hop() {
        use std::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            for _ in 0..5 {
                let Ok((mut stream, _)) = listener.accept() else {
                    break;
                };
                let mut req_buf = [0u8; 2048];
                let n = stream.read(&mut req_buf).unwrap_or(0);
                let req = String::from_utf8_lossy(&req_buf[..n]);
                let first_line = req.lines().next().unwrap_or("");
                let resp = if first_line.starts_with("GET /to-imds ") {
                    "HTTP/1.1 302 Found\r\nLocation: http://169.254.169.254/latest/meta-data/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                } else if first_line.starts_with("GET /to-port ") {
                    "HTTP/1.1 302 Found\r\nLocation: http://1.1.1.1:6379/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                } else if first_line.starts_with("GET /to-userinfo ") {
                    "HTTP/1.1 302 Found\r\nLocation: https://user:pass@rdap.ripe.net/ip/1.1.1.1\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                } else if first_line.starts_with("GET /to-rel ") {
                    "HTTP/1.1 302 Found\r\nLocation: /final\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                } else {
                    "HTTP/1.1 200 OK\r\nContent-Type: application/rdap+json\r\nContent-Length: 16\r\nConnection: close\r\n\r\n{\"handle\":\"OK!\"}"
                };
                let _ = stream.write_all(resp.as_bytes());
                let _ = stream.flush();
            }
        });

        let transport = UreqRdapTransport::new()
            .with_base_override("https://rdap.example.test/", format!("http://127.0.0.1:{port}/"));

        // Redirects escaping override origin to IMDS, non-80/443 port, or userinfo URL must be refused.
        for path in ["to-imds", "to-port", "to-userinfo"] {
            let err = transport
                .get_rdap_json(&format!("https://rdap.example.test/{path}"), Duration::from_secs(2))
                .unwrap_err();
            assert!(
                matches!(err, NetError::InvalidInput(ref msg) if msg.contains("SSRF refusal")),
                "expected SSRF refusal for /{path}, got {err:?}"
            );
        }

        // Same-origin relative redirect on overridden test server still succeeds cleanly.
        let ok = transport
            .get_rdap_json("https://rdap.example.test/to-rel", Duration::from_secs(2))
            .unwrap();
        assert_eq!(ok.status, 200);
        assert_eq!(ok.body["handle"], "OK!");

        server.join().unwrap();
    }
}
