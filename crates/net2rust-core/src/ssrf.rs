//! Pure-std SSRF validation helpers shared by OSINT and LAN HTTP/WHOIS transports.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs};

use crate::{NetError, NetResult};

/// Returns `true` only if `ip` is a globally routable public IP address (blocking loopback,
/// RFC 1918 private, CGNAT, link-local/IMDS, ULA, multicast, reserved, IPv4-mapped,
/// IPv4-compatible, SIIT, 6to4, Teredo, ORCHID/ORCHIDv2, and NAT64 non-public IPs).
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
    // IPv4-translated (SIIT) ::ffff:0:0:0/96 (RFC 2765)
    if segs[0..4] == [0, 0, 0, 0] && segs[4] == 0xffff && segs[5] == 0 {
        let embedded = Ipv4Addr::new(
            (segs[6] >> 8) as u8,
            (segs[6] & 0xff) as u8,
            (segs[7] >> 8) as u8,
            (segs[7] & 0xff) as u8,
        );
        return is_public_ipv4(embedded);
    }
    // 6to4 (2002::/16, RFC 3056) embeds IPv4 in segments 1..=2
    if segs[0] == 0x2002 {
        let embedded = Ipv4Addr::new(
            (segs[1] >> 8) as u8,
            (segs[1] & 0xff) as u8,
            (segs[2] >> 8) as u8,
            (segs[2] & 0xff) as u8,
        );
        return is_public_ipv4(embedded);
    }
    // Teredo (2001:0000::/32), benchmarking (2001:0002::/48, RFC 5180), and
    // ORCHID / ORCHIDv2 (2001:0010::/28, 2001:0020::/28)
    if segs[0] == 0x2001
        && (segs[1] == 0x0000
            || (segs[1] == 0x0002 && segs[2] == 0x0000)
            || (segs[1] & 0xfff0) == 0x0010
            || (segs[1] & 0xfff0) == 0x0020)
    {
        return false;
    }
    // NAT64 local-use prefix (64:ff9b:1::/48, RFC 8215) is private/enterprise-scoped.
    if segs[0] == 0x0064 && segs[1] == 0xff9b && segs[2] == 0x0001 {
        return false;
    }
    // NAT64 well-known prefix (64:ff9b::/96, RFC 6052) embeds IPv4 in bits 96..127 (segs[6..8]).
    if segs[0] == 0x0064 && segs[1] == 0xff9b && segs[2..6] == [0, 0, 0, 0] {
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

/// Validates that `raw_host` is either a globally routable IP literal or a qualified public hostname.
pub fn validate_public_hostname_or_ip(raw_host: &str) -> NetResult<()> {
    let trimmed = raw_host.trim();
    if trimmed.is_empty()
        || trimmed.len() > 253
        || trimmed
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || matches!(c, '/' | '\\' | '@' | '?' | '#' | '%'))
    {
        return Err(NetError::InvalidInput(format!(
            "SSRF refusal: invalid target host '{raw_host}'"
        )));
    }

    let unbracketed = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed);
    if let Ok(ip) = unbracketed.parse::<IpAddr>() {
        if !is_public_routable_ip(ip) {
            return Err(NetError::InvalidInput(format!(
                "SSRF refusal: non-public IP target '{ip}'"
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
            "SSRF refusal: disallowed internal or unqualified target host '{raw_host}'"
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
            "SSRF refusal: non-canonical numeric IP target host '{raw_host}'"
        )));
    }
    Ok(())
}

/// Parses and performs basic structural validation (scheme, control/whitespace chars, userinfo,
/// and numeric port) on an `http://` or `https://` URL, returning `(host, port)`.
pub fn parse_http_url_authority(url: &str, label: &str) -> NetResult<(String, Option<u16>)> {
    let trimmed = url.trim();
    if url.chars().any(|c| c.is_control())
        || trimmed.is_empty()
        || trimmed.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(NetError::InvalidInput(format!(
            "SSRF refusal: {label} contains control or whitespace characters ('{url}')"
        )));
    }
    let rest = if trimmed.len() >= 8 && trimmed[..8].eq_ignore_ascii_case("https://") {
        &trimmed[8..]
    } else if trimmed.len() >= 7 && trimmed[..7].eq_ignore_ascii_case("http://") {
        &trimmed[7..]
    } else {
        return Err(NetError::InvalidInput(format!(
            "SSRF refusal: {label} must use http:// or https:// ('{url}')"
        )));
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return Err(NetError::InvalidInput(format!(
            "SSRF refusal: invalid authority in {label} ('{url}')"
        )));
    }
    if let Some(after_open) = authority.strip_prefix('[') {
        let Some((ipv6, remainder)) = after_open.split_once(']') else {
            return Err(NetError::InvalidInput(format!(
                "SSRF refusal: malformed IPv6 host in {label} ('{url}')"
            )));
        };
        let port = if remainder.is_empty() {
            None
        } else if let Some(p_str) = remainder.strip_prefix(':') {
            let p = p_str
                .parse::<u16>()
                .map_err(|_| NetError::InvalidInput(format!("SSRF refusal: invalid port in {label} ('{url}')")))?;
            Some(p)
        } else {
            return Err(NetError::InvalidInput(format!(
                "SSRF refusal: malformed authority in {label} ('{url}')"
            )));
        };
        Ok((format!("[{ipv6}]"), port))
    } else if let Some((h, p_str)) = authority.rsplit_once(':') {
        let p = p_str
            .parse::<u16>()
            .map_err(|_| NetError::InvalidInput(format!("SSRF refusal: invalid port in {label} ('{url}')")))?;
        Ok((h.to_string(), Some(p)))
    } else {
        Ok((authority.to_string(), None))
    }
}

/// Validates an HTTP/HTTPS URL against SSRF (scheme, control chars, userinfo, port 80/443, and public host/IP).
pub fn validate_public_http_url(url: &str, label: &str) -> NetResult<()> {
    let (host, port_opt) = parse_http_url_authority(url, label)?;
    if let Some(p) = port_opt
        && p != 80
        && p != 443
    {
        return Err(NetError::InvalidInput(format!(
            "SSRF refusal: {label} port {p} is not permitted in '{url}'"
        )));
    }
    validate_public_hostname_or_ip(&host)
}

/// Resolves `netloc` and enforces that every returned socket address uses port 80/443 and a public IP.
pub fn resolve_public_socket_addrs(netloc: &str) -> std::io::Result<Vec<SocketAddr>> {
    let addrs: Vec<SocketAddr> = netloc.to_socket_addrs()?.collect();
    if addrs.is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            format!("no addresses resolved for '{netloc}'"),
        ));
    }
    let mut public_addrs = Vec::with_capacity(addrs.len());
    for addr in addrs {
        if !matches!(addr.port(), 80 | 443) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!("SSRF refusal: '{netloc}' resolved to disallowed port {}", addr.port()),
            ));
        }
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

/// Splits an absolute URL into `(scheme, scheme://authority)`.
pub fn url_scheme_and_origin(url: &str) -> Option<(&str, &str)> {
    let scheme_end = url.find("://")?;
    let scheme = &url[..scheme_end];
    let after_scheme = &url[scheme_end + 3..];
    let auth_len = after_scheme.find(['/', '?', '#']).unwrap_or(after_scheme.len());
    if auth_len == 0 {
        return None;
    }
    Some((scheme, &url[..scheme_end + 3 + auth_len]))
}

/// Returns `true` when two URLs share the exact same `scheme://authority` (ASCII case-insensitive).
pub fn url_shares_origin(a: &str, b: &str) -> bool {
    match (url_scheme_and_origin(a), url_scheme_and_origin(b)) {
        (Some((_, orig_a)), Some((_, orig_b))) => orig_a.eq_ignore_ascii_case(orig_b),
        _ => false,
    }
}

/// Resolves an HTTP redirect `Location` header relative to `current_url`, rejecting control characters,
/// whitespace, and non-HTTP(S) schemes.
pub fn resolve_redirect_url(current_url: &str, location: &str, label: &str) -> NetResult<String> {
    let loc = location.trim();
    if location.chars().any(|c| c.is_control())
        || loc.is_empty()
        || loc.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(NetError::InvalidInput(format!(
            "SSRF refusal: invalid {label} '{location}'"
        )));
    }
    if (loc.len() >= 8 && loc[..8].eq_ignore_ascii_case("https://"))
        || (loc.len() >= 7 && loc[..7].eq_ignore_ascii_case("http://"))
    {
        return Ok(loc.to_string());
    }
    if loc.contains("://") {
        return Err(NetError::InvalidInput(format!(
            "SSRF refusal: {label} must use http:// or https:// ('{location}')"
        )));
    }
    let Some((scheme, origin)) = url_scheme_and_origin(current_url) else {
        return Err(NetError::InvalidInput(format!(
            "cannot resolve relative {label} '{location}' against '{current_url}'"
        )));
    };
    if loc.starts_with("//") {
        return Ok(format!("{scheme}:{loc}"));
    }
    if loc.starts_with('/') {
        return Ok(format!("{origin}{loc}"));
    }
    let path_and_more = &current_url[origin.len()..];
    let path_only = path_and_more.split(['?', '#']).next().unwrap_or("/");
    let base_dir = match path_only.rfind('/') {
        Some(idx) => &path_only[..=idx],
        None => "/",
    };
    Ok(format!("{origin}{base_dir}{loc}"))
}

#[cfg(test)]
mod security_tests {
    use super::*;

    #[test]
    fn blocks_rfc8215_nat64_local_use_and_rfc5180_benchmarking() {
        // RFC 8215 local-use NAT64 64:ff9b:1::/48 must always be blocked even with public trailing bits.
        let local_nat64_bypass: IpAddr = "64:ff9b:1:a9fe:00a9:fe00:0101:0101".parse().unwrap();
        assert!(!is_public_routable_ip(local_nat64_bypass));
        let local_nat64_public: IpAddr = "64:ff9b:1::1.1.1.1".parse().unwrap();
        assert!(!is_public_routable_ip(local_nat64_public));

        // RFC 6052 well-known NAT64 64:ff9b::/96 checks embedded IPv4 in segs[6..8].
        let wk_nat64_private: IpAddr = "64:ff9b::169.254.169.254".parse().unwrap();
        assert!(!is_public_routable_ip(wk_nat64_private));
        let wk_nat64_public: IpAddr = "64:ff9b::1.1.1.1".parse().unwrap();
        assert!(is_public_routable_ip(wk_nat64_public));

        // RFC 5180 benchmarking 2001:2::/48 must be blocked.
        let bench: IpAddr = "2001:2::1".parse().unwrap();
        assert!(!is_public_routable_ip(bench));
    }
}
