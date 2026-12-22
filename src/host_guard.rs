//! DNS-rebinding / Host-header defence for the GUI, API, and OIDC
//! callback.
//!
//! Loopback names are always trusted. Additional exact hosts may be
//! configured with `FORGEHARVEST_ALLOWED_HOSTS`, for example
//! `192.168.1.18,forgeharvest.lab`. Entries are exact host names or IP
//! addresses; wildcards, URL schemes, paths, and suffix matching are
//! deliberately unsupported. An entry may pin a port
//! (`192.168.1.18:30882`); a bare entry matches that exact host on any
//! port, matching the historical loopback behaviour.

use std::net::IpAddr;

pub const ALLOWED_HOSTS_ENV: &str = "FORGEHARVEST_ALLOWED_HOSTS";

#[derive(Clone, Debug, PartialEq, Eq)]
struct AllowedHost {
    host: String,
    port: Option<u16>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AllowedHosts {
    entries: Vec<AllowedHost>,
}

impl Default for AllowedHosts {
    fn default() -> Self {
        Self {
            entries: ["localhost", "127.0.0.1", "::1"]
                .into_iter()
                .map(|host| AllowedHost {
                    host: host.to_string(),
                    port: None,
                })
                .collect(),
        }
    }
}

impl AllowedHosts {
    /// Read and validate the process configuration once at serve startup.
    /// Invalid configuration is a startup error rather than a partially
    /// applied allowlist.
    pub fn from_env() -> Result<Self, String> {
        match std::env::var(ALLOWED_HOSTS_ENV) {
            Ok(value) => Self::parse(Some(&value)),
            Err(std::env::VarError::NotPresent) => Self::parse(None),
            Err(e) => Err(format!("{ALLOWED_HOSTS_ENV}: {e}")),
        }
    }

    pub fn parse(configured: Option<&str>) -> Result<Self, String> {
        let mut allowed = Self::default();
        let Some(configured) = configured else {
            return Ok(allowed);
        };
        if configured.trim().is_empty() {
            return Err(format!(
                "{ALLOWED_HOSTS_ENV} is set but empty; unset it or list exact hosts"
            ));
        }
        for raw in configured.split(',') {
            let raw = raw.trim();
            if raw.is_empty() {
                return Err(format!(
                    "{ALLOWED_HOSTS_ENV} contains an empty entry"
                ));
            }
            let (host, port) = parse_authority(raw, true).map_err(|e| {
                format!("{ALLOWED_HOSTS_ENV} entry {raw:?}: {e}")
            })?;
            let entry = AllowedHost { host, port };
            if !allowed.entries.contains(&entry) {
                allowed.entries.push(entry);
            }
        }
        Ok(allowed)
    }

    /// Exact match against an HTTP `Host` header. The header may carry a
    /// port; IPv6 literals must use the standard bracket form.
    pub fn allows_host_header(&self, host_header: &str) -> bool {
        let Ok((host, port)) = parse_authority(host_header.trim(), false)
        else {
            return false;
        };
        self.entries.iter().any(|entry| {
            entry.host == host
                && entry.port.map(|allowed_port| Some(allowed_port) == port)
                    .unwrap_or(true)
        })
    }

    /// An Origin, when present, must name the same authority as Host.
    /// Default-port spellings are equivalent (`http://host` and
    /// `Host: host:80`); paths, credentials, queries, and fragments are
    /// not valid browser Origins and are rejected.
    pub fn origin_matches_host(&self, origin: &str, host_header: &str) -> bool {
        let Some((scheme, authority)) = origin.split_once("://") else {
            return false;
        };
        let default_port = match scheme {
            "http" => 80,
            "https" => 443,
            _ => return false,
        };
        if authority.is_empty()
            || authority.contains(['/', '?', '#', '@'])
        {
            return false;
        }
        let Ok((origin_host, origin_port)) =
            parse_authority(authority, false)
        else {
            return false;
        };
        let Ok((host, host_port)) =
            parse_authority(host_header.trim(), false)
        else {
            return false;
        };
        origin_host == host
            && origin_port.unwrap_or(default_port)
                == host_port.unwrap_or(default_port)
    }

    /// Non-secret display form for the serve startup line.
    pub fn display_list(&self) -> String {
        self.entries
            .iter()
            .map(|entry| {
                let host = if entry.host.contains(':') {
                    format!("[{}]", entry.host)
                } else {
                    entry.host.clone()
                };
                match entry.port {
                    Some(port) => format!("{host}:{port}"),
                    None => host,
                }
            })
            .collect::<Vec<_>>()
            .join(",")
    }
}

fn parse_authority(
    value: &str,
    allow_bare_ipv6: bool,
) -> Result<(String, Option<u16>), String> {
    if value.is_empty() {
        return Err("host is empty".into());
    }
    if value.chars().any(|c| {
        c.is_whitespace()
            || matches!(c, '*' | '/' | '\\' | '@' | '?' | '#' | '%')
    }) || value.contains("://")
    {
        return Err(
            "expected an exact host or IP, optionally with :port; \
             wildcards and URLs are not allowed"
                .into(),
        );
    }

    if let Some(rest) = value.strip_prefix('[') {
        let Some((inside, after)) = rest.split_once(']') else {
            return Err("unterminated bracketed IP literal".into());
        };
        let ip: IpAddr = inside
            .parse()
            .map_err(|_| "bracketed value is not an IP literal".to_string())?;
        let port = match after {
            "" => None,
            _ => Some(parse_port(
                after.strip_prefix(':')
                    .ok_or("expected :port after bracketed IP")?,
            )?),
        };
        return Ok((ip.to_string(), port));
    }
    if value.contains(['[', ']']) {
        return Err("misplaced bracket in host".into());
    }

    // A bare IPv6 literal is unambiguous in configuration, but is not a
    // valid HTTP Host header (where brackets distinguish the port).
    if value.matches(':').count() > 1 {
        if !allow_bare_ipv6 {
            return Err("IPv6 Host values must use [address] form".into());
        }
        let ip: IpAddr = value
            .parse()
            .map_err(|_| "value is not a valid IPv6 address".to_string())?;
        return Ok((ip.to_string(), None));
    }

    let (host, port) = match value.split_once(':') {
        Some((host, port)) => (host, Some(parse_port(port)?)),
        None => (value, None),
    };
    Ok((normalize_host(host)?, port))
}

fn parse_port(value: &str) -> Result<u16, String> {
    if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
        return Err("port must be a decimal number".into());
    }
    let port: u16 = value
        .parse()
        .map_err(|_| "port must be between 1 and 65535".to_string())?;
    if port == 0 {
        return Err("port must be between 1 and 65535".into());
    }
    Ok(port)
}

fn normalize_host(host: &str) -> Result<String, String> {
    if host.is_empty() {
        return Err("host is empty".into());
    }
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(ip.to_string());
    }

    let host = host.strip_suffix('.').unwrap_or(host).to_ascii_lowercase();
    if host.is_empty() || host.len() > 253 {
        return Err("host name length is invalid".into());
    }
    let labels: Vec<&str> = host.split('.').collect();
    // Four numeric labels are an intended IPv4 address, not a DNS name;
    // reject malformed/ambiguous spellings instead of trusting them.
    if labels.len() == 4
        && labels.iter().all(|label| {
            !label.is_empty() && label.bytes().all(|b| b.is_ascii_digit())
        })
    {
        return Err("value is not a valid IPv4 address".into());
    }
    for label in labels {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return Err(format!("invalid host name label {label:?}"));
        }
    }
    Ok(host)
}
