use std::net::{Ipv4Addr, SocketAddr};
use std::path::Path;

use base64::Engine;

use crate::error::{AetherError, Result};

#[derive(Clone)]
pub struct Config {
    pub private_key: [u8; 32],
    pub peer_public_key: [u8; 32],
    pub preshared_key: Option<[u8; 32]>,
    pub ipv4: String,
    pub ipv6: String,
    pub endpoint: SocketAddr,
    pub keepalive: Option<u16>,
    pub probe_ip: Option<Ipv4Addr>,
}

fn key(raw: &str, field: &str) -> Result<[u8; 32]> {
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(raw)
        .map_err(|_| AetherError::Other(format!("inner WireGuard {field} is invalid base64")))?;
    bytes
        .try_into()
        .map_err(|_| AetherError::Other(format!("inner WireGuard {field} must be a 32-byte key")))
}

fn required<'a>(value: Option<&'a str>, field: &str) -> Result<&'a str> {
    value.ok_or_else(|| AetherError::Other(format!("inner WireGuard config needs {field}")))
}

impl Config {
    pub fn load(path: &Path) -> Result<Self> {
        let text = std::fs::read_to_string(path)?;
        Self::parse(&text)
    }

    pub fn parse(text: &str) -> Result<Self> {
        let mut section = "";
        let mut private_key = None;
        let mut address = None;
        let mut dns = None;
        let mut public_key = None;
        let mut preshared_key = None;
        let mut endpoint = None;
        let mut keepalive = None;
        let mut peers = 0;

        for (index, line) in text.lines().enumerate() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
                continue;
            }
            if line.starts_with('[') && line.ends_with(']') {
                section = &line[1..line.len() - 1];
                if section.eq_ignore_ascii_case("Peer") {
                    peers += 1;
                }
                continue;
            }
            let (name, value) = line.split_once('=').ok_or_else(|| {
                AetherError::Other(format!(
                    "inner WireGuard config line {} is invalid",
                    index + 1
                ))
            })?;
            let name = name.trim();
            let value = value.trim();
            if section.eq_ignore_ascii_case("Interface") {
                if name.eq_ignore_ascii_case("PrivateKey") {
                    private_key = Some(value);
                } else if name.eq_ignore_ascii_case("Address") {
                    address = Some(value);
                } else if name.eq_ignore_ascii_case("DNS") {
                    dns = Some(value);
                }
            } else if section.eq_ignore_ascii_case("Peer") {
                if name.eq_ignore_ascii_case("PublicKey") {
                    public_key = Some(value);
                } else if name.eq_ignore_ascii_case("PresharedKey") {
                    preshared_key = Some(value);
                } else if name.eq_ignore_ascii_case("Endpoint") {
                    endpoint = Some(value);
                } else if name.eq_ignore_ascii_case("PersistentKeepalive") {
                    keepalive = Some(value);
                }
            }
        }

        if peers != 1 {
            return Err(AetherError::Other(format!(
                "inner WireGuard config needs exactly one [Peer], found {peers}"
            )));
        }

        let mut ipv4 = None;
        let mut ipv6 = None;
        for raw in required(address, "Interface.Address")?.split(',') {
            let raw = raw.trim();
            let ip = raw.split('/').next().unwrap_or(raw);
            if ip.parse::<Ipv4Addr>().is_ok() {
                ipv4 = Some(raw.to_string());
            } else if ip.parse::<std::net::Ipv6Addr>().is_ok() {
                ipv6 = Some(raw.to_string());
            } else {
                return Err(AetherError::Other(
                    "inner WireGuard Address is invalid".into(),
                ));
            }
        }

        let ipv4 = ipv4.ok_or_else(|| {
            AetherError::Other("inner WireGuard config needs an IPv4 Address".into())
        })?;
        let endpoint = required(endpoint, "Peer.Endpoint")?
            .parse::<SocketAddr>()
            .map_err(|_| {
                AetherError::Other("inner WireGuard Endpoint must be an IP:port".into())
            })?;
        let keepalive = keepalive
            .map(|value| {
                value.parse::<u16>().map_err(|_| {
                    AetherError::Other("inner WireGuard PersistentKeepalive is invalid".into())
                })
            })
            .transpose()?;
        let probe_ip = dns.and_then(|list| {
            list.split(',')
                .find_map(|value| value.trim().parse::<Ipv4Addr>().ok())
        });

        Ok(Self {
            private_key: key(required(private_key, "Interface.PrivateKey")?, "PrivateKey")?,
            peer_public_key: key(required(public_key, "Peer.PublicKey")?, "PublicKey")?,
            preshared_key: preshared_key
                .map(|value| key(value, "PresharedKey"))
                .transpose()?,
            ipv4,
            ipv6: ipv6.unwrap_or_default(),
            endpoint,
            keepalive,
            probe_ip,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::Config;
    use base64::Engine;

    #[test]
    fn parses_a_standard_single_peer_config() {
        let key = base64::engine::general_purpose::STANDARD.encode([7u8; 32]);
        let text = format!(
            "[Interface]\nPrivateKey = {key}\nAddress = 10.7.0.2/32\nDNS = 10.7.0.1\n\n[Peer]\nPublicKey = {key}\nEndpoint = 192.0.2.1:51820\nAllowedIPs = 0.0.0.0/0\nPersistentKeepalive = 25\n"
        );
        let parsed = Config::parse(&text).unwrap();
        assert_eq!(parsed.ipv4, "10.7.0.2/32");
        assert_eq!(parsed.endpoint.to_string(), "192.0.2.1:51820");
        assert_eq!(parsed.probe_ip.unwrap().to_string(), "10.7.0.1");
        assert_eq!(parsed.keepalive, Some(25));
    }
}
