use crate::Result;
use reqwest::{Client, Response, Url};
use serde::de::DeserializeOwned;
use std::{net::IpAddr, time::Duration};

const MAX_REPLY: usize = 512 * 1024;

pub fn gateway_url(raw: &str) -> Result<Url> {
    let raw = raw.trim();
    if raw.is_empty() {
        return Err("enter a gateway URL".into());
    }
    let url = Url::parse(raw)?;
    if url.scheme() != "https"
        || url.username() != ""
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
        || url.path() != "/"
        || !matches!(url.host(), Some(url::Host::Domain(host)) if host.contains('.') && !host.ends_with('.') && !host.ends_with(".local") && !host.ends_with(".localhost"))
    {
        return Err("enter an HTTPS gateway origin with a public DNS hostname".into());
    }
    Ok(url)
}

fn public(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(ip) => {
            let [a, b, c, _] = ip.octets();
            !matches!(a, 0 | 10 | 127 | 224..=255)
                && !matches!(
                    (a, b, c),
                    (100, 64..=127, _)
                        | (169, 254, _)
                        | (172, 16..=31, _)
                        | (192, 0, 0 | 2)
                        | (192, 88, 99)
                        | (192, 168, _)
                        | (198, 18 | 19, _)
                        | (198, 51, 100)
                        | (203, 0, 113)
                )
        }
        IpAddr::V6(ip) => {
            let s = ip.segments();
            s[0] & 0xe000 == 0x2000
                && s[0] != 0x2002
                && !(s[0] == 0x2001 && (s[1] < 0x0200 || s[1] == 0x0db8))
                && s[0] != 0x3fff
        }
    }
}

pub(super) async fn client(url: &Url) -> Result<Client> {
    let host = url.host_str().ok_or("missing gateway host")?;
    let port = url.port_or_known_default().ok_or("missing gateway port")?;
    let addresses: Vec<_> = tokio::time::timeout(
        Duration::from_secs(3),
        tokio::net::lookup_host((host, port)),
    )
    .await??
    .take(32)
    .collect();
    if addresses.is_empty() || addresses.iter().any(|address| !public(address.ip())) {
        return Err("gateway DNS must resolve to public network addresses".into());
    }
    Ok(Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .https_only(true)
        .resolve_to_addrs(host, &addresses)
        .connect_timeout(Duration::from_secs(4))
        .timeout(Duration::from_secs(7))
        .build()?)
}

pub(super) async fn reply<T: DeserializeOwned>(response: Response) -> Result<T> {
    let mut response = success(response)?;
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await? {
        if bytes.len() + chunk.len() > MAX_REPLY {
            return Err("gateway response is too large".into());
        }
        bytes.extend_from_slice(&chunk);
    }
    Ok(serde_json::from_slice(&bytes)?)
}

pub(super) fn success(response: Response) -> Result<Response> {
    if !response.status().is_success() {
        return Err(format!("gateway returned {}", response.status()).into());
    }
    Ok(response)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gateway_is_opt_in_and_origin_only() {
        assert!(gateway_url("").is_err());
        assert!(gateway_url("https://gateway.example.org:8443").is_ok());
        for raw in [
            "http://gateway.example.org",
            "https://192.168.0.1",
            "https://127.1",
            "https://[::1]",
            "https://foo.local",
            "https://name:pass@gateway.example.org",
            "https://gateway.example.org/admin",
            "https://gateway.example.org/?url=other",
        ] {
            assert!(gateway_url(raw).is_err(), "{raw}");
        }
        for raw in [
            "192.168.0.1",
            "100.64.0.1",
            "169.254.169.254",
            "2001:db8::1",
            "::ffff:127.0.0.1",
        ] {
            assert!(!public(raw.parse().unwrap()), "{raw}");
        }
    }
}
