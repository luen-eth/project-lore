//! Resolve an operator-configured Docker network alias to this container's
//! actual IPv4 address and connected subnet. Docker owns address allocation;
//! listeners and source-network policies still use concrete, verified values.

use std::net::{IpAddr, Ipv4Addr, ToSocketAddrs};

use anyhow::{Context, Result, bail};

use crate::auth::Cidr;

/// Validate a DNS / Docker alias before using it for local or peer discovery.
/// This checks syntax only; callers must still validate resolved addresses.
pub(crate) fn validate_alias(alias: &str) -> Result<()> {
    let name = alias.strip_suffix('.').unwrap_or(alias);
    if name.is_empty()
        || alias.len() > 253
        || name.parse::<IpAddr>().is_ok()
        || name.bytes().all(|b| b.is_ascii_digit() || b == b'.')
        || name.split('.').any(|label| {
            label.is_empty()
                || label.len() > 63
                || !label.as_bytes()[0].is_ascii_alphanumeric()
                || !label.as_bytes()[label.len() - 1].is_ascii_alphanumeric()
                || !label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        })
    {
        bail!("expected a DNS or Docker network alias, without an IP address, port or URL");
    }
    Ok(())
}

/// A unique IPv4 result must be assigned to exactly one live local interface.
/// It must have a usable connected subnet; no wildcard or guessed range is
/// returned when discovery fails. IPv6 results are not used by this IPv4 mode.
pub(crate) fn resolve_local_ipv4(alias: &str) -> Result<(Ipv4Addr, Cidr)> {
    validate_alias(alias)?;
    let addresses = (alias, 0)
        .to_socket_addrs()
        .with_context(|| format!("resolving network alias {alias}"))?
        .map(|address| address.ip())
        .collect::<Vec<_>>();
    let interfaces = local_interfaces()?;
    select_local_ipv4(&addresses, &interfaces)
        .with_context(|| format!("checking local network alias {alias}"))
}

#[derive(Clone, Copy)]
struct InterfaceV4 {
    address: Ipv4Addr,
    netmask: Option<Ipv4Addr>,
    up: bool,
    loopback: bool,
    point_to_point: bool,
}

fn select_local_ipv4(
    addresses: &[IpAddr],
    interfaces: &[InterfaceV4],
) -> Result<(Ipv4Addr, Cidr)> {
    let mut addresses = addresses
        .iter()
        .filter_map(|address| match address {
            IpAddr::V4(address) => Some(*address),
            IpAddr::V6(_) => None,
        })
        .collect::<Vec<_>>();
    addresses.sort_unstable();
    addresses.dedup();
    if addresses.len() != 1 {
        bail!("network alias must resolve to exactly one IPv4 address");
    }
    let address = addresses[0];
    if address.is_unspecified()
        || address.is_loopback()
        || address.is_link_local()
        || address.octets()[0] == 0
        || address.octets()[0] >= 224
    {
        bail!("network alias must identify a non-loopback unicast interface address");
    }
    let mut matches = interfaces.iter().filter(|entry| entry.address == address);
    let interface = matches.next().context("network alias does not identify a local interface")?;
    if matches.next().is_some() {
        bail!("network alias matches more than one local interface");
    }
    if !interface.up || interface.loopback || interface.point_to_point {
        bail!("network alias must identify an active, non-loopback connected network");
    }
    let mask = u32::from(interface.netmask.context("local interface has no IPv4 netmask")?);
    let prefix = mask.leading_ones();
    if !(1..=30).contains(&prefix) || mask != u32::MAX << (32 - prefix) {
        bail!("local interface must have a contiguous, nonzero subnet mask with host addresses");
    }
    let ip = u32::from(address);
    let network = ip & mask;
    if ip == network || ip == (network | !mask) {
        bail!("network alias resolves to a subnet or broadcast address");
    }
    Ok((address, Cidr::new(IpAddr::V4(network.into()), prefix as u8)))
}

#[cfg(unix)]
fn local_interfaces() -> Result<Vec<InterfaceV4>> {
    struct Addresses(*mut libc::ifaddrs);
    impl Drop for Addresses {
        fn drop(&mut self) {
            // SAFETY: this list came from getifaddrs, remains alive while it is
            // read below, and this guard frees it exactly once.
            unsafe { libc::freeifaddrs(self.0) };
        }
    }

    let mut head = std::ptr::null_mut();
    // SAFETY: getifaddrs writes the allocated linked-list pointer to head.
    if unsafe { libc::getifaddrs(&mut head) } != 0 {
        return Err(std::io::Error::last_os_error()).context("reading local network interfaces");
    }
    let _guard = Addresses(head);
    let mut entries = Vec::new();
    let mut current = head;
    while !current.is_null() {
        // SAFETY: getifaddrs returned a valid linked list held by _guard.
        let entry = unsafe { &*current };
        current = entry.ifa_next;
        if entry.ifa_addr.is_null()
            // SAFETY: the non-null sockaddr belongs to this live ifaddrs entry.
            || unsafe { (*entry.ifa_addr).sa_family as i32 } != libc::AF_INET
        {
            continue;
        }
        // SAFETY: AF_INET was checked above, so the address is a sockaddr_in.
        let address = unsafe { &*entry.ifa_addr.cast::<libc::sockaddr_in>() };
        let netmask = if !entry.ifa_netmask.is_null()
            // SAFETY: the non-null netmask belongs to this live ifaddrs entry.
            && unsafe { (*entry.ifa_netmask).sa_family as i32 } == libc::AF_INET
        {
            // SAFETY: the mask family was checked to be AF_INET.
            let mask = unsafe { &*entry.ifa_netmask.cast::<libc::sockaddr_in>() };
            Some(Ipv4Addr::from(mask.sin_addr.s_addr.to_ne_bytes()))
        } else {
            None
        };
        entries.push(InterfaceV4 {
            address: Ipv4Addr::from(address.sin_addr.s_addr.to_ne_bytes()),
            netmask,
            up: entry.ifa_flags & libc::IFF_UP as u32 != 0,
            loopback: entry.ifa_flags & libc::IFF_LOOPBACK as u32 != 0,
            point_to_point: entry.ifa_flags & libc::IFF_POINTOPOINT as u32 != 0,
        });
    }
    Ok(entries)
}

#[cfg(not(unix))]
fn local_interfaces() -> Result<Vec<InterfaceV4>> {
    bail!("automatic network discovery requires Unix network interfaces")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn interface(address: &str, netmask: &str) -> InterfaceV4 {
        InterfaceV4 {
            address: address.parse().unwrap(),
            netmask: Some(netmask.parse().unwrap()),
            up: true,
            loopback: false,
            point_to_point: false,
        }
    }

    #[test]
    fn alias_syntax_excludes_addresses_urls_and_ambiguous_labels() {
        for alias in ["lore-browser", "egress-claude", "service_a.local", "lore.local."] {
            assert!(validate_alias(alias).is_ok(), "{alias}");
        }
        for alias in ["", "127.0.0.1", "2130706433", "::1", "http://lore", "lore:8081", "lore..local", "-lore", "lore-", " lore", "lore/other"] {
            assert!(validate_alias(alias).is_err(), "{alias}");
        }
    }

    #[test]
    fn a_unique_local_address_uses_its_real_interface_mask() {
        let local = interface("192.0.2.34", "255.255.255.240");
        let resolved = [IpAddr::V4(local.address), IpAddr::V4(local.address), "2001:db8::1".parse().unwrap()];
        let (address, subnet) = select_local_ipv4(&resolved, &[local]).unwrap();
        assert_eq!(address, local.address);
        assert_eq!(subnet, Cidr::parse("192.0.2.32/28").unwrap());
        assert!(subnet.contains("192.0.2.40".parse().unwrap()));
        assert!(!subnet.contains("192.0.2.50".parse().unwrap()));
    }

    #[test]
    fn missing_remote_and_ambiguous_addresses_are_refused() {
        let local = interface("192.0.2.34", "255.255.255.240");
        for resolved in [
            vec![],
            vec!["2001:db8::1".parse().unwrap()],
            vec!["192.0.2.35".parse().unwrap()],
            vec![IpAddr::V4(local.address), "192.0.2.35".parse().unwrap()],
        ] {
            assert!(select_local_ipv4(&resolved, &[local]).is_err());
        }
        assert!(select_local_ipv4(&[IpAddr::V4(local.address)], &[local, local]).is_err());
    }

    #[test]
    fn unusable_interfaces_and_masks_never_expand_the_network() {
        let local = interface("192.0.2.34", "255.255.255.240");
        let resolved = [IpAddr::V4(local.address)];
        for invalid in [
            InterfaceV4 { up: false, ..local },
            InterfaceV4 { loopback: true, ..local },
            InterfaceV4 { point_to_point: true, ..local },
            InterfaceV4 { netmask: None, ..local },
            interface("192.0.2.34", "0.0.0.0"),
            interface("192.0.2.34", "255.0.255.0"),
            interface("192.0.2.34", "255.255.255.255"),
        ] {
            assert!(select_local_ipv4(&resolved, &[invalid]).is_err());
        }
        for address in ["0.0.0.0", "127.0.0.2", "169.254.1.2", "224.0.0.2", "255.255.255.255", "192.0.2.32", "192.0.2.47"] {
            let invalid = interface(address, "255.255.255.240");
            assert!(select_local_ipv4(&[IpAddr::V4(invalid.address)], &[invalid]).is_err(), "{address}");
        }
    }
}
