//! Binding an admin session to the client address it was signed in from
//! (`LORE_SESSION_IP_BIND`): a session cookie used from another address
//! ends the session, so a stolen cookie is useless.

use std::{
    net::{IpAddr, SocketAddr},
    sync::atomic::{AtomicU64, Ordering},
    time::{Duration, Instant},
};

use axum::{
    extract::{ConnectInfo, Request},
    http::{HeaderValue, header},
};

use super::{Admin, COOKIE, SESSION_TTL, auth_event, cookie};

/// How strictly a session is bound to its address.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum IpBind {
    /// The very address it was signed in from.
    #[default]
    Exact,
    /// The same /24 (IPv4) or /64 (IPv6): mobile networks and IPv6
    /// privacy addresses change within one.
    Prefix,
    /// Not bound.
    Off,
}

impl IpBind {
    /// Reads `LORE_SESSION_IP_BIND`. An unknown value is a warning and the
    /// default: a typo must not keep lore from starting, nor turn the
    /// binding off.
    pub fn from_env(value: &str) -> Self {
        match value.trim().to_ascii_lowercase().as_str() {
            "" | "exact" => Self::Exact,
            "prefix" => Self::Prefix,
            "off" => Self::Off,
            other => {
                tracing::warn!(
                    value = %other,
                    "LORE_SESSION_IP_BIND must be exact, prefix or off; using exact"
                );
                Self::Exact
            }
        }
    }

    /// Whether a session signed in from `recorded` may be used from `now`.
    pub fn accepts(self, recorded: IpAddr, now: IpAddr) -> bool {
        let (recorded, now) = (unmapped(recorded), unmapped(now));
        match self {
            Self::Off => true,
            Self::Exact => recorded == now,
            Self::Prefix => match (recorded, now) {
                (IpAddr::V4(a), IpAddr::V4(b)) => a.octets()[..3] == b.octets()[..3],
                (IpAddr::V6(a), IpAddr::V6(b)) => a.segments()[..4] == b.segments()[..4],
                _ => false,
            },
        }
    }
}

/// An IPv4 address written as IPv6 (`::ffff:a.b.c.d`), as the IPv4 one.
fn unmapped(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
        v4 => v4,
    }
}

/// What the session cookie of a request says about its address.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Binding {
    /// No session, binding off, or the address fits.
    Fine,
    /// Used from another address: the session was ended just now.
    Ended,
    /// lore cannot tell this request's address. The session is kept; this
    /// request is answered as if signed out.
    Unknown,
}

/// The answer when lore cannot tell a request's address.
pub(super) const ADDRESS_UNKNOWN: &str = "lore cannot tell this request's address, so it cannot \
     check that it comes from where you signed in. The reverse proxy named in \
     LORE_TRUSTED_PROXIES or LORE_TRUSTED_PROXY_HOSTS did not send X-Forwarded-For: fix the \
     proxy, or set LORE_SESSION_IP_BIND=off.";

/// What `signed_out` says when a session ended because it was used from
/// another address.
pub(super) const ENDED_REASON: &str = "address";

/// Tokens of sessions ended by an address mismatch kept, so the page can
/// say why; one per ended session, so only cookie holders add any.
const ENDED_KEPT: usize = 1000;

/// When the warning about unknown addresses was last logged (seconds since
/// `START`, plus one; 0 = never).
static UNKNOWN_WARNED: AtomicU64 = AtomicU64::new(0);
static START: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();
const UNKNOWN_WARN_EVERY: Duration = Duration::from_secs(60);

impl Admin {
    /// The address a session is (or would be) bound to, for this request.
    pub(super) fn session_address(
        &self,
        headers: &axum::http::HeaderMap,
        peer: Option<SocketAddr>,
    ) -> Option<IpAddr> {
        #[cfg(test)]
        if let Some(trust) = &self.proxy_trust {
            return crate::auth::session_client_ip_with(trust, headers, peer, self.trust_proxy);
        }
        crate::auth::session_client_ip(headers, peer, self.trust_proxy)
    }

    /// Checks the session cookie of `request` against the address it was
    /// signed in from, and ends the session when they differ.
    pub(super) fn bind_session(&self, request: &Request) -> Binding {
        let mode = self.sign_in.session_ip_bind;
        if mode == IpBind::Off {
            return Binding::Fine;
        }
        let Some(token) = cookie(request.headers(), COOKIE) else {
            return Binding::Fine;
        };
        let peer = request
            .extensions()
            .get::<ConnectInfo<SocketAddr>>()
            .map(|info| info.0);
        let now = self.session_address(request.headers(), peer);
        let mut sessions = self.sessions();
        sessions.retain(|_, session| session.expires > Instant::now());
        let Some(session) = sessions.get(&token) else {
            return Binding::Fine;
        };
        let Some(now) = now else {
            drop(sessions);
            warn_unknown();
            return Binding::Unknown;
        };
        // A session signed in while the binding was off (only possible
        // within one process, so never in practice) counts as another
        // address.
        if session
            .address
            .is_some_and(|recorded| mode.accepts(recorded, now))
        {
            return Binding::Fine;
        }
        let Some(session) = sessions.remove(&token) else {
            return Binding::Fine;
        };
        drop(sessions);
        let recorded = session
            .address
            .map_or_else(|| "unknown".to_string(), |ip| ip.to_string());
        self.remember_ended(token);
        tracing::warn!(
            user = %session.user.username,
            signed_in_from = %recorded,
            used_from = %now,
            "a session was used from another address and was ended"
        );
        auth_event(
            self,
            &session.account,
            &session.user.username,
            "session.ip_mismatch",
            &now.to_string(),
            &format!("signed in from {recorded}, used from {now}"),
        );
        Binding::Ended
    }

    fn remember_ended(&self, token: String) {
        let mut ended = self.ended_by_address();
        let now = Instant::now();
        ended.retain(|_, at| now.duration_since(*at) < SESSION_TTL);
        if ended.len() >= ENDED_KEPT
            && let Some(oldest) = ended
                .iter()
                .min_by_key(|(_, at)| **at)
                .map(|(token, _)| token.clone())
        {
            ended.remove(&oldest);
        }
        ended.insert(token, now);
    }

    /// Why the session the request's cookie names was ended, when lore
    /// ended it for being used from another address.
    pub(super) fn signed_out_reason(
        &self,
        headers: &axum::http::HeaderMap,
    ) -> Option<&'static str> {
        let token = cookie(headers, COOKIE)?;
        let ended = self.ended_by_address();
        ended
            .get(&token)
            .filter(|at| at.elapsed() < SESSION_TTL)
            .map(|_| ENDED_REASON)
    }

    fn ended_by_address(
        &self,
    ) -> std::sync::MutexGuard<'_, std::collections::HashMap<String, Instant>> {
        self.ended_by_address
            .lock()
            .unwrap_or_else(|e| e.into_inner())
    }
}

/// Logs, at most once a minute, that a request's address was unknown.
fn warn_unknown() {
    let start = *START.get_or_init(Instant::now);
    let now = start.elapsed().as_secs() + 1;
    let last = UNKNOWN_WARNED.load(Ordering::Relaxed);
    if (last == 0 || now.saturating_sub(last) >= UNKNOWN_WARN_EVERY.as_secs())
        && UNKNOWN_WARNED
            .compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed)
            .is_ok()
    {
        tracing::warn!(
            "a signed-in request came from the trusted reverse proxy without X-Forwarded-For: \
             lore cannot tell its address and answered it as signed out (the session is kept). \
             Fix the proxy, or set LORE_SESSION_IP_BIND=off"
        );
    }
}

/// Drops the session cookie from a request's `Cookie` header, so what
/// follows treats it as signed out (other cookies stay).
pub(super) fn without_session_cookie(request: &mut Request) {
    let Some(value) = request
        .headers()
        .get(header::COOKIE)
        .and_then(|value| value.to_str().ok())
    else {
        return;
    };
    let kept = value
        .split(';')
        .map(str::trim)
        .filter(|pair| {
            pair.split_once('=')
                .is_none_or(|(name, _)| name.trim() != COOKIE)
        })
        .collect::<Vec<_>>()
        .join("; ");
    let headers = request.headers_mut();
    headers.remove(header::COOKIE);
    if !kept.is_empty()
        && let Ok(value) = HeaderValue::from_str(&kept)
    {
        headers.insert(header::COOKIE, value);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    #[test]
    fn exact_prefix_and_off() {
        let exact = IpBind::Exact;
        assert!(exact.accepts(ip("203.0.113.5"), ip("203.0.113.5")));
        assert!(!exact.accepts(ip("203.0.113.5"), ip("203.0.113.6")));
        assert!(exact.accepts(ip("2001:db8::1"), ip("2001:db8::1")));
        assert!(!exact.accepts(ip("2001:db8::1"), ip("2001:db8::2")));

        let prefix = IpBind::Prefix;
        assert!(prefix.accepts(ip("203.0.113.5"), ip("203.0.113.250")));
        assert!(!prefix.accepts(ip("203.0.113.5"), ip("203.0.114.5")));
        assert!(prefix.accepts(ip("2001:db8:1:2::1"), ip("2001:db8:1:2:abcd::9")));
        assert!(!prefix.accepts(ip("2001:db8:1:2::1"), ip("2001:db8:1:3::1")));
        assert!(!prefix.accepts(ip("203.0.113.5"), ip("2001:db8::1")));

        assert!(IpBind::Off.accepts(ip("203.0.113.5"), ip("2001:db8::1")));
    }

    #[test]
    fn ipv4_mapped_addresses_compare_as_ipv4() {
        for mode in [IpBind::Exact, IpBind::Prefix] {
            assert!(mode.accepts(ip("::ffff:203.0.113.5"), ip("203.0.113.5")));
            assert!(mode.accepts(ip("203.0.113.5"), ip("::ffff:203.0.113.5")));
        }
        assert!(IpBind::Prefix.accepts(ip("::ffff:203.0.113.5"), ip("203.0.113.9")));
        assert!(!IpBind::Exact.accepts(ip("::ffff:203.0.113.5"), ip("203.0.113.9")));
    }

    #[test]
    fn the_setting_falls_back_to_exact() {
        assert_eq!(IpBind::from_env(""), IpBind::Exact);
        assert_eq!(IpBind::from_env("exact"), IpBind::Exact);
        assert_eq!(IpBind::from_env(" Prefix "), IpBind::Prefix);
        assert_eq!(IpBind::from_env("OFF"), IpBind::Off);
        assert_eq!(IpBind::from_env("subnet"), IpBind::Exact);
        assert_eq!(IpBind::from_env("no"), IpBind::Exact);
        assert_eq!(IpBind::default(), IpBind::Exact);
    }
}
