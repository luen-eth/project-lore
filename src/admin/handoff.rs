//! An in-place Linux update keeps the process ID and monotonic clock. Pass
//! the live sessions through a sealed, anonymous file only for that exec.
//! No bearer token goes in the environment, an argument or a database.
use super::{ADMIN_USER, Admin, AdminSession, FRESH_FOR, SESSION_TTL, SignedIn, VIEWER_USER};
use rustix::fs::{MemfdFlags, SealFlags, fcntl_add_seals, fcntl_get_seals, memfd_create};
use serde::{Deserialize, Serialize};
use std::{
    collections::HashMap,
    fs::File,
    io::{Read, Seek, Write},
    net::IpAddr,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

const MAX_BYTES: u64 = 4 * 1024 * 1024;
const SEALS: SealFlags = SealFlags::WRITE
    .union(SealFlags::GROW)
    .union(SealFlags::SHRINK)
    .union(SealFlags::SEAL);

#[derive(Serialize, Deserialize)]
struct Snapshot {
    pid: u32,
    taken: Duration,
    sessions: Vec<Record>,
}

#[derive(Serialize, Deserialize)]
struct Record {
    token: String,
    user_id: Option<i64>,
    username: String,
    permissions: Vec<String>,
    address: Option<IpAddr>,
    remaining: Duration,
    age: Duration,
    methods: Vec<String>,
}

fn monotonic() -> Duration {
    let t = rustix::time::clock_gettime(rustix::time::ClockId::Monotonic);
    Duration::new(t.tv_sec as u64, t.tv_nsec as u32)
}

#[derive(Default)]
pub(crate) struct UpdateSessions {
    incoming: Option<Snapshot>,
    live: Option<Arc<Mutex<HashMap<String, AdminSession>>>>,
}

impl UpdateSessions {
    // Read before creating any worker threads. Remove the inherited file
    // from stdin before any programs can be launched by the new server.
    pub(crate) fn receive() -> std::io::Result<Self> {
        let mut state = Self::default();
        if std::env::var("LORE_ADMIN_HANDOFF_PID")
            .ok()
            .and_then(|v| v.parse().ok())
            == Some(std::process::id())
        {
            let file = rustix::io::dup(std::io::stdin()).map(File::from);
            let null = File::open("/dev/null")?;
            rustix::stdio::dup2_stdin(null)?;
            state.incoming = file.ok().and_then(Self::decode);
        }
        Ok(state)
    }

    fn decode(mut file: File) -> Option<Snapshot> {
        if !fcntl_get_seals(&file).ok()?.contains(SEALS) || file.metadata().ok()?.len() > MAX_BYTES
        {
            return None;
        }
        let mut bytes = Vec::new();
        file.rewind().ok()?;
        file.take(MAX_BYTES).read_to_end(&mut bytes).ok()?;
        let data: Snapshot = serde_json::from_slice(&bytes).ok()?;
        (data.pid == std::process::id()).then_some(data)
    }

    pub(crate) fn attach(&mut self, admin: &Admin) {
        self.live = Some(admin.sessions.clone());
        let Some(data) = self.incoming.take() else {
            return;
        };
        let now = Instant::now();
        let Some(elapsed) = monotonic().checked_sub(data.taken) else {
            return;
        };
        if elapsed > Duration::from_secs(120) {
            return;
        }
        for record in data.sessions {
            let Some(remaining) = record.remaining.checked_sub(elapsed) else {
                continue;
            };
            if remaining.is_zero() || remaining > SESSION_TTL {
                continue;
            }
            let user = match record.user_id {
                Some(id) => {
                    let Ok(Some(current)) = admin.db.user(id) else {
                        continue;
                    };
                    if current.disabled || current.username != record.username {
                        continue;
                    }
                    SignedIn {
                        username: record.username,
                        user_id: Some(id),
                        perms: current.perms(),
                    }
                }
                None if record.username == ADMIN_USER => SignedIn::builtin_admin(),
                None if record.username == VIEWER_USER && admin.viewer_password.is_some() => {
                    SignedIn::builtin_viewer()
                }
                None => continue,
            };
            if user.perms.ids() != record.permissions {
                continue;
            }
            let Some(methods) = record
                .methods
                .iter()
                .map(|s| match s.as_str() {
                    "password" => Some("password"),
                    "passkey" => Some("passkey"),
                    "passkey-uv" => Some("passkey-uv"),
                    "totp" => Some("totp"),
                    "recovery" => Some("recovery"),
                    _ => None,
                })
                .collect::<Option<Vec<_>>>()
            else {
                continue;
            };
            let mut session = AdminSession::new(user, methods, false, record.address);
            session.expires = now + remaining;
            session.authenticated_at = now - (record.age.saturating_add(elapsed)).min(FRESH_FOR);
            admin.sessions().insert(record.token, session);
        }
    }

    // Called after the runtime has drained, so logout, rotation, account
    // changes and restores are reflected in the set that crosses the exec.
    pub(crate) fn snapshot(&self) -> anyhow::Result<Option<File>> {
        let Some(live) = &self.live else {
            return Ok(None);
        };
        let taken = monotonic();
        let now = Instant::now();
        let sessions: Vec<_> = live
            .lock()
            .map_err(|_| anyhow::anyhow!("session lock"))?
            .iter()
            .filter(|(_, s)| !s.break_glass && s.expires > now)
            .map(|(token, s)| Record {
                token: token.clone(),
                user_id: s.user.user_id,
                username: s.user.username.clone(),
                permissions: s.user.perms.ids().into_iter().map(String::from).collect(),
                address: s.address,
                remaining: s.expires - now,
                age: now.saturating_duration_since(s.authenticated_at),
                methods: s.methods.iter().map(|method| method.to_string()).collect(),
            })
            .collect();
        if sessions.is_empty() {
            return Ok(None);
        }
        let mut file = File::from(memfd_create(
            "lore-update",
            MemfdFlags::CLOEXEC | MemfdFlags::ALLOW_SEALING,
        )?);
        let snapshot = Snapshot {
            pid: std::process::id(),
            taken,
            sessions,
        };
        serde_json::to_writer(&mut file, &snapshot)?;
        file.flush()?;
        anyhow::ensure!(
            file.metadata()?.len() <= MAX_BYTES,
            "session snapshot too large"
        );
        fcntl_add_seals(&file, SEALS)?;
        file.rewind()?;
        Ok(Some(file))
    }
}

#[cfg(test)]
mod tests {
    use super::super::tests::serve;
    use super::*;

    #[test]
    fn in_place_update_consumes_the_session_file_exactly_once() {
        const CHILD: &str = "LORE_TEST_HANDOFF_CHILD";
        let binary = std::env::current_exe().unwrap();
        if std::env::var_os(CHILD).is_none() {
            // Isolate exec and stdin replacement from the test harness.
            let output = std::process::Command::new(binary)
                .args([
                    "--exact",
                    "admin::handoff::tests::in_place_update_consumes_the_session_file_exactly_once",
                    "--test-threads=1",
                ])
                .env(CHILD, "1")
                .env_remove("LORE_ADMIN_HANDOFF_PID")
                .output()
                .unwrap();
            assert!(output.status.success(), "{output:?}");
            assert!(String::from_utf8_lossy(&output.stdout).contains("1 passed"));
            return;
        }
        if std::env::var_os("LORE_ADMIN_HANDOFF_PID").is_none() {
            let session =
                AdminSession::new(SignedIn::builtin_admin(), vec!["passkey-uv"], false, None);
            let transfer = UpdateSessions {
                incoming: None,
                live: Some(Arc::new(Mutex::new(HashMap::from([(
                    "live".into(),
                    session,
                )])))),
            };
            let input = transfer.snapshot().unwrap().unwrap();
            panic!("{}", crate::self_update::exec_binary(&binary, Some(input)));
        }
        let received = UpdateSessions::receive().unwrap().incoming.unwrap();
        assert_eq!(received.sessions.len(), 1);
        assert_eq!(received.sessions[0].token, "live");
        assert!(UpdateSessions::receive().unwrap().incoming.is_none());
    }

    #[tokio::test]
    async fn handoff_keeps_expiry_address_and_authentication_age() {
        let (_, old) = serve().await;
        let mut transfer = UpdateSessions::default();
        transfer.attach(&old);
        let expiry = Instant::now() + Duration::from_secs(96);
        {
            let mut sessions = old.sessions();
            let user = sessions.get_mut("admin-token").unwrap();
            user.expires = expiry;
            user.authenticated_at = Instant::now() - FRESH_FOR;
            user.methods = vec!["password", "totp"];
            sessions.get_mut("viewer-token").unwrap().break_glass = true;
        }
        let mut file = transfer.snapshot().unwrap().unwrap();
        assert!(file.write_all(b"modified").is_err());
        let (base, next) = serve().await;
        next.sessions().clear();
        let mut received = UpdateSessions {
            incoming: UpdateSessions::decode(file),
            live: None,
        };
        received.attach(&next);
        {
            let sessions = next.sessions();
            assert_eq!(sessions.len(), 1);
            let user = &sessions["admin-token"];
            assert!(user.expires <= expiry);
            assert_eq!(user.address, Some(IpAddr::from([127, 0, 0, 1])));
            assert_eq!(user.methods, ["password", "totp"]);
            assert_eq!(user.fresh_for(), 0);
        }
        let client = reqwest::Client::new();
        let status: serde_json::Value = client
            .get(format!("{base}/admin/api/session"))
            .header("Cookie", "lore_session=admin-token")
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(status["authenticated"], true);
        next.invalidate_auth_state();
        assert!(received.snapshot().unwrap().is_none());
    }

    #[tokio::test]
    async fn handoff_omits_expired_and_revoked_sessions_and_refuses_stale_data() {
        let (_, old) = serve().await;
        let mut transfer = UpdateSessions::default();
        transfer.attach(&old);
        old.sessions().get_mut("viewer-token").unwrap().expires = Instant::now();
        let mut data = UpdateSessions::decode(transfer.snapshot().unwrap().unwrap()).unwrap();
        assert_eq!(data.sessions.len(), 1);
        old.sessions().remove("admin-token");
        assert!(transfer.snapshot().unwrap().is_none());
        data.taken += Duration::from_secs(100);
        transfer.incoming = Some(data);
        transfer.attach(&old);
        assert!(!old.sessions().contains_key("admin-token"));
        assert!(UpdateSessions::decode(File::open("/dev/null").unwrap()).is_none());
    }
}
