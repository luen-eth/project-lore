use crate::{Result, protocol::*};
use reqwest::Url;
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use std::{
    path::Path,
    sync::{Mutex, MutexGuard},
};

mod network;
mod state;
mod capabilities;
pub use capabilities::{CapabilityGrant, CapabilityNotice, CapabilityOperation, IncomingCapabilityCall};

pub use network::gateway_url;
pub use state::{Export, Notification, Operation};

const SCHEMA: &str = "
    PRAGMA journal_mode=WAL;
    PRAGMA secure_delete=ON;
    CREATE TABLE IF NOT EXISTS config (id INTEGER PRIMARY KEY CHECK (id=1), value TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS outbox (
        id TEXT PRIMARY KEY, expires INTEGER NOT NULL, body TEXT NOT NULL,
        grant_id TEXT, attempted INTEGER NOT NULL DEFAULT 0
    );
    CREATE TABLE IF NOT EXISTS delivered (
        sender TEXT, id TEXT, expires INTEGER NOT NULL, PRIMARY KEY(sender,id)
    );
    CREATE TABLE IF NOT EXISTS notifications (
        id TEXT PRIMARY KEY, peer TEXT NOT NULL, alias TEXT NOT NULL, inbound INTEGER NOT NULL,
        template TEXT NOT NULL, scopes TEXT NOT NULL, hours INTEGER NOT NULL,
        state TEXT NOT NULL, until INTEGER NOT NULL, selection TEXT NOT NULL DEFAULT '[]'
    );
    CREATE TABLE IF NOT EXISTS exports (
        id TEXT PRIMARY KEY, scope TEXT NOT NULL, value TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS calls (
        id TEXT PRIMARY KEY, request TEXT NOT NULL, peer TEXT NOT NULL, scope TEXT NOT NULL,
        until INTEGER NOT NULL, status TEXT NOT NULL, records TEXT NOT NULL DEFAULT '[]'
    );
";

#[derive(Clone, Deserialize, Serialize)]
struct Membership {
    seed: String,
    token: String,
}

#[derive(Clone, Deserialize, Serialize)]
struct Config {
    url: String,
    alias: String,
    listed: bool,
    member: Option<Membership>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            url: String::new(),
            alias: String::new(),
            listed: false,
            member: None,
        }
    }
}

impl Config {
    fn profile(&self, (memories, projects): (u32, u32)) -> Profile {
        Profile {
            alias: self.alias.clone(),
            listed: self.listed,
            memories,
            projects,
        }
    }

    fn member(&self) -> Result<&Membership> {
        self.member
            .as_ref()
            .ok_or("connect this Lore server first".into())
    }

    fn url(&self) -> Result<Url> {
        Ok(Url::parse(&self.url)?)
    }
}

#[derive(Serialize)]
pub struct Settings {
    pub url: String,
    pub alias: String,
    pub listed: bool,
    pub connected: bool,
    pub fingerprint: Option<String>,
}

pub struct Node {
    db: Mutex<Connection>,
    sync_lock: tokio::sync::Mutex<()>,
}

#[derive(Serialize)]
struct Ack<'a> {
    from: &'a str,
    id: &'a str,
}

impl Node {
    pub fn open(path: &Path) -> Result<Self> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            std::fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(false)
                .mode(0o600)
                .open(path)?;
        }
        let conn = Connection::open(path)?;
        conn.execute_batch(SCHEMA)?;
        conn.execute_batch(capabilities::SCHEMA)?;
        Ok(Self {
            db: Mutex::new(conn),
            sync_lock: tokio::sync::Mutex::new(()),
        })
    }

    fn db(&self) -> Result<MutexGuard<'_, Connection>> {
        self.db
            .lock()
            .map_err(|_| "Lore Gateway storage unavailable".into())
    }

    pub fn settings(&self) -> Result<Settings> {
        let db = self.db()?;
        let config = read_config(&db)?;
        let fingerprint = config
            .member
            .as_ref()
            .map(|m| Identity::from_seed(&m.seed).map(|id| id.id()))
            .transpose()?;
        Ok(Settings {
            url: config.url,
            alias: config.alias,
            listed: config.listed,
            connected: config.member.is_some(),
            fingerprint,
        })
    }

    pub async fn configure(
        &self,
        raw: &str,
        active: bool,
        alias: &str,
        listed: bool,
        invite: &str,
        counts: (u32, u32),
    ) -> Result<()> {
        let _guard = self.sync_lock.lock().await;
        let url = if !active && raw.trim().is_empty() {
            String::new()
        } else {
            gateway_url(raw)?.to_string()
        };
        let previous = read_config(&*self.db()?)?;
        let alias = alias.trim().to_owned();
        if (!alias.is_empty() || active) && !valid_alias(&alias) {
            return Err("use a display name with 2–32 letters, spaces or hyphens".into());
        }
        let mut next = Config {
            url,
            alias,
            listed,
            member: None,
        };
        if active && previous.url == next.url && previous.member.is_some() {
            next.member.clone_from(&previous.member);
            let url = next.url()?;
            let client = network::client(&url).await?;
            network::success(
                client
                    .put(url.join("v1/profile")?)
                    .bearer_auth(&next.member()?.token)
                    .json(&next.profile(counts))
                    .send()
                    .await?,
            )?;
            return write_config(&*self.db()?, &next);
        }
        if active {
            let invite = invite.trim().to_owned();
            fixed::<32>(&invite).map_err(|_| "a valid one-time gateway invitation is required")?;
            let member = Membership {
                seed: random::<32>()?,
                token: random::<32>()?,
            };
            let url = next.url()?;
            let client = network::client(&url).await?;
            let enrollment = Enrollment {
                invite,
                id: Identity::from_seed(&member.seed)?.id(),
                token: member.token.clone(),
                profile: next.profile(counts),
            };
            let request = client.post(url.join("v1/enroll")?).json(&enrollment);
            let attempt = request
                .try_clone()
                .ok_or("cannot prepare enrollment")?
                .send()
                .await;
            let response = match attempt {
                Ok(response) => response,
                Err(_) => request.send().await?,
            };
            network::success(response)?;
            next.member = Some(member);
        }
        {
            let mut db = self.db()?;
            let tx = db.transaction()?;
            tx.execute_batch("DELETE FROM notifications; DELETE FROM outbox; DELETE FROM delivered; DELETE FROM calls;")?;
            tx.execute_batch("DELETE FROM capability_notices; DELETE FROM capability_calls; DELETE FROM capability_incoming;")?;
            write_config(&tx, &next)?;
            tx.commit()?;
        }
        if let Some(old) = previous.member
            && let Ok(url) = Url::parse(&previous.url)
            && let Ok(client) = network::client(&url).await
            && let Ok(endpoint) = url.join("v1/profile")
        {
            let _ = client.delete(endpoint).bearer_auth(old.token).send().await;
        }
        Ok(())
    }

    pub async fn directory(&self) -> Result<Vec<Peer>> {
        let _guard = self.sync_lock.lock().await;
        let config = read_config(&*self.db()?)?;
        let member = config.member()?;
        let url = config.url()?;
        let client = network::client(&url).await?;
        let response = client
            .get(url.join("v1/map")?)
            .bearer_auth(&member.token)
            .send()
            .await?;
        let own = Identity::from_seed(&member.seed)?.id();
        let mut peers: Vec<Peer> = network::reply(response).await?;
        peers.retain(|peer| {
            valid_alias(&peer.alias) && peer.id != own && fixed::<32>(&peer.id).is_ok()
        });
        peers.truncate(1000);
        Ok(peers)
    }

    pub async fn sync(&self, counts: (u32, u32)) -> Result<()> {
        let _guard = self.sync_lock.lock().await;
        let config = read_config(&*self.db()?)?;
        let Some(member) = &config.member else {
            return Ok(());
        };
        let url = config.url()?;
        let client = network::client(&url).await?;
        network::success(
            client
                .put(url.join("v1/profile")?)
                .bearer_auth(&member.token)
                .json(&config.profile(counts))
                .send()
                .await?,
        )?;
        let identity = Identity::from_seed(&member.seed)?;
        let packets: Vec<Envelope> = network::reply(
            client
                .get(url.join("v1/messages")?)
                .bearer_auth(&member.token)
                .send()
                .await?,
        )
        .await?;
        for packet in packets.into_iter().take(8) {
            self.receive(&identity, &packet)?;
            if fixed::<32>(&packet.from).is_ok() && fixed::<16>(&packet.id).is_ok() {
                network::success(
                    client
                        .post(url.join("v1/ack")?)
                        .bearer_auth(&member.token)
                        .json(&Ack {
                            from: &packet.from,
                            id: &packet.id,
                        })
                        .send()
                        .await?,
                )?;
            }
        }
        for packet in self.outbox()? {
            let can_send = self.db()?.execute(
                "UPDATE outbox SET attempted=?1 WHERE id=?2 AND expires>?1 AND (grant_id IS NULL OR
                   EXISTS (SELECT 1 FROM notifications WHERE id=grant_id AND state='approved' AND until>?1))",
                params![now(), packet.id],
            )? == 1;
            if !can_send || !capabilities::may_send(&*self.db()?, &packet.id)? {
                continue;
            }
            let response = client
                .post(url.join("v1/messages")?)
                .bearer_auth(&member.token)
                .json(&packet)
                .send()
                .await?;
            match response.status().as_u16() {
                202 => {
                    self.db()?
                        .execute("DELETE FROM outbox WHERE id=?1", [&packet.id])?;
                }
                409 | 429 => {}
                _ => {
                    network::success(response)?;
                }
            }
        }
        Ok(())
    }

    pub fn status_for_page(
        &self,
    ) -> Result<(Settings, Vec<Notification>, Vec<Export>, Vec<Operation>)> {
        Ok((
            self.settings()?,
            self.notifications()?,
            self.exports()?,
            self.operations()?,
        ))
    }
}

fn read_config(db: &Connection) -> Result<Config> {
    let json: Option<String> = db
        .query_row("SELECT value FROM config WHERE id=1", [], |r| r.get(0))
        .optional()?;
    match json {
        Some(json) => Ok(serde_json::from_str(&json)?),
        None => Ok(Config::default()),
    }
}

fn write_config(db: &Connection, value: &Config) -> Result<()> {
    db.execute(
        "INSERT OR REPLACE INTO config VALUES (1,?1)",
        [serde_json::to_string(value)?],
    )?;
    Ok(())
}
