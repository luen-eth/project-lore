//! A private operator interface. Embedded hosts expose only the node protocol.
use super::{Relay, issue, now, open};
use crate::{Result, node::gateway_url, protocol::fixed};
use rusqlite::{Connection, params};
use std::{
    net::SocketAddr,
    path::Path,
    sync::{
        Arc, Mutex, MutexGuard,
        atomic::{AtomicBool, Ordering},
    },
};
use tokio::{net::TcpListener, task::JoinHandle};

struct Listener {
    address: SocketAddr,
    active: Arc<AtomicBool>,
    task: JoinHandle<()>,
}

impl Drop for Listener {
    fn drop(&mut self) {
        // Already accepted connections can outlive axum::serve. Fence their
        // requests even after a new listener has been created.
        self.active.store(false, Ordering::Release);
        self.task.abort();
    }
}

pub struct Host {
    db: Arc<Mutex<Connection>>,
    bind: String,
    listener: Option<Listener>,
}

pub struct Member {
    pub id: String,
    pub alias: String,
    pub online: bool,
    pub blocked: bool,
}

pub struct HostStatus {
    pub enabled: bool,
    pub address: Option<SocketAddr>,
    pub origin: String,
    pub per_minute: u32,
    pub invitations: u32,
    pub members: Vec<Member>,
}

impl Host {
    pub fn open(path: &Path, bind: String) -> Result<Self> {
        Ok(Self {
            db: open(path)?,
            bind,
            listener: None,
        })
    }

    fn db(&self) -> Result<MutexGuard<'_, Connection>> {
        self.db
            .lock()
            .map_err(|_| "Gateway storage unavailable".into())
    }

    fn running(&self) -> Option<SocketAddr> {
        self.listener
            .as_ref()
            .filter(|l| !l.task.is_finished())
            .map(|l| l.address)
    }

    pub fn status(&self) -> Result<HostStatus> {
        let db = self.db()?;
        let (enabled, origin, per_minute) = db.query_row(
            "SELECT enabled,origin,per_minute FROM hosting WHERE singleton=1",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )?;
        let invitations = db.query_row(
            "SELECT count(*) FROM invites WHERE expires>?1",
            [now()],
            |r| r.get(0),
        )?;
        let members = db.prepare(
            "SELECT id,alias,lease>?1,id IN (SELECT id FROM blocked) FROM peers ORDER BY alias,id"
        )?.query_map([now()], |r| Ok(Member {
            id: r.get(0)?, alias: r.get(1)?, online: r.get(2)?, blocked: r.get(3)?,
        }))?.collect::<rusqlite::Result<_>>()?;
        Ok(HostStatus {
            enabled,
            address: self.running(),
            origin,
            per_minute,
            invitations,
            members,
        })
    }

    pub fn resume(&mut self) -> Result<()> {
        let state = self.status()?;
        if state.enabled {
            self.configure(true, &state.origin, state.per_minute)?;
        }
        Ok(())
    }

    pub fn configure(&mut self, enabled: bool, origin: &str, per_minute: u32) -> Result<()> {
        if !enabled {
            self.db()?
                .execute("UPDATE hosting SET enabled=0 WHERE singleton=1", [])?;
            self.listener = None;
            return Ok(());
        }
        let origin = gateway_url(origin)?.origin().ascii_serialization();
        if !(1..=120).contains(&per_minute) {
            return Err("Choose a limit between 1 and 120.".into());
        }
        // Bind before committing so a port conflict cannot report success.
        let socket = if self.running().is_none() {
            let socket = std::net::TcpListener::bind(self.bind.parse::<SocketAddr>()?)?;
            socket.set_nonblocking(true)?;
            let address = socket.local_addr()?;
            Some((TcpListener::from_std(socket)?, address))
        } else {
            None
        };
        self.db()?.execute(
            "UPDATE hosting SET enabled=1,origin=?1,per_minute=?2 WHERE singleton=1",
            params![origin, per_minute],
        )?;
        if let Some((socket, address)) = socket {
            let active = Arc::new(AtomicBool::new(true));
            let app = Relay {
                db: self.db.clone(),
                admin_hash: None,
                active: active.clone(),
            }
            .router();
            let task = tokio::spawn(async move {
                let _ = axum::serve(socket, app).await;
            });
            self.listener = Some(Listener {
                address,
                active,
                task,
            });
        }
        Ok(())
    }

    pub fn invite(&self) -> Result<String> {
        self.running().ok_or("Gateway is offline")?;
        issue(&*self.db()?)
            .map_err(|_| "Could not issue an invitation. Check the invitation limit.".into())
    }

    pub fn set_blocked(&self, id: &str, blocked: bool) -> Result<()> {
        fixed::<32>(id)?;
        let mut db = self.db()?;
        let tx = db.transaction()?;
        if blocked {
            tx.execute("INSERT OR IGNORE INTO blocked VALUES(?1)", [id])?;
            tx.execute("UPDATE peers SET lease=0 WHERE id=?1", [id])?;
            tx.execute("DELETE FROM queue WHERE sender=?1 OR recipient=?1", [id])?;
        } else {
            tx.execute("DELETE FROM blocked WHERE id=?1", [id])?;
        }
        tx.commit()?;
        Ok(())
    }
}
