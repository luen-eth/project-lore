use super::*;
use std::collections::BTreeSet;

const PENDING: &str = "pending";
const APPROVED: &str = "approved";

#[derive(Serialize)]
pub struct Notification {
    pub id: String,
    pub peer: String,
    pub alias: String,
    pub inbound: bool,
    pub template: Option<Template>,
    pub scopes: Vec<Scope>,
    pub hours: u8,
    pub state: String,
    pub until: i64,
}

#[derive(Serialize)]
pub struct Export {
    pub id: String,
    pub scope: Scope,
    pub value: String,
}

#[derive(Serialize)]
pub struct Operation {
    pub scope: Scope,
    pub alias: String,
    pub status: String,
    pub records: Vec<String>,
}

impl Node {
    pub fn request(
        &self,
        peer: &Peer,
        scopes: &[Scope],
        template: Option<Template>,
        hours: u8,
    ) -> Result<()> {
        if !valid_alias(&peer.alias) || !valid_scopes(scopes, template) || !(1..=8).contains(&hours)
        {
            return Err("invalid permission request".into());
        }
        let mut db = self.db()?;
        let tx = db.transaction()?;
        cleanup(&tx)?;
        let config = read_config(&tx)?;
        let identity = Identity::from_seed(&config.member()?.seed)?;
        let until = now() + REQUEST_SECONDS;
        let exists = tx
            .query_row(
                "SELECT 1 FROM notifications WHERE peer=?1 AND inbound=0 AND scopes=?2 AND until>?3
              AND state IN ('pending','approved')",
                params![peer.id, serde_json::to_string(&scopes)?, now()],
                |_| Ok(()),
            )
            .optional()?
            .is_some();
        if exists {
            return Err("this request or grant already exists".into());
        }
        let packet = identity.seal(
            &peer.id,
            &Message::Request {
                alias: config.alias,
                scopes: scopes.to_vec(),
                template,
                hours,
                until,
            },
        )?;
        let notification = Notification {
            id: packet.id.clone(),
            peer: peer.id.clone(),
            alias: peer.alias.clone(),
            inbound: false,
            template,
            scopes: scopes.to_vec(),
            hours,
            state: PENDING.to_owned(),
            until,
        };
        insert_notice(&tx, &notification)?;
        queue(&tx, &packet)?;
        tx.commit()?;
        Ok(())
    }

    pub fn decide(
        &self,
        id: &str,
        minutes: u16,
        selected: &[String],
        fingerprint: &str,
    ) -> Result<()> {
        let mut db = self.db()?;
        let tx = db.transaction()?;
        let req = find(&tx, id)?.ok_or("permission request no longer exists")?;
        if !req.inbound || req.state != PENDING || req.until <= now() {
            return Err("permission request is no longer pending".into());
        }
        let config = read_config(&tx)?;
        let identity = Identity::from_seed(&config.member()?.seed)?;
        let (scopes, until, status) = if minutes == 0 {
            (Vec::new(), now(), "denied")
        } else {
            if minutes > u16::from(req.hours) * 60
                || selected.is_empty()
                || selected.len() > MAX_RECORDS
                || fingerprint.trim() != req.peer
            {
                return Err("check the peer fingerprint, duration and selected records".into());
            }
            let mut scopes = Vec::new();
            for id in selected {
                let scope: String =
                    tx.query_row("SELECT scope FROM exports WHERE id=?1", [id], |r| r.get(0))?;
                let scope = Scope::parse(&scope)?;
                if !req.scopes.contains(&scope) {
                    return Err("selected record is outside the request".into());
                }
                if !scopes.contains(&scope) {
                    scopes.push(scope);
                }
            }
            (scopes, now() + i64::from(minutes) * 60, APPROVED)
        };
        let packet = identity.seal(
            &req.peer,
            &Message::Decision {
                request: req.id,
                scopes: scopes.clone(),
                until,
            },
        )?;
        tx.execute(
            "UPDATE notifications SET state=?1,scopes=?2,until=?3,selection=?4 WHERE id=?5",
            params![
                status,
                serde_json::to_string(&scopes)?,
                until,
                serde_json::to_string(selected)?,
                id
            ],
        )?;
        queue(&tx, &packet)?;
        tx.commit()?;
        Ok(())
    }

    pub fn revoke(&self, id: &str) -> Result<()> {
        let mut db = self.db()?;
        let tx = db.transaction()?;
        let req = find(&tx, id)?.ok_or("permission does not exist")?;
        if !req.inbound || req.state != APPROVED {
            return Err("no active grant to revoke".into());
        }
        let config = read_config(&tx)?;
        let identity = Identity::from_seed(&config.member()?.seed)?;
        tx.execute(
            "UPDATE notifications SET state='revoked',until=?1 WHERE id=?2",
            params![now(), id],
        )?;
        // A congested or unreachable relay cannot delay local revocation.
        let packet = identity.seal(&req.peer, &Message::Revoke { request: req.id })?;
        let _ = queue(&tx, &packet);
        tx.commit()?;
        Ok(())
    }

    pub fn invoke(&self, id: &str, scope: Scope) -> Result<()> {
        let mut db = self.db()?;
        let tx = db.transaction()?;
        cleanup(&tx)?;
        let req = find(&tx, id)?.ok_or("permission does not exist")?;
        if req.inbound || !permits(&req, scope) {
            return Err("no active grant for this operation".into());
        }
        let config = read_config(&tx)?;
        let identity = Identity::from_seed(&config.member()?.seed)?;
        let pending: i64 = tx.query_row(
            "SELECT count(*) FROM calls WHERE status='pending'",
            [],
            |r| r.get(0),
        )?;
        if pending >= 16 {
            return Err("too many queued operations".into());
        }
        let packet = identity.seal(
            &req.peer,
            &Message::Invoke {
                grant: req.id,
                scope,
            },
        )?;
        tx.execute("INSERT INTO calls(id,request,peer,scope,until,status) VALUES (?1,?2,?3,?4,?5,'pending')",
            params![packet.id, id, req.peer, scope.key(), req.until.min(now() + DELIVERY_SECONDS)])?;
        queue(&tx, &packet)?;
        tx.commit()?;
        Ok(())
    }

    pub fn export(&self, scope: Scope, text: &str) -> Result<()> {
        let text = text.trim();
        let max = if scope == Scope::MemoryText {
            MAX_CONTENT
        } else {
            200
        };
        if !valid_export(text, max) {
            return Err("use plain text without URLs, network addresses or markup".into());
        }
        let db = self.db()?;
        let count: i64 = db.query_row("SELECT count(*) FROM exports", [], |r| r.get(0))?;
        if count >= 256 {
            return Err("the export list is full".into());
        }
        db.execute(
            "INSERT INTO exports VALUES (?1,?2,?3)",
            params![random::<16>()?, scope.key(), text],
        )?;
        Ok(())
    }

    pub fn remove_export(&self, id: &str) -> Result<()> {
        self.db()?
            .execute("DELETE FROM exports WHERE id=?1", [id])?;
        Ok(())
    }

    pub fn notifications(&self) -> Result<Vec<Notification>> {
        let db = self.db()?;
        cleanup(&db)?;
        let mut statement = db.prepare(
            "SELECT id,peer,alias,inbound,template,scopes,hours,state,until FROM notifications ORDER BY rowid DESC LIMIT 128"
        )?;
        let rows = statement
            .query_map([], notice_row)?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        let mut notices = rows
            .into_iter()
            .map(NoticeRow::convert)
            .collect::<Result<Vec<_>>>()?;
        for notice in &mut notices {
            if matches!(notice.state.as_str(), PENDING | APPROVED) && notice.until <= now() {
                notice.state = "expired".to_owned();
            }
        }
        Ok(notices)
    }

    pub fn exports(&self) -> Result<Vec<Export>> {
        let db = self.db()?;
        let mut statement =
            db.prepare("SELECT id,scope,value FROM exports ORDER BY scope,rowid")?;
        let rows = statement
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))?
            .collect::<rusqlite::Result<Vec<(String, String, String)>>>()?;
        rows.into_iter()
            .map(|(id, scope, value)| {
                Ok(Export {
                    id,
                    scope: Scope::parse(&scope)?,
                    value,
                })
            })
            .collect()
    }

    pub fn operations(&self) -> Result<Vec<Operation>> {
        let db = self.db()?;
        cleanup(&db)?;
        let mut statement = db.prepare(
            "SELECT calls.scope,notifications.alias,calls.status,calls.records FROM calls JOIN notifications
             ON calls.request=notifications.id WHERE calls.until>?1 AND notifications.state='approved'
             AND notifications.until>?1 ORDER BY calls.rowid DESC LIMIT 40"
        )?;
        let rows = statement
            .query_map([now()], |row| {
                Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
            })?
            .collect::<rusqlite::Result<Vec<(String, String, String, String)>>>()?;
        rows.into_iter()
            .map(|(scope, alias, status, values)| {
                Ok(Operation {
                    scope: Scope::parse(&scope)?,
                    alias,
                    status,
                    records: serde_json::from_str(&values)?,
                })
            })
            .collect()
    }

    pub(super) fn outbox(&self) -> Result<Vec<Envelope>> {
        let db = self.db()?;
        cleanup(&db)?;
        let mut stmt = db.prepare("SELECT body FROM outbox ORDER BY attempted,rowid LIMIT 16")?;
        let rows = stmt
            .query_map([], |row| row.get::<_, String>(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        rows.into_iter()
            .map(|body| Ok(serde_json::from_str(&body)?))
            .collect()
    }

    pub(super) fn receive(&self, identity: &Identity, packet: &Envelope) -> Result<()> {
        let Ok(message) = identity.open(packet) else {
            return Ok(());
        };
        let mut db = self.db()?;
        let tx = db.transaction()?;
        cleanup(&tx)?;
        let changed = tx.execute(
            "INSERT OR IGNORE INTO delivered VALUES (?1,?2,?3)",
            params![packet.from, packet.id, packet.expires_at],
        )?;
        if changed == 1 {
            handle(&tx, identity, packet, message)?;
        }
        tx.commit()?;
        Ok(())
    }
}

fn valid_scopes(scopes: &[Scope], template: Option<Template>) -> bool {
    !scopes.is_empty()
        && scopes.len() <= Scope::ALL.len()
        && scopes
            .iter()
            .map(|s| s.key())
            .collect::<BTreeSet<_>>()
            .len()
            == scopes.len()
        && template.is_none_or(|t| {
            t.scopes().len() == scopes.len() && t.scopes().iter().all(|s| scopes.contains(s))
        })
}

fn permits(notification: &Notification, scope: Scope) -> bool {
    notification.state == APPROVED
        && notification.until > now()
        && notification.scopes.contains(&scope)
}

fn cleanup(db: &Connection) -> Result<()> {
    super::capabilities::cleanup(db)?;
    let time = now();
    db.execute(
        "DELETE FROM outbox WHERE expires<=?1 OR (grant_id IS NOT NULL AND NOT EXISTS (
            SELECT 1 FROM notifications WHERE id=grant_id AND state='approved' AND until>?1))",
        [time],
    )?;
    db.execute("DELETE FROM delivered WHERE expires<=?1", [time])?;
    db.execute("DELETE FROM calls WHERE until<=?1", [time])?;
    db.execute(
        "DELETE FROM notifications WHERE until<=?1",
        [time - 7 * REQUEST_SECONDS],
    )?;
    Ok(())
}

pub(super) fn queue(db: &Connection, packet: &Envelope) -> Result<()> {
    let length: i64 = db.query_row(
        "SELECT count(*) FROM outbox WHERE expires>?1",
        [now()],
        |r| r.get(0),
    )?;
    if length >= 128 {
        return Err("outgoing gateway queue is full".into());
    }
    db.execute(
        "INSERT INTO outbox(id,expires,body) VALUES (?1,?2,?3)",
        params![packet.id, packet.expires_at, serde_json::to_string(packet)?],
    )?;
    Ok(())
}

fn insert_notice(db: &Connection, req: &Notification) -> Result<()> {
    db.execute(
        "INSERT INTO notifications(id,peer,alias,inbound,template,scopes,hours,state,until)
        VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9)",
        params![
            req.id,
            req.peer,
            req.alias,
            req.inbound,
            serde_json::to_string(&req.template)?,
            serde_json::to_string(&req.scopes)?,
            req.hours,
            req.state,
            req.until
        ],
    )?;
    Ok(())
}

struct NoticeRow {
    id: String,
    peer: String,
    alias: String,
    inbound: bool,
    template: String,
    scopes: String,
    hours: u8,
    state: String,
    until: i64,
}

impl NoticeRow {
    fn convert(self) -> Result<Notification> {
        Ok(Notification {
            id: self.id,
            peer: self.peer,
            alias: self.alias,
            inbound: self.inbound,
            template: serde_json::from_str(&self.template)?,
            scopes: serde_json::from_str(&self.scopes)?,
            hours: self.hours,
            state: self.state,
            until: self.until,
        })
    }
}

fn notice_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<NoticeRow> {
    Ok(NoticeRow {
        id: row.get(0)?,
        peer: row.get(1)?,
        alias: row.get(2)?,
        inbound: row.get(3)?,
        template: row.get(4)?,
        scopes: row.get(5)?,
        hours: row.get(6)?,
        state: row.get(7)?,
        until: row.get(8)?,
    })
}

fn find(db: &Connection, id: &str) -> Result<Option<Notification>> {
    db.query_row("SELECT id,peer,alias,inbound,template,scopes,hours,state,until FROM notifications WHERE id=?1",
        [id], notice_row).optional()?.map(NoticeRow::convert).transpose()
}

fn handle(db: &Connection, identity: &Identity, packet: &Envelope, message: Message) -> Result<()> {
    match message {
        Message::Request {
            alias,
            scopes,
            template,
            hours,
            until,
        } => {
            if !valid_alias(&alias)
                || !valid_scopes(&scopes, template)
                || !(1..=8).contains(&hours)
                || until <= now()
                || until > now() + REQUEST_SECONDS + 60
            {
                return Ok(());
            }
            let count: i64 = db.query_row("SELECT count(*) FROM notifications WHERE inbound=1 AND state='pending' AND until>?1",
                [now()], |r| r.get(0))?;
            let same: i64 = db.query_row("SELECT count(*) FROM notifications WHERE inbound=1 AND state='pending' AND peer=?1 AND until>?2",
                params![packet.from, now()], |r| r.get(0))?;
            let recently_seen: i64 = db.query_row(
                "SELECT count(*) FROM notifications WHERE inbound=1 AND peer=?1 AND until>?2",
                params![packet.from, now() - REQUEST_SECONDS],
                |r| r.get(0),
            )?;
            if count < 128 && same < 5 && recently_seen < 30 && find(db, &packet.id)?.is_none() {
                insert_notice(
                    db,
                    &Notification {
                        id: packet.id.clone(),
                        peer: packet.from.clone(),
                        alias,
                        inbound: true,
                        scopes,
                        template,
                        hours,
                        state: PENDING.to_owned(),
                        until,
                    },
                )?;
            }
        }
        Message::Decision {
            request,
            scopes,
            until,
        } => {
            let Some(req) = find(db, &request)? else {
                return Ok(());
            };
            if req.inbound || req.peer != packet.from || req.state != PENDING || req.until <= now()
            {
                return Ok(());
            }
            if scopes.is_empty() {
                db.execute(
                    "UPDATE notifications SET state='denied',until=?1 WHERE id=?2",
                    params![now(), request],
                )?;
            } else if valid_scopes(&scopes, None)
                && scopes.iter().all(|scope| req.scopes.contains(scope))
                && until > now()
                && until <= now() + i64::from(req.hours) * 3600 + 60
            {
                db.execute(
                    "UPDATE notifications SET state='approved',scopes=?1,until=?2 WHERE id=?3",
                    params![serde_json::to_string(&scopes)?, until, request],
                )?;
            }
        }
        Message::Revoke { request } => {
            db.execute(
                "UPDATE notifications SET state='revoked',until=?1
                WHERE id=?2 AND peer=?3 AND inbound=0 AND state IN ('approved','pending')",
                params![now(), request, packet.from],
            )?;
            db.execute(
                "DELETE FROM calls WHERE request=?1 AND peer=?2",
                params![request, packet.from],
            )?;
        }
        Message::Invoke { grant, scope } => {
            let mut records = None;
            if let Some(req) = find(db, &grant)?
                && req.inbound
                && req.peer == packet.from
                && permits(&req, scope)
            {
                let selected: String = db.query_row(
                    "SELECT selection FROM notifications WHERE id=?1",
                    [&grant],
                    |row| row.get(0),
                )?;
                let selected: Vec<String> = serde_json::from_str(&selected)?;
                let mut values = Vec::new();
                for id in selected.into_iter().take(MAX_RECORDS) {
                    let value = db
                        .query_row(
                            "SELECT value FROM exports WHERE id=?1 AND scope=?2",
                            params![id, scope.key()],
                            |row| row.get::<_, String>(0),
                        )
                        .optional()?;
                    if let Some(value) = value {
                        values.push(value);
                    }
                }
                records = Some(values);
            }
            let has_records = records.is_some();
            let response = identity.seal(
                &packet.from,
                &Message::Result {
                    call: packet.id.clone(),
                    records,
                },
            )?;
            if queue(db, &response).is_ok() && has_records {
                db.execute(
                    "UPDATE outbox SET grant_id=?1 WHERE id=?2",
                    params![grant, response.id],
                )?;
            }
        }
        Message::Result { call, records } => {
            let valid = records.as_ref().is_some_and(|values| {
                values.len() <= MAX_RECORDS
                    && values.iter().all(|text| valid_export(text, MAX_CONTENT))
            });
            let (status, values) = if valid {
                ("complete", records.unwrap_or_default())
            } else {
                ("denied", Vec::new())
            };
            db.execute("UPDATE calls SET status=?1,records=?2 WHERE id=?3 AND peer=?4 AND until>?5 AND status='pending'
                AND EXISTS (SELECT 1 FROM notifications WHERE id=calls.request AND state='approved' AND until>?5)",
                params![status, serde_json::to_string(&values)?, call, packet.from, now()])?;
        }
        other => super::capabilities::handle(db, identity, packet, other)?,
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn node(path: &Path, alias: &str) -> (Node, Identity, Peer) {
        let node = Node::open(path).unwrap();
        let seed = random::<32>().unwrap();
        let identity = Identity::from_seed(&seed).unwrap();
        let peer = Peer {
            id: identity.id(),
            alias: alias.to_owned(),
            memories: 0,
            projects: 0,
        };
        write_config(
            &node.db().unwrap(),
            &Config {
                alias: alias.into(),
                member: Some(Membership {
                    seed,
                    token: random::<32>().unwrap(),
                }),
                ..Config::default()
            },
        )
        .unwrap();
        (node, identity, peer)
    }

    fn deliver(sender: &Node, recipient: &Node, identity: &Identity) {
        for packet in sender.outbox().unwrap() {
            recipient.receive(identity, &packet).unwrap();
            recipient.receive(identity, &packet).unwrap();
            sender
                .db()
                .unwrap()
                .execute("DELETE FROM outbox WHERE id=?1", [packet.id])
                .unwrap();
        }
    }

    #[test]
    fn approval_is_local_scoped_expires_and_revokes() {
        let temp = tempfile::tempdir().unwrap();
        let (local, local_key, local_peer) = node(&temp.path().join("local.db"), "North Lore");
        let (target, target_key, target_peer) = node(&temp.path().join("target.db"), "South Lore");

        assert!(
            target
                .export(Scope::MemoryText, "https://invalid.test")
                .is_err()
        );
        target.export(Scope::MemoryText, "A shared note").unwrap();
        target
            .export(Scope::MemoryTitles, "Selected title")
            .unwrap();
        target.export(Scope::MemoryTitles, "Private title").unwrap();
        let selected = target
            .exports()
            .unwrap()
            .into_iter()
            .find(|entry| entry.value == "Selected title")
            .unwrap()
            .id;

        let template = Template::DiscoveryV1;
        local
            .request(&target_peer, template.scopes(), Some(template), 1)
            .unwrap();
        deliver(&local, &target, &target_key);
        let notifications = target.notifications().unwrap();
        assert_eq!(notifications.len(), 1);
        let id = &notifications[0].id;
        assert!(local.invoke(id, Scope::MemoryTitles).is_err());
        assert!(target.decide(id, 60, &[selected.clone()], "wrong").is_err());
        target.decide(id, 60, &[selected], &local_peer.id).unwrap();
        deliver(&target, &local, &local_key);

        assert!(local.invoke(id, Scope::ProjectNames).is_err());
        local.invoke(id, Scope::MemoryTitles).unwrap();
        deliver(&local, &target, &target_key);
        deliver(&target, &local, &local_key);
        assert_eq!(local.operations().unwrap()[0].records, ["Selected title"]);

        local.invoke(id, Scope::MemoryTitles).unwrap();
        deliver(&local, &target, &target_key);
        target.revoke(id).unwrap();
        deliver(&target, &local, &local_key);
        assert!(local.operations().unwrap().is_empty());
        assert!(local.invoke(id, Scope::MemoryTitles).is_err());
    }
}
