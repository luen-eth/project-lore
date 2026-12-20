//! Short-lived collaboration, isolated from memories, exports and inbox delivery.
//! TEMP tables belong to Db's single writer. A restart requires a fresh opt-in.
use super::{Db, unix_now};
use anyhow::{Result, ensure};
use rusqlite::{OptionalExtension, params};
use serde::Deserialize;
use serde_json::{Value, json};

#[derive(Debug, Clone, Copy, Deserialize, schemars::JsonSchema, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum PairAction {
    Join,
    Sync,
    Leave,
    List,
}

#[derive(Debug, Clone, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PairArgs {
    /// Your own hello session. Never give it to peers.
    pub session_id: String,
    /// Join, sync, leave, or list active channels without joining.
    pub action: PairAction,
    /// List only. Set true for every project, omitting project and topic.
    pub all_projects: Option<bool>,
    /// List only. Pass next_page to continue a long directory.
    pub page: Option<String>,
    /// List any named project. For join, sync and leave this must match hello.
    pub project: Option<String>,
    /// List filters by this topic if supplied. Other actions default to main (64 characters).
    pub topic: Option<String>,
    /// Public work allocation, e.g. "Mac build and packaging" (160 characters).
    pub scope: Option<String>,
    /// Post a short update. No secrets or credentials (2000 characters).
    pub message: Option<String>,
    /// Last cursor received. Omit to replay the retained conversation.
    pub after: Option<i64>,
    /// On a read-only sync, wait up to 15 seconds for new events.
    pub wait_seconds: Option<u8>,
    /// Reuse on retry to avoid duplicate messages (80 characters).
    pub request_id: Option<String>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PairDeleteArgs {
    /// Your own explicit hello session.
    pub session_id: String,
    /// Project from the list. Omit only when all_projects is true.
    pub project: Option<String>,
    /// Supply to close one channel. Omit to close the whole selected project.
    pub topic: Option<String>,
    /// Close channels across all projects. Incompatible with project or topic.
    pub all_projects: Option<bool>,
    /// Copy delete_token from pair(action=list) for the exact same selection.
    pub delete_token: String,
}

pub(super) const CLEAR: &str = "DELETE FROM temp.pair_events; DELETE FROM temp.pair_members;";

pub(super) const INIT: &str = "
CREATE TEMP TABLE IF NOT EXISTS pair_members (
    project TEXT NOT NULL, topic TEXT NOT NULL, sid TEXT NOT NULL,
    label TEXT NOT NULL UNIQUE, scope TEXT NOT NULL, seen INTEGER NOT NULL,
    delivered INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY(project,topic,sid)
);
CREATE TEMP TABLE IF NOT EXISTS pair_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT, project TEXT NOT NULL, topic TEXT NOT NULL,
    sender TEXT NOT NULL, kind TEXT NOT NULL, body TEXT NOT NULL, request_id TEXT,
    UNIQUE(sender, request_id)
);
CREATE INDEX IF NOT EXISTS temp.pair_page ON pair_events(project,topic,id);
";

pub struct PairPage {
    pub data: Value,
    pub changed: bool,
}

fn exists(
    tx: &rusqlite::Transaction<'_>,
    sql: &str,
    params: impl rusqlite::Params,
) -> Result<bool> {
    Ok(tx.prepare_cached(sql)?.exists(params)?)
}

fn expire_pairs(tx: &rusqlite::Transaction<'_>, now: i64) -> Result<bool> {
    // Expire even if the old client never sent leave. Drop a room's history
    // when the last participant disappears, before admitting another team.
    let changed = tx.execute(
        "INSERT INTO pair_events(project,topic,sender,kind,body)
             SELECT m.project,m.topic,m.label,'expired','' FROM pair_members m
             WHERE seen<=?1 OR NOT EXISTS(SELECT 1 FROM sessions s WHERE s.id=m.sid
                 AND s.status='open' AND s.project=m.project)",
        [now - 1800],
    )? > 0;
    if changed {
        tx.execute(
            "DELETE FROM pair_members WHERE label IN
                (SELECT sender FROM pair_events WHERE kind='expired')",
            [],
        )?;
        tx.execute(
            "DELETE FROM pair_events AS e WHERE NOT EXISTS
                (SELECT 1 FROM pair_members m WHERE m.project=e.project AND m.topic=e.topic)",
            [],
        )?;
    }
    Ok(changed)
}

impl Db {
    /// Preview and delete use the same snapshot under the writer lock. Never
    /// renew a membership or mark messages delivered when inspecting channels.
    pub fn pair_channels(
        &self,
        sid: &str,
        project: Option<&str>,
        topic: Option<&str>,
        page: Option<&str>,
        delete_token: Option<&str>,
    ) -> Result<Value> {
        use sha2::{Digest, Sha256};
        let mut conn = self.lock();
        let tx = conn.transaction()?;
        ensure!(
            exists(
                &tx,
                "SELECT 1 FROM sessions WHERE id=?1 AND status='open' AND implicit=0 AND project<>''",
                [sid]
            )?,
            "pair needs an open explicit hello session"
        );
        ensure!(
            project.is_some() || topic.is_none(),
            "topic requires a project"
        );
        expire_pairs(&tx, unix_now())?;
        // At most 512 memberships. Stable ordering makes a changed roster,
        // recreated topic or new message invalidate a previous preview.
        let mut channels = std::collections::BTreeMap::new();
        let mut hash = Sha256::new();
        hash.update(serde_json::to_vec(&(sid, project, topic))?);
        {
            let mut query = tx.prepare(
                "SELECT m.project,m.topic,m.label,s.agent,s.model,
                (SELECT max(id) FROM pair_events e WHERE e.project=m.project AND e.topic=m.topic)
                FROM pair_members m JOIN sessions s ON s.id=m.sid
                WHERE (?1 IS NULL OR m.project=?1) AND (?2 IS NULL OR m.topic=?2)
                ORDER BY m.project,m.topic,m.label",
            )?;
            let mut rows = query.query(params![project, topic])?;
            while let Some(row) = rows.next()? {
                let key = (row.get::<_, String>(0)?, row.get::<_, String>(1)?);
                hash.update(serde_json::to_vec(&(
                    &key,
                    row.get::<_, String>(2)?,
                    row.get::<_, i64>(5)?,
                ))?);
                channels.entry(key).or_insert_with(Vec::new).push(json!({
                    "agent":row.get::<_,String>(3)?, "model":row.get::<_,String>(4)?
                }));
            }
        }
        let token = format!("{:x}", hash.finalize());
        let count = channels.len();
        let result = if let Some(given) = delete_token {
            ensure!(
                count > 0 && given == token,
                "selection changed or invalid delete_token; list again"
            );
            for (p, t) in channels.keys() {
                tx.execute(
                    "DELETE FROM pair_events WHERE project=?1 AND topic=?2",
                    params![p, t],
                )?;
                tx.execute(
                    "DELETE FROM pair_members WHERE project=?1 AND topic=?2",
                    params![p, t],
                )?;
            }
            json!({"deleted":count,"project":project,"topic":topic,"all_projects":project.is_none()})
        } else {
            // Bind each continuation to the whole selection. A channel inserted
            // on an earlier page must not be silently included in a later delete.
            let continuation = |offset: usize| {
                let digest = Sha256::digest(format!("page/{offset}/{token}"));
                format!("{offset}.{digest:x}")
            };
            let offset = if let Some(cursor) = page {
                let offset = cursor
                    .split_once('.')
                    .and_then(|(n, _)| n.parse::<usize>().ok())
                    .unwrap_or(0);
                ensure!(
                    offset > 0 && offset < count && cursor == continuation(offset),
                    "invalid page or channel selection changed; list again from the start"
                );
                offset
            } else {
                0
            };
            let items: Vec<_> = channels
                .into_iter()
                .skip(offset)
                .take(32)
                .map(|((p, t), members)| {
                    let state = if members.len() > 1 {
                        "matched"
                    } else {
                        "waiting"
                    };
                    json!({
                        "project": p, "topic": t, "state": state,
                        "participants": members.len(), "members": members
                    })
                })
                .collect();
            let next = offset + items.len();
            json!({
                "channels": items, "total": count, "project": project, "topic": topic,
                "all_projects": project.is_none(),
                "next_page": (next < count).then(|| continuation(next)),
                "delete_token": (count > 0 && next == count).then_some(token)
            })
        };
        tx.commit()?;
        Ok(result)
    }

    /// A check-in can prompt a sync without implicitly joining or consuming updates.
    pub fn pending_pairs(&self, sid: &str) -> Result<Vec<String>> {
        let conn = self.lock();
        let mut stmt = conn.prepare_cached(
            "SELECT m.topic FROM pair_members m WHERE sid=?1 AND seen>?2
             AND EXISTS (SELECT 1 FROM pair_events e WHERE e.project=m.project
                 AND e.topic=m.topic AND e.id>m.delivered AND e.sender<>m.label)
             ORDER BY m.topic LIMIT 8",
        )?;
        Ok(stmt
            .query_map(params![sid, unix_now() - 1800], |r| r.get(0))?
            .collect::<rusqlite::Result<_>>()?)
    }

    pub fn pair_page(&self, project: &str, topic: &str, args: &PairArgs) -> Result<PairPage> {
        let mut conn = self.lock();
        let tx = conn.transaction()?;
        let sid = args.session_id.trim();
        ensure!(
            exists(
                &tx,
                "SELECT 1 FROM sessions WHERE id=?1 AND status='open' AND implicit=0 AND project=?2",
                params![sid, project],
            )?,
            "pair requires an open explicit hello session for this project"
        );
        ensure!(args.action != PairAction::List, "use the channel directory");
        let now = unix_now();
        let mut changed = expire_pairs(&tx, now)?;
        let member: Option<(String, String)> = tx
            .query_row(
                "SELECT label,scope FROM pair_members WHERE project=?1 AND topic=?2 AND sid=?3",
                params![project, topic, sid],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        if member.is_none() && args.action != PairAction::Join {
            tx.commit()?;
            anyhow::bail!("not paired here or membership expired; call pair with action join");
        }
        let (label, old_scope) = match member {
            Some(member) => member,
            None => {
                ensure!(
                    !exists(&tx, "SELECT 1 FROM pair_members LIMIT 1 OFFSET 511", [])?,
                    "pairing capacity reached; leave inactive topics first"
                );
                ensure!(
                    !exists(
                        &tx,
                        "SELECT 1 FROM pair_members WHERE project=?1 AND topic=?2 LIMIT 1 OFFSET 15",
                        params![project, topic]
                    )?,
                    "topic full; choose a separate topic"
                );
                let scope = args.scope.as_deref().unwrap_or("");
                let label: String = tx.query_row(
                    "INSERT INTO pair_members(project,topic,sid,label,scope,seen) VALUES
                    (?1,?2,?3,'p_'||lower(hex(randomblob(8))),?4,?5) RETURNING label",
                    params![project, topic, sid, scope, now],
                    |r| r.get(0),
                )?;
                tx.execute(
                    "INSERT INTO pair_events(project,topic,sender,kind,body)
                    VALUES(?1,?2,?3,'join',?4)",
                    params![project, topic, label, scope],
                )?;
                changed = true;
                (label, scope.to_owned())
            }
        };
        let scope = args.scope.as_deref().unwrap_or(&old_scope);
        if scope != old_scope {
            tx.execute(
                "INSERT INTO pair_events(project,topic,sender,kind,body)
                VALUES(?1,?2,?3,'scope',?4)",
                params![project, topic, label, scope],
            )?;
            changed = true;
        }
        tx.execute(
            "UPDATE pair_members SET seen=?1,scope=?2 WHERE label=?3",
            params![now, scope, label],
        )?;
        if let Some(body) = &args.message {
            let inserted = tx.execute(
                "INSERT INTO pair_events(project,topic,sender,kind,body,request_id)
                VALUES(?1,?2,?3,'message',?4,?5) ON CONFLICT(sender,request_id) DO NOTHING",
                params![project, topic, label, body, args.request_id],
            )?;
            if inserted == 0 {
                ensure!(
                    exists(
                        &tx,
                        "SELECT 1 FROM pair_events WHERE sender=?1 AND request_id=?2 AND body=?3",
                        params![label, args.request_id, body]
                    )?,
                    "request_id already used for a different message"
                );
            }
            changed |= inserted != 0;
        }
        if args.action == PairAction::Leave {
            tx.execute(
                "INSERT INTO pair_events(project,topic,sender,kind,body)
                VALUES(?1,?2,?3,'leave','')",
                params![project, topic, label],
            )?;
            tx.execute("DELETE FROM pair_members WHERE label=?1", [&label])?;
            changed = true;
        }
        let peers = tx
            .prepare(
                "SELECT m.label,s.agent,s.model,m.scope,s.branch
            FROM pair_members m JOIN sessions s ON m.sid=s.id
            WHERE m.project=?1 AND m.topic=?2 AND m.label<>?3 ORDER BY m.rowid",
            )?
            .query_map(params![project, topic, label], |r| {
                Ok(json!({
                    "id":r.get::<_,String>(0)?, "agent":r.get::<_,String>(1)?,
                    "model":r.get::<_,String>(2)?, "scope":r.get::<_,String>(3)?,
                    "branch":r.get::<_,String>(4)?
                }))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        let state = if args.action == PairAction::Leave {
            "left"
        } else if peers.is_empty() {
            "waiting"
        } else {
            "matched"
        };
        if changed {
            tx.execute("DELETE FROM pair_events WHERE project=?1 AND topic=?2 AND id <
                (SELECT id FROM pair_events WHERE project=?1 AND topic=?2 ORDER BY id DESC LIMIT 1 OFFSET 255)",
                params![project,topic])?;
        }
        // A cursor from an old room or a pruned page would otherwise silently
        // skip updates. Tell the client to reconcile using the current roster.
        let mut after = args.after.unwrap_or(0);
        let reset = after != 0
            && !exists(
                &tx,
                "SELECT 1 FROM pair_events WHERE project=?1 AND topic=?2 AND id=?3",
                params![project, topic, after],
            )?;
        if reset {
            after = 0;
        }
        let mut events = tx
            .prepare(
                "SELECT id,kind,sender,body FROM pair_events
            WHERE project=?1 AND topic=?2 AND id>?3 ORDER BY id LIMIT 21",
            )?
            .query_map(params![project, topic, after], |r| {
                Ok(json!({
                    "id":r.get::<_,i64>(0)?, "kind":r.get::<_,String>(1)?,
                    "from":r.get::<_,String>(2)?, "body":r.get::<_,String>(3)?
                }))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        let more = events.len() > 20;
        events.truncate(20);
        let cursor = events
            .last()
            .and_then(|e| e["id"].as_i64())
            .unwrap_or(after);
        if state != "left" {
            tx.execute(
                "UPDATE pair_members SET delivered=max(delivered,?1) WHERE label=?2",
                params![cursor, label],
            )?;
        }
        if state == "left" && peers.is_empty() {
            tx.execute(
                "DELETE FROM pair_events WHERE project=?1 AND topic=?2",
                params![project, topic],
            )?;
        }
        tx.commit()?;
        Ok(PairPage {
            changed,
            data: json!({
                "project":project,"topic":topic,"state":state,"self_id":label,
                "peers":peers,"events":events,"cursor":cursor,"more":more,"reset":reset
            }),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::NewSession;

    #[test]
    fn pair_directory_pages_expires_and_rejects_stale_or_broader_deletes() {
        let dir = crate::testdir::temp("pair-list");
        let db = Db::open(&dir.join("pair.db")).unwrap();
        let open = |project: &str| {
            let session = db
                .open_session(&NewSession {
                    agent: "twin".into(),
                    project: project.into(),
                    title: "work".into(),
                    ..Default::default()
                })
                .unwrap();
            serde_json::from_value::<PairArgs>(json!({"action":"join","session_id":session.id}))
                .unwrap()
        };
        let a = open("one");
        let b = open("two");
        let sid = &a.session_id;
        for n in 0..33 {
            db.pair_page("one", &format!("room{n:02}"), &a).unwrap();
        }
        db.pair_page("two", "room00", &b).unwrap();
        let list = |project| db.pair_channels(sid, project, None, None, None).unwrap();
        let first = list(None);
        assert_eq!(first["total"], 34);
        let cursor = first["next_page"].as_str().unwrap();
        assert!(first["delete_token"].is_null());
        let last = db
            .pair_channels(sid, None, None, Some(cursor), None)
            .unwrap();
        assert_eq!(last["channels"].as_array().unwrap().len(), 2);
        let two = list(Some("two"));
        let token = two["delete_token"].as_str();
        assert_eq!(two["total"], 1);
        assert!(db.pair_channels(sid, None, None, None, token).is_err());
        assert!(
            db.pair_channels(&b.session_id, Some("two"), None, None, token)
                .is_err()
        );
        db.pair_page("two", "second", &b).unwrap();
        assert!(
            db.pair_channels(sid, Some("two"), None, None, token)
                .is_err()
        );
        assert!(
            db.pair_channels(sid, None, None, Some(cursor), None)
                .is_err()
        );
        let preview = list(Some("two"));
        assert_eq!(
            db.pair_channels(
                sid,
                Some("two"),
                None,
                None,
                preview["delete_token"].as_str()
            )
            .unwrap()["deleted"],
            2
        );
        assert_eq!(list(None)["total"], 33);
        db.lock()
            .execute(
                "UPDATE pair_members SET seen=seen-1801 WHERE topic='room00'",
                [],
            )
            .unwrap();
        let remaining = list(None);
        assert_eq!(remaining["total"], 32);
        assert_eq!(
            db.pair_channels(sid, None, None, None, remaining["delete_token"].as_str())
                .unwrap()["deleted"],
            32
        );
        assert_eq!(list(None)["total"], 0);
    }

    #[test]
    fn pair_expiration_and_history_reset_are_visible_to_the_reader() {
        let dir = crate::testdir::temp("pair-expiry");
        let db = Db::open(&dir.join("pair.db")).unwrap();
        let join = || {
            let session = db
                .open_session(&NewSession {
                    agent: "twin".into(),
                    project: "demo".into(),
                    title: "work".into(),
                    ..Default::default()
                })
                .unwrap();
            let mut args: PairArgs =
                serde_json::from_value(json!({"action":"join","session_id":session.id})).unwrap();
            let page = db.pair_page("demo", "main", &args).unwrap();
            args.action = PairAction::Sync;
            args.after = page.data["cursor"].as_i64();
            args
        };
        let a = join();
        let mut b = join();
        assert_eq!(db.pending_pairs(&a.session_id).unwrap(), ["main"]);
        for n in 0..260 {
            b.message = Some(n.to_string());
            b.after = db.pair_page("demo", "main", &b).unwrap().data["cursor"].as_i64();
        }
        let page = db.pair_page("demo", "main", &a).unwrap().data;
        assert_eq!(page["reset"], true);
        assert_eq!(page["events"][0]["body"], "4");
        assert_eq!(page["more"], true);
        db.lock()
            .execute(
                "UPDATE pair_members SET seen=seen-1801 WHERE sid=?1",
                [&b.session_id],
            )
            .unwrap();
        assert!(db.pair_page("demo", "main", &b).is_err());
        let remaining = db.pair_page("demo", "main", &a).unwrap();
        assert_eq!(remaining.data["state"], "waiting");
        let backup = db.export().unwrap();
        db.restore(&backup).unwrap();
        assert!(db.pair_page("demo", "main", &a).is_err());
        let active = join();
        drop(db);
        let reopened = Db::open(&dir.join("pair.db")).unwrap();
        assert!(reopened.pair_page("demo", "main", &active).is_err());
    }
}
