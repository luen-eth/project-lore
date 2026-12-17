use crate::{Result, protocol::*};
use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, State},
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
    routing::{get, post, put},
};
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use std::{
    path::Path,
    sync::{Arc, Mutex, MutexGuard},
};
use subtle::ConstantTimeEq;
use tower::limit::ConcurrencyLimitLayer;

mod host;
pub use host::{Host, HostStatus, Member};

const LEASE_SECONDS: i64 = 120;
const PAGE: i64 = 8;

const SCHEMA: &str = "
    PRAGMA journal_mode=WAL;
    PRAGMA foreign_keys=ON;
    CREATE TABLE IF NOT EXISTS invites (
        secret BLOB PRIMARY KEY, expires INTEGER NOT NULL
    );
    CREATE TABLE IF NOT EXISTS peers (
        id TEXT PRIMARY KEY, token BLOB UNIQUE NOT NULL, alias TEXT NOT NULL,
        listed INTEGER NOT NULL, memories INTEGER NOT NULL, projects INTEGER NOT NULL,
        lease INTEGER NOT NULL, minute INTEGER NOT NULL DEFAULT 0, calls INTEGER NOT NULL DEFAULT 0
    );
    CREATE TABLE IF NOT EXISTS queue (
        sender TEXT REFERENCES peers(id) ON DELETE CASCADE,
        recipient TEXT REFERENCES peers(id) ON DELETE CASCADE,
        id TEXT NOT NULL, expires INTEGER NOT NULL, body TEXT NOT NULL,
        PRIMARY KEY (sender, id)
    );
    CREATE INDEX IF NOT EXISTS queue_recipient ON queue(recipient);
    CREATE TABLE IF NOT EXISTS blocked (id TEXT PRIMARY KEY REFERENCES peers(id) ON DELETE CASCADE);
    CREATE TABLE IF NOT EXISTS hosting (
        singleton INTEGER PRIMARY KEY CHECK(singleton=1), enabled INTEGER NOT NULL,
        origin TEXT NOT NULL, per_minute INTEGER NOT NULL
    );
    INSERT OR IGNORE INTO hosting VALUES(1,0,'',120);
";

#[derive(Clone)]
struct Relay {
    db: Arc<Mutex<Connection>>,
    admin_hash: Option<Vec<u8>>,
    active: Arc<std::sync::atomic::AtomicBool>,
}

#[derive(Debug)]
enum ApiError {
    Bad,
    Auth,
    Quota,
    Pending,
    Internal,
}
type Api<T> = std::result::Result<T, ApiError>;

impl From<rusqlite::Error> for ApiError {
    fn from(_: rusqlite::Error) -> Self {
        Self::Internal
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let (code, text) = match self {
            Self::Bad => (StatusCode::BAD_REQUEST, "Invalid request"),
            Self::Auth => (StatusCode::UNAUTHORIZED, "Authentication required"),
            Self::Quota => (StatusCode::TOO_MANY_REQUESTS, "Limit reached"),
            Self::Pending => (StatusCode::CONFLICT, "Recipient unavailable"),
            Self::Internal => (StatusCode::INTERNAL_SERVER_ERROR, "Gateway unavailable"),
        };
        (code, text).into_response()
    }
}

pub fn router(path: &Path, admin_token: &str) -> Result<Router> {
    fixed::<32>(admin_token)?;
    Ok(Relay {
        db: open(path)?,
        admin_hash: Some(hash(admin_token)),
        active: Arc::new(true.into()),
    }
    .router())
}

fn open(path: &Path) -> Result<Arc<Mutex<Connection>>> {
    let conn = Connection::open(path)?;
    conn.execute_batch(SCHEMA)?;
    Ok(Arc::new(Mutex::new(conn)))
}

impl Relay {
    fn router(self) -> Router {
        let mut app = Router::new();
        if self.admin_hash.is_some() {
            app = app.route("/v1/invites", post(invite));
        }
        app.route(
            "/",
            get(|| async {
                "Lore Gateway v1. Sign in to your Lore panel to join or open the map."
            }),
        )
        .route("/healthz", get(health))
        .route("/v1/enroll", post(enroll))
        .route("/v1/map", get(directory))
        .route("/v1/profile", put(profile).delete(leave))
        .route("/v1/messages", get(inbox).post(send))
        .route("/v1/ack", post(ack))
        .layer(DefaultBodyLimit::max(MAX_PACKET + 1024))
        .layer(ConcurrencyLimitLayer::new(48))
        .layer(axum::middleware::map_response(
            |mut response: Response| async {
                response.headers_mut().insert(
                    header::CACHE_CONTROL,
                    header::HeaderValue::from_static("no-store"),
                );
                response
            },
        ))
        .with_state(self)
    }
}

impl Relay {
    fn db(&self) -> Api<MutexGuard<'_, Connection>> {
        let db = self.db.lock().map_err(|_| ApiError::Internal)?;
        if !self.active.load(std::sync::atomic::Ordering::Acquire) {
            return Err(ApiError::Internal);
        }
        Ok(db)
    }
}

async fn health(State(state): State<Relay>) -> Api<&'static str> {
    state
        .db()?
        .query_row("SELECT count(*) FROM peers", [], |_| Ok(()))?;
    Ok("ok")
}

fn bearer(headers: &HeaderMap) -> Api<&str> {
    let value = headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
        .ok_or(ApiError::Auth)?;
    if value.len() != 43 || fixed::<32>(value).is_err() {
        return Err(ApiError::Auth);
    }
    Ok(value)
}

fn identify(db: &Connection, headers: &HeaderMap) -> Api<String> {
    let id: String = db
        .query_row(
            "SELECT id FROM peers WHERE token=?1 AND id NOT IN (SELECT id FROM blocked)",
            [hash(bearer(headers)?)],
            |r| r.get(0),
        )
        .optional()?
        .ok_or(ApiError::Auth)?;
    let n = db.execute(
        "UPDATE peers SET calls=CASE WHEN minute=?1 THEN calls+1 ELSE 1 END, minute=?1
          WHERE id=?2 AND (minute<>?1 OR calls<(SELECT per_minute FROM hosting WHERE singleton=1))",
        params![now() / 60, id],
    )?;
    if n == 0 {
        return Err(ApiError::Quota);
    }
    Ok(id)
}

async fn invite(State(state): State<Relay>, headers: HeaderMap) -> Api<Json<Invite>> {
    if !bool::from(
        hash(bearer(&headers)?).ct_eq(state.admin_hash.as_deref().ok_or(ApiError::Auth)?),
    ) {
        return Err(ApiError::Auth);
    }
    issue(&*state.db()?).map(|code| Json(Invite { code }))
}

fn issue(db: &Connection) -> Api<String> {
    db.execute("DELETE FROM invites WHERE expires<=?1", [now()])?;
    if db.query_row("SELECT count(*) FROM invites", [], |r| r.get::<_, i64>(0))? >= 512 {
        return Err(ApiError::Quota);
    }
    let code = random::<32>().map_err(|_| ApiError::Internal)?;
    db.execute(
        "INSERT INTO invites VALUES (?1,?2)",
        params![hash(&code), now() + REQUEST_SECONDS],
    )?;
    Ok(code)
}

async fn enroll(State(state): State<Relay>, Json(request): Json<Enrollment>) -> Api<StatusCode> {
    if !valid_alias(&request.profile.alias)
        || fixed::<32>(&request.id).is_err()
        || fixed::<32>(&request.token).is_err()
        || fixed::<32>(&request.invite).is_err()
    {
        return Err(ApiError::Bad);
    }
    let mut db = state.db()?;
    let tx = db.transaction()?;
    if tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM blocked WHERE id=?1)",
        [&request.id],
        |r| r.get::<_, bool>(0),
    )? {
        return Err(ApiError::Auth);
    }
    let secret = hash(&request.token);
    let exists = tx
        .query_row("SELECT token FROM peers WHERE id=?1", [&request.id], |r| {
            r.get::<_, Vec<u8>>(0)
        })
        .optional()?;
    if let Some(existing) = exists {
        return if bool::from(existing.ct_eq(&secret)) {
            Ok(StatusCode::NO_CONTENT)
        } else {
            Err(ApiError::Auth)
        };
    }
    if tx.query_row("SELECT count(*) FROM peers", [], |r| r.get::<_, i64>(0))? >= 1000 {
        return Err(ApiError::Quota);
    }
    if tx.execute(
        "DELETE FROM invites WHERE secret=?1 AND expires>?2",
        params![hash(&request.invite), now()],
    )? != 1
    {
        return Err(ApiError::Auth);
    }
    let profile = request.profile;
    tx.execute("INSERT INTO peers(id,token,alias,listed,memories,projects,lease) VALUES (?1,?2,?3,?4,?5,?6,?7)",
        params![request.id, secret, profile.alias, profile.listed, profile.memories, profile.projects, now() + LEASE_SECONDS])?;
    tx.commit()?;
    Ok(StatusCode::NO_CONTENT)
}

async fn directory(State(state): State<Relay>, headers: HeaderMap) -> Api<Json<Vec<Peer>>> {
    let db = state.db()?;
    let own = identify(&db, &headers)?;
    let mut stmt = db.prepare("SELECT id,alias,memories,projects FROM peers WHERE listed=1 AND id NOT IN (SELECT id FROM blocked) AND lease>?1 AND id<>?2 ORDER BY alias,id")?;
    let peers = stmt
        .query_map(params![now(), own], |r| {
            Ok(Peer {
                id: r.get(0)?,
                alias: r.get(1)?,
                memories: r.get(2)?,
                projects: r.get(3)?,
            })
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(Json(peers))
}

async fn profile(
    State(state): State<Relay>,
    headers: HeaderMap,
    Json(profile): Json<Profile>,
) -> Api<StatusCode> {
    if !valid_alias(&profile.alias) {
        return Err(ApiError::Bad);
    }
    let db = state.db()?;
    let id = identify(&db, &headers)?;
    db.execute(
        "UPDATE peers SET alias=?1,listed=?2,memories=?3,projects=?4,lease=?5 WHERE id=?6",
        params![
            profile.alias,
            profile.listed,
            profile.memories,
            profile.projects,
            now() + LEASE_SECONDS,
            id
        ],
    )?;
    Ok(StatusCode::NO_CONTENT)
}

async fn leave(State(state): State<Relay>, headers: HeaderMap) -> Api<StatusCode> {
    let db = state.db()?;
    let id = identify(&db, &headers)?;
    db.execute("DELETE FROM peers WHERE id=?1", [id])?;
    Ok(StatusCode::NO_CONTENT)
}

async fn send(
    State(state): State<Relay>,
    headers: HeaderMap,
    Json(packet): Json<Envelope>,
) -> Api<StatusCode> {
    let time = now();
    if !packet.valid(time) {
        return Err(ApiError::Bad);
    }
    let db = state.db()?;
    if identify(&db, &headers)? != packet.from {
        return Err(ApiError::Auth);
    }
    db.execute("DELETE FROM queue WHERE expires<=?1", [time])?;
    let online = db
        .query_row(
            "SELECT 1 FROM peers WHERE id=?1 AND id NOT IN (SELECT id FROM blocked) AND lease>?2",
            params![packet.to, time],
            |_| Ok(()),
        )
        .optional()?
        .is_some();
    if !online {
        return Err(ApiError::Pending);
    }
    let count: i64 = db.query_row(
        "SELECT count(*) FROM queue WHERE recipient=?1",
        [&packet.to],
        |r| r.get(0),
    )?;
    if count >= 48 {
        return Err(ApiError::Quota);
    }
    let count: i64 = db.query_row(
        "SELECT count(*) FROM queue WHERE sender=?1",
        [&packet.from],
        |r| r.get(0),
    )?;
    if count >= 32 {
        return Err(ApiError::Quota);
    }
    let body = serde_json::to_string(&packet).map_err(|_| ApiError::Internal)?;
    db.execute(
        "INSERT OR IGNORE INTO queue VALUES (?1,?2,?3,?4,?5)",
        params![packet.from, packet.to, packet.id, packet.expires_at, body],
    )?;
    Ok(StatusCode::ACCEPTED)
}

async fn inbox(State(state): State<Relay>, headers: HeaderMap) -> Api<Json<Vec<Envelope>>> {
    let db = state.db()?;
    let id = identify(&db, &headers)?;
    db.execute("DELETE FROM queue WHERE expires<=?1", [now()])?;
    let mut stmt =
        db.prepare("SELECT body FROM queue WHERE recipient=?1 ORDER BY rowid LIMIT ?2")?;
    let rows = stmt
        .query_map(params![id, PAGE], |r| r.get::<_, String>(0))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let messages = rows
        .into_iter()
        .map(|body| serde_json::from_str(&body))
        .collect::<serde_json::Result<Vec<_>>>()
        .map_err(|_| ApiError::Internal)?;
    Ok(Json(messages))
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Acknowledgement {
    pub from: String,
    pub id: String,
}

async fn ack(
    State(state): State<Relay>,
    headers: HeaderMap,
    Json(message): Json<Acknowledgement>,
) -> Api<StatusCode> {
    if fixed::<32>(&message.from).is_err() || fixed::<16>(&message.id).is_err() {
        return Err(ApiError::Bad);
    }
    let db = state.db()?;
    let id = identify(&db, &headers)?;
    db.execute(
        "DELETE FROM queue WHERE sender=?1 AND id=?2 AND recipient=?3",
        params![message.from, message.id, id],
    )?;
    Ok(StatusCode::NO_CONTENT)
}
