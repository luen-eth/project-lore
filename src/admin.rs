//! The admin view: sign-in with a user name and password (optionally guarded
//! by reCAPTCHA v3), a session cookie that carries the user's permissions,
//! the users panel, JSON and full database backups, and the JSON the brain
//! visualisation draws.

use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

use std::convert::Infallible;

mod agents;
mod aistatus;
mod bento;
mod binding;
#[cfg(target_os = "linux")]
pub(crate) mod handoff;
mod browser;
mod builtin;
mod databases;
mod factors;
mod gateway;
mod graphql;
mod notes;
mod modelkeys;
mod security;
mod security_updates;
mod security_candidates;
mod self_update;
mod servers;
mod stats;
mod unlock;
mod vaultfiles;
mod wallets;
mod whatsapp;

pub use binding::IpBind;

use axum::{
    Extension, Json, Router,
    body::{Body, Bytes},
    extract::{ConnectInfo, DefaultBodyLimit, MatchedPath, Path, Query, Request, State},
    handler::Handler,
    http::{HeaderMap, HeaderValue, StatusCode, header},
    middleware::{self, Next},
    response::{
        IntoResponse, Response,
        sse::{Event, KeepAlive, Sse},
    },
    routing::{delete, get, post, put},
};
use serde::Deserialize;
use serde_json::json;
use subtle::ConstantTimeEq;
use tokio_stream::{
    Stream, StreamExt,
    wrappers::{BroadcastStream, ReceiverStream},
};

use crate::{
    auth::{RateLimiter, client_ip, too_many_requests},
    db::{
        self, Backup, Db, FileInfo, Message, NewFile, NewMessage, NewTask, NewUser, OPS_LEVELS,
        ProfileInput, Rule, RuleInput, Session, Task, UserPatch,
    },
    embed::Embedder,
    events::Events,
    mail,
    oauth::OAuth,
    ops,
    users::{self, ADMIN_USER, Perm, Perms, VIEWER_USER},
    vault::{Secret, VaultKey},
};

const COOKIE: &str = "lore_session";
const SESSION_TTL: Duration = Duration::from_secs(12 * 60 * 60);
/// Newest entries drawn in the graph; older ones stay searchable over MCP.
const MAX_NEURONS: usize = 1200;
const NEIGHBOURS: usize = 3;
const RECAPTCHA_ACTION: &str = "login";
/// Actions shown in the feed when the page opens.
const FEED_LENGTH: usize = 120;
/// JSON is expanded into owned records while importing. Larger stores
/// should use the full SQLite backup, which is streamed from disk.
const MAX_BACKUP_BYTES: usize = 64 * 1024 * 1024;
const JSON_UPLOAD_IDLE: Duration = Duration::from_secs(30);
const JSON_UPLOAD_TOTAL: Duration = Duration::from_secs(5 * 60);
/// Largest full database backup accepted for restore: 2 GiB.
const MAX_FULL_RESTORE_BYTES: u64 = 2 * 1024 * 1024 * 1024;
/// A stalled upload must not monopolise the backup/restore slot.
const RESTORE_IDLE_TIMEOUT: Duration = Duration::from_secs(30);
const RESTORE_UPLOAD_TIMEOUT: Duration = Duration::from_secs(15 * 60);
/// Largest profile or rule edit accepted.
const MAX_JSON_BYTES: usize = 64 * 1024;
/// Largest file upload accepted: a 2 MiB file as base64, inside its JSON.
const MAX_FILE_UPLOAD_BYTES: usize = 4 * 1024 * 1024;
/// Longest file text the detail view returns; longer text is cut.
const FILE_TEXT_CHARS: usize = 200_000;
/// Argon2 password checks that may run at the same time.
const ARGON_PERMITS: usize = 3;
/// Name the feed shows for actions taken from this page.
const ADMIN_ACTOR: &str = "admin";
const ICON: &str = include_str!("../assets/icon.svg");
const BACKDROP: &[u8] = include_bytes!("../assets/backdrop.jpg");

const PAGE: &str = include_str!("../assets/admin.html");
const SCRIPT: &str = include_str!("../assets/admin.js");
/// The memory graph's force layout, run in a Web Worker off the page's main
/// thread.
const GRAPH_WORKER: &str = include_str!("../assets/graph-worker.js");
const STYLE: &str = include_str!("../assets/admin.css");
const CONSENT_SCRIPT: &str = include_str!("../assets/consent.js");
const LOCALES_SCRIPT: &str = include_str!("../assets/locales.js");
const I18N_SCRIPT: &str = include_str!("../assets/i18n.js");
const THEME_SCRIPT: &str = include_str!("../assets/theme.js");
/// Passkeys and the second step of a sign-in, shared by the admin and the
/// consent page.
const SIGNIN_SCRIPT: &str = include_str!("../assets/signin.js");
const UNLOCK_SCRIPT: &str = include_str!("../assets/unlock.js");
const CONSENT_STYLE: &str = include_str!("../assets/consent.css");

/// The page's Content Security Policy; the OAuth consent page uses it too.
pub(crate) const CSP: &str = "default-src 'none'; script-src 'self' https://www.google.com/recaptcha/ \
https://www.gstatic.com/recaptcha/; worker-src 'self'; style-src 'self'; font-src 'self'; img-src 'self' data:; \
connect-src 'self' https://www.google.com/recaptcha/ https://www.gstatic.com/recaptcha/; \
frame-src 'self' https://www.google.com/recaptcha/ https://recaptcha.google.com/recaptcha/; \
base-uri 'none'; form-action 'none'; frame-ancestors 'none'";

#[derive(Clone)]
pub struct Recaptcha {
    pub site_key: String,
    pub secret: String,
    pub min_score: f64,
}

/// Who a signed-in session belongs to and what it may do, recorded at
/// sign-in. Every signed-in user reads what the viewer reads.
#[derive(Clone, Debug)]
pub struct SignedIn {
    pub username: String,
    /// The stored user's id; `None` for the built-in `admin` and `viewer`.
    pub user_id: Option<i64>,
    pub perms: Perms,
}

impl SignedIn {
    fn builtin_admin() -> Self {
        Self {
            username: ADMIN_USER.into(),
            user_id: None,
            perms: Perms::all(),
        }
    }

    fn builtin_viewer() -> Self {
        Self {
            username: VIEWER_USER.into(),
            user_id: None,
            perms: Perms::none(),
        }
    }

    /// The account key the sign-in tables use: `user:<id>` for a stored
    /// user, the name for a built-in one.
    fn account(&self) -> String {
        match self.user_id {
            Some(id) => db::user_account(id),
            None => self.username.clone(),
        }
    }

    /// The role older pages read: `admin` with every permission, else
    /// `viewer`.
    fn role(&self) -> &'static str {
        if self.perms.is_all() {
            "admin"
        } else {
            "viewer"
        }
    }
}

struct AdminSession {
    expires: Instant,
    user: SignedIn,
    /// The account key of `user`.
    account: String,
    /// The last full sign-in or re-authentication: sensitive changes need
    /// it to be recent (`FRESH_FOR`).
    authenticated_at: Instant,
    /// How the session was signed in, e.g. `["password", "totp"]`.
    methods: Vec<&'static str>,
    /// Signed in with the environment admin password under
    /// `LORE_ADMIN_BREAK_GLASS`, without a second factor.
    break_glass: bool,
    /// An authenticator-app secret waiting for its confirming code.
    totp_setup: Option<factors::TotpSetup>,
    /// The client address it was signed in from (`LORE_SESSION_IP_BIND`);
    /// `None` only when lore could not tell it and the binding is off.
    address: Option<IpAddr>,
}

impl AdminSession {
    fn new(
        user: SignedIn,
        methods: Vec<&'static str>,
        break_glass: bool,
        address: Option<IpAddr>,
    ) -> Self {
        let now = Instant::now();
        Self {
            expires: now + SESSION_TTL,
            account: user.account(),
            user,
            authenticated_at: now,
            methods,
            break_glass,
            totp_setup: None,
            address,
        }
    }

    /// Seconds the last authentication stays fresh; 0 when it is not.
    fn fresh_for(&self) -> u64 {
        FRESH_FOR
            .saturating_sub(self.authenticated_at.elapsed())
            .as_secs()
    }
}

/// How long a sign-in or re-authentication counts as fresh: the routes in
/// `FRESH_ROUTES` (and `Admin::require_fresh`) need one this recent.
const FRESH_FOR: Duration = Duration::from_secs(10 * 60);

/// Who may reach a route.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Access {
    /// Anyone: the page, its assets, signing in and out.
    Public,
    /// Any signed-in user: everything the viewer reads.
    SignedIn,
    /// A signed-in user holding this permission.
    Needs(Perm),
    /// A signed-in user holding every permission: the built-in admin, or a
    /// stored user given all of them. Loading a whole database is as much
    /// as being the administrator.
    Everything,
}

/// Every route of the admin view and who may reach it. The guard looks a
/// request up here by its method and route pattern; a route missing from
/// this table answers 403 to everyone, so a new route stays closed until it
/// is listed. The README carries the same table.
const ROUTES: &[(&str, &str, Access)] = &[
    ("GET", "/admin", Access::Public),
    ("GET", "/admin/app.js", Access::Public),
    ("GET", "/admin/graph-worker.js", Access::Public),
    ("GET", "/admin/app.css", Access::Public),
    ("GET", "/admin/icon.svg", Access::Public),
    ("GET", "/admin/backdrop.jpg", Access::Public),
    ("GET", "/admin/consent.js", Access::Public),
    ("GET", "/admin/locales.js", Access::Public),
    ("GET", "/admin/i18n.js", Access::Public),
    ("GET", "/admin/theme.js", Access::Public),
    ("GET", "/admin/signin.js", Access::Public),
    ("GET", "/admin/unlock.js", Access::Public),
    ("GET", "/admin/consent.css", Access::Public),
    ("GET", "/admin/avatars/{file}", Access::Public),
    ("GET", "/admin/api/session", Access::Public),
    ("POST", "/admin/api/login", Access::Public),
    // The second step of a sign-in (needs the lore_pending cookie a right
    // password gives) and passwordless passkey sign-in.
    (
        "POST",
        "/admin/api/login/second-factor/passkey-options",
        Access::Public,
    ),
    ("POST", "/admin/api/login/second-factor", Access::Public),
    ("POST", "/admin/api/login/cancel", Access::Public),
    ("POST", "/admin/api/login/passkey/options", Access::Public),
    ("POST", "/admin/api/login/passkey", Access::Public),
    ("POST", "/admin/api/logout", Access::Public),
    ("GET", "/admin/api/brain", Access::SignedIn),
    ("GET", "/admin/api/pulse", Access::SignedIn),
    ("GET", "/admin/api/events", Access::SignedIn),
    ("GET", "/admin/api/entries/{id}", Access::SignedIn),
    ("GET", "/admin/api/profile", Access::SignedIn),
    ("GET", "/admin/api/sessions", Access::SignedIn),
    ("GET", "/admin/api/sessions/{id}", Access::SignedIn),
    ("GET", "/admin/api/board", Access::SignedIn),
    ("GET", "/admin/api/notes", Access::SignedIn),
    ("GET", "/admin/api/todos", Access::SignedIn),
    ("GET", "/admin/api/files", Access::SignedIn),
    ("GET", "/admin/api/files/{id}", Access::SignedIn),
    ("GET", "/admin/api/files/{id}/download", Access::SignedIn),
    ("GET", "/admin/api/integrations", Access::SignedIn),
    ("GET", "/admin/api/agents", Access::SignedIn),
    ("GET", "/admin/api/graphql/keys", Access::Everything),
    ("POST", "/admin/api/graphql/keys", Access::Everything),
    ("DELETE", "/admin/api/graphql/keys/{id}", Access::Everything),
    ("GET", "/admin/api/agent-unlock", Access::SignedIn),
    ("PUT", "/admin/api/agent-unlock", Access::Needs(Perm::Agents)),
    (
        "POST",
        "/admin/api/agent-unlock/lock-all",
        Access::Needs(Perm::Agents),
    ),
    (
        "POST",
        "/admin/api/agent-unlock/agents/{name}/lock",
        Access::Needs(Perm::Agents),
    ),
    ("GET", "/admin/api/self-update", Access::SignedIn),
    ("PUT", "/admin/api/self-update", Access::Everything),
    ("POST", "/admin/api/self-update/check", Access::Everything),
    ("POST", "/admin/api/self-update/apply", Access::Everything),
    ("GET", "/admin/api/projects/aliases", Access::SignedIn),
    ("PUT", "/admin/api/password", Access::SignedIn),
    ("DELETE", "/admin/api/password", Access::SignedIn),
    // The consent page: anyone signed in sees the request (and is told
    // when they lack `agents`) and may deny it; approving needs `agents`.
    ("GET", "/admin/api/oauth/requests/{id}", Access::SignedIn),
    (
        "POST",
        "/admin/api/oauth/requests/{id}/deny",
        Access::SignedIn,
    ),
    (
        "POST",
        "/admin/api/oauth/requests/{id}/approve",
        Access::Needs(Perm::Agents),
    ),
    (
        "PUT",
        "/admin/api/agents/{name}",
        Access::Needs(Perm::Agents),
    ),
    (
        "DELETE",
        "/admin/api/agents/{name}",
        Access::Needs(Perm::Agents),
    ),
    (
        "POST",
        "/admin/api/agents/{name}/revoke",
        Access::Needs(Perm::Agents),
    ),
    ("POST", "/admin/api/tasks", Access::Needs(Perm::Write)),
    // Renaming a project: the preview, the rename, removing an alias.
    (
        "GET",
        "/admin/api/projects/rename",
        Access::Needs(Perm::Write),
    ),
    (
        "POST",
        "/admin/api/projects/rename",
        Access::Needs(Perm::Write),
    ),
    (
        "DELETE",
        "/admin/api/projects/aliases/{name}",
        Access::Needs(Perm::Write),
    ),
    (
        "POST",
        "/admin/api/tasks/{id}/notes",
        Access::Needs(Perm::Write),
    ),
    (
        "POST",
        "/admin/api/tasks/{id}/hand-off",
        Access::Needs(Perm::Agents),
    ),
    ("POST", "/admin/api/entries", Access::Needs(Perm::Write)),
    ("POST", "/admin/api/notes", Access::Needs(Perm::Write)),
    ("PUT", "/admin/api/notes/{id}", Access::Needs(Perm::Write)),
    (
        "POST",
        "/admin/api/todos/from-entry/{id}",
        Access::Needs(Perm::Write),
    ),
    ("PUT", "/admin/api/tasks/{id}", Access::Needs(Perm::Write)),
    ("POST", "/admin/api/messages", Access::Needs(Perm::Write)),
    ("POST", "/admin/api/files", Access::Needs(Perm::Write)),
    (
        "DELETE",
        "/admin/api/files/{id}",
        Access::Needs(Perm::Write),
    ),
    ("GET", "/admin/api/export", Access::Needs(Perm::Backup)),
    ("GET", "/admin/api/backup/full", Access::Needs(Perm::Backup)),
    ("POST", "/admin/api/import", Access::Needs(Perm::Restore)),
    // A full database brings its own users, permissions, OAuth tokens and
    // credentials, so restoring one is as much as holding every permission.
    ("POST", "/admin/api/restore/full", Access::Everything),
    ("PUT", "/admin/api/profile", Access::Needs(Perm::Settings)),
    ("POST", "/admin/api/rules", Access::Needs(Perm::Settings)),
    (
        "PUT",
        "/admin/api/rules/{id}",
        Access::Needs(Perm::Settings),
    ),
    (
        "DELETE",
        "/admin/api/rules/{id}",
        Access::Needs(Perm::Settings),
    ),
    (
        "PUT",
        "/admin/api/integrations/{provider}",
        Access::Needs(Perm::Integrations),
    ),
    (
        "DELETE",
        "/admin/api/integrations/{provider}",
        Access::Needs(Perm::Integrations),
    ),
    (
        "POST",
        "/admin/api/integrations/{provider}/test",
        Access::Needs(Perm::Integrations),
    ),
    (
        "PUT",
        "/admin/api/integrations/permissions",
        Access::Needs(Perm::Integrations),
    ),
    (
        "PUT",
        "/admin/api/integrations/enabled",
        Access::Needs(Perm::Integrations),
    ),
    (
        "PUT",
        "/admin/api/integrations/leakscan",
        Access::Needs(Perm::Integrations),
    ),
    ("GET", "/admin/api/users", Access::Needs(Perm::Users)),
    ("POST", "/admin/api/users", Access::Needs(Perm::Users)),
    ("PUT", "/admin/api/users/{id}", Access::Needs(Perm::Users)),
    (
        "DELETE",
        "/admin/api/users/{id}",
        Access::Needs(Perm::Users),
    ),
    // Setting the viewer's password needs `users`; admin's, being admin
    // (the handler checks).
    (
        "PUT",
        "/admin/api/builtin-users/{name}/password",
        Access::SignedIn,
    ),
    (
        "DELETE",
        "/admin/api/builtin-users/{name}/second-factors",
        Access::SignedIn,
    ),
    (
        "DELETE",
        "/admin/api/users/{id}/second-factors",
        Access::Needs(Perm::Users),
    ),
    ("GET", "/admin/api/auth-events", Access::Needs(Perm::Users)),
    // The embedding model: everyone signed in sees which one and how far a
    // switch is; choosing one re-embeds every entry, so it is the
    // administrator's.
    ("GET", "/admin/api/embeddings", Access::SignedIn),
    ("PUT", "/admin/api/embeddings/model", Access::Everything),
    (
        "DELETE",
        "/admin/api/embeddings/cache/{model}",
        Access::Everything,
    ),
    // Profile → Security: the signed-in user's own sign-in settings.
    ("GET", "/admin/api/security", Access::SignedIn),
    (
        "POST",
        "/admin/api/security/reauth/options",
        Access::SignedIn,
    ),
    ("POST", "/admin/api/security/reauth", Access::SignedIn),
    (
        "POST",
        "/admin/api/security/passkeys/options",
        Access::SignedIn,
    ),
    ("POST", "/admin/api/security/passkeys", Access::SignedIn),
    ("PUT", "/admin/api/security/passkeys/{id}", Access::SignedIn),
    (
        "DELETE",
        "/admin/api/security/passkeys/{id}",
        Access::SignedIn,
    ),
    ("POST", "/admin/api/security/totp/setup", Access::SignedIn),
    ("POST", "/admin/api/security/totp/confirm", Access::SignedIn),
    ("DELETE", "/admin/api/security/totp", Access::SignedIn),
    (
        "POST",
        "/admin/api/security/recovery-codes",
        Access::SignedIn,
    ),
];

/// Routes that also need a fresh authentication (`FRESH_FOR`): a session
/// left open must not silently change how its account signs in. The guard
/// answers `403 {"reauth": true}` otherwise. `PUT /admin/api/users/{id}`
/// needs one when it sets a password, permissions or the disabled flag
/// (its handler checks); `PUT /admin/api/password` when the account has a
/// second step (its handler checks too).
const FRESH_ROUTES: &[(&str, &str)] = &[
    ("DELETE", "/admin/api/password"),
    ("PUT", "/admin/api/builtin-users/{name}/password"),
    ("DELETE", "/admin/api/builtin-users/{name}/second-factors"),
    ("DELETE", "/admin/api/users/{id}/second-factors"),
    ("POST", "/admin/api/security/passkeys/options"),
    ("POST", "/admin/api/security/passkeys"),
    ("DELETE", "/admin/api/security/passkeys/{id}"),
    ("POST", "/admin/api/security/totp/setup"),
    ("POST", "/admin/api/security/totp/confirm"),
    ("DELETE", "/admin/api/security/totp"),
    ("POST", "/admin/api/security/recovery-codes"),
    ("POST", "/admin/api/restore/full"),
    // The full database holds every password hash and the encrypted
    // credentials; with every permission it is as much as being admin.
    ("GET", "/admin/api/backup/full"),
    // Adding or deleting a user changes who can sign in.
    ("POST", "/admin/api/users"),
    ("DELETE", "/admin/api/users/{id}"),
    // The server vault: storing a server key, and giving an agent a shell.
    ("POST", "/admin/api/servers"),
    ("PUT", "/admin/api/servers/{id}/key"),
    ("PUT", "/admin/api/servers/{id}/access"),
    // Changing where a server is, and which host key is believed.
    ("PUT", "/admin/api/servers/{id}"),
    ("POST", "/admin/api/servers/{id}/scan"),
    ("POST", "/admin/api/servers/{id}/trust"),
    // The file vault: handing a file outside lore, reading one, and
    // removing what cannot be brought back.
    ("POST", "/admin/api/vault/files/{id}/links"),
    ("GET", "/admin/api/vault/files/{id}/download"),
    ("DELETE", "/admin/api/vault/files/{id}"),
    ("DELETE", "/admin/api/vault/files/{id}/versions/{version}"),
    ("POST", "/admin/api/vault/orphans/remove"),
    // The agent browser: widening what it reaches (a browser level of
    // `full` on the permissions route is checked by its handler).
    ("POST", "/admin/api/browser/allow"),
    // Re-embeds every entry and changes what search finds.
    ("PUT", "/admin/api/embeddings/model"),
    // Granting or revoking access to project data.
    ("POST", "/admin/api/graphql/keys"),
    ("DELETE", "/admin/api/graphql/keys/{id}"),
    // Changing the external-agent security key or lock duration.
    ("PUT", "/admin/api/agent-unlock"),
    // Self-updating Lore or changing auto-update policy.
    ("PUT", "/admin/api/self-update"),
    ("POST", "/admin/api/self-update/apply"),
];

/// Whether a passkey relying-party id may be used on `host`: equal to it,
/// or a parent domain of it.
pub(crate) fn rp_id_fits(rp_id: &str, host: &str) -> bool {
    host == rp_id || host.ends_with(&format!(".{rp_id}"))
}

/// Where passkeys of a request are bound: the relying-party id and the
/// exact origin the browser must report.
#[derive(Clone, Debug, PartialEq, Eq)]
struct RelyingParty {
    id: String,
    origin: String,
}

fn needs_fresh(method: &axum::http::Method, pattern: &str) -> bool {
    // A HEAD request is answered by the GET handler: the same rule.
    let method = if method == axum::http::Method::HEAD {
        "GET"
    } else {
        method.as_str()
    };
    FRESH_ROUTES
        .iter()
        .chain(databases::FRESH_ROUTES)
        .chain(whatsapp::FRESH_ROUTES)
        .chain(wallets::FRESH_ROUTES)
        .chain(modelkeys::FRESH_ROUTES)
        .chain(security_updates::FRESH_ROUTES)
        .chain(security_candidates::FRESH_ROUTES)
        .any(|(m, path)| *m == method && *path == pattern)
}

/// Who may reach a route, or `None` when the table does not list it.
fn access(method: &axum::http::Method, pattern: &str) -> Option<Access> {
    // A HEAD request is answered by the GET handler, so it has its rights.
    let method = if method == axum::http::Method::HEAD {
        "GET"
    } else {
        method.as_str()
    };
    ROUTES
        .iter()
        .chain(builtin::ROUTES)
        .chain(aistatus::ROUTES)
        .chain(bento::ROUTES)
        .chain(stats::ROUTES)
        .chain(servers::ROUTES)
        .chain(vaultfiles::ROUTES)
        .chain(browser::ROUTES)
        .chain(gateway::ROUTES)
        .chain(databases::ROUTES)
        .chain(whatsapp::ROUTES)
        .chain(wallets::ROUTES)
        .chain(modelkeys::ROUTES)
        .chain(security_updates::ROUTES)
        .chain(security_candidates::ROUTES)
        .find(|(m, path, _)| *m == method && *path == pattern)
        .map(|(_, _, access)| *access)
}

/// Sign-in options beyond the passwords, from the environment.
#[derive(Clone, Debug, Default)]
pub struct SignInOptions {
    /// `LORE_ALLOWED_HOSTS`: the host names passkeys may be bound to.
    pub allowed_hosts: Vec<String>,
    /// `LORE_WEBAUTHN_RP_ID`: a parent domain passkeys are bound to.
    pub rp_id: Option<String>,
    /// `LORE_ADMIN_BREAK_GLASS`: the environment admin password signs in
    /// without a second factor, even after a password was set on the page.
    pub break_glass: bool,
    /// `LORE_TOTP_ISSUER`: the name authenticator apps show.
    pub totp_issuer: Option<String>,
    /// `LORE_SESSION_IP_BIND`: how strictly a session is bound to the
    /// address it was signed in from.
    pub session_ip_bind: IpBind,
}

/// Credentials and in-flight authentication proofs belong to one restore
/// generation. A request captures it before reading any credentials.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct AuthEpoch(u64);

pub struct Admin {
    pub db: Db,
    gateway: Option<Arc<lore_gateway::node::Node>>,
    gateway_host: Option<std::sync::Mutex<lore_gateway::relay::Host>>,
    pub password: String,
    /// A second password that signs in as the watch-only `viewer`.
    pub viewer_password: Option<String>,
    pub recaptcha: Option<Recaptcha>,
    pub trust_proxy: bool,
    /// Agent names that hold a token, so idle ones are listed too.
    pub configured_agents: Vec<String>,
    /// Hours after which an open session is closed as inactive.
    pub idle_hours: u32,
    pub events: Events,
    pub embedder: Embedder,
    /// The vault key, when the administrator set one. Without it no
    /// credential can be stored, and the integrations panel says so.
    pub vault: Option<VaultKey>,
    /// lore's own secrets, redacted from the Test button's answer too.
    guard: ops::Guard,
    sessions: Arc<Mutex<HashMap<String, AdminSession>>>,
    /// Serializes authentication publication with restore invalidation.
    /// Always acquired before the sessions, pending or ceremony locks.
    auth_epoch: Mutex<AuthEpoch>,
    /// Tokens of sessions ended because they were used from another
    /// address, and when: the page says why it was signed out.
    ended_by_address: Mutex<HashMap<String, Instant>>,
    /// The proxy trust the tests give instead of the process-wide one.
    #[cfg(test)]
    proxy_trust: Option<crate::auth::ProxyTrust>,
    /// Sign-ins whose password was right and that wait for a second
    /// factor, by the `lore_pending` cookie.
    pending: Mutex<HashMap<String, security::PendingSignIn>>,
    /// WebAuthn challenges handed out and not yet answered.
    ceremonies: Mutex<HashMap<String, security::Ceremony>>,
    /// Failed second-factor attempts per account, from any address.
    second_factor_failures: RateLimiter,
    /// Passwordless passkey options per address.
    passkey_options: RateLimiter,
    /// Re-authentication attempts per session.
    reauth_attempts: RateLimiter,
    /// When a limit's refusal was last written to the sign-in log, per
    /// account, address and kind.
    limits_noted: Mutex<HashMap<String, Instant>>,
    logins: RateLimiter,
    /// Argon2 verifications running at once, at most `ARGON_PERMITS`: each
    /// takes 19 MiB and a core, so a flood of sign-ins is answered 429
    /// rather than queued.
    argon: Arc<tokio::sync::Semaphore>,
    /// Set while a backup is being written or a restore runs:
    /// one at a time.
    busy: Arc<AtomicBool>,
    http: reqwest::Client,
    /// Where reCAPTCHA tokens are verified: Google, except in the tests.
    recaptcha_verify_url: String,
    /// The client provider calls go through: no redirects, 60 s timeout.
    ops_http: reqwest::Client,
    /// The OAuth authorization server, whose consent requests the page
    /// answers; `None` when it is not mounted.
    oauth: Option<Arc<OAuth>>,
    /// The built-in agents' runner links; `None` without
    /// `LORE_RUNNER_TOKENS`.
    builtin: Option<Arc<crate::builtin::Hub>>,
    /// The task runner, with the built-in agents.
    task_runner: Option<Arc<crate::taskrunner::TaskRunner>>,
    /// How often an open terminal's session and permission are checked
    /// again.
    terminal_recheck: Duration,
    sign_in: SignInOptions,
    /// The server-stats sampler, running while a page listens.
    stats: crate::stats::Stats,
    /// The server vault's limits, address rule and slots.
    server_vault: Arc<crate::servers::ServerVault>,
    /// The file vault's limits and blob directory.
    file_vault: Arc<crate::filevault::FileVault>,
    /// The agent browser, shared with the MCP tools.
    browser: Option<Arc<crate::browser::Browser>>,
    /// Brokered database access: limits, address rule and slots.
    db_vault: Arc<crate::databases::DatabaseVault>,
    /// The WhatsApp bridge and DeepSeek v4 Flash command assistant.
    whatsapp: Option<Arc<crate::whatsapp::WhatsappHub>>,
    /// Local, owner-authorized maintenance with a fixed SSH executor.
    security_updates: Option<Arc<crate::security_updates::SecurityUpdates>>,
    /// Out-of-band security key unlock hub for external agents.
    unlock: Option<Arc<crate::unlock::UnlockHub>>,
    /// GitHub Releases self-updater and version status.
    self_updater: Option<Arc<crate::self_update::SelfUpdater>>,
}

/// How often lore checks that the page holding an open terminal is still
/// signed in and still has the `agents` permission.
const TERMINAL_RECHECK: Duration = Duration::from_secs(30);

/// Clears `Admin::busy` when the work that set it ends, however it ends.
struct BusyGuard(Arc<AtomicBool>);

impl Drop for BusyGuard {
    fn drop(&mut self) {
        self.0.store(false, Ordering::SeqCst);
    }
}

impl Admin {
    #[expect(
        clippy::too_many_arguments,
        reason = "the router wiring passes every option at once"
    )]
    pub fn new(
        db: Db,
        password: String,
        viewer_password: Option<String>,
        recaptcha: Option<Recaptcha>,
        trust_proxy: bool,
        configured_agents: Vec<String>,
        events: Events,
        embedder: Embedder,
        idle_hours: u32,
        vault: Option<VaultKey>,
        guard: ops::Guard,
    ) -> Self {
        let stats = crate::stats::Stats::new(db.data_dir());
        Self {
            db,
            gateway: None,
            gateway_host: None,
            password,
            viewer_password,
            recaptcha,
            trust_proxy,
            configured_agents,
            idle_hours,
            events,
            embedder,
            vault,
            guard,
            sessions: Arc::new(Mutex::new(HashMap::new())),
            auth_epoch: Mutex::new(AuthEpoch(0)),
            ended_by_address: Mutex::new(HashMap::new()),
            #[cfg(test)]
            proxy_trust: None,
            pending: Mutex::new(HashMap::new()),
            ceremonies: Mutex::new(HashMap::new()),
            // Ten wrong codes lock an account's second step for fifteen
            // minutes, whatever address they come from.
            second_factor_failures: RateLimiter::new(10, Duration::from_secs(15 * 60)),
            passkey_options: RateLimiter::new(30, Duration::from_secs(10 * 60)),
            reauth_attempts: RateLimiter::new(5, Duration::from_secs(15 * 60)),
            limits_noted: Mutex::new(HashMap::new()),
            // Five wrong attempts lock the address out for fifteen minutes.
            logins: RateLimiter::new(5, Duration::from_secs(15 * 60)),
            argon: Arc::new(tokio::sync::Semaphore::new(ARGON_PERMITS)),
            busy: Arc::new(AtomicBool::new(false)),
            http: reqwest::Client::builder()
                .timeout(Duration::from_secs(8))
                .build()
                .expect("building the HTTP client"),
            recaptcha_verify_url: RECAPTCHA_VERIFY_URL.into(),
            ops_http: ops::client(),
            oauth: None,
            builtin: None,
            task_runner: None,
            terminal_recheck: TERMINAL_RECHECK,
            sign_in: SignInOptions::default(),
            stats,
            server_vault: Arc::default(),
            file_vault: Arc::default(),
            browser: None,
            db_vault: Arc::default(),
            whatsapp: None,
            security_updates: None,
            unlock: None,
            self_updater: None,
        }
    }

    /// Shares the out-of-band agent security key unlock hub.
    pub fn with_unlock(mut self, unlock: Arc<crate::unlock::UnlockHub>) -> Self {
        self.unlock = Some(unlock);
        self
    }

    /// Shares the GitHub Releases self-updater with the admin routes.
    pub fn with_self_updater(mut self, self_updater: Arc<crate::self_update::SelfUpdater>) -> Self {
        self.self_updater = Some(self_updater);
        self
    }

    pub fn with_gateway(mut self) -> Self {
        let bind = std::env::var("LORE_GATEWAY_BIND").unwrap_or_else(|_| "127.0.0.1:8098".into());
        match lore_gateway::relay::Host::open(&self.db.data_dir().join("gateway.sqlite"), bind) {
            Ok(mut host) => {
                if host.resume().is_err() {
                    tracing::warn!("Lore Network hosting is offline. Check LORE_GATEWAY_BIND.");
                }
                self.gateway_host = Some(std::sync::Mutex::new(host));
            }
            Err(_) => tracing::warn!("could not open Lore Network host storage"),
        }
        match gateway::start(&self.db) {
            Ok(gateway) => self.gateway = Some(gateway),
            Err(_) => tracing::warn!("could not open the Lore Gateway state database"),
        }
        self
    }

    /// Shares the WhatsApp hub with the MCP tools.
    pub fn with_whatsapp(mut self, whatsapp: Arc<crate::whatsapp::WhatsappHub>) -> Self {
        self.whatsapp = Some(whatsapp);
        self
    }

    /// Shares the agent browser with the MCP tools.
    pub fn with_browser(mut self, browser: Arc<crate::browser::Browser>) -> Self {
        self.browser = Some(browser);
        self
    }

    /// The relying party of a request: its public origin (a host in
    /// `LORE_ALLOWED_HOSTS` when that is set) and, as id, its host name or
    /// `LORE_WEBAUTHN_RP_ID` when that fits the host. `None` when passkeys
    /// cannot work at this address.
    fn relying_party(&self, headers: &HeaderMap) -> Option<RelyingParty> {
        let origin =
            crate::oauth::public_origin(headers, self.trust_proxy, &self.sign_in.allowed_hosts)?;
        let host = origin.split_once("://").map(|(_, host)| host)?;
        let name = crate::oauth::host_name(host);
        let id = match &self.sign_in.rp_id {
            Some(rp_id) if rp_id_fits(rp_id, &name) => rp_id.clone(),
            Some(_) => return None,
            None => name,
        };
        Some(RelyingParty { id, origin })
    }

    /// Verifies reCAPTCHA tokens at `url`, for the tests.
    #[cfg(test)]
    fn with_recaptcha_verify_url(mut self, url: &str) -> Self {
        self.recaptcha_verify_url = url.into();
        self
    }

    /// Shares the server vault's limits, address rule and slots with the
    /// MCP tools.
    pub fn with_db_vault(mut self, vault: Arc<crate::databases::DatabaseVault>) -> Self {
        self.db_vault = vault;
        self
    }

    pub fn with_server_vault(mut self, vault: Arc<crate::servers::ServerVault>) -> Self {
        self.server_vault = vault;
        self
    }

    pub fn with_security_updates(mut self, updates: Arc<crate::security_updates::SecurityUpdates>) -> Self {
        self.security_updates = Some(updates);
        self
    }

    /// Shares the file vault's limits and upload tickets with the MCP tools.
    pub fn with_file_vault(mut self, vault: Arc<crate::filevault::FileVault>) -> Self {
        self.file_vault = vault;
        self
    }

    /// Sets the sign-in options read from the environment.
    pub fn with_sign_in(mut self, options: SignInOptions) -> Self {
        self.sign_in = options;
        self
    }

    /// A shorter terminal re-check, for the tests.
    #[cfg(test)]
    pub fn with_terminal_recheck(mut self, every: Duration) -> Self {
        self.terminal_recheck = every;
        self
    }

    /// Whether the session `token` names is still live and still has the
    /// `agents` permission; otherwise why an open terminal must close.
    fn terminal_access(&self, token: &str) -> Result<(), &'static str> {
        let mut sessions = self.sessions();
        sessions.retain(|_, session| session.expires > Instant::now());
        match sessions.get(token) {
            None => Err(
                "this window was detached: your sign-in has ended (signed out, expired, or \
                 ended by an administrator). The terminal session itself goes on; sign in \
                 again to see it",
            ),
            Some(session) if !session.user.perms.contains(Perm::Agents) => {
                Err("this window was detached: your account no longer has the agents permission")
            }
            Some(_) => Ok(()),
        }
    }

    /// Lets the page show and sign in the built-in agents.
    pub fn with_builtin(mut self, hub: Arc<crate::builtin::Hub>) -> Self {
        hub.set_events(self.events.clone());
        self.builtin = Some(hub);
        self
    }

    /// Lets the page show the task runner's queue and runs, and stop a run.
    pub fn with_task_runner(mut self, runner: Arc<crate::taskrunner::TaskRunner>) -> Self {
        self.task_runner = Some(runner);
        self
    }

    /// Lets the page answer the consent requests of this authorization
    /// server.
    pub fn with_oauth(mut self, oauth: Arc<OAuth>) -> Self {
        self.oauth = Some(oauth);
        self
    }

    fn sessions(&self) -> std::sync::MutexGuard<'_, HashMap<String, AdminSession>> {
        self.sessions.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn pending_map(&self) -> std::sync::MutexGuard<'_, HashMap<String, security::PendingSignIn>> {
        self.pending.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn ceremony_map(&self) -> std::sync::MutexGuard<'_, HashMap<String, security::Ceremony>> {
        self.ceremonies.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn auth_epoch(&self) -> AuthEpoch {
        *self.auth_epoch.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Keep this guard until a session, pending sign-in or challenge has
    /// been inserted. Restore either clears that insertion afterwards,
    /// or changes the generation first and refuses the stale proof here.
    fn publish_auth(&self, expected: AuthEpoch) -> Option<std::sync::MutexGuard<'_, AuthEpoch>> {
        let epoch = self.auth_epoch.lock().unwrap_or_else(|e| e.into_inner());
        (*epoch == expected).then_some(epoch)
    }

    /// Invalidates completed and in-flight authentication together.
    /// No authentication map may be held before entering this method.
    fn invalidate_auth_state(&self) {
        let mut epoch = self.auth_epoch.lock().unwrap_or_else(|e| e.into_inner());
        epoch.0 = epoch.0.wrapping_add(1);
        self.sessions().clear();
        self.clear_sign_in_state();
    }

    /// Forgets every pending sign-in and WebAuthn challenge, after a full
    /// restore replaced the credentials they were made for.
    fn clear_sign_in_state(&self) {
        self.pending_map().clear();
        self.ceremony_map().clear();
    }

    /// Who the session a request carries belongs to, if it is live.
    fn signed_in(&self, headers: &HeaderMap) -> Option<SignedIn> {
        let token = cookie(headers, COOKIE)?;
        let mut sessions = self.sessions();
        sessions.retain(|_, session| session.expires > Instant::now());
        sessions.get(&token).map(|session| session.user.clone())
    }

    /// Ends every session of an account (stored or built-in) except
    /// `keep` (the session making the change), whose permissions are
    /// brought up to date.
    fn end_sessions_of_account(&self, account: &str, keep: Option<&str>, perms: Option<Perms>) {
        self.pending_map()
            .retain(|_, pending| pending.account != account);
        self.ceremony_map().retain(|_, ceremony| {
            ceremony.account.as_deref() != Some(account)
                || keep.is_some_and(|keep| ceremony.bound_to == keep)
        });
        let mut sessions = self.sessions();
        sessions
            .retain(|token, session| session.account != account || Some(token.as_str()) == keep);
        if let (Some(keep), Some(perms)) = (keep, perms)
            && let Some(session) = sessions.get_mut(keep)
            && session.account == account
        {
            session.user.perms = perms;
        }
    }

    /// Ends every session of a stored user except `keep`.
    fn end_sessions_of(&self, user_id: i64, keep: Option<&str>, perms: Option<Perms>) {
        self.end_sessions_of_account(&db::user_account(user_id), keep, perms);
    }

    /// Moves a live session to a new token, so a token seen before a
    /// security change stops working. `reauthenticated` also makes it
    /// fresh. `None` when `old` is not a live session.
    fn rotate_session(&self, old: &str, reauthenticated: bool) -> Option<String> {
        let token = random_token().ok()?;
        let mut sessions = self.sessions();
        sessions.retain(|_, session| session.expires > Instant::now());
        let mut session = sessions.remove(old)?;
        if reauthenticated {
            session.authenticated_at = Instant::now();
        }
        sessions.insert(token.clone(), session);
        Some(token)
    }

    fn rotate_session_at(
        &self,
        old: &str,
        reauthenticated: bool,
        epoch: AuthEpoch,
    ) -> Option<String> {
        let _publication = self.publish_auth(epoch)?;
        self.rotate_session(old, reauthenticated)
    }

    /// Seconds the session a request carries stays fresh; 0 when it is not
    /// fresh or not signed in.
    fn fresh_for(&self, headers: &HeaderMap) -> u64 {
        let Some(token) = cookie(headers, COOKIE) else {
            return 0;
        };
        let mut sessions = self.sessions();
        sessions.retain(|_, session| session.expires > Instant::now());
        sessions.get(&token).map_or(0, AdminSession::fresh_for)
    }

    /// The re-authentication check, reusable by any handler that needs a
    /// recent sign-in (security changes, a full restore, later wallet
    /// approvals): `Err` with `403 {"reauth": true}` when the session's
    /// last authentication is older than `FRESH_FOR`.
    pub(crate) fn require_fresh(&self, headers: &HeaderMap) -> Result<(), NeedsReauth> {
        if self.fresh_for(headers) > 0 {
            Ok(())
        } else {
            Err(NeedsReauth)
        }
    }

    /// One backup or restore at a time. The job owns the guard, so a
    /// disconnected HTTP caller cannot release its slot early.
    fn try_busy(&self) -> Option<BusyGuard> {
        self.busy
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .ok()
            .map(|_| BusyGuard(self.busy.clone()))
    }
}

pub fn router(admin: Arc<Admin>) -> Router {
    gateway::spawn_operations_worker(admin.clone());
    router_with(admin, Router::new())
}

/// The admin routes plus `extra`, all behind the access guard.
fn router_with(admin: Arc<Admin>, extra: Router<Arc<Admin>>) -> Router {
    Router::new()
        .route(
            "/admin",
            get(|| async { asset("text/html; charset=utf-8", PAGE) }),
        )
        .route(
            "/admin/app.js",
            get(|| async { asset("text/javascript; charset=utf-8", SCRIPT) }),
        )
        .route(
            "/admin/graph-worker.js",
            get(|| async { asset("text/javascript; charset=utf-8", GRAPH_WORKER) }),
        )
        .route(
            "/admin/app.css",
            get(|| async { asset("text/css; charset=utf-8", STYLE) }),
        )
        .route(
            "/admin/icon.svg",
            get(|| async { asset("image/svg+xml", ICON) }),
        )
        .route(
            "/admin/backdrop.jpg",
            get(|| async { ([(header::CONTENT_TYPE, "image/jpeg")], BACKDROP) }),
        )
        .route(
            "/admin/consent.js",
            get(|| async { asset("text/javascript; charset=utf-8", CONSENT_SCRIPT) }),
        )
        .route(
            "/admin/locales.js",
            get(|| async { asset("text/javascript; charset=utf-8", LOCALES_SCRIPT) }),
        )
        .route(
            "/admin/i18n.js",
            get(|| async { asset("text/javascript; charset=utf-8", I18N_SCRIPT) }),
        )
        .route(
            "/admin/theme.js",
            get(|| async { asset("text/javascript; charset=utf-8", THEME_SCRIPT) }),
        )
        .route(
            "/admin/signin.js",
            get(|| async { asset("text/javascript; charset=utf-8", SIGNIN_SCRIPT) }),
        )
        .route(
            "/admin/unlock.js",
            get(|| async { asset("text/javascript; charset=utf-8", UNLOCK_SCRIPT) }),
        )
        .route(
            "/admin/consent.css",
            get(|| async { asset("text/css; charset=utf-8", CONSENT_STYLE) }),
        )
        .route("/admin/avatars/{file}", get(agents::avatar))
        .route(
            "/admin/api/graphql/keys",
            get(graphql::list)
                .post(graphql::create)
                .layer(DefaultBodyLimit::max(MAX_JSON_BYTES)),
        )
        .route("/admin/api/graphql/keys/{id}", delete(graphql::revoke))
        .route("/admin/api/agents", get(agents::list_agents))
        .route(
            "/admin/api/agent-unlock",
            get(unlock::get_config)
                .put(unlock::update_config)
                .layer(DefaultBodyLimit::max(MAX_JSON_BYTES)),
        )
        .route(
            "/admin/api/agent-unlock/lock-all",
            post(unlock::lock_all),
        )
        .route(
            "/admin/api/agent-unlock/agents/{name}/lock",
            post(unlock::lock_agent),
        )
        .route(
            "/admin/api/self-update",
            get(self_update::get_status)
                .put(self_update::update_config)
                .layer(DefaultBodyLimit::max(MAX_JSON_BYTES)),
        )
        .route("/admin/api/self-update/check", post(self_update::check_now))
        .route("/admin/api/self-update/apply", post(self_update::apply_now))
        .route(
            "/admin/api/agents/{name}",
            put(agents::update_agent)
                .layer(DefaultBodyLimit::max(MAX_JSON_BYTES))
                .delete(agents::delete_agent),
        )
        .route(
            "/admin/api/agents/{name}/revoke",
            post(agents::revoke_agent),
        )
        .route(
            "/admin/api/oauth/requests/{id}",
            get(agents::consent_request),
        )
        .route(
            "/admin/api/oauth/requests/{id}/approve",
            post(agents::consent_approve).layer(DefaultBodyLimit::max(MAX_JSON_BYTES)),
        )
        .route(
            "/admin/api/oauth/requests/{id}/deny",
            post(agents::consent_deny).layer(DefaultBodyLimit::max(MAX_JSON_BYTES)),
        )
        .route("/admin/api/session", get(session))
        .route("/admin/api/login", post(login))
        .route(
            "/admin/api/login/second-factor/passkey-options",
            post(security::second_factor_passkey_options)
                .layer(DefaultBodyLimit::max(MAX_JSON_BYTES)),
        )
        .route(
            "/admin/api/login/second-factor",
            post(security::second_factor).layer(DefaultBodyLimit::max(MAX_JSON_BYTES)),
        )
        .route(
            "/admin/api/login/cancel",
            post(security::cancel_pending).layer(DefaultBodyLimit::max(MAX_JSON_BYTES)),
        )
        .route(
            "/admin/api/login/passkey/options",
            post(security::passkey_options).layer(DefaultBodyLimit::max(MAX_JSON_BYTES)),
        )
        .route(
            "/admin/api/login/passkey",
            post(security::passkey_sign_in).layer(DefaultBodyLimit::max(MAX_JSON_BYTES)),
        )
        .route("/admin/api/logout", post(logout))
        // Reading: any signed-in user.
        .route("/admin/api/brain", get(brain))
        .route("/admin/api/pulse", get(pulse))
        .route("/admin/api/events", get(events))
        .route("/admin/api/entries/{id}", get(entry))
        .route("/admin/api/sessions", get(sessions))
        .route("/admin/api/sessions/{id}", get(session_detail))
        .route("/admin/api/board", get(board))
        .route("/admin/api/entries", post(notes::add_memory))
        .route(
            "/admin/api/notes",
            get(notes::list_notes)
                .post(notes::add_note)
                .layer(DefaultBodyLimit::max(MAX_JSON_BYTES)),
        )
        .route(
            "/admin/api/notes/{id}",
            put(notes::edit_note).layer(DefaultBodyLimit::max(MAX_JSON_BYTES)),
        )
        .route("/admin/api/todos", get(notes::list_todos))
        .route(
            "/admin/api/tasks/{id}/notes",
            post(notes::add_task_note).layer(DefaultBodyLimit::max(MAX_JSON_BYTES)),
        )
        .route(
            "/admin/api/tasks/{id}/hand-off",
            post(notes::hand_off).layer(DefaultBodyLimit::max(MAX_JSON_BYTES)),
        )
        .route(
            "/admin/api/todos/from-entry/{id}",
            post(notes::todo_from_entry),
        )
        .route("/admin/api/integrations", get(integrations))
        .route(
            "/admin/api/password",
            put(security::change_own_password)
                .layer(DefaultBodyLimit::max(MAX_JSON_BYTES))
                .delete(security::restore_env_password),
        )
        .route(
            "/admin/api/builtin-users/{name}/second-factors",
            axum::routing::delete(factors::reset_builtin_factors),
        )
        .route(
            "/admin/api/users/{id}/second-factors",
            axum::routing::delete(factors::reset_user_factors),
        )
        .route("/admin/api/auth-events", get(factors::auth_events))
        .route("/admin/api/embeddings", get(embeddings))
        .route(
            "/admin/api/embeddings/model",
            put(select_embedding_model).layer(DefaultBodyLimit::max(MAX_JSON_BYTES)),
        )
        .route(
            "/admin/api/embeddings/cache/{model}",
            delete(delete_cached_model),
        )
        .route("/admin/api/security", get(factors::security))
        .route(
            "/admin/api/security/reauth/options",
            post(factors::reauth_options).layer(DefaultBodyLimit::max(MAX_JSON_BYTES)),
        )
        .route(
            "/admin/api/security/reauth",
            post(factors::reauth).layer(DefaultBodyLimit::max(MAX_JSON_BYTES)),
        )
        .route(
            "/admin/api/security/passkeys/options",
            post(factors::passkey_create_options).layer(DefaultBodyLimit::max(MAX_JSON_BYTES)),
        )
        .route(
            "/admin/api/security/passkeys",
            post(factors::passkey_create).layer(DefaultBodyLimit::max(MAX_JSON_BYTES)),
        )
        .route(
            "/admin/api/security/passkeys/{id}",
            put(factors::passkey_rename)
                .layer(DefaultBodyLimit::max(MAX_JSON_BYTES))
                .delete(factors::passkey_delete),
        )
        .route(
            "/admin/api/security/totp/setup",
            post(factors::totp_setup).layer(DefaultBodyLimit::max(MAX_JSON_BYTES)),
        )
        .route(
            "/admin/api/security/totp/confirm",
            post(factors::totp_confirm).layer(DefaultBodyLimit::max(MAX_JSON_BYTES)),
        )
        .route(
            "/admin/api/security/totp",
            axum::routing::delete(factors::totp_delete),
        )
        .route(
            "/admin/api/security/recovery-codes",
            post(factors::recovery_codes).layer(DefaultBodyLimit::max(MAX_JSON_BYTES)),
        )
        .route(
            "/admin/api/builtin-users/{name}/password",
            put(security::set_builtin_password).layer(DefaultBodyLimit::max(MAX_JSON_BYTES)),
        )
        // Backups carry the whole store.
        .route("/admin/api/export", get(export))
        .route(
            "/admin/api/import",
            // The handler reserves its slot before reading, streams to
            // disk with a byte/time cap, then parses off the async workers.
            post(import).layer(DefaultBodyLimit::disable()),
        )
        .route("/admin/api/backup/full", get(full_backup))
        // The upload is streamed to disk with its own cap.
        .route(
            "/admin/api/restore/full",
            post(full_restore).layer(DefaultBodyLimit::disable()),
        )
        .route(
            "/admin/api/profile",
            get(profile).put(save_profile.layer(DefaultBodyLimit::max(MAX_JSON_BYTES))),
        )
        .route(
            "/admin/api/rules",
            post(add_rule).layer(DefaultBodyLimit::max(MAX_JSON_BYTES)),
        )
        .route(
            "/admin/api/rules/{id}",
            put(save_rule)
                .layer(DefaultBodyLimit::max(MAX_JSON_BYTES))
                .delete(delete_rule),
        )
        .route(
            "/admin/api/tasks",
            post(add_task).layer(DefaultBodyLimit::max(MAX_JSON_BYTES)),
        )
        .route(
            "/admin/api/projects/rename",
            get(rename_preview).post(rename_project.layer(DefaultBodyLimit::max(MAX_JSON_BYTES))),
        )
        .route("/admin/api/projects/aliases", get(project_aliases))
        .route(
            "/admin/api/projects/aliases/{name}",
            axum::routing::delete(remove_project_alias),
        )
        .route(
            "/admin/api/tasks/{id}",
            put(update_task).layer(DefaultBodyLimit::max(MAX_JSON_BYTES)),
        )
        .route(
            "/admin/api/messages",
            post(add_message).layer(DefaultBodyLimit::max(MAX_JSON_BYTES)),
        )
        // Only the upload carries a whole file; every other route keeps the
        // small limit.
        .route(
            "/admin/api/files",
            get(files).post(upload_file.layer(DefaultBodyLimit::max(MAX_FILE_UPLOAD_BYTES))),
        )
        .route(
            "/admin/api/files/{id}",
            get(file_detail).delete(delete_file),
        )
        .route("/admin/api/files/{id}/download", get(download_file))
        .route(
            "/admin/api/integrations/{provider}",
            put(save_integration)
                .layer(DefaultBodyLimit::max(MAX_JSON_BYTES))
                .delete(delete_integration),
        )
        .route(
            "/admin/api/integrations/{provider}/test",
            post(test_integration),
        )
        .route(
            "/admin/api/integrations/permissions",
            put(save_permission).layer(DefaultBodyLimit::max(MAX_JSON_BYTES)),
        )
        .route(
            "/admin/api/integrations/enabled",
            put(set_integration_enabled).layer(DefaultBodyLimit::max(MAX_JSON_BYTES)),
        )
        .route(
            "/admin/api/integrations/leakscan",
            put(set_leak_scan).layer(DefaultBodyLimit::max(MAX_JSON_BYTES)),
        )
        .route(
            "/admin/api/users",
            get(list_users).post(add_user.layer(DefaultBodyLimit::max(MAX_JSON_BYTES))),
        )
        .route(
            "/admin/api/users/{id}",
            put(update_user)
                .layer(DefaultBodyLimit::max(MAX_JSON_BYTES))
                .delete(delete_user),
        )
        .merge(builtin::routes())
        .merge(aistatus::routes())
        .merge(bento::routes())
        .merge(stats::routes())
        .merge(servers::routes())
        .merge(vaultfiles::routes())
        .merge(browser::routes())
        .merge(gateway::routes())
        .merge(databases::routes())
        .merge(whatsapp::routes())
        .merge(wallets::routes())
        .merge(modelkeys::routes())
        .merge(security_updates::routes())
        .merge(security_candidates::routes())
        .merge(extra)
        .route_layer(middleware::from_fn_with_state(admin.clone(), guard))
        // Before the guard: a cross-site write is refused whoever sent it.
        .route_layer(middleware::from_fn(builtin::same_origin_writes))
        .layer(middleware::from_fn(security_headers))
        .with_state(admin)
}

/// Identifies the page assets compiled into this binary. An open page compares
/// it with the one it was loaded from and reloads itself after a deploy, so
/// nobody keeps working in an outdated page.
fn build_id() -> String {
    use std::hash::{Hash, Hasher};
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    (
        PAGE,
        SCRIPT,
        GRAPH_WORKER,
        STYLE,
        SIGNIN_SCRIPT,
        builtin::SCRIPT,
        builtin::STYLE,
        stats::SCRIPT,
        stats::STYLE,
        servers::SCRIPT,
        servers::STYLE,
        (
            vaultfiles::SCRIPT,
            bento::SCRIPT,
            bento::STYLE,
            bento::GALAXY,
            bento::GEIST,
            bento::GEIST_EXT,
        ),
    )
        .hash(&mut hasher);
    (browser::SCRIPT, browser::FLOATWIN).hash(&mut hasher);
    databases::SCRIPT.hash(&mut hasher);
    whatsapp::SCRIPT.hash(&mut hasher);
    wallets::SCRIPT.hash(&mut hasher);
    modelkeys::SCRIPT.hash(&mut hasher);
    (security_updates::SCRIPT, security_updates::STYLE, security_candidates::SCRIPT).hash(&mut hasher);
    (gateway::SCRIPT, gateway::MAP_SCRIPT, gateway::STYLE).hash(&mut hasher);
    format!("{:016x}", hasher.finish())
}

fn asset(content_type: &'static str, body: &'static str) -> Response {
    ([(header::CONTENT_TYPE, content_type)], body).into_response()
}

async fn security_headers(request: Request, next: Next) -> Response {
    let mut response = next.run(request).await;
    let headers = response.headers_mut();
    // A route may set a policy of its own (the terminal document); every
    // other response gets the page's.
    headers
        .entry(header::CONTENT_SECURITY_POLICY)
        .or_insert(HeaderValue::from_static(CSP));
    headers
        .entry(header::X_FRAME_OPTIONS)
        .or_insert(HeaderValue::from_static("DENY"));
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers
        .entry(header::REFERRER_POLICY)
        .or_insert(HeaderValue::from_static("no-referrer"));
    // Nothing is stored, except what says otherwise (the avatars).
    headers
        .entry(header::CACHE_CONTROL)
        .or_insert(HeaderValue::from_static("no-store"));
    response
}

/// Lets a request through only when `ROUTES` allows it: a signed-in user
/// for reads, the route's permission for everything else. The signed-in
/// user is handed to the handler as a request extension.
async fn guard(State(admin): State<Arc<Admin>>, mut request: Request, next: Next) -> Response {
    request.extensions_mut().insert(admin.auth_epoch());
    let pattern = request
        .extensions()
        .get::<MatchedPath>()
        .map(|path| path.as_str().to_string())
        .unwrap_or_default();
    let Some(access) = access(request.method(), &pattern) else {
        tracing::warn!(route = %pattern, "a route missing from the access table was refused");
        return forbidden("this route is not open to anyone");
    };
    // A session used from another address ends here, before anything
    // reads it; one whose address lore cannot tell is not used for this
    // request, but kept (see `binding`).
    let binding = admin.bind_session(&request);
    if binding == binding::Binding::Unknown {
        if access != Access::Public {
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(json!({ "error": binding::ADDRESS_UNKNOWN, "address_unknown": true })),
            )
                .into_response();
        }
        // Signing out still ends the session.
        if pattern != "/admin/api/logout" {
            binding::without_session_cookie(&mut request);
        }
    }
    if access == Access::Public {
        return next.run(request).await;
    }
    let Some(user) = admin.signed_in(request.headers()) else {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({
                "error": "sign in first",
                "signed_out": admin.signed_out_reason(request.headers()),
            })),
        )
            .into_response();
    };
    if let Access::Needs(perm) = access
        && !user.perms.contains(perm)
    {
        return forbidden(&format!("this needs the {} permission", perm.id()));
    }
    if access == Access::Everything && !user.perms.is_all() {
        if pattern.starts_with("/admin/gateway")
            || pattern.starts_with("/admin/api/graphql/")
            || pattern.starts_with("/admin/api/gateway/")
            || pattern.starts_with("/admin/api/security-update")
            || pattern.starts_with("/admin/api/self-update")
        {
            return forbidden("this needs the Lore administrator's permissions");
        }
        return forbidden(
            "restoring a full database needs every permission: the file brings its own users, \
             permissions and tokens, so it is as much as being the administrator",
        );
    }
    if needs_fresh(request.method(), &pattern)
        && let Err(refusal) = admin.require_fresh(request.headers())
    {
        return refusal.into_response();
    }
    request.extensions_mut().insert(user);
    next.run(request).await
}

fn forbidden(message: &str) -> Response {
    (StatusCode::FORBIDDEN, Json(json!({ "error": message }))).into_response()
}

/// A change needed a fresh authentication and the session has none: the
/// page asks the user to confirm it is them, then retries.
pub(crate) struct NeedsReauth;

impl IntoResponse for NeedsReauth {
    fn into_response(self) -> Response {
        (
            StatusCode::FORBIDDEN,
            Json(json!({ "error": "Confirm it is you first.", "reauth": true })),
        )
            .into_response()
    }
}

/// The session cookie for `token`.
fn session_cookie(token: &str) -> String {
    format!(
        "{COOKIE}={token}; Path=/admin; HttpOnly; Secure; SameSite=Strict; Max-Age={}",
        SESSION_TTL.as_secs()
    )
}

/// Tells the page whether it is signed in, as whom, with which
/// permissions, and which reCAPTCHA key to load. `role` stays for pages
/// cached before permissions existed.
async fn session(State(admin): State<Arc<Admin>>, headers: HeaderMap) -> Json<serde_json::Value> {
    let user = admin.signed_in(&headers);
    let (break_glass, methods) = cookie(&headers, COOKIE)
        .and_then(|token| {
            admin
                .sessions()
                .get(&token)
                .map(|session| (session.break_glass, session.methods.clone()))
        })
        .unwrap_or_default();
    let pending = security::pending_summary(&admin, &headers);
    Json(json!({
        "signed_out": user.is_none().then(|| admin.signed_out_reason(&headers)).flatten(),
        "second_factor_pending": pending,
        "break_glass": break_glass,
        "methods": methods,
        "fresh_for": admin.fresh_for(&headers),
        "passkey_sign_in": admin.relying_party(&headers).is_some(),
        "authenticated": user.is_some(),
        "build": build_id(),
        "role": user.as_ref().map(SignedIn::role),
        "username": user.as_ref().map(|user| user.username.as_str()),
        "permissions": user.as_ref().map(|user| user.perms.ids()),
        "stored": user.as_ref().is_some_and(|user| user.user_id.is_some()),
        "recaptcha_site_key": admin.recaptcha.as_ref().map(|r| r.site_key.as_str()),
    }))
}

#[derive(Deserialize)]
struct LoginForm {
    /// A user name or a stored user's e-mail address. Empty tries the
    /// built-in `admin`, then `viewer`, as before user names existed.
    #[serde(default)]
    username: String,
    password: String,
    #[serde(default)]
    captcha: String,
}

impl std::fmt::Debug for LoginForm {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LoginForm")
            .field("username", &self.username)
            .field("password", &"[redacted]")
            .finish()
    }
}

/// How a sign-in attempt went.
enum LoginOutcome {
    /// The password was right. `break_glass` when it was the environment
    /// admin password under `LORE_ADMIN_BREAK_GLASS`: that sign-in needs no
    /// second factor.
    Ok {
        user: SignedIn,
        break_glass: bool,
    },
    Wrong,
    /// The password was right, but the user is disabled.
    Disabled,
    /// Every Argon2 slot is taken: nothing was checked.
    Busy,
}

/// Checks a user name and password. Built-in users are checked against
/// their page password (Argon2id) when one was set, else against the
/// environment password in constant time; stored users against their
/// Argon2id hash, and an unknown name against a dummy hash, so it takes as
/// long.
async fn check_login(admin: &Arc<Admin>, username: &str, password: String) -> LoginOutcome {
    match username {
        "" | ADMIN_USER | VIEWER_USER => check_builtin_login(admin, username, password).await,
        name => {
            // The slot moves into the blocking task, so it is held until
            // the hash is checked even when the request goes away.
            let Ok(permit) = admin.argon.clone().try_acquire_owned() else {
                return LoginOutcome::Busy;
            };
            let (state, name) = (admin.clone(), name.to_string());
            let checked = tokio::task::spawn_blocking(move || -> anyhow::Result<LoginOutcome> {
                let _permit = permit;
                let found = state.db.user_login(&name)?;
                let hash = found
                    .as_ref()
                    .map_or(users::dummy_hash(), |login| login.password_hash.as_str());
                let matches = users::verify_password(&password, hash);
                let Some(login) = found.filter(|_| matches) else {
                    return Ok(LoginOutcome::Wrong);
                };
                if login.user.disabled {
                    return Ok(LoginOutcome::Disabled);
                }
                state.db.touch_user_login(login.user.id)?;
                Ok(LoginOutcome::Ok {
                    user: SignedIn {
                        perms: login.user.perms(),
                        username: login.user.username,
                        user_id: Some(login.user.id),
                    },
                    break_glass: false,
                })
            })
            .await;
            flatten_login(checked)
        }
    }
}

fn flatten_login(
    checked: Result<anyhow::Result<LoginOutcome>, tokio::task::JoinError>,
) -> LoginOutcome {
    match checked {
        Ok(Ok(outcome)) => outcome,
        Ok(Err(error)) => {
            tracing::error!(%error, "checking a sign-in failed");
            LoginOutcome::Wrong
        }
        Err(error) => {
            tracing::error!(%error, "the sign-in task failed");
            LoginOutcome::Wrong
        }
    }
}

/// Whether a password signs in as one built-in user, and whether only
/// through break-glass.
#[derive(Clone, Copy, PartialEq, Eq)]
enum BuiltinMatch {
    No,
    Yes,
    BreakGlass,
}

/// Checks the built-in users: `admin`, `viewer`, or (empty name) admin,
/// then viewer, both checked every time so timing does not tell them
/// apart. A page password replaces the environment one, except that under
/// `LORE_ADMIN_BREAK_GLASS` the environment admin password still signs in.
async fn check_builtin_login(admin: &Arc<Admin>, username: &str, password: String) -> LoginOutcome {
    let try_admin = username.is_empty() || username == ADMIN_USER;
    let try_viewer =
        (username.is_empty() || username == VIEWER_USER) && admin.viewer_password.is_some();
    let state = admin.clone();
    let pages = tokio::task::spawn_blocking(
        move || -> anyhow::Result<(Option<String>, Option<String>)> {
            Ok((
                state
                    .db
                    .builtin_password(ADMIN_USER)?
                    .map(|row| row.password_hash),
                state
                    .db
                    .builtin_password(VIEWER_USER)?
                    .map(|row| row.password_hash),
            ))
        },
    )
    .await;
    let (admin_page, viewer_page) = match pages {
        Ok(Ok(pages)) => pages,
        Ok(Err(error)) => {
            tracing::error!(%error, "reading the built-in passwords failed");
            return LoginOutcome::Wrong;
        }
        Err(error) => {
            tracing::error!(%error, "the sign-in task failed");
            return LoginOutcome::Wrong;
        }
    };
    let admin_page = admin_page.filter(|_| try_admin);
    let viewer_page = viewer_page.filter(|_| try_viewer);
    let needs_argon = admin_page.is_some() || viewer_page.is_some();
    let (env_admin, env_viewer, break_glass_on) = (
        admin.password.clone(),
        admin.viewer_password.clone(),
        admin.sign_in.break_glass,
    );
    let decide = move |password: &str| -> (BuiltinMatch, BuiltinMatch) {
        let presented = password.as_bytes();
        let env_is_admin = bool::from(presented.ct_eq(env_admin.as_bytes()));
        let admin_match = match &admin_page {
            Some(hash) => {
                let page = users::verify_password(password, hash);
                if page {
                    BuiltinMatch::Yes
                } else if env_is_admin && break_glass_on {
                    BuiltinMatch::BreakGlass
                } else {
                    BuiltinMatch::No
                }
            }
            None if env_is_admin && break_glass_on => BuiltinMatch::BreakGlass,
            None if env_is_admin => BuiltinMatch::Yes,
            None => BuiltinMatch::No,
        };
        let viewer_match = match (&viewer_page, &env_viewer) {
            (Some(hash), _) => {
                if users::verify_password(password, hash) {
                    BuiltinMatch::Yes
                } else {
                    BuiltinMatch::No
                }
            }
            (None, Some(env)) if bool::from(presented.ct_eq(env.as_bytes())) => BuiltinMatch::Yes,
            _ => BuiltinMatch::No,
        };
        (
            if try_admin {
                admin_match
            } else {
                BuiltinMatch::No
            },
            if try_viewer {
                viewer_match
            } else {
                BuiltinMatch::No
            },
        )
    };
    let (admin_match, viewer_match) = if needs_argon {
        let Ok(permit) = admin.argon.clone().try_acquire_owned() else {
            return LoginOutcome::Busy;
        };
        match tokio::task::spawn_blocking(move || {
            let _permit = permit;
            decide(&password)
        })
        .await
        {
            Ok(matches) => matches,
            Err(error) => {
                tracing::error!(%error, "the sign-in task failed");
                return LoginOutcome::Wrong;
            }
        }
    } else {
        decide(&password)
    };
    match (admin_match, viewer_match) {
        (BuiltinMatch::Yes, _) => LoginOutcome::Ok {
            user: SignedIn::builtin_admin(),
            break_glass: false,
        },
        (BuiltinMatch::BreakGlass, _) => LoginOutcome::Ok {
            user: SignedIn::builtin_admin(),
            break_glass: true,
        },
        (BuiltinMatch::No, BuiltinMatch::Yes) => LoginOutcome::Ok {
            user: SignedIn::builtin_viewer(),
            break_glass: false,
        },
        _ => LoginOutcome::Wrong,
    }
}

async fn login(
    State(admin): State<Arc<Admin>>,
    Extension(epoch): Extension<AuthEpoch>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(form): Json<LoginForm>,
) -> Response {
    let ip = client_ip(&headers, Some(peer), admin.trust_proxy);
    let address = admin.session_address(&headers, Some(peer));
    // Every attempt counts before anything is checked, so parallel requests
    // cannot all slip under the limit; a successful sign-in clears it.
    if let Some(retry_after) = admin.logins.hit(&ip) {
        return too_many_requests(retry_after);
    }

    if let Some(recaptcha) = &admin.recaptcha {
        let verdict = verify_captcha(
            &admin.http,
            &admin.recaptcha_verify_url,
            recaptcha,
            &form.captcha,
            &ip,
        )
        .await;
        match verdict {
            Ok(()) => {}
            Err(CaptchaError::Unreachable(reason)) => {
                tracing::warn!(%ip, %reason, "admin login refused: reCAPTCHA could not be reached");
                return (
                    StatusCode::SERVICE_UNAVAILABLE,
                    Json(json!({
                        "error": "The sign-in check could not reach Google's reCAPTCHA service; try again."
                    })),
                )
                    .into_response();
            }
            Err(CaptchaError::Rejected(reason)) => {
                tracing::warn!(%ip, %reason, "admin login rejected by reCAPTCHA");
                return (
                    StatusCode::FORBIDDEN,
                    Json(json!({ "error": "The request looked automated. Try again." })),
                )
                    .into_response();
            }
        }
    }

    let username = form.username.trim().to_lowercase();
    let (user, break_glass) = match check_login(&admin, &username, form.password).await {
        LoginOutcome::Ok { user, break_glass } => (user, break_glass),
        LoginOutcome::Busy => {
            tracing::warn!(%ip, "sign-in refused: every password check slot is busy");
            return too_many_requests(2);
        }
        LoginOutcome::Wrong => {
            tracing::warn!(%ip, "admin login with a wrong user name or password");
            // The typed name is not stored: it may be a password typed
            // into the wrong field.
            auth_event(&admin, "", "", "signin.fail.password", &ip, "");
            tokio::time::sleep(Duration::from_millis(400)).await;
            let message = if username.is_empty() {
                "Wrong password."
            } else {
                "Wrong user name or password."
            };
            return (StatusCode::UNAUTHORIZED, Json(json!({ "error": message }))).into_response();
        }
        LoginOutcome::Disabled => {
            tracing::warn!(%ip, "sign-in by a disabled user");
            return forbidden("This user is disabled.");
        }
    };
    if break_glass {
        tracing::warn!(%ip, "admin signed in with the environment password under LORE_ADMIN_BREAK_GLASS");
        auth_event(
            &admin,
            ADMIN_USER,
            ADMIN_USER,
            "signin.break_glass",
            &ip,
            "",
        );
        return finish_sign_in(
            &admin,
            epoch,
            &ip,
            address,
            user,
            vec!["password-env-break-glass"],
            true,
            SignInExtras::default(),
        )
        .await;
    }
    // A second factor, when the account has one: the session waits for it.
    let rp = admin.relying_party(&headers);
    let state = admin.clone();
    let account = user.account();
    let factors = tokio::task::spawn_blocking(move || {
        security::second_factors(&state, &account, rp.as_ref())
    })
    .await;
    match factors {
        Ok(Ok(factors)) if factors.any => {
            security::start_pending(&admin, epoch, &ip, user, factors)
        }
        Ok(Ok(_)) => {
            finish_sign_in(
                &admin,
                epoch,
                &ip,
                address,
                user,
                vec!["password"],
                false,
                SignInExtras::default(),
            )
            .await
        }
        Ok(Err(error)) => {
            tracing::error!(%error, "reading the second factors failed");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
        Err(error) => {
            tracing::error!(%error, "the second-factor task failed");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

/// What a completed sign-in answers beyond the session: fields to add to
/// the body and cookies to clear.
#[derive(Default)]
struct SignInExtras {
    body: Option<(&'static str, serde_json::Value)>,
    clear_cookies: Vec<&'static str>,
}

/// Notes a sign-in or credential event in the sign-in log; a failure to
/// write it is logged, never shown.
fn auth_event(admin: &Admin, account: &str, actor: &str, event: &str, ip: &str, detail: &str) {
    if let Err(error) = admin
        .db
        .record_auth_event(account, actor, event, ip, detail)
    {
        tracing::warn!(%error, event, "writing the sign-in log failed");
    }
}

/// Notes that a limit refused an attempt, once per window for each
/// address or account, so a flood of refused requests cannot fill the
/// sign-in log.
fn limited_event(admin: &Admin, account: &str, actor: &str, ip: &str, detail: &str) {
    let key = format!("{account}\n{ip}\n{detail}");
    {
        let mut noted = admin.limits_noted.lock().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        noted.retain(|_, at| now.duration_since(*at) < LIMIT_NOTE_WINDOW);
        if noted.contains_key(&key) {
            return;
        }
        if noted.len() >= LIMIT_NOTES_KEPT {
            // Full: an account's refusal displaces an anonymous one (their
            // keys start with the empty account); otherwise one marker says
            // that refusals went unlogged this window.
            let anonymous = (!account.is_empty())
                .then(|| noted.keys().find(|k| k.starts_with('\n')).cloned())
                .flatten();
            match anonymous {
                Some(old) => {
                    noted.remove(&old);
                }
                None => {
                    if noted.contains_key(LIMIT_SUPPRESSED) {
                        return;
                    }
                    noted.insert(LIMIT_SUPPRESSED.into(), now);
                    drop(noted);
                    auth_event(
                        admin,
                        "",
                        "",
                        "signin.limited",
                        "",
                        "suppressed: more refusals this window than the log notes",
                    );
                    return;
                }
            }
        }
        noted.insert(key, now);
    }
    auth_event(admin, account, actor, "signin.limited", ip, detail);
}

/// How long one limit's refusals are noted only once.
const LIMIT_NOTE_WINDOW: Duration = Duration::from_secs(15 * 60);
/// Distinct refusals noted per window; past it, one marker.
const LIMIT_NOTES_KEPT: usize = 10_000;
/// The key of the marker that refusals went unlogged.
const LIMIT_SUPPRESSED: &str = "suppressed";

/// Starts the session of a completed sign-in, whichever way it went, and
/// answers like a successful `/login`: a new token, the session cookie.
#[expect(
    clippy::too_many_arguments,
    reason = "one shared completion path for all sign-in methods"
)]
async fn finish_sign_in(
    admin: &Arc<Admin>,
    epoch: AuthEpoch,
    ip: &str,
    address: Option<IpAddr>,
    user: SignedIn,
    methods: Vec<&'static str>,
    break_glass: bool,
    extras: SignInExtras,
) -> Response {
    // A session bound to an address needs one: refused here rather than
    // started and then never usable.
    if address.is_none() && admin.sign_in.session_ip_bind != IpBind::Off {
        tracing::warn!(%ip, user = %user.username, "a sign-in was refused: its address is unknown");
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({ "error": binding::ADDRESS_UNKNOWN, "address_unknown": true })),
        )
            .into_response();
    }
    let token = match random_token() {
        Ok(token) => token,
        Err(error) => {
            tracing::error!(%error, "no randomness for a session token");
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        }
    };
    // The user may have been changed, disabled or deleted while the
    // password was checked: the session gets the state as it is now.
    let state = admin.clone();
    let session_token = token.clone();
    let detail = methods.join("+");
    let started = tokio::task::spawn_blocking(move || {
        start_session_with(
            &state,
            epoch,
            &session_token,
            user,
            methods,
            break_glass,
            address,
        )
    })
    .await;
    let user = match started {
        Ok(Ok(Some(user))) => user,
        Ok(Ok(None)) => {
            tracing::warn!(%ip, "a sign-in raced a change to its user and was refused");
            return forbidden("This user was changed or disabled while signing in.");
        }
        Ok(Err(error)) => {
            tracing::error!(%error, "starting a session failed");
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        }
        Err(error) => {
            tracing::error!(%error, "the session task failed");
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        }
    };
    admin.logins.reset(ip);
    auth_event(
        admin,
        &user.account(),
        &user.username,
        "signin.ok",
        ip,
        &detail,
    );
    let mut body = json!({
        "ok": true,
        "role": user.role(),
        "username": user.username,
        "permissions": user.perms.ids(),
        "stored": user.user_id.is_some(),
        "break_glass": break_glass,
    });
    if let Some((key, value)) = extras.body {
        body[key] = value;
    }
    tracing::info!(%ip, user = %user.username, methods = %detail, "signed in to the admin view");
    let mut response = ([(header::SET_COOKIE, session_cookie(&token))], Json(body)).into_response();
    for name in extras.clear_cookies {
        if let Ok(value) = HeaderValue::from_str(&expired_cookie(name)) {
            response.headers_mut().append(header::SET_COOKIE, value);
        }
    }
    response
}

/// A cookie of the admin path, removed.
fn expired_cookie(name: &str) -> String {
    format!("{name}=; Path=/admin; HttpOnly; Secure; SameSite=Strict; Max-Age=0")
}

/// Inserts the session for a checked sign-in, with the password-only
/// method; the tests use it.
#[cfg(test)]
fn start_session(admin: &Admin, token: &str, user: SignedIn) -> anyhow::Result<Option<SignedIn>> {
    start_session_with(
        admin,
        admin.auth_epoch(),
        token,
        user,
        vec!["password"],
        false,
        Some(IpAddr::from([127, 0, 0, 1])),
    )
}

/// Inserts the session for a checked sign-in. A stored user is read again
/// under the sessions lock: a change made while the password was being
/// checked (disabled, deleted, other permissions) either shows here or
/// ends this session right after, because `end_sessions_of` needs the same
/// lock. A built-in user still needs its environment variable. A proof
/// from before a restore is refused even when the user ID and name match.
fn start_session_with(
    admin: &Admin,
    epoch: AuthEpoch,
    token: &str,
    mut user: SignedIn,
    methods: Vec<&'static str>,
    break_glass: bool,
    address: Option<IpAddr>,
) -> anyhow::Result<Option<SignedIn>> {
    let Some(_publication) = admin.publish_auth(epoch) else {
        return Ok(None);
    };
    let mut sessions = admin.sessions();
    match user.user_id {
        Some(id) => match admin.db.user(id)? {
            Some(now) if !now.disabled && now.username == user.username => {
                user.perms = now.perms();
            }
            _ => return Ok(None),
        },
        None if user.username == VIEWER_USER && admin.viewer_password.is_none() => {
            return Ok(None);
        }
        None => {}
    }
    sessions.insert(
        token.to_string(),
        AdminSession::new(user.clone(), methods, break_glass, address),
    );
    Ok(Some(user))
}

async fn logout(State(admin): State<Arc<Admin>>, headers: HeaderMap) -> Response {
    if let Some(token) = cookie(&headers, COOKIE) {
        admin.sessions().remove(&token);
    }
    let expired = format!("{COOKIE}=; Path=/admin; HttpOnly; Secure; SameSite=Strict; Max-Age=0");
    ([(header::SET_COOKIE, expired)], Json(json!({ "ok": true }))).into_response()
}

/// The embedding models: the one in use, the one chosen, a switch's
/// progress, and per model its size, memory and quality as measured.
async fn embeddings(State(admin): State<Arc<Admin>>) -> Response {
    let state = admin.clone();
    let result = tokio::task::spawn_blocking(move || -> anyhow::Result<serde_json::Value> {
        let embedder = &state.embedder;
        let cached: HashMap<&str, u64> = embedder
            .cached_models()
            .into_iter()
            .map(|(model, bytes)| (model.name(), bytes))
            .collect();
        let target = embedder.target(&state.db);
        let models: Vec<serde_json::Value> = crate::embed::Model::ALL
            .iter()
            .map(|model| {
                json!({
                    "name": model.name(),
                    "repo": model.repo(),
                    "dimensions": model.dimensions(),
                    "hints": model.hints(),
                    "cached_bytes": cached.get(model.name()),
                    "active": embedder.active_model() == Some(*model),
                    "chosen": target == *model,
                })
            })
            .collect();
        Ok(json!({
            "enabled": embedder.is_enabled(),
            "status": embedder.status(),
            "default": embedder.default_model().name(),
            "selected": state.db.selected_embedding_model()?,
            "chosen": target.name(),
            "missing": state.db.missing_embedding_count(false)?,
            "models": models,
        }))
    })
    .await;
    respond(result)
}

#[derive(Deserialize)]
struct ModelForm {
    model: String,
}

/// Chooses the embedding model. The switch runs in the background: the
/// old model serves search until every entry has a new vector.
async fn select_embedding_model(
    State(admin): State<Arc<Admin>>,
    Json(form): Json<ModelForm>,
) -> Response {
    let Some(model) = crate::embed::Model::parse(&form.model) else {
        return bad_request(&format!(
            "the model must be one of: {}",
            crate::embed::Model::names()
        ));
    };
    let state = admin.clone();
    let result = tokio::task::spawn_blocking(move || -> anyhow::Result<serde_json::Value> {
        let before = state.embedder.target(&state.db);
        state.embedder.select(&state.db, model)?;
        if before != model {
            note_activity(
                &state,
                "embeddings",
                &format!(
                    "embedding model {} → {}; every entry is embedded again",
                    before.name(),
                    model.name()
                ),
            );
        }
        Ok(json!({ "ok": true, "chosen": model.name() }))
    })
    .await;
    match result {
        Ok(Ok(value)) => Json(value).into_response(),
        Ok(Err(error)) => bad_request(&error.to_string()),
        Err(error) => {
            tracing::error!(%error, "choosing the embedding model failed");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

/// Deletes the downloaded files of a model that is not in use.
async fn delete_cached_model(
    State(admin): State<Arc<Admin>>,
    Path(name): Path<String>,
) -> Response {
    let Some(model) = crate::embed::Model::parse(&name) else {
        return bad_request("unknown model");
    };
    let state = admin.clone();
    let result = tokio::task::spawn_blocking(move || -> anyhow::Result<serde_json::Value> {
        let freed = state.embedder.delete_cached(&state.db, model)?;
        if freed > 0 {
            note_activity(
                &state,
                "embeddings",
                &format!(
                    "deleted the downloaded {} model ({} MiB)",
                    model.name(),
                    freed / (1024 * 1024)
                ),
            );
        }
        Ok(json!({ "ok": true, "freed_bytes": freed }))
    })
    .await;
    match result {
        Ok(Ok(value)) => Json(value).into_response(),
        Ok(Err(error)) => bad_request(&error.to_string()),
        Err(error) => {
            tracing::error!(%error, "deleting a cached model failed");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

/// Notes a change made from the page in the activity feed.
fn note_activity(admin: &Admin, tool: &str, summary: &str) {
    if let Ok(activity) = admin
        .db
        .record_activity(ADMIN_ACTOR, tool, "", None, None, &[], summary)
    {
        admin.events.publish(activity);
    }
}

/// The stored users, the built-in ones (which cannot be changed here) and
/// what each permission means.
async fn list_users(State(admin): State<Arc<Admin>>) -> Response {
    let state = admin.clone();
    let result = tokio::task::spawn_blocking(move || -> anyhow::Result<serde_json::Value> {
        let source = |name: &str| -> anyhow::Result<&'static str> {
            Ok(if state.db.builtin_password(name)?.is_some() {
                "page"
            } else {
                "environment"
            })
        };
        let mut builtin = vec![json!({
            "username": ADMIN_USER,
            "permissions": Perms::all().ids(),
            "password_source": source(ADMIN_USER)?,
            "second_factors": state.db.second_factor_summary(ADMIN_USER)?,
        })];
        if state.viewer_password.is_some() {
            builtin.push(json!({
                "username": VIEWER_USER,
                "permissions": Perms::none().ids(),
                "password_source": source(VIEWER_USER)?,
                "second_factors": state.db.second_factor_summary(VIEWER_USER)?,
            }));
        }
        let permissions: Vec<serde_json::Value> = Perm::ALL
            .iter()
            .map(|perm| json!({ "id": perm.id(), "explanation": perm.explanation() }))
            .collect();
        let mut users = Vec::new();
        for user in state.db.users()? {
            let summary = state.db.second_factor_summary(&db::user_account(user.id))?;
            let mut value = serde_json::to_value(&user)?;
            value["second_factors"] = serde_json::to_value(summary)?;
            users.push(value);
        }
        Ok(json!({
            "users": users,
            "builtin": builtin,
            "permissions": permissions,
        }))
    })
    .await;
    respond(result)
}

#[derive(Deserialize)]
struct NewUserForm {
    #[serde(default)]
    username: String,
    #[serde(default)]
    email: String,
    #[serde(default)]
    password: String,
    #[serde(default)]
    permissions: Vec<String>,
}

async fn add_user(
    State(admin): State<Arc<Admin>>,
    Extension(me): Extension<SignedIn>,
    Json(form): Json<NewUserForm>,
) -> Response {
    let username = match users::normalize_username(&form.username) {
        Ok(name) => name,
        Err(message) => return bad_request(&message),
    };
    let email = match users::normalize_email(&form.email) {
        Ok(email) => email,
        Err(message) => return bad_request(&message),
    };
    if let Err(message) = users::check_password(&form.password) {
        return bad_request(&message);
    }
    let perms = match Perms::parse(&form.permissions) {
        Ok(perms) => perms,
        Err(message) => return bad_request(&message),
    };
    if let Err(message) = may_grant(&me, perms) {
        return forbidden(&message);
    }
    let state = admin.clone();
    let password = form.password;
    let result = tokio::task::spawn_blocking(move || -> anyhow::Result<db::User> {
        let user = state.db.add_user(&NewUser {
            username,
            email,
            password_hash: users::hash_password(&password)?,
            permissions: perms,
            created_by: me.username.clone(),
        })?;
        let summary = format!(
            "{} added the user {} ({})",
            me.username,
            user.username,
            describe_perms(perms)
        );
        note_activity(&state, "users", &summary);
        Ok(user)
    })
    .await;
    match result {
        Ok(Ok(user)) => Json(user).into_response(),
        Ok(Err(error)) => bad_request(&error.to_string()),
        Err(error) => {
            tracing::error!(%error, "adding a user failed");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

/// A user may grant only permissions they hold themselves; the built-in
/// admin holds every one.
fn may_grant(me: &SignedIn, perms: Perms) -> Result<(), String> {
    if perms.is_subset_of(me.perms) {
        Ok(())
    } else {
        Err(format!(
            "you can only grant permissions you hold yourself; you do not hold {}",
            perms.without(me.perms).ids().join(", ")
        ))
    }
}

/// A user may change, disable or delete (or set the password of) only a
/// stored user whose every permission they hold themselves.
fn may_manage(me: &SignedIn, user: &db::User) -> Result<(), String> {
    let missing = user.perms().without(me.perms);
    if missing == Perms::none() {
        Ok(())
    } else {
        Err(format!(
            "{} holds permissions you do not hold ({}), so you cannot change or delete them",
            user.username,
            missing.ids().join(", ")
        ))
    }
}

/// How a change to a stored user went, past the request checks.
enum UserChange<T> {
    Done(T),
    Missing,
    Forbidden(String),
    Invalid(String),
}

/// Permission ids for an activity note.
fn describe_perms(perms: Perms) -> String {
    if perms == Perms::none() {
        "read only".into()
    } else {
        perms.ids().join(", ")
    }
}

#[derive(Deserialize)]
struct UserForm {
    /// Absent leaves it; empty removes it.
    #[serde(default)]
    email: Option<String>,
    #[serde(default)]
    permissions: Option<Vec<String>>,
    #[serde(default)]
    disabled: Option<bool>,
    /// A new password; absent or empty leaves it.
    #[serde(default)]
    password: Option<String>,
}

/// Changes a stored user. A user cannot take `users` away from themselves
/// or disable themselves. A new password, other permissions or disabling
/// ends the user's sessions.
async fn update_user(
    State(admin): State<Arc<Admin>>,
    Extension(me): Extension<SignedIn>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(id): Path<i64>,
    Json(form): Json<UserForm>,
) -> Response {
    let myself = me.user_id == Some(id);
    let ip = client_ip(&headers, Some(peer), admin.trust_proxy);
    let mut patch = UserPatch::default();
    if let Some(email) = &form.email {
        match users::normalize_email(email) {
            Ok(email) => patch.email = Some(email),
            Err(message) => return bad_request(&message),
        }
    }
    if let Some(ids) = &form.permissions {
        match Perms::parse(ids) {
            Ok(perms) => patch.permissions = Some(perms),
            Err(message) => return bad_request(&message),
        }
    }
    if myself
        && patch
            .permissions
            .is_some_and(|perms| !perms.contains(Perm::Users))
    {
        return bad_request("you cannot remove the users permission from yourself");
    }
    if myself && form.disabled == Some(true) {
        return bad_request("you cannot disable yourself");
    }
    if let Some(perms) = patch.permissions
        && let Err(message) = may_grant(&me, perms)
    {
        return forbidden(&message);
    }
    patch.disabled = form.disabled;
    let password = form.password.filter(|password| !password.is_empty());
    if let Some(password) = &password
        && let Err(message) = users::check_password(password)
    {
        return bad_request(&message);
    }
    // A password, permissions or the disabled flag change who can sign in
    // and what they may do: that needs a recent sign-in.
    if (password.is_some() || patch.permissions.is_some() || patch.disabled.is_some())
        && let Err(refusal) = admin.require_fresh(&headers)
    {
        return refusal.into_response();
    }
    let keep = cookie(&headers, COOKIE);
    let state = admin.clone();
    let result = tokio::task::spawn_blocking(
        move || -> anyhow::Result<UserChange<(db::User, Option<String>)>> {
            let Some(before) = state.db.user(id)? else {
                return Ok(UserChange::Missing);
            };
            if let Err(message) = may_manage(&me, &before) {
                return Ok(UserChange::Forbidden(message));
            }
            if let Some(password) = &password {
                if let Err(message) = users::check_new_password(
                    &before.username,
                    before.email.as_deref(),
                    password,
                    false,
                ) {
                    return Ok(UserChange::Invalid(message));
                }
                patch.password_hash = Some(users::hash_password(password)?);
            }
            let Some(after) = state.db.update_user(id, &patch)? else {
                return Ok(UserChange::Missing);
            };
            let mut changes = Vec::new();
            if before.email != after.email {
                changes.push("e-mail".to_string());
            }
            let perms_changed = before.permissions != after.permissions;
            if perms_changed {
                changes.push(format!("permissions ({})", describe_perms(after.perms())));
            }
            if before.disabled != after.disabled {
                changes.push(
                    if after.disabled {
                        "disabled"
                    } else {
                        "enabled"
                    }
                    .to_string(),
                );
            }
            if password.is_some() {
                changes.push("password".to_string());
            }
            let mut rotated = None;
            if password.is_some() || perms_changed || after.disabled {
                // The caller's own session stays, with the new permissions;
                // everyone else's ends. A new password of one's own also moves
                // it to a new token.
                let keep = keep.as_deref().filter(|_| myself);
                state.end_sessions_of(id, keep, Some(after.perms()));
                if let Some(keep) = keep.filter(|_| password.is_some()) {
                    rotated = state.rotate_session(keep, false);
                }
            }
            if password.is_some() {
                auth_event(
                    &state,
                    &db::user_account(id),
                    &me.username,
                    if myself {
                        "password.changed"
                    } else {
                        "password.set_by_other"
                    },
                    &ip,
                    "",
                );
            }
            if !changes.is_empty() {
                let summary = format!(
                    "{} changed the user {}: {}",
                    me.username,
                    after.username,
                    changes.join(", ")
                );
                note_activity(&state, "users", &summary);
            }
            Ok(UserChange::Done((after, rotated)))
        },
    )
    .await;
    match result {
        Ok(Ok(UserChange::Done((user, Some(token))))) => {
            ([(header::SET_COOKIE, session_cookie(&token))], Json(user)).into_response()
        }
        Ok(Ok(UserChange::Done((user, None)))) => Json(user).into_response(),
        Ok(Ok(UserChange::Missing)) => StatusCode::NOT_FOUND.into_response(),
        Ok(Ok(UserChange::Forbidden(message))) => forbidden(&message),
        Ok(Ok(UserChange::Invalid(message))) => bad_request(&message),
        Ok(Err(error)) => bad_request(&error.to_string()),
        Err(error) => {
            tracing::error!(%error, "changing a user failed");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

/// Removes a stored user and ends their sessions. Nobody deletes themselves.
async fn delete_user(
    State(admin): State<Arc<Admin>>,
    Extension(me): Extension<SignedIn>,
    Path(id): Path<i64>,
) -> Response {
    if me.user_id == Some(id) {
        return bad_request("you cannot delete yourself");
    }
    let state = admin.clone();
    let result = tokio::task::spawn_blocking(move || -> anyhow::Result<UserChange<()>> {
        let Some(before) = state.db.user(id)? else {
            return Ok(UserChange::Missing);
        };
        if let Err(message) = may_manage(&me, &before) {
            return Ok(UserChange::Forbidden(message));
        }
        let Some(user) = state.db.delete_user(id)? else {
            return Ok(UserChange::Missing);
        };
        state.end_sessions_of(id, None, None);
        let summary = format!("{} deleted the user {}", me.username, user.username);
        note_activity(&state, "users", &summary);
        Ok(UserChange::Done(()))
    })
    .await;
    match result {
        Ok(Ok(UserChange::Done(()))) => Json(json!({ "ok": true })).into_response(),
        Ok(Ok(UserChange::Missing)) => StatusCode::NOT_FOUND.into_response(),
        Ok(Ok(UserChange::Forbidden(message))) => forbidden(&message),
        Ok(Ok(UserChange::Invalid(message))) => bad_request(&message),
        Ok(Err(error)) => bad_request(&error.to_string()),
        Err(error) => {
            tracing::error!(%error, "deleting a user failed");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

/// Downloads the whole SQLite database: a consistent snapshot made with the
/// online backup API into a temporary file, streamed from disk and removed
/// as soon as it is open. The connection is free while it streams.
async fn full_backup(State(admin): State<Arc<Admin>>) -> Response {
    let Some(busy) = admin.try_busy() else {
        return conflict();
    };
    let db = admin.db.clone();
    let snapshot = tokio::task::spawn_blocking(move || -> anyhow::Result<(std::fs::File, u64)> {
        let _busy = busy;
        let path = db.temp_path("backup")?;
        let opened = db.snapshot_to(&path).and_then(|()| {
            let file = std::fs::File::open(&path)?;
            let length = file.metadata()?.len();
            Ok((file, length))
        });
        // The open handle keeps the bytes readable; the name goes now, so
        // nothing is left behind whatever happens to the download.
        db::remove_database_files(&path);
        opened
    })
    .await;
    let (file, length) = match snapshot {
        Ok(Ok(pair)) => pair,
        Ok(Err(error)) => {
            tracing::error!(%error, "writing the full backup failed");
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        }
        Err(error) => {
            tracing::error!(%error, "the full backup task failed");
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        }
    };
    let (sender, receiver) = tokio::sync::mpsc::channel::<Result<Bytes, std::io::Error>>(4);
    tokio::task::spawn_blocking(move || {
        use std::io::Read;
        let mut file = file;
        let mut buffer = vec![0u8; 256 * 1024];
        loop {
            match file.read(&mut buffer) {
                Ok(0) => break,
                Ok(read) => {
                    let chunk = Bytes::copy_from_slice(&buffer[..read]);
                    if sender.blocking_send(Ok(chunk)).is_err() {
                        break;
                    }
                }
                Err(error) => {
                    let _ = sender.blocking_send(Err(error));
                    break;
                }
            }
        }
    });
    tracing::info!(bytes = length, "full database backup downloaded");
    let name = format!(
        "attachment; filename=\"lore-full-{}.sqlite\"",
        db::utc_stamp()
    );
    (
        [
            (header::CONTENT_TYPE, "application/octet-stream".to_string()),
            (header::CONTENT_DISPOSITION, name),
            (header::CONTENT_LENGTH, length.to_string()),
        ],
        Body::from_stream(ReceiverStream::new(receiver)),
    )
        .into_response()
}

fn conflict() -> Response {
    (
        StatusCode::CONFLICT,
        Json(json!({ "error": "a backup or restore is already running; try again shortly" })),
    )
        .into_response()
}

fn refused(check: &str, message: &str) -> Response {
    (
        StatusCode::BAD_REQUEST,
        Json(json!({ "error": message, "check": check })),
    )
        .into_response()
}

/// Replaces the whole database with an uploaded `.sqlite` full backup.
/// The upload is streamed to a temporary file and checked before anything
/// is touched; a safety copy of the current database is written; then the
/// prepared backup is installed and verified under the maintenance lock.
/// Validation refusals leave the live database unchanged; a failed
/// installation verification attempts recovery and reports its outcome.
async fn full_restore(
    State(admin): State<Arc<Admin>>,
    Extension(me): Extension<SignedIn>,
    headers: HeaderMap,
    body: Body,
) -> Response {
    let declared = headers
        .get(header::CONTENT_LENGTH)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse::<u64>().ok());
    if declared.is_some_and(|length| length > MAX_FULL_RESTORE_BYTES) {
        return too_large();
    }
    let Some(busy) = admin.try_busy() else {
        return conflict();
    };
    // Owns the temporary file from before the first byte arrives: however
    // the request ends (refused, done, or dropped because the client went
    // away mid-upload), the file goes with it.
    let temp = match admin.db.temp_path("restore") {
        Ok(path) => TempFile(path),
        Err(error) => {
            tracing::error!(%error, "no temporary file for the restore");
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        }
    };
    let received = receive_upload(body, &temp.0).await;
    match received {
        Err(Upload::TooLarge) => too_large(),
        Err(Upload::Failed(reason)) => refused("upload", &reason),
        Ok(0) => refused("upload", "the upload was empty"),
        Ok(_) => {
            // The blocking work owns the file now: if the client leaves
            // while it runs, the file is removed when it ends, not before.
            let outcome = start_full_restore_job(admin, me, busy, temp).await;
            match outcome {
                Ok(Ok(value)) => Json(value).into_response(),
                Ok(Err(refusal)) if matches!(refusal.check, "after-load" | "rolled-back") => (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(json!({ "error": refusal.message, "check": refusal.check })),
                )
                    .into_response(),
                Ok(Err(refusal)) => {
                    tracing::warn!(check = refusal.check, reason = %refusal.message, "full restore refused");
                    refused(refusal.check, &refusal.message)
                }
                Err(error) => {
                    tracing::error!(%error, "the restore task failed");
                    StatusCode::INTERNAL_SERVER_ERROR.into_response()
                }
            }
        }
    }
}

fn start_full_restore_job(
    admin: Arc<Admin>,
    me: SignedIn,
    busy: BusyGuard,
    temp: TempFile,
) -> tokio::task::JoinHandle<Result<serde_json::Value, db::Refusal>> {
    let work = crate::shutdown::Work::start();
    tokio::task::spawn_blocking(move || {
        let (_work, _busy, temp) = (work, busy, temp);
        let outcome = restore_prepared(&admin, &me, &temp.0);
        // These updates belong to the job, not to the HTTP waiter.
        if let Some(browser) = &admin.browser {
            browser.refresh_policy();
        }
        if let Err(refusal) = &outcome {
            tracing::warn!(check = refusal.check, reason = %refusal.message, "full restore job failed");
        }
        outcome
    })
}

/// A temporary database file, removed (with its journal files) when this
/// is dropped.
struct TempFile(std::path::PathBuf);

impl Drop for TempFile {
    fn drop(&mut self) {
        db::remove_database_files(&self.0);
    }
}

fn too_large() -> Response {
    (
        StatusCode::PAYLOAD_TOO_LARGE,
        Json(json!({ "error": "the file is larger than 2 GiB" })),
    )
        .into_response()
}

enum Upload {
    TooLarge,
    Failed(String),
}

/// Streams a request body to `path`, never holding more than one chunk in
/// memory. Returns the byte count.
async fn receive_upload(body: Body, path: &std::path::Path) -> Result<u64, Upload> {
    tokio::time::timeout(RESTORE_UPLOAD_TIMEOUT, receive_upload_chunks(body, path))
        .await
        .map_err(|_| Upload::Failed("the upload exceeded the 15 minute time limit".into()))?
}

async fn receive_upload_chunks(body: Body, path: &std::path::Path) -> Result<u64, Upload> {
    use tokio::io::AsyncWriteExt;
    let mut file = tokio::fs::File::create(path)
        .await
        .map_err(|error| Upload::Failed(format!("the upload could not be stored: {error}")))?;
    let mut stream = body.into_data_stream();
    let mut total: u64 = 0;
    while let Some(chunk) = tokio::time::timeout(RESTORE_IDLE_TIMEOUT, stream.next())
        .await
        .map_err(|_| Upload::Failed("the upload stalled for more than 30 seconds".into()))?
    {
        let chunk = chunk.map_err(|_| Upload::Failed("the upload was interrupted".into()))?;
        total += chunk.len() as u64;
        if total > MAX_FULL_RESTORE_BYTES {
            return Err(Upload::TooLarge);
        }
        file.write_all(&chunk)
            .await
            .map_err(|error| Upload::Failed(format!("the upload could not be stored: {error}")))?;
    }
    file.flush()
        .await
        .map_err(|error| Upload::Failed(format!("the upload could not be stored: {error}")))?;
    file.sync_all()
        .await
        .map_err(|error| Upload::Failed(format!("the upload could not be stored: {error}")))?;
    Ok(total)
}

/// The blocking part of a full restore, once the upload is on disk.
fn restore_prepared(
    admin: &Arc<Admin>,
    me: &SignedIn,
    path: &std::path::Path,
) -> Result<serde_json::Value, db::Refusal> {
    db::check_full_backup(path)?;
    db::prepare_full_backup(path)?;
    let (counts, snapshot) = admin.db.load_full_backup(path).map_err(|error| match error {
        db::LoadError::Snapshot(error) => db::Refusal {
            check: "snapshot",
            message: format!(
                "the safety copy of the current database could not be written: {error}"
            ),
        },
        db::LoadError::Unchanged(error) => db::Refusal {
            check: "load",
            message: format!("the backup could not be loaded; nothing changed: {error}"),
        },
        db::LoadError::RolledBack(error) => {
            invalidate_restored_sessions(admin);
            tracing::error!(%error, "full restore failed; the previous database was recovered");
            note_activity(admin, "restore", "A full restore failed verification; the previous database was recovered. Sign in again.");
            db::Refusal {
                check: "rolled-back",
                message: format!("The restore failed verification and was rolled back: {error}. Sign in again."),
            }
        }
        db::LoadError::Replaced(error) => {
            tracing::error!(%error, "a full restore failed and needs recovery from its safety copy");
            invalidate_restored_sessions(admin);
            db::Refusal {
                check: "after-load",
                message: format!(
                    "The restore and its automatic recovery failed: {error}. Stop writes and \
                     recover the named safety copy from the data directory before using lore."
                ),
            }
        }
    })?;
    invalidate_restored_sessions(admin);
    // Derived state: vectors from another model are dropped and computed
    // again in the background, like after a JSON restore.
    // The worker also takes up the restored choice of model, and a switch
    // the backup was in the middle of.
    if let Some(model) = admin.embedder.active_model()
        && let Err(error) = admin.db.use_embedding_model(model.name())
    {
        tracing::warn!(%error, "checking the embedding model after a restore failed");
    }
    admin.embedder.wake();
    let entries = counts
        .iter()
        .find(|(table, _)| table == "entries")
        .map_or(0, |(_, count)| *count);
    let summary = format!(
        "{} restored a full database backup ({entries} entries)",
        me.username
    );
    tracing::info!(entries, snapshot = %snapshot, "full database backup restored");
    note_activity(admin, "restore", &summary);
    let tables: serde_json::Map<String, serde_json::Value> = counts
        .into_iter()
        .map(|(table, count)| (table, json!(count)))
        .collect();
    Ok(json!({ "ok": true, "tables": tables, "snapshot": snapshot, "sign_in_again": true }))
}

/// Names, IDs and permissions are not proof that credentials survived a
/// restore. Built-in users also have database-backed password/MFA state.
/// Every account must authenticate again against the restored credentials.
fn invalidate_restored_sessions(admin: &Admin) {
    admin.invalidate_auth_state();
    if let Some(oauth) = &admin.oauth {
        oauth.clear_pending();
    }
    if let Some(unlock) = &admin.unlock {
        unlock.clear_pending();
    }
}

/// Everything the visualisation draws.
async fn brain(State(admin): State<Arc<Admin>>) -> Response {
    let state = admin.clone();
    let result = tokio::task::spawn_blocking(move || -> anyhow::Result<serde_json::Value> {
        let brain = state
            .db
            .brain(MAX_NEURONS, NEIGHBOURS, state.embedder.link_similarity())?;
        // Stale sessions never show as open.
        state.db.close_idle_sessions(state.idle_hours)?;
        Ok(json!({
            "version": brain.revision,
            "embedding_model": state.embedder.model_name(),
            "agents": state.db.agents(&state.configured_agents)?,
            "activity": state.db.activity(FEED_LENGTH)?,
            "open_sessions": state.db.open_session_count()?,
            "open_tasks": state.db.board_counts()?.open_tasks,
            "files": state.db.file_counts()?.files,
            "brain": brain,
        }))
    })
    .await;
    respond(result)
}

/// A cheap poll: the data version, who is connected, how many chats are open.
async fn pulse(State(admin): State<Arc<Admin>>, headers: HeaderMap) -> Response {
    let catch_up = headers.contains_key("x-lore-catch-up");
    let state = admin.clone();
    let result = tokio::task::spawn_blocking(move || -> anyhow::Result<serde_json::Value> {
        state.db.close_idle_sessions(state.idle_hours)?;
        Ok(json!({
            "version": state.db.version()?,
            "activity": catch_up.then(|| state.db.activity(FEED_LENGTH)).transpose()?,
            "agents": state.db.agents(&state.configured_agents)?,
            "open_sessions": state.db.open_session_count()?,
            "open_tasks": state.db.board_counts()?.open_tasks,
            "files": state.db.file_counts()?.files,
        }))
    })
    .await;
    respond(result)
}

/// Server-sent events: one `activity` event per agent action, as it happens;
/// `run` events of the built-in agents; `stats` samples of the server.
async fn events(
    State(admin): State<Arc<Admin>>,
    Extension(me): Extension<SignedIn>,
    headers: HeaderMap,
) -> Sse<impl Stream<Item = Result<Event, Infallible>>> {
    // A run's output (its lines, and the summary of its end) needs the
    // `agents` permission; everyone signed in sees that a run started and
    // ended, for the graph.
    let agents = me.perms.contains(Perm::Agents);
    let activity = BroadcastStream::new(admin.events.subscribe()).filter_map(|message| {
        // A listener that fell behind skips what it missed; the page's
        // periodic refresh catches up.
        let activity = message.ok()?;
        let event = Event::default()
            .event("activity")
            .json_data(&activity)
            .ok()?;
        Some(Ok(event))
    });
    // The built-in agents' runs: started, a line of output, ended. Lines
    // are redacted before they are published.
    let runs = BroadcastStream::new(admin.events.subscribe_runs()).filter_map(move |message| {
        let run = message.ok()?;
        let run = if agents {
            Some(run)
        } else {
            run_event_for_viewers(run)
        }?;
        let event = Event::default().event("run").json_data(&run).ok()?;
        Some(Ok(event))
    });
    // Ends when lore shuts down: an open admin page would otherwise keep
    // the graceful shutdown waiting for as long as it stays open.
    // The server's resource use, every few seconds while the page is open.
    let stats = stats::events(&admin);
    // The agent browser opening and closing: for the live view's window,
    // which only users with `agents` have.
    let browser =
        BroadcastStream::new(admin.events.subscribe_browser()).filter_map(move |message| {
            let event = message.ok()?;
            if !agents {
                return None;
            }
            Some(Ok(Event::default()
                .event("browser")
                .json_data(&event)
                .ok()?))
        });
    // The embedding worker: loading, re-embedding (n of total), ready.
    let embedding = BroadcastStream::new(admin.embedder.subscribe()).filter_map(|message| {
        let status = message.ok()?;
        let event = Event::default()
            .event("embedding")
            .json_data(&status)
            .ok()?;
        Some(Ok(event))
    });
    let stream = crate::shutdown::until_stopping(
        activity
            .merge(runs)
            .merge(stats)
            .merge(browser)
            .merge(embedding),
    );
    let token = cookie(&headers, COOKIE).unwrap_or_default();
    let (watch_admin, watch_token, watch_user) = (admin.clone(), token.clone(), me.clone());
    // Recheck before every event as well as while idle. An already open
    // stream must stop when a restore, sign-out or permission edit ends
    // the session, including in hidden tabs that do not run JS timers.
    let ended = async move {
        while event_session_is_live(&watch_admin, &watch_token, &watch_user) {
            tokio::time::sleep(Duration::from_secs(30)).await;
        }
    };
    let stream = futures_util::StreamExt::take_while(stream, move |_| {
        std::future::ready(event_session_is_live(&admin, &token, &me))
    });
    let stream = futures_util::StreamExt::take_until(stream, Box::pin(ended));
    Sse::new(stream).keep_alive(KeepAlive::new().interval(Duration::from_secs(20)))
}

fn event_session_is_live(admin: &Admin, token: &str, expected: &SignedIn) -> bool {
    admin.sessions().get(token).is_some_and(|session| {
        session.expires > Instant::now()
            && session.user.user_id == expected.user_id
            && session.user.username == expected.username
            && session.user.perms == expected.perms
    })
}

/// A run event as a user without the `agents` permission gets it: no
/// output lines, and no summary or last words of a run's end.
fn run_event_for_viewers(mut run: serde_json::Value) -> Option<serde_json::Value> {
    if run["type"] == "output" {
        return None;
    }
    if let Some(map) = run.as_object_mut() {
        map.remove("summary");
        map.remove("line");
    }
    Some(run)
}

/// Downloads the store as JSON. Only one backup job runs at a time; both
/// reading the records and serialising them happen off the async workers.
/// Spooling avoids retaining a second, full-size serialised byte buffer.
async fn export(State(admin): State<Arc<Admin>>) -> Response {
    let Some(busy) = admin.try_busy() else {
        return conflict();
    };
    let db = admin.db.clone();
    let snapshot = tokio::task::spawn_blocking(move || -> anyhow::Result<_> {
        use std::io::Write;
        let _busy = busy;
        let temp = TempFile(db.temp_path_with("json-export", "json")?);
        let backup = db.export()?;
        let stamp: String = backup
            .exported_at
            .chars()
            .filter(|c| c.is_ascii_digit())
            .collect();
        let file = std::fs::File::create(&temp.0)?;
        let mut writer = std::io::BufWriter::new(file);
        serde_json::to_writer(&mut writer, &backup)?;
        writer.flush()?;
        drop(writer);
        drop(backup);
        let file = std::fs::File::open(&temp.0)?;
        let length = file.metadata()?.len();
        // The open handle keeps the snapshot alive after its name goes.
        Ok((file, length, stamp))
    })
    .await;
    let (mut file, length, stamp) = match snapshot {
        Ok(Ok(snapshot)) => snapshot,
        other => {
            tracing::error!(?other, "export failed");
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        }
    };
    let (sender, receiver) = tokio::sync::mpsc::channel::<Result<Bytes, std::io::Error>>(4);
    tokio::task::spawn_blocking(move || {
        use std::io::Read;
        let mut buffer = vec![0u8; 256 * 1024];
        loop {
            match file.read(&mut buffer) {
                Ok(0) => break,
                Ok(read) => {
                    if sender
                        .blocking_send(Ok(Bytes::copy_from_slice(&buffer[..read])))
                        .is_err()
                    {
                        break;
                    }
                }
                Err(error) => {
                    let _ = sender.blocking_send(Err(error));
                    break;
                }
            }
        }
    });
    (
        [
            (header::CONTENT_TYPE, "application/json".to_string()),
            (
                header::CONTENT_DISPOSITION,
                format!("attachment; filename=\"project-lore-backup-{stamp}.json\""),
            ),
            (header::CONTENT_LENGTH, length.to_string()),
        ],
        Body::from_stream(ReceiverStream::new(receiver)),
    )
        .into_response()
}

#[derive(Deserialize)]
struct ImportOptions {
    /// `merge` adds missing entries; `replace` restores the backup exactly.
    mode: String,
}

enum JsonUpload {
    TooLarge,
    TimedOut,
    Failed,
}

/// JSON uploads are spooled before they are parsed, so raw input and the
/// expanded records never need to be held together in memory.
async fn receive_json_backup(body: Body, path: &std::path::Path) -> Result<(), JsonUpload> {
    use tokio::io::AsyncWriteExt;
    let mut file = tokio::fs::File::create(path)
        .await
        .map_err(|_| JsonUpload::Failed)?;
    let mut stream = body.into_data_stream();
    let mut received = 0usize;
    loop {
        let chunk = tokio::time::timeout(JSON_UPLOAD_IDLE, stream.next())
            .await
            .map_err(|_| JsonUpload::TimedOut)?;
        let Some(chunk) = chunk else { break };
        let chunk = chunk.map_err(|_| JsonUpload::Failed)?;
        if chunk.len() > MAX_BACKUP_BYTES.saturating_sub(received) {
            return Err(JsonUpload::TooLarge);
        }
        received += chunk.len();
        file.write_all(&chunk)
            .await
            .map_err(|_| JsonUpload::Failed)?;
    }
    file.flush().await.map_err(|_| JsonUpload::Failed)
}

fn json_backup_too_large() -> Response {
    (
        StatusCode::PAYLOAD_TOO_LARGE,
        Json(json!({ "error": "JSON backups may be at most 64 MiB; use a full SQLite backup for a larger store" })),
    )
        .into_response()
}

/// Loads a backup: either merged into what is here or replacing it.
async fn import(
    State(admin): State<Arc<Admin>>,
    Extension(me): Extension<SignedIn>,
    Query(options): Query<ImportOptions>,
    headers: HeaderMap,
    body: Body,
) -> Response {
    let replace = match options.mode.as_str() {
        "replace" => true,
        "merge" => false,
        _ => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": "mode must be merge or replace" })),
            )
                .into_response();
        }
    };
    let is_json = headers
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(';').next())
        .map(str::trim)
        .is_some_and(|value| {
            let value = value.to_ascii_lowercase();
            value == "application/json"
                || (value.starts_with("application/") && value.ends_with("+json"))
        });
    if !is_json {
        return (
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            Json(json!({ "error": "use Content-Type: application/json" })),
        )
            .into_response();
    }
    if headers
        .get(header::CONTENT_LENGTH)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse::<u64>().ok())
        .is_some_and(|length| length > MAX_BACKUP_BYTES as u64)
    {
        return json_backup_too_large();
    }
    let Some(busy) = admin.try_busy() else {
        return conflict();
    };
    let temp = match admin.db.temp_path_with("json-import", "json") {
        Ok(path) => TempFile(path),
        Err(error) => {
            tracing::error!(%error, "no temporary file for the JSON import");
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        }
    };
    match tokio::time::timeout(JSON_UPLOAD_TOTAL, receive_json_backup(body, &temp.0)).await {
        Ok(Ok(())) => {}
        Ok(Err(JsonUpload::TooLarge)) => return json_backup_too_large(),
        Err(_) | Ok(Err(JsonUpload::TimedOut)) => {
            return (
                StatusCode::REQUEST_TIMEOUT,
                Json(json!({ "error": "the JSON upload timed out; nothing changed" })),
            )
                .into_response();
        }
        Ok(Err(JsonUpload::Failed)) => {
            return bad_request("the JSON upload could not be stored; nothing changed");
        }
    }
    let state = admin.clone();
    let result = tokio::task::spawn_blocking(move || -> anyhow::Result<serde_json::Value> {
        // The slot and spool belong to the job, even if the HTTP request
        // ends while parsing, importing or refreshing process state.
        let _busy = busy;
        let temp = temp;
        let reader = std::io::BufReader::new(std::fs::File::open(&temp.0)?);
        let mut backup: Backup = serde_json::from_reader(reader)?;
        // The browser allowlist widens what the agent browser reaches:
        // only someone with the agents permission may import it.
        backup.keep_browser_allow = !me.perms.contains(Perm::Agents);
        let (added, present) = if replace {
            (state.db.restore(&backup)?, 0)
        } else {
            state.db.merge(&backup)?
        };
        if let Some(browser) = &state.browser {
            browser.refresh_policy();
        }
        let (tool, summary) = if replace {
            ("restore", format!("{added} entries restored"))
        } else {
            (
                "import",
                format!("{added} added, {present} already present"),
            )
        };
        tracing::info!(tool, added, present, "backup loaded from the admin view");
        if let Ok(activity) =
            state
                .db
                .record_activity(ADMIN_ACTOR, tool, "", None, None, &[], &summary)
        {
            state.events.publish(activity);
        }
        // Imported entries have no vectors yet; compute them in the background.
        let (db, embedder, events) = (
            state.db.clone(),
            state.embedder.clone(),
            state.events.clone(),
        );
        std::thread::spawn(move || {
            match embedder.backfill(&db) {
                // Tell open pages the links are back, so they redraw.
                Ok(count) if count > 0 => {
                    let summary = format!("{count} entries searchable by meaning again");
                    if let Ok(activity) =
                        db.record_activity(ADMIN_ACTOR, "reindex", "", None, None, &[], &summary)
                    {
                        events.publish(activity);
                    }
                }
                Ok(_) => {}
                Err(error) => tracing::warn!(%error, "embedding imported entries failed"),
            }
        });
        Ok(json!({ "added": added, "present": present, "replaced": replace }))
    })
    .await;
    match result {
        Ok(Ok(value)) => Json(value).into_response(),
        Ok(Err(error)) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": error.to_string() })),
        )
            .into_response(),
        Err(error) => {
            tracing::error!(%error, "import task failed");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

async fn entry(State(admin): State<Arc<Admin>>, Path(id): Path<i64>) -> Response {
    let db = admin.db.clone();
    match tokio::task::spawn_blocking(move || db.get(id)).await {
        Ok(Ok(Some(entry))) => Json(entry).into_response(),
        Ok(Ok(None)) => StatusCode::NOT_FOUND.into_response(),
        other => {
            tracing::error!(?other, "loading an entry failed");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

/// The profile the admin page edits: the form of address, the reply language,
/// each agent's own address, the rules, and every agent a row can be made
/// for.
async fn profile(State(admin): State<Arc<Admin>>) -> Response {
    let state = admin.clone();
    let result = tokio::task::spawn_blocking(move || -> anyhow::Result<serde_json::Value> {
        let profile = state.db.profile()?;
        let rules = state.db.rules()?;
        let known_agents: Vec<String> = state
            .db
            .agents(&state.configured_agents)?
            .into_iter()
            .map(|agent| agent.name)
            .collect();
        Ok(json!({
            "address": profile.address,
            "language": profile.language,
            "agents": profile.agents,
            "rules": rules,
            "known_agents": known_agents,
        }))
    })
    .await;
    respond(result)
}

#[derive(Deserialize)]
struct ProfileForm {
    #[serde(default)]
    address: String,
    #[serde(default)]
    language: String,
    #[serde(default)]
    agents: Vec<AgentAddressForm>,
}

#[derive(Deserialize)]
struct AgentAddressForm {
    #[serde(default)]
    agent: String,
    #[serde(default)]
    address: String,
}

/// Saves the profile: the default form of address, the reply language and
/// each agent's own form of address. Rows with an empty address are dropped
/// on the store side.
async fn save_profile(State(admin): State<Arc<Admin>>, Json(form): Json<ProfileForm>) -> Response {
    let address = form.address.trim();
    if address.chars().count() > 80 {
        return bad_request("the form of address must be at most 80 characters");
    }
    let language = form.language.trim();
    if language.chars().count() > 40 {
        return bad_request("the reply language must be at most 40 characters");
    }
    let input = ProfileInput {
        address: address.to_string(),
        language: language.to_string(),
        agents: form
            .agents
            .into_iter()
            .map(|agent| crate::db::AgentAddress {
                agent: agent.agent.trim().to_lowercase(),
                address: agent.address.trim().to_string(),
            })
            .collect(),
    };
    let state = admin.clone();
    let result = tokio::task::spawn_blocking(move || -> anyhow::Result<serde_json::Value> {
        state.db.set_profile(&input)?;
        // Tell open pages what the agents are told has changed.
        if let Ok(activity) = state.db.record_activity(
            ADMIN_ACTOR,
            "profile",
            "",
            None,
            None,
            &[],
            "profile updated",
        ) {
            state.events.publish(activity);
        }
        Ok(json!({ "ok": true }))
    })
    .await;
    match result {
        Ok(Ok(value)) => Json(value).into_response(),
        Ok(Err(error)) => bad_request(&error.to_string()),
        Err(error) => {
            tracing::error!(%error, "saving the profile failed");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

#[derive(Deserialize)]
struct SessionsQuery {
    #[serde(default)]
    status: Option<String>,
    #[serde(default)]
    project: Option<String>,
    #[serde(default)]
    limit: Option<u32>,
}

/// The chat sessions agents opened, newest activity first.
async fn sessions(State(admin): State<Arc<Admin>>, Query(query): Query<SessionsQuery>) -> Response {
    let status = match query.status.as_deref() {
        None | Some("") => None,
        Some("open") => Some("open"),
        Some("closed") => Some("closed"),
        Some(_) => return bad_request("status must be open or closed"),
    };
    let limit = query.limit.unwrap_or(50).clamp(1, 200) as usize;
    let project = resolved_project(&admin.db, query.project);
    let state = admin.clone();
    let result = tokio::task::spawn_blocking(move || -> anyhow::Result<Vec<Session>> {
        state.db.close_idle_sessions(state.idle_hours)?;
        state.db.sessions(status, project.as_deref(), limit)
    })
    .await;
    match result {
        Ok(Ok(list)) => Json(list).into_response(),
        Ok(Err(error)) => {
            tracing::error!(%error, "listing sessions failed");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
        Err(error) => {
            tracing::error!(%error, "sessions task failed");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

/// One session with its check-in timeline.
async fn session_detail(State(admin): State<Arc<Admin>>, Path(id): Path<String>) -> Response {
    let state = admin.clone();
    let result =
        tokio::task::spawn_blocking(move || -> anyhow::Result<Option<serde_json::Value>> {
            let Some(session) = state.db.session(&id)? else {
                return Ok(None);
            };
            let updates = state.db.session_updates(&id)?;
            let mut value = serde_json::to_value(session)?;
            if let Some(object) = value.as_object_mut() {
                object.insert("updates".into(), serde_json::to_value(updates)?);
            }
            Ok(Some(value))
        })
        .await;
    match result {
        Ok(Ok(Some(value))) => Json(value).into_response(),
        Ok(Ok(None)) => StatusCode::NOT_FOUND.into_response(),
        Ok(Err(error)) => {
            tracing::error!(%error, "loading a session failed");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
        Err(error) => {
            tracing::error!(%error, "session task failed");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

#[derive(Deserialize)]
struct BoardQuery {
    #[serde(default)]
    project: Option<String>,
    #[serde(default)]
    limit: Option<u32>,
}

/// The shared board: every task, the latest messages and the totals, for
/// the Board panel. Any signed-in role can read it.
async fn board(State(admin): State<Arc<Admin>>, Query(query): Query<BoardQuery>) -> Response {
    let project = resolved_project(&admin.db, query.project);
    let limit = query.limit.unwrap_or(100).clamp(1, 300) as usize;
    let state = admin.clone();
    let result = tokio::task::spawn_blocking(move || -> anyhow::Result<serde_json::Value> {
        let project = project.as_deref();
        let tasks = state.db.tasks(project, &[], limit)?;
        let notes = state
            .db
            .task_notes(&tasks.iter().map(|task| task.id).collect::<Vec<_>>())?;
        let messages = state.db.messages(project, 100)?;
        let counts = state.db.board_counts()?;
        let task_vault =
            state.db.task_vault_summary(&tasks.iter().map(|task| task.id).collect::<Vec<_>>())?;
        Ok(json!({ "tasks": tasks, "task_notes": notes, "messages": messages, "counts": counts, "task_vault": task_vault }))
    })
    .await;
    respond(result)
}

#[derive(Deserialize)]
struct TaskForm {
    #[serde(default)]
    project: String,
    #[serde(default)]
    title: String,
    #[serde(default)]
    body: String,
    #[serde(default)]
    assignee: String,
    #[serde(default)]
    repo: String,
    #[serde(default)]
    dokploy_project_id: String,
    #[serde(default)]
    cloudflare_zone: String,
    /// Manual: lore never assigns it to a built-in agent by itself.
    #[serde(default)]
    manual: bool,
}

/// The identity a task added or touched on the admin page is recorded
/// under: the signed-in user.
fn page_author(me: &SignedIn) -> String {
    match me.user_id {
        Some(id) => format!("user:{id}"),
        None => format!("user:{}", me.username),
    }
}

/// The refusal of task targets from a user without `integrations`: a task
/// may name only what its author could change.
fn targets_refusal(repo: &str, dokploy: &str, cloudflare: &str, me: &SignedIn) -> Option<Response> {
    let named =
        !(repo.trim().is_empty() && dokploy.trim().is_empty() && cloudflare.trim().is_empty());
    (named && !me.perms.contains(Perm::Integrations)).then(|| {
        forbidden(
            "setting a task's repository, Dokploy project or Cloudflare zone needs the \
             integrations permission: a built-in agent may change only what the task's author \
             could change",
        )
    })
}

/// Adds a task as the admin. The created task is returned.
async fn add_task(
    State(admin): State<Arc<Admin>>,
    Extension(me): Extension<SignedIn>,
    Json(form): Json<TaskForm>,
) -> Response {
    if let Some(refused) = targets_refusal(
        &form.repo,
        &form.dokploy_project_id,
        &form.cloudflare_zone,
        &me,
    ) {
        return refused;
    }
    let author = page_author(&me);
    let input = NewTask {
        project: form.project,
        title: form.title,
        body: form.body,
        assignee: form.assignee,
        created_by: ADMIN_ACTOR.into(),
        session_id: None,
        targets: crate::db::TaskTargets {
            repo: form.repo,
            dokploy_project_id: form.dokploy_project_id,
            cloudflare_zone: form.cloudflare_zone,
        },
        manual: form.manual,
        manual_by: format!("user:{}", me.username),
    };
    let state = admin.clone();
    let result = tokio::task::spawn_blocking(move || -> anyhow::Result<Task> {
        let task = state.db.add_authored_task(&input, &author, None)?;
        let summary = format!("task #{}: {}", task.id, task.title);
        if let Ok(activity) = state.db.record_activity(
            ADMIN_ACTOR,
            "task_add",
            &task.project,
            None,
            None,
            &[],
            &summary,
        ) {
            state.events.publish(activity);
        }
        Ok(task)
    })
    .await;
    match result {
        Ok(Ok(task)) => Json(task).into_response(),
        Ok(Err(error)) => bad_request(&error.to_string()),
        Err(error) => {
            tracing::error!(%error, "adding a task failed");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

#[derive(Deserialize)]
struct TaskUpdateForm {
    #[serde(default)]
    action: String,
    #[serde(default)]
    note: String,
    /// With `action` "targets": the task's repository, Dokploy project
    /// and Cloudflare zone, replacing the old ones.
    #[serde(default)]
    repo: String,
    #[serde(default)]
    dokploy_project_id: String,
    #[serde(default)]
    cloudflare_zone: String,
    /// With `action` "manual": on (true) or off.
    #[serde(default)]
    manual: Option<bool>,
}

/// Moves one task along its life cycle as the admin, who may release or
/// reopen any task; or, with the action `targets`, sets where its work
/// goes.
async fn update_task(
    State(admin): State<Arc<Admin>>,
    Extension(me): Extension<SignedIn>,
    Path(id): Path<i64>,
    Json(form): Json<TaskUpdateForm>,
) -> Response {
    if form.action.trim() == "targets"
        && let Some(refused) = targets_refusal(
            &form.repo,
            &form.dokploy_project_id,
            &form.cloudflare_zone,
            &me,
        )
    {
        return refused;
    }
    let state = admin.clone();
    let result = tokio::task::spawn_blocking(move || -> anyhow::Result<Option<Task>> {
        if form.action.trim() == "manual" {
            let manual = form.manual.unwrap_or(true);
            let Some(task) =
                state
                    .db
                    .set_task_manual(id, manual, &format!("user:{}", me.username))?
            else {
                return Ok(None);
            };
            let summary = format!(
                "task #{} {}",
                task.id,
                if manual { "manual" } else { "automatic" }
            );
            if let Ok(activity) = state.db.record_activity(
                ADMIN_ACTOR,
                "task_update",
                &task.project,
                None,
                None,
                &[],
                &summary,
            ) {
                state.events.publish(activity);
            }
            return Ok(Some(task));
        }
        if form.action.trim() == "targets" {
            let targets = crate::db::TaskTargets {
                repo: form.repo,
                dokploy_project_id: form.dokploy_project_id,
                cloudflare_zone: form.cloudflare_zone,
            };
            let Some(task) = state.db.set_task_targets(id, &targets)? else {
                return Ok(None);
            };
            // A signed-in user's touch re-queues the task, with its
            // automatic attempts counted afresh.
            state.db.requeue_task(task.id, true)?;
            let summary = format!("task #{} targets set", task.id);
            if let Ok(activity) = state.db.record_activity(
                ADMIN_ACTOR,
                "task_update",
                &task.project,
                None,
                None,
                &[],
                &summary,
            ) {
                state.events.publish(activity);
            }
            return Ok(Some(task));
        }
        let note = form.note.trim();
        let note = (!note.is_empty()).then(|| note.to_string());
        let Some(task) =
            state
                .db
                .update_task(id, &form.action, ADMIN_ACTOR, note.as_deref(), None)?
        else {
            return Ok(None);
        };
        state.db.requeue_task(task.id, true)?;
        let summary = format!("task #{} {}", task.id, form.action);
        if let Ok(activity) = state.db.record_activity(
            ADMIN_ACTOR,
            "task_update",
            &task.project,
            None,
            None,
            &[],
            &summary,
        ) {
            state.events.publish(activity);
        }
        Ok(Some(task))
    })
    .await;
    match result {
        Ok(Ok(Some(task))) => Json(task).into_response(),
        Ok(Ok(None)) => StatusCode::NOT_FOUND.into_response(),
        Ok(Err(error)) => bad_request(&error.to_string()),
        Err(error) => {
            tracing::error!(%error, "updating a task failed");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

#[derive(Deserialize)]
struct MessageForm {
    #[serde(default)]
    kind: String,
    #[serde(default)]
    project: String,
    #[serde(default)]
    to: String,
    #[serde(default)]
    body: String,
}

/// Adds a message or a handoff note as the admin. The message that was
/// written is returned.
async fn add_message(State(admin): State<Arc<Admin>>, Json(form): Json<MessageForm>) -> Response {
    let input = NewMessage {
        kind: form.kind,
        project: form.project,
        from_agent: ADMIN_ACTOR.into(),
        to_agent: form.to,
        body: form.body,
        session_id: None,
    };
    let state = admin.clone();
    let result = tokio::task::spawn_blocking(move || -> anyhow::Result<Message> {
        let message = state.db.add_message(&input)?;
        let (tool, summary) = if message.kind == "handoff" {
            (
                "handoff",
                format!("handoff note #{} for {}", message.id, message.project),
            )
        } else {
            let to = if message.to_agent.is_empty() {
                "everyone"
            } else {
                &message.to_agent
            };
            ("send", format!("message #{} to {}", message.id, to))
        };
        if let Ok(activity) = state.db.record_activity(
            ADMIN_ACTOR,
            tool,
            &message.project,
            None,
            None,
            &[],
            &summary,
        ) {
            state.events.publish(activity);
        }
        Ok(message)
    })
    .await;
    match result {
        Ok(Ok(message)) => Json(message).into_response(),
        Ok(Err(error)) => bad_request(&error.to_string()),
        Err(error) => {
            tracing::error!(%error, "adding a message failed");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

#[derive(Deserialize)]
struct FilesQuery {
    #[serde(default)]
    project: Option<String>,
    #[serde(default)]
    q: Option<String>,
    #[serde(default)]
    limit: Option<u32>,
}

/// The latest version of each file, newest first, or the files a search
/// matches, with the totals. Any signed-in role can read it.
async fn files(State(admin): State<Arc<Admin>>, Query(query): Query<FilesQuery>) -> Response {
    let project = resolved_project(&admin.db, query.project);
    let search = query
        .q
        .as_deref()
        .map(str::trim)
        .filter(|q| !q.is_empty())
        .map(str::to_string);
    let limit = query.limit.unwrap_or(100).clamp(1, 300) as usize;
    let state = admin.clone();
    let result = tokio::task::spawn_blocking(move || -> anyhow::Result<serde_json::Value> {
        let project = project.as_deref();
        // The page searches by words in the path and the description.
        let list: Vec<FileInfo> = match &search {
            None => state.db.files(project, limit)?,
            Some(search) => state
                .db
                .search_files(search, project, None, 1.0, limit)?
                .into_iter()
                .map(|hit| hit.file)
                .collect(),
        };
        let counts = state.db.file_counts()?;
        Ok(json!({ "files": list, "counts": counts }))
    })
    .await;
    respond(result)
}

/// One file version: its metadata, every version of its path, and its text
/// when it is a text file, cut to `FILE_TEXT_CHARS`.
async fn file_detail(State(admin): State<Arc<Admin>>, Path(id): Path<i64>) -> Response {
    let state = admin.clone();
    let result =
        tokio::task::spawn_blocking(move || -> anyhow::Result<Option<serde_json::Value>> {
            let Some(file) = state.db.file(id)? else {
                return Ok(None);
            };
            let versions = state
                .db
                .file_versions(&file.info.project, &file.info.path)?;
            let (text, truncated) = if file.info.encoding == "base64" {
                (None, false)
            } else {
                let text = String::from_utf8_lossy(&file.content);
                if text.chars().count() > FILE_TEXT_CHARS {
                    (
                        Some(text.chars().take(FILE_TEXT_CHARS).collect::<String>()),
                        true,
                    )
                } else {
                    (Some(text.into_owned()), false)
                }
            };
            Ok(Some(json!({
                "file": file.info,
                "versions": versions,
                "text": text,
                "truncated": truncated,
            })))
        })
        .await;
    match result {
        Ok(Ok(Some(value))) => Json(value).into_response(),
        Ok(Ok(None)) => StatusCode::NOT_FOUND.into_response(),
        Ok(Err(error)) => {
            tracing::error!(%error, "loading a file failed");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
        Err(error) => {
            tracing::error!(%error, "file task failed");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

/// The raw bytes of one file version, always as a download: a stored HTML
/// or SVG file must never render inside the admin page's origin.
async fn download_file(State(admin): State<Arc<Admin>>, Path(id): Path<i64>) -> Response {
    let db = admin.db.clone();
    match tokio::task::spawn_blocking(move || db.file(id)).await {
        Ok(Ok(Some(file))) => {
            let disposition = format!(
                "attachment; filename=\"{}\"",
                download_name(&file.info.path)
            );
            (
                [
                    (header::CONTENT_TYPE, "application/octet-stream".to_string()),
                    (header::CONTENT_DISPOSITION, disposition),
                    (header::X_CONTENT_TYPE_OPTIONS, "nosniff".to_string()),
                ],
                file.content,
            )
                .into_response()
        }
        Ok(Ok(None)) => StatusCode::NOT_FOUND.into_response(),
        other => {
            tracing::error!(?other, "downloading a file failed");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

/// The last segment of a file path, with every character outside
/// `[A-Za-z0-9._-]` replaced, so it is safe inside a header.
fn download_name(path: &str) -> String {
    let base = path.rsplit('/').next().unwrap_or(path);
    let name: String = base
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
                c
            } else {
                '_'
            }
        })
        .collect();
    if name.trim_matches(['.', '_']).is_empty() {
        "file".to_string()
    } else {
        name
    }
}

#[derive(Deserialize)]
struct FileForm {
    #[serde(default)]
    project: String,
    #[serde(default)]
    path: String,
    #[serde(default)]
    description: String,
    #[serde(default)]
    kind: String,
    #[serde(default)]
    encoding: String,
    #[serde(default)]
    content: String,
}

/// Saves a file as the admin: a new version, or the latest one again when
/// the content is the same.
async fn upload_file(State(admin): State<Arc<Admin>>, Json(form): Json<FileForm>) -> Response {
    let input = NewFile {
        project: form.project,
        path: form.path,
        kind: form.kind,
        description: form.description,
        encoding: form.encoding,
        content: form.content,
        entry_id: None,
        agent: ADMIN_ACTOR.into(),
        session_id: None,
    };
    let state = admin.clone();
    let result = tokio::task::spawn_blocking(move || -> anyhow::Result<serde_json::Value> {
        let saved = state.db.save_file(&input)?;
        let file = &saved.file;
        if saved.needs_embedding {
            match state.embedder.embed_passage(&file.embedding_text()) {
                Ok(Some(vector)) => {
                    if let Err(error) = state.db.store_file_embedding(file.id, &vector) {
                        tracing::warn!(%error, id = file.id, "storing file embedding failed");
                    }
                }
                Ok(None) => {}
                Err(error) => tracing::warn!(%error, id = file.id, "file embedding failed"),
            }
        }
        let summary = format!(
            "{} v{}{}",
            file.path,
            file.version,
            if saved.unchanged { " (unchanged)" } else { "" }
        );
        if let Ok(activity) = state.db.record_activity(
            ADMIN_ACTOR,
            "file_save",
            &file.project,
            None,
            None,
            &[],
            &summary,
        ) {
            state.events.publish(activity);
        }
        Ok(json!({ "file": saved.file, "unchanged": saved.unchanged }))
    })
    .await;
    match result {
        Ok(Ok(value)) => Json(value).into_response(),
        Ok(Err(error)) => bad_request(&error.to_string()),
        Err(error) => {
            tracing::error!(%error, "saving a file failed");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

#[derive(Deserialize)]
struct DeleteFileOptions {
    /// True removes every version of the file's path, not just this one.
    #[serde(default)]
    all: bool,
}

/// Removes one file version, or every version of its path.
async fn delete_file(
    State(admin): State<Arc<Admin>>,
    Path(id): Path<i64>,
    Query(options): Query<DeleteFileOptions>,
) -> Response {
    let state = admin.clone();
    let result =
        tokio::task::spawn_blocking(move || -> anyhow::Result<Option<serde_json::Value>> {
            let (file, deleted) = if options.all {
                let Some(file) = state.db.file(id)? else {
                    return Ok(None);
                };
                let deleted = state
                    .db
                    .delete_file_path(&file.info.project, &file.info.path)?;
                (file.info, deleted)
            } else {
                let Some(file) = state.db.delete_file(id)? else {
                    return Ok(None);
                };
                (file, 1)
            };
            let summary = if options.all {
                format!("{} (all {deleted} versions)", file.path)
            } else {
                format!("{} v{}", file.path, file.version)
            };
            if let Ok(activity) = state.db.record_activity(
                ADMIN_ACTOR,
                "file_delete",
                &file.project,
                None,
                None,
                &[],
                &summary,
            ) {
                state.events.publish(activity);
            }
            Ok(Some(json!({ "ok": true, "deleted": deleted })))
        })
        .await;
    match result {
        Ok(Ok(Some(value))) => Json(value).into_response(),
        Ok(Ok(None)) => StatusCode::NOT_FOUND.into_response(),
        Ok(Err(error)) => bad_request(&error.to_string()),
        Err(error) => {
            tracing::error!(%error, "deleting a file failed");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

#[derive(Deserialize)]
struct RuleForm {
    #[serde(default)]
    scope: String,
    #[serde(default)]
    target: String,
    #[serde(default)]
    body: String,
    #[serde(default)]
    enabled: Option<bool>,
    #[serde(default)]
    position: i64,
}

impl RuleForm {
    fn input(&self) -> RuleInput {
        RuleInput {
            scope: self.scope.clone(),
            target: self.target.clone(),
            body: self.body.clone(),
            enabled: self.enabled.unwrap_or(true),
            position: self.position,
        }
    }
}

/// Everything the Integrations panel shows: the vault state, the kill
/// switch, the HTTP providers and the mailbox (each with its own levels
/// and default level), the agents with their permissions and the latest
/// operations. No credential in any of it.
async fn integrations(State(admin): State<Arc<Admin>>) -> Response {
    let state = admin.clone();
    let result = tokio::task::spawn_blocking(move || -> anyhow::Result<serde_json::Value> {
        let vault = state.db.vault_status()?;
        let enabled = state.db.ops_enabled()?;
        let leak = state.db.leak_scan_settings()?;
        let agents: Vec<String> = state
            .db
            .agents(&state.configured_agents)?
            .into_iter()
            .map(|agent| agent.name)
            .collect();
        let permissions = state.db.ops_permissions()?;
        let log = state.db.ops_log(100)?;
        let mut providers: Vec<serde_json::Value> = Vec::new();
        for (provider, row) in ops::ALL.iter().zip(vault.iter()) {
            // Whether the current key still opens the stored credential: a
            // changed LORE_VAULT_KEY leaves rows nobody can use. Only the
            // yes or no leaves this block.
            let readable = match (row.configured, state.vault.as_ref()) {
                (true, Some(key)) => state.db.vault(provider.id)?.is_some_and(|stored| {
                    key.decrypt(provider.id, &stored.base_url, &stored.nonce, &stored.secret)
                        .is_ok()
                }),
                _ => false,
            };
            providers.push(json!({
                "id": provider.id,
                "label": provider.label,
                "needs_url": provider.needs_url,
                "configured": row.configured,
                "readable": readable,
                "base_url": row.base_url,
                "hint": row.hint,
                "updated_at": row.updated_at,
                "kind": "http",
                "levels": OPS_LEVELS,
                "default_level": "full",
            }));
        }
        // The mailbox: not an HTTP provider, read-only, off by default.
        let stored = state.db.mail_vault()?;
        let readable = match (&stored, state.vault.as_ref()) {
            (Some(stored), Some(key)) => mail::Mailbox::open(key, stored).is_ok(),
            _ => false,
        };
        providers.push(json!({
            "id": mail::ID,
            "label": mail::LABEL,
            "needs_url": false,
            "configured": stored.is_some(),
            "readable": readable,
            "base_url": "",
            "hint": "",
            "updated_at": stored.as_ref().map(|row| row.updated_at.clone()).unwrap_or_default(),
            "kind": "mail",
            "host": stored.as_ref().map(|row| row.host.clone()).unwrap_or_default(),
            "port": stored.as_ref().map_or(mail::DEFAULT_PORT, |row| row.port),
            "account": stored.as_ref().map(|row| row.account.clone()).unwrap_or_default(),
            "levels": db::MAIL_LEVELS,
            "default_level": db::MAIL_DEFAULT_LEVEL,
        }));
        // The browser column: off or full per agent, the default being
        // full for built-in agents and off for the others.
        let browser_levels: serde_json::Map<String, serde_json::Value> = agents
            .iter()
            .map(|agent| {
                let level = state
                    .db
                    .ops_level(agent, db::BROWSER_PROVIDER)
                    .unwrap_or_else(|_| "off".into());
                (agent.clone(), serde_json::Value::String(level))
            })
            .collect();
        // The wallets column: off or full per agent, off by default for
        // every agent.
        let wallet_levels: serde_json::Map<String, serde_json::Value> = agents
            .iter()
            .map(|agent| {
                let level = state
                    .db
                    .ops_level(agent, db::WALLETS_PROVIDER)
                    .unwrap_or_else(|_| "off".into());
                (agent.clone(), serde_json::Value::String(level))
            })
            .collect();
        Ok(json!({
            "vault_enabled": state.vault.is_some(),
            "browser_levels": browser_levels,
            "wallet_levels": wallet_levels,
            "enabled": enabled,
            "leak_scan": leak.scan,
            "allow_public_repos": leak.allow_public,
            "runs_may_change_ci": state.db.runs_may_change_ci()?,
            "providers": providers,
            "agents": agents,
            "permissions": permissions,
            "log": log,
        }))
    })
    .await;
    respond(result)
}

#[derive(Deserialize)]
struct IntegrationForm {
    #[serde(default)]
    secret: String,
    #[serde(default)]
    base_url: String,
    /// The mailbox only: server host, port and account.
    #[serde(default)]
    host: String,
    #[serde(default)]
    port: Option<u32>,
    #[serde(default)]
    account: String,
}

/// Stores one provider's credential, or changes the server URL of one
/// already stored. The secret is encrypted before it is written; no
/// response, log line or activity summary ever carries it.
async fn save_integration(
    State(admin): State<Arc<Admin>>,
    Path(provider_id): Path<String>,
    Json(form): Json<IntegrationForm>,
) -> Response {
    if provider_id.trim().eq_ignore_ascii_case(mail::ID) {
        return save_mail(admin, form).await;
    }
    let Some(provider) = ops::Provider::find(&provider_id) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let Some(key) = admin.vault.clone() else {
        return bad_request(
            "the vault is not enabled: set LORE_VAULT_KEY on the server to store credentials",
        );
    };
    let secret = form.secret.trim().to_string();
    let url = form.base_url.trim().to_string();
    // Everything is validated before the secret is used, so no error
    // message can echo it back.
    if secret.is_empty() && !url.is_empty() {
        // The server URL is sealed into the credential: pointing a stored
        // credential at another server would send it there unseen.
        return bad_request("enter the credential again to change the server URL");
    }
    if secret.is_empty() {
        return bad_request("paste the credential");
    }
    if !(8..=4096).contains(&secret.chars().count()) {
        return bad_request("the credential must be between 8 and 4096 characters");
    }
    // It travels in an HTTP header: printable ASCII, no spaces.
    if !secret.bytes().all(|byte| (0x21..=0x7e).contains(&byte)) {
        return bad_request(
            "the credential must be printable ASCII without spaces; check what was pasted",
        );
    }
    if !provider.needs_url && !url.is_empty() {
        return bad_request(&format!(
            "{} does not take a server URL; its API base is fixed",
            provider.label
        ));
    }
    if provider.needs_url && url.is_empty() {
        return bad_request(&format!("{} needs the server URL as well", provider.id));
    }
    let url = if url.is_empty() {
        url
    } else {
        match ops::normalize_server_url(&url) {
            Ok(url) => url,
            Err(message) => return bad_request(&message),
        }
    };
    let state = admin.clone();
    let result = tokio::task::spawn_blocking(move || -> anyhow::Result<serde_json::Value> {
        let (nonce, ciphertext) = key.encrypt(provider.id, &url, &secret);
        let count = secret.chars().count();
        let hint: String = secret.chars().skip(count.saturating_sub(4)).collect();
        state
            .db
            .set_vault(provider.id, &url, &nonce, &ciphertext, &hint)?;
        let summary = format!("saved the {} credential", provider.id);
        if let Ok(activity) =
            state
                .db
                .record_activity(ADMIN_ACTOR, "integrations", "", None, None, &[], &summary)
        {
            state.events.publish(activity);
        }
        Ok(json!({ "ok": true }))
    })
    .await;
    match result {
        Ok(Ok(value)) => Json(value).into_response(),
        Ok(Err(error)) => bad_request(&error.to_string()),
        Err(error) => {
            tracing::error!(%error, "saving a credential failed");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

/// Removes one provider's credential, or the mailbox.
async fn delete_integration(
    State(admin): State<Arc<Admin>>,
    Path(provider_id): Path<String>,
) -> Response {
    let id = if provider_id.trim().eq_ignore_ascii_case(mail::ID) {
        mail::ID
    } else {
        match ops::Provider::find(&provider_id) {
            Some(provider) => provider.id,
            None => return StatusCode::NOT_FOUND.into_response(),
        }
    };
    let state = admin.clone();
    let result =
        tokio::task::spawn_blocking(move || -> anyhow::Result<Option<serde_json::Value>> {
            if !state.db.delete_vault(id)? {
                return Ok(None);
            }
            let summary = format!("removed the {id} credential");
            if let Ok(activity) =
                state
                    .db
                    .record_activity(ADMIN_ACTOR, "integrations", "", None, None, &[], &summary)
            {
                state.events.publish(activity);
            }
            Ok(Some(json!({ "ok": true })))
        })
        .await;
    match result {
        Ok(Ok(Some(value))) => Json(value).into_response(),
        Ok(Ok(None)) => StatusCode::NOT_FOUND.into_response(),
        Ok(Err(error)) => bad_request(&error.to_string()),
        Err(error) => {
            tracing::error!(%error, "removing a credential failed");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

/// Makes one harmless read through the very same call the agents use, so
/// the administrator sees whether a stored credential works. The answer is
/// one human sentence, never the response body.
async fn test_integration(
    State(admin): State<Arc<Admin>>,
    Path(provider_id): Path<String>,
) -> Response {
    if provider_id.trim().eq_ignore_ascii_case(mail::ID) {
        return test_mail(admin).await;
    }
    let Some(provider) = ops::Provider::find(&provider_id) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    // The credential is read and decrypted off the async runtime; a
    // refusal writes its own log row and is answered without a call.
    let prepared = {
        let state = admin.clone();
        tokio::task::spawn_blocking(
            move || -> anyhow::Result<Result<(String, Secret, ops::Guard), String>> {
                let request = provider.test_request();
                let Some(key) = state.vault.as_ref() else {
                    state.db.log_op(
                        ADMIN_ACTOR,
                        None,
                        provider.id,
                        "GET",
                        &request.path,
                        0,
                        "denied",
                        "the vault is not enabled",
                        0,
                    )?;
                    return Ok(Err(
                        "Set LORE_VAULT_KEY on the server to store credentials.".into(),
                    ));
                };
                let Some(row) = state.db.vault(provider.id)? else {
                    state.db.log_op(
                        ADMIN_ACTOR,
                        None,
                        provider.id,
                        "GET",
                        &request.path,
                        0,
                        "denied",
                        "no credential is stored",
                        0,
                    )?;
                    return Ok(Err(format!("No {} credential is stored.", provider.id)));
                };
                if provider.needs_url && row.base_url.trim().is_empty() {
                    state.db.log_op(
                        ADMIN_ACTOR,
                        None,
                        provider.id,
                        "GET",
                        &request.path,
                        0,
                        "denied",
                        "no server URL is stored",
                        0,
                    )?;
                    return Ok(Err(format!("No {} server URL is stored.", provider.id)));
                }
                let Ok(secret) = key.decrypt(provider.id, &row.base_url, &row.nonce, &row.secret)
                else {
                    state.db.log_op(
                        ADMIN_ACTOR,
                        None,
                        provider.id,
                        "GET",
                        &request.path,
                        0,
                        "denied",
                        "the stored credential cannot be decrypted",
                        0,
                    )?;
                    return Ok(Err(format!(
                        "The stored {} credential cannot be decrypted with the current \
                         LORE_VAULT_KEY; enter it again.",
                        provider.id
                    )));
                };
                let guard = state
                    .guard
                    .with_secrets(&ops::stored_secrets(&state.db, key)?);
                Ok(Ok((provider.api_base(&row.base_url), secret, guard)))
            },
        )
        .await
    };
    let (base, secret, guard) = match prepared {
        Ok(Ok(Ok(prepared))) => prepared,
        Ok(Ok(Err(message))) => {
            return Json(json!({ "ok": false, "status": 0, "message": message })).into_response();
        }
        Ok(Err(error)) => {
            tracing::error!(%error, "reading the vault failed");
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        }
        Err(error) => {
            tracing::error!(%error, "the vault task failed");
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        }
    };
    let request = provider.test_request();
    let started = Instant::now();
    let outcome = ops::call(&admin.ops_http, &base, &secret, &guard, &request).await;
    // What the test found, ready to answer and to log.
    let (ok, status, message, log_status, log_outcome, log_detail) = match &outcome {
        Ok(response) => {
            let status = response.status;
            let ok = (200..300).contains(&status);
            let message = if ok {
                format!(
                    "{} answered {status}: the credential works.",
                    provider.label
                )
            } else if status == 401 || status == 403 {
                format!("{} refused the credential ({status}).", provider.label)
            } else {
                format!("{} answered {status}.", provider.label)
            };
            (ok, status, message, status as i64, "ok", String::new())
        }
        Err(ops::OpsError::Transport(reason)) => (
            false,
            0,
            format!("{} could not be reached: {reason}.", provider.label),
            0,
            "error",
            reason.clone(),
        ),
        Err(ops::OpsError::Invalid(reason)) => {
            (false, 0, reason.clone(), 0, "error", reason.clone())
        }
    };
    let summary = format!(
        "tested {} ({})",
        provider.id,
        if ok { "ok" } else { "failed" }
    );
    let state = admin.clone();
    let log = tokio::task::spawn_blocking(move || -> anyhow::Result<()> {
        let duration = started.elapsed().as_millis() as i64;
        state.db.log_op(
            ADMIN_ACTOR,
            None,
            provider.id,
            "GET",
            &request.path,
            log_status,
            log_outcome,
            &log_detail,
            duration,
        )?;
        if let Ok(activity) =
            state
                .db
                .record_activity(ADMIN_ACTOR, "integrations", "", None, None, &[], &summary)
        {
            state.events.publish(activity);
        }
        Ok(())
    })
    .await;
    if let Err(error) = log {
        tracing::warn!(%error, "writing the ops log failed");
    }
    Json(json!({ "ok": ok, "status": status, "message": message })).into_response()
}

/// Stores the mailbox: host, port and account in clear, the password
/// encrypted with all three sealed in as associated data, so it can never
/// be pointed at another server or account. The password is always
/// entered again, and no answer, log line or activity note carries it.
async fn save_mail(admin: Arc<Admin>, form: IntegrationForm) -> Response {
    let Some(key) = admin.vault.clone() else {
        return bad_request(
            "the vault is not enabled: set LORE_VAULT_KEY on the server to store credentials",
        );
    };
    if !form.base_url.trim().is_empty() {
        return bad_request("the mailbox takes a host and a port, not a URL");
    }
    let host = match mail::normalize_host(&form.host) {
        Ok(host) => host,
        Err(message) => return bad_request(&message),
    };
    let port = match mail::normalize_port(form.port) {
        Ok(port) => port,
        Err(message) => return bad_request(&message),
    };
    let account = match mail::normalize_account(&form.account) {
        Ok(account) => account,
        Err(message) => return bad_request(&message),
    };
    // The password is not trimmed: spaces may be part of it.
    let password = form.secret;
    if let Err(message) = mail::check_password(&password) {
        return bad_request(&message);
    }
    let state = admin.clone();
    let result = tokio::task::spawn_blocking(move || -> anyhow::Result<serde_json::Value> {
        let mailbox = mail::Mailbox {
            host,
            port,
            account,
        };
        let (nonce, ciphertext) = key.encrypt(mail::ID, &mailbox.sealed_with(), &password);
        // No hint: the end of a password is not shown anywhere.
        state.db.set_mail_vault(
            &mailbox.host,
            mailbox.port,
            &mailbox.account,
            &nonce,
            &ciphertext,
            "",
        )?;
        let summary = format!("saved the {} credential", mail::ID);
        if let Ok(activity) =
            state
                .db
                .record_activity(ADMIN_ACTOR, "integrations", "", None, None, &[], &summary)
        {
            state.events.publish(activity);
        }
        Ok(json!({ "ok": true }))
    })
    .await;
    match result {
        Ok(Ok(value)) => Json(value).into_response(),
        Ok(Err(error)) => bad_request(&error.to_string()),
        Err(error) => {
            tracing::error!(%error, "saving the mailbox failed");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

/// The mailbox's Test: log in and count the folders. Read-only like every
/// mailbox call; logged as a `folders` call by the administrator.
async fn test_mail(admin: Arc<Admin>) -> Response {
    let prepared = {
        let state = admin.clone();
        tokio::task::spawn_blocking(
            move || -> anyhow::Result<Result<(mail::Mailbox, Secret, ops::Guard), String>> {
                let refuse = |detail: &str| {
                    state.db.log_op(
                        ADMIN_ACTOR,
                        None,
                        mail::ID,
                        "folders",
                        "",
                        0,
                        "denied",
                        detail,
                        0,
                    )
                };
                let Some(key) = state.vault.as_ref() else {
                    refuse("the vault is not enabled")?;
                    return Ok(Err(
                        "Set LORE_VAULT_KEY on the server to store credentials.".into(),
                    ));
                };
                let Some(stored) = state.db.mail_vault()? else {
                    refuse("no credential is stored")?;
                    return Ok(Err("No mailbox is stored.".into()));
                };
                match mail::Mailbox::open(key, &stored) {
                    Ok((mailbox, password)) => {
                        let guard = state
                            .guard
                            .with_secrets(&ops::stored_secrets(&state.db, key)?);
                        Ok(Ok((mailbox, password, guard)))
                    }
                    Err(_) => {
                        refuse("the stored credential cannot be decrypted")?;
                        Ok(Err(
                            "The stored mailbox password cannot be decrypted with the \
                                current LORE_VAULT_KEY; enter it again."
                                .into(),
                        ))
                    }
                }
            },
        )
        .await
    };
    let (mailbox, password, guard) = match prepared {
        Ok(Ok(Ok(prepared))) => prepared,
        Ok(Ok(Err(message))) => {
            return Json(json!({ "ok": false, "status": 0, "message": message })).into_response();
        }
        Ok(Err(error)) => {
            tracing::error!(%error, "reading the vault failed");
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        }
        Err(error) => {
            tracing::error!(%error, "the vault task failed");
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        }
    };
    let started = Instant::now();
    let host = mailbox.host.clone();
    let outcome = mail::test(mailbox, password, guard).await;
    let (ok, message, log_outcome, detail) = match &outcome {
        Ok(count) => (
            true,
            format!(
                "Logged in to {host}: {count} folder{}.",
                if *count == 1 { "" } else { "s" }
            ),
            "ok",
            String::new(),
        ),
        // The page hears the server's words; the log keeps a fixed text.
        Err(failure) => (
            false,
            format!("{}.", failure.message),
            "error",
            failure.log.to_string(),
        ),
    };
    let summary = format!("tested {} ({})", mail::ID, if ok { "ok" } else { "failed" });
    let state = admin.clone();
    let log = tokio::task::spawn_blocking(move || -> anyhow::Result<()> {
        let duration = started.elapsed().as_millis() as i64;
        state.db.log_op(
            ADMIN_ACTOR,
            None,
            mail::ID,
            "folders",
            "",
            0,
            log_outcome,
            &detail,
            duration,
        )?;
        if let Ok(activity) =
            state
                .db
                .record_activity(ADMIN_ACTOR, "integrations", "", None, None, &[], &summary)
        {
            state.events.publish(activity);
        }
        Ok(())
    })
    .await;
    if let Err(error) = log {
        tracing::warn!(%error, "writing the ops log failed");
    }
    Json(json!({ "ok": ok, "status": 0, "message": message })).into_response()
}

#[derive(Deserialize)]
struct PermissionForm {
    #[serde(default)]
    agent: String,
    #[serde(default)]
    provider: String,
    #[serde(default)]
    level: String,
}

/// Sets one agent's level on one provider.
async fn save_permission(
    State(admin): State<Arc<Admin>>,
    headers: HeaderMap,
    Json(form): Json<PermissionForm>,
) -> Response {
    let agent = form.agent.trim().to_lowercase();
    if agent.is_empty() {
        return bad_request("agent must not be empty");
    }
    let provider = if form.provider.trim().eq_ignore_ascii_case(mail::ID) {
        mail::ID
    } else if form
        .provider
        .trim()
        .eq_ignore_ascii_case(db::BROWSER_PROVIDER)
    {
        db::BROWSER_PROVIDER
    } else if form
        .provider
        .trim()
        .eq_ignore_ascii_case(db::WALLETS_PROVIDER)
    {
        db::WALLETS_PROVIDER
    } else {
        match ops::Provider::find(&form.provider) {
            Some(provider) => provider.id,
            None => return StatusCode::NOT_FOUND.into_response(),
        }
    };
    let level = form.level.trim().to_lowercase();
    if provider == db::BROWSER_PROVIDER {
        // The agent browser knows off and full.
        if !["off", "full"].contains(&level.as_str()) {
            return bad_request("the browser level must be one of: off, full");
        }
        // Giving an agent the browser needs a recent sign-in, like the
        // allowlist (FRESH_ROUTES).
        if level == "full"
            && let Err(refusal) = admin.require_fresh(&headers)
        {
            return refusal.into_response();
        }
    } else if provider == db::WALLETS_PROVIDER {
        // Wallets know off and full; letting an agent sign needs a recent
        // sign-in.
        if !["off", "full"].contains(&level.as_str()) {
            return bad_request("the wallets level must be one of: off, full");
        }
        if level == "full"
            && let Err(refusal) = admin.require_fresh(&headers)
        {
            return refusal.into_response();
        }
    } else if provider == mail::ID {
        // The mailbox: off, read (look) or full (look, reply and send; the
        // default, like the services).
        if !db::MAIL_LEVELS.contains(&level.as_str()) {
            return bad_request("the mailbox level must be one of: off, read, full");
        }
    } else if !OPS_LEVELS.contains(&level.as_str()) {
        return bad_request("level must be one of: off, read, full");
    }
    let state = admin.clone();
    let result = tokio::task::spawn_blocking(move || -> anyhow::Result<serde_json::Value> {
        state.db.set_ops_level(&agent, provider, &level)?;
        let summary = format!("{agent} → {provider}: {level}");
        if let Ok(activity) =
            state
                .db
                .record_activity(ADMIN_ACTOR, "integrations", "", None, None, &[], &summary)
        {
            state.events.publish(activity);
        }
        Ok(json!({ "ok": true }))
    })
    .await;
    match result {
        Ok(Ok(value)) => Json(value).into_response(),
        Ok(Err(error)) => bad_request(&error.to_string()),
        Err(error) => {
            tracing::error!(%error, "saving a permission failed");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

#[derive(Deserialize)]
struct EnabledForm {
    #[serde(default)]
    enabled: Option<bool>,
}

/// Sets the kill switch: whether agents may operate the services at all.
async fn set_integration_enabled(
    State(admin): State<Arc<Admin>>,
    Json(form): Json<EnabledForm>,
) -> Response {
    let Some(enabled) = form.enabled else {
        return bad_request("enabled must be true or false");
    };
    let state = admin.clone();
    let result = tokio::task::spawn_blocking(move || -> anyhow::Result<serde_json::Value> {
        state.db.set_ops_enabled(enabled)?;
        let summary = if enabled {
            "switched agent operations on"
        } else {
            "switched agent operations off"
        };
        if let Ok(activity) =
            state
                .db
                .record_activity(ADMIN_ACTOR, "integrations", "", None, None, &[], summary)
        {
            state.events.publish(activity);
        }
        Ok(json!({ "ok": true }))
    })
    .await;
    match result {
        Ok(Ok(value)) => Json(value).into_response(),
        Ok(Err(error)) => bad_request(&error.to_string()),
        Err(error) => {
            tracing::error!(%error, "switching operations failed");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

#[derive(Deserialize)]
struct LeakScanForm {
    #[serde(default)]
    scan: Option<bool>,
    #[serde(default)]
    allow_public: Option<bool>,
    /// Whether built-in agents' runs may add, change or remove CI
    /// definitions (off by default).
    #[serde(default)]
    runs_may_change_ci: Option<bool>,
}

/// Sets the leak scan switches: whether writes to public GitHub
/// repositories are scanned, and whether agents may create public
/// repositories or make one public. Either may be sent alone.
async fn set_leak_scan(
    State(admin): State<Arc<Admin>>,
    Json(form): Json<LeakScanForm>,
) -> Response {
    if form.scan.is_none() && form.allow_public.is_none() && form.runs_may_change_ci.is_none() {
        return bad_request("scan, allow_public or runs_may_change_ci must be true or false");
    }
    let state = admin.clone();
    let result = tokio::task::spawn_blocking(move || -> anyhow::Result<serde_json::Value> {
        state
            .db
            .set_leak_scan_settings(form.scan, form.allow_public)?;
        if let Some(allow) = form.runs_may_change_ci {
            state.db.set_runs_may_change_ci(allow)?;
        }
        let mut changes = Vec::new();
        if let Some(allow) = form.runs_may_change_ci {
            changes.push(if allow {
                "allowed built-in agents' runs to change CI definitions"
            } else {
                "stopped built-in agents' runs from changing CI definitions"
            });
        }
        if let Some(scan) = form.scan {
            changes.push(if scan {
                "switched the scan of writes to public repositories on"
            } else {
                "switched the scan of writes to public repositories off"
            });
        }
        if let Some(allow) = form.allow_public {
            changes.push(if allow {
                "allowed agents to create public repositories"
            } else {
                "stopped agents from creating public repositories"
            });
        }
        let summary = changes.join("; ");
        if let Ok(activity) =
            state
                .db
                .record_activity(ADMIN_ACTOR, "integrations", "", None, None, &[], &summary)
        {
            state.events.publish(activity);
        }
        let leak = state.db.leak_scan_settings()?;
        Ok(json!({
            "ok": true,
            "leak_scan": leak.scan,
            "allow_public_repos": leak.allow_public,
            "runs_may_change_ci": state.db.runs_may_change_ci()?,
        }))
    })
    .await;
    match result {
        Ok(Ok(value)) => Json(value).into_response(),
        Ok(Err(error)) => bad_request(&error.to_string()),
        Err(error) => {
            tracing::error!(%error, "saving the leak scan switches failed");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

/// Adds a rule. The created rule is returned.
async fn add_rule(State(admin): State<Arc<Admin>>, Json(form): Json<RuleForm>) -> Response {
    let input = form.input();
    let state = admin.clone();
    let result = tokio::task::spawn_blocking(move || -> anyhow::Result<Rule> {
        let rule = state.db.add_rule(&input)?;
        let summary = format!("rule #{} added", rule.id);
        if let Ok(activity) =
            state
                .db
                .record_activity(ADMIN_ACTOR, "rules", "", None, None, &[], &summary)
        {
            state.events.publish(activity);
        }
        Ok(rule)
    })
    .await;
    match result {
        Ok(Ok(rule)) => Json(rule).into_response(),
        Ok(Err(error)) => bad_request(&error.to_string()),
        Err(error) => {
            tracing::error!(%error, "adding a rule failed");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

/// Applies a full edit of one rule.
async fn save_rule(
    State(admin): State<Arc<Admin>>,
    Path(id): Path<i64>,
    Json(form): Json<RuleForm>,
) -> Response {
    let input = form.input();
    let state = admin.clone();
    let result = tokio::task::spawn_blocking(move || -> anyhow::Result<Option<Rule>> {
        let Some(rule) = state.db.update_rule(id, &input)? else {
            return Ok(None);
        };
        let summary = format!("rule #{} saved", rule.id);
        if let Ok(activity) =
            state
                .db
                .record_activity(ADMIN_ACTOR, "rules", "", None, None, &[], &summary)
        {
            state.events.publish(activity);
        }
        Ok(Some(rule))
    })
    .await;
    match result {
        Ok(Ok(Some(rule))) => Json(rule).into_response(),
        Ok(Ok(None)) => StatusCode::NOT_FOUND.into_response(),
        Ok(Err(error)) => bad_request(&error.to_string()),
        Err(error) => {
            tracing::error!(%error, "saving a rule failed");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

/// Removes one rule.
async fn delete_rule(State(admin): State<Arc<Admin>>, Path(id): Path<i64>) -> Response {
    let state = admin.clone();
    let result = tokio::task::spawn_blocking(move || -> anyhow::Result<bool> {
        let deleted = state.db.delete_rule(id)?;
        if deleted {
            let summary = format!("rule #{id} deleted");
            if let Ok(activity) =
                state
                    .db
                    .record_activity(ADMIN_ACTOR, "rules", "", None, None, &[], &summary)
            {
                state.events.publish(activity);
            }
        }
        Ok(deleted)
    })
    .await;
    match result {
        Ok(Ok(true)) => Json(json!({ "ok": true })).into_response(),
        Ok(Ok(false)) => StatusCode::NOT_FOUND.into_response(),
        Ok(Err(error)) => bad_request(&error.to_string()),
        Err(error) => {
            tracing::error!(%error, "deleting a rule failed");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

/// A validation failure the page can show next to the field it came from.
#[derive(Debug, Deserialize)]
struct RenameQuery {
    from: String,
    to: String,
}

/// What renaming a project would move, for the page's confirmation.
async fn rename_preview(
    State(admin): State<Arc<Admin>>,
    Query(query): Query<RenameQuery>,
) -> Response {
    let state = admin.clone();
    let result =
        tokio::task::spawn_blocking(move || state.db.rename_preview(&query.from, &query.to)).await;
    match result {
        Ok(Ok(preview)) => Json(preview).into_response(),
        Ok(Err(error)) => bad_request(&error.to_string()),
        Err(error) => {
            tracing::error!(%error, "rename preview failed");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

#[derive(Debug, Deserialize)]
struct RenameBody {
    from: String,
    to: String,
    #[serde(default)]
    merge: bool,
    #[serde(default = "default_true")]
    keep_alias: bool,
}

fn default_true() -> bool {
    true
}

/// Renames a project (the same as the `project_rename` tool), records it
/// in the feed and tells the task runner.
async fn rename_project(
    State(admin): State<Arc<Admin>>,
    Extension(me): Extension<SignedIn>,
    Json(body): Json<RenameBody>,
) -> Response {
    // Without an alias a run that is starting would write under the old
    // name; the store refuses for runs it knows of, this for the ones the
    // task runner is still setting up.
    if !body.keep_alias
        && let Some(runner) = &admin.task_runner
        && runner.busy_with(&body.from.trim().to_lowercase())
    {
        return bad_request(
            "a built-in run is starting or running for this project; keep the alias, or wait \
             until it is done",
        );
    }
    let state = admin.clone();
    let by = me.username.clone();
    let result = tokio::task::spawn_blocking(move || {
        let outcome = state.db.rename_project(&crate::db::RenameRequest {
            from: body.from,
            to: body.to,
            merge: body.merge,
            keep_alias: body.keep_alias,
            by,
            session_id: None,
            page: true,
        })?;
        if let Ok(outcome) = &outcome {
            if let Ok(Some(vector)) = state.embedder.embed_passage(&outcome.note.embedding_text())
                && let Err(error) = state.db.store_embedding(&outcome.note, &vector)
            {
                tracing::warn!(%error, "storing the rename note's embedding failed");
            }
            if let Ok(activity) = state.db.record_activity(
                ADMIN_ACTOR,
                "project_rename",
                &outcome.to,
                None,
                Some(outcome.note.id),
                &[],
                &outcome.note.title,
            ) {
                state.events.publish(activity);
            }
        }
        anyhow::Ok(outcome)
    })
    .await;
    match result {
        Ok(Ok(Ok(outcome))) => {
            if let Some(runner) = &admin.task_runner {
                runner.rename_project(&outcome.from, &outcome.to);
            }
            Json(json!({
                "ok": true,
                "from": outcome.from,
                "to": outcome.to,
                "moved": outcome.moved,
                "merged": outcome.merged,
                "renumbered_paths": outcome.renumbered_paths,
                "alias_kept": outcome.alias_kept,
                "undo": outcome.undo,
                "merge_not_undone": outcome.merge_not_undone,
                "shadowed_alias_of": outcome.shadowed_alias_of,
                "held_tasks": outcome.held_tasks,
                "repointed": outcome.repointed,
                "note_id": outcome.note.id,
            }))
            .into_response()
        }
        Ok(Ok(Err(refusal))) => bad_request(&refusal),
        Ok(Err(error)) => bad_request(&error.to_string()),
        Err(error) => {
            tracing::error!(%error, "rename failed");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

/// Every project alias, as `{ old, project }`.
async fn project_aliases(State(admin): State<Arc<Admin>>) -> Response {
    let state = admin.clone();
    let result = tokio::task::spawn_blocking(move || -> anyhow::Result<serde_json::Value> {
        let aliases: Vec<serde_json::Value> = state
            .db
            .project_aliases()?
            .into_iter()
            .map(|(old, project)| json!({ "old": old, "project": project }))
            .collect();
        let shadowed: Vec<serde_json::Value> = state
            .db
            .shadowed_aliases()?
            .into_iter()
            .map(|(old, project, rows)| json!({ "old": old, "project": project, "rows": rows }))
            .collect();
        Ok(json!({ "aliases": aliases, "shadowed": shadowed }))
    })
    .await;
    respond(result)
}

/// Removes one alias: the old name is a free project name again.
async fn remove_project_alias(
    State(admin): State<Arc<Admin>>,
    Path(name): Path<String>,
) -> Response {
    let state = admin.clone();
    let result = tokio::task::spawn_blocking(move || -> anyhow::Result<Option<String>> {
        let removed = state.db.remove_project_alias(&name)?;
        if let Some(project) = &removed
            && let Ok(activity) = state.db.record_activity(
                ADMIN_ACTOR,
                "project_rename",
                project,
                None,
                None,
                &[],
                &format!("alias {} of {project} removed", name.trim().to_lowercase()),
            )
        {
            state.events.publish(activity);
        }
        Ok(removed)
    })
    .await;
    match result {
        Ok(Ok(Some(project))) => Json(json!({ "ok": true, "project": project })).into_response(),
        Ok(Ok(None)) => StatusCode::NOT_FOUND.into_response(),
        Ok(Err(error)) => bad_request(&error.to_string()),
        Err(error) => {
            tracing::error!(%error, "removing an alias failed");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

/// A page filter's project (`?project=`): trimmed, lowercase, through the
/// aliases like an agent's, so a renamed project's old name shows the new
/// one. Empty is no filter.
pub(super) fn resolved_project(db: &Db, value: Option<String>) -> Option<String> {
    let name = value
        .map(|value| value.trim().to_lowercase())
        .filter(|value| !value.is_empty())?;
    match db.resolve_project(&name) {
        Ok((project, _)) => Some(project),
        Err(error) => {
            tracing::warn!(%error, "resolving a project alias failed");
            Some(name)
        }
    }
}

fn bad_request(message: &str) -> Response {
    (StatusCode::BAD_REQUEST, Json(json!({ "error": message }))).into_response()
}

fn respond(result: Result<anyhow::Result<serde_json::Value>, tokio::task::JoinError>) -> Response {
    match result {
        Ok(Ok(value)) => Json(value).into_response(),
        Ok(Err(error)) => {
            tracing::error!(%error, "admin query failed");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
        Err(error) => {
            tracing::error!(%error, "admin task failed");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

#[derive(Deserialize)]
struct CaptchaVerdict {
    success: bool,
    #[serde(default)]
    score: f64,
    #[serde(default)]
    action: String,
}

/// Google's reCAPTCHA verification endpoint.
pub(crate) const RECAPTCHA_VERIFY_URL: &str = "https://www.google.com/recaptcha/api/siteverify";

/// Why a reCAPTCHA check did not pass.
#[derive(Debug)]
pub(crate) enum CaptchaError {
    /// Google could not be asked (network, timeout, an error page): not
    /// the user's fault, and said so.
    Unreachable(String),
    /// Google answered, and the answer was no.
    Rejected(String),
}

/// Checks a reCAPTCHA v3 token with Google for `RECAPTCHA_ACTION`. Fails
/// closed: if Google cannot be reached, the login is refused, after one more try.
async fn verify_captcha(
    http: &reqwest::Client,
    url: &str,
    recaptcha: &Recaptcha,
    token: &str,
    ip: &str,
) -> Result<(), CaptchaError> {
    verify_captcha_action(http, url, recaptcha, token, ip, RECAPTCHA_ACTION).await
}

/// Checks a reCAPTCHA v3 token with Google for `expected_action`. Fails
/// closed: if Google cannot be reached, the request is refused, after one
/// more try.
pub(crate) async fn verify_captcha_action(
    http: &reqwest::Client,
    url: &str,
    recaptcha: &Recaptcha,
    token: &str,
    ip: &str,
    expected_action: &str,
) -> Result<(), CaptchaError> {
    if token.is_empty() {
        return Err(CaptchaError::Rejected("no token".into()));
    }
    let verdict = match ask_recaptcha(http, url, recaptcha, token, ip).await {
        Ok(verdict) => verdict,
        Err(first) => {
            tracing::warn!(reason = %first, "reCAPTCHA could not be reached; trying once more");
            ask_recaptcha(http, url, recaptcha, token, ip)
                .await
                .map_err(CaptchaError::Unreachable)?
        }
    };
    if !verdict.success {
        return Err(CaptchaError::Rejected("token rejected".into()));
    }
    if verdict.action != expected_action {
        return Err(CaptchaError::Rejected(format!(
            "unexpected action \"{}\"",
            verdict.action
        )));
    }
    if verdict.score < recaptcha.min_score {
        return Err(CaptchaError::Rejected(format!(
            "score {:.1} below threshold",
            verdict.score
        )));
    }
    Ok(())
}

/// One request to the verification endpoint; `Err` when no verdict came
/// back.
async fn ask_recaptcha(
    http: &reqwest::Client,
    url: &str,
    recaptcha: &Recaptcha,
    token: &str,
    ip: &str,
) -> Result<CaptchaVerdict, String> {
    http.post(url)
        .form(&[
            ("secret", recaptcha.secret.as_str()),
            ("response", token),
            ("remoteip", ip),
        ])
        .send()
        .await
        .map_err(|e| format!("verification request failed: {e}"))?
        .error_for_status()
        .map_err(|e| format!("verification service answered {e}"))?
        .json()
        .await
        .map_err(|e| format!("unreadable verification response: {e}"))
}

fn cookie(headers: &HeaderMap, name: &str) -> Option<String> {
    headers
        .get(header::COOKIE)?
        .to_str()
        .ok()?
        .split(';')
        .filter_map(|pair| pair.trim().split_once('='))
        .find(|(key, _)| *key == name)
        .map(|(_, value)| value.to_string())
        .filter(|value| !value.is_empty())
}

fn random_token() -> Result<String, getrandom::Error> {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes)?;
    Ok(bytes.iter().map(|b| format!("{b:02x}")).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn json_backup_slot_is_reserved_before_a_body_is_read() {
        let (_base, admin) = serve().await;
        let busy = admin.try_busy().unwrap();
        let mut headers = HeaderMap::new();
        headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        );
        let body = Body::from_stream(tokio_stream::pending::<Result<Bytes, std::io::Error>>());
        let response = tokio::time::timeout(
            Duration::from_millis(200),
            import(
                State(admin.clone()),
                Extension(SignedIn::builtin_admin()),
                Query(ImportOptions {
                    mode: "merge".into(),
                }),
                headers,
                body,
            ),
        )
        .await
        .expect("a busy import must refuse without waiting for its body");
        assert_eq!(response.status(), StatusCode::CONFLICT);
        assert_eq!(
            export(State(admin.clone())).await.status(),
            StatusCode::CONFLICT
        );
        drop(busy);
        assert!(admin.try_busy().is_some());
    }

    #[tokio::test]
    async fn oversized_json_is_refused_before_upload_and_failed_json_cleans_up() {
        let (_base, admin) = serve().await;
        let mut headers = HeaderMap::new();
        headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        );
        headers.insert(
            header::CONTENT_LENGTH,
            (MAX_BACKUP_BYTES + 1).to_string().parse().unwrap(),
        );
        let response = tokio::time::timeout(
            Duration::from_millis(200),
            import(
                State(admin.clone()),
                Extension(SignedIn::builtin_admin()),
                Query(ImportOptions {
                    mode: "merge".into(),
                }),
                headers.clone(),
                Body::from_stream(tokio_stream::pending::<Result<Bytes, std::io::Error>>()),
            ),
        )
        .await
        .expect("a declared oversized body must not be read");
        assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
        headers.remove(header::CONTENT_LENGTH);
        let response = import(
            State(admin.clone()),
            Extension(SignedIn::builtin_admin()),
            Query(ImportOptions {
                mode: "merge".into(),
            }),
            headers,
            Body::from("not JSON"),
        )
        .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert!(admin.try_busy().is_some());
        assert!(
            !std::fs::read_dir(admin.db.data_dir())
                .unwrap()
                .flatten()
                .any(|item| {
                    item.file_name()
                        .to_string_lossy()
                        .starts_with(".lore-tmp-json-")
                })
        );
    }

    #[tokio::test]
    async fn disk_spooled_json_export_and_import_round_trip() {
        let (_base, admin) = serve().await;
        admin
            .db
            .set_profile(&ProfileInput {
                address: "Backup test".into(),
                language: "English".into(),
                agents: vec![],
            })
            .unwrap();
        let response = export(State(admin.clone())).await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers()[header::CONTENT_TYPE], "application/json");
        let bytes = axum::body::to_bytes(response.into_body(), MAX_BACKUP_BYTES)
            .await
            .unwrap();
        let backup: Backup = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(backup.profile.address, "Backup test");
        admin
            .db
            .set_profile(&ProfileInput {
                address: "Changed".into(),
                language: "English".into(),
                agents: vec![],
            })
            .unwrap();
        let mut headers = HeaderMap::new();
        headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        );
        let response = import(
            State(admin.clone()),
            Extension(SignedIn::builtin_admin()),
            Query(ImportOptions {
                mode: "replace".into(),
            }),
            headers,
            Body::from(bytes),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(admin.db.profile().unwrap().address, "Backup test");
        assert!(
            !std::fs::read_dir(admin.db.data_dir())
                .unwrap()
                .flatten()
                .any(|item| {
                    item.file_name()
                        .to_string_lossy()
                        .starts_with(".lore-tmp-json-")
                })
        );
    }

    fn test_vault_key() -> VaultKey {
        VaultKey::from_env_value(&"ab".repeat(32)).unwrap().unwrap()
    }

    /// Serves the admin router on a free local port with one admin and one
    /// viewer session already signed in.
    async fn serve_with(vault: Option<VaultKey>) -> (String, Arc<Admin>) {
        serve_router(vault, Router::new()).await
    }

    /// Like `serve_with`, with `extra` routes behind the same guard.
    async fn serve_router(
        vault: Option<VaultKey>,
        extra: Router<Arc<Admin>>,
    ) -> (String, Arc<Admin>) {
        serve_custom(vault, extra, SignInOptions::default()).await
    }

    /// Like `serve_router`, with sign-in options.
    async fn serve_custom(
        vault: Option<VaultKey>,
        extra: Router<Arc<Admin>>,
        options: SignInOptions,
    ) -> (String, Arc<Admin>) {
        serve_full(vault, extra, options, None).await
    }

    /// Like `serve_custom`; with `proxy`, `X-Forwarded-For` is believed
    /// under that proxy trust (`LORE_TRUST_PROXY=on`), so a test can send
    /// requests from any address.
    async fn serve_full(
        vault: Option<VaultKey>,
        extra: Router<Arc<Admin>>,
        options: SignInOptions,
        proxy: Option<crate::auth::ProxyTrust>,
    ) -> (String, Arc<Admin>) {
        serve_configured(vault, extra, options, proxy, |admin| admin).await
    }

    async fn serve_configured(
        vault: Option<VaultKey>,
        extra: Router<Arc<Admin>>,
        options: SignInOptions,
        proxy: Option<crate::auth::ProxyTrust>,
        configure: impl FnOnce(Admin) -> Admin,
    ) -> (String, Arc<Admin>) {
        // A counter keeps every server, even two in one test, on its own
        // database.
        static SERVERS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let dir = crate::testdir::temp(format!(
            "lore-admin-test-{}-{}",
            std::process::id(),
            SERVERS.fetch_add(1, Ordering::SeqCst)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let db = Db::open(&dir.join("lore.db")).unwrap();
        let mut admin = Admin::new(
            db,
            "admin-password".into(),
            Some("viewer-password".into()),
            None,
            proxy.is_some(),
            vec!["claude".into()],
            Events::new(),
            Embedder::disabled(),
            12,
            vault,
            ops::Guard::default(),
        )
        .with_sign_in(options);
        admin.proxy_trust = proxy;
        let admin = Arc::new(configure(admin));
        sign_in(&admin, "admin-token", SignedIn::builtin_admin());
        sign_in(&admin, "viewer-token", SignedIn::builtin_viewer());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let app = router_with(admin.clone(), extra);
        tokio::spawn(async move {
            axum::serve(
                listener,
                app.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await
            .unwrap();
        });
        (base, admin)
    }

    /// Puts a live session for `user` under `token`.
    fn sign_in(admin: &Admin, token: &str, user: SignedIn) {
        // The tests' requests come from 127.0.0.1.
        let mut session = AdminSession::new(
            user,
            vec!["password"],
            false,
            Some(IpAddr::from([127, 0, 0, 1])),
        );
        session.expires = Instant::now() + Duration::from_secs(600);
        admin.sessions().insert(token.into(), session);
    }

    pub(super) async fn serve() -> (String, Arc<Admin>) {
        serve_with(Some(test_vault_key())).await
    }

    /// The graph's layout worker is served to anyone (the sign-in page draws
    /// a decorative graph too) as JavaScript, and the page's policy lets it
    /// start a worker from its own origin and nowhere else.
    #[tokio::test]
    async fn the_graph_worker_is_served_and_allowed_by_the_policy() {
        let (base, _admin) = serve().await;
        let client = reqwest::Client::new();
        let response = client
            .get(format!("{base}/admin/graph-worker.js"))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 200);
        assert_eq!(
            response.headers()[header::CONTENT_TYPE],
            "text/javascript; charset=utf-8"
        );
        assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
        let body = response.text().await.unwrap();
        assert!(body.contains("self.onmessage"), "not the worker");

        let page = client.get(format!("{base}/admin")).send().await.unwrap();
        let policy = page.headers()[header::CONTENT_SECURITY_POLICY]
            .to_str()
            .unwrap()
            .to_string();
        let directives: Vec<&str> = policy.split(';').map(str::trim).collect();
        assert!(directives.contains(&"worker-src 'self'"), "{policy}");
        assert!(
            directives
                .iter()
                .any(|d| d.starts_with("script-src 'self'") && !d.contains("'unsafe")),
            "{policy}"
        );
        assert!(!policy.contains("blob:"), "{policy}");
        let script = page.text().await.unwrap();
        assert!(script.contains("/admin/app.js"));
        assert!(SCRIPT.contains("new Worker(\"/admin/graph-worker.js\")"));
    }

    #[tokio::test]
    async fn server_stats_need_a_session_and_reach_the_viewer() {
        let (base, _admin) = serve().await;
        let client = reqwest::Client::new();
        let response = client
            .get(format!("{base}/admin/api/events"))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 401);
        for asset in ["/admin/stats.js", "/admin/stats.css"] {
            let response = client.get(format!("{base}{asset}")).send().await.unwrap();
            assert_eq!(response.status(), 200, "{asset}");
            assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
        }

        // The viewer, the least of the roles, gets the samples.
        let mut response = client
            .get(format!("{base}/admin/api/events"))
            .header(header::COOKIE, format!("{COOKIE}=viewer-token"))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 200);
        let mut text = String::new();
        let data = loop {
            let chunk = tokio::time::timeout(Duration::from_secs(10), response.chunk())
                .await
                .expect("a stats event within ten seconds")
                .unwrap()
                .unwrap();
            text.push_str(&String::from_utf8_lossy(&chunk));
            if let Some(start) = text.find("event: stats\ndata: ") {
                let rest = &text[start + "event: stats\ndata: ".len()..];
                if let Some(end) = rest.find('\n') {
                    break rest[..end].to_string();
                }
            }
        };
        let sample: serde_json::Value = serde_json::from_str(&data).unwrap();
        assert!(sample["interval_ms"].as_u64().unwrap() >= 1000);
        let memory = sample["memory"]["percent"].as_f64().unwrap();
        assert!((0.0..=100.0).contains(&memory), "{sample}");
        let disk = &sample["disk"];
        assert!(disk["used"].as_u64().unwrap() <= disk["total"].as_u64().unwrap());
        // Figures only: no path of the data directory.
        assert!(!data.contains("lore-admin-test"), "{data}");
    }

    #[tokio::test]
    async fn ai_status_is_for_every_signed_in_user_and_takes_json_writes_only() {
        let (base, _admin) = serve().await;
        let client = reqwest::Client::new();
        let status = client
            .get(format!("{base}/admin/api/ai-status"))
            .send()
            .await
            .unwrap()
            .status();
        assert_eq!(status, 401);
        let status = client
            .post(format!("{base}/admin/api/ai-status/refresh"))
            .json(&json!({}))
            .send()
            .await
            .unwrap()
            .status();
        assert_eq!(status, 401);
        for token in ["viewer-token", "admin-token"] {
            let response = client
                .get(format!("{base}/admin/api/ai-status"))
                .header(header::COOKIE, format!("{COOKIE}={token}"))
                .send()
                .await
                .unwrap();
            assert_eq!(response.status(), 200, "{token}");
            // No built-in agents in this lore: it says so.
            let body: serde_json::Value = response.json().await.unwrap();
            assert_eq!(body["configured"], false);
            let response = client
                .post(format!("{base}/admin/api/ai-status/refresh"))
                .header(header::COOKIE, format!("{COOKIE}={token}"))
                .json(&json!({}))
                .send()
                .await
                .unwrap();
            assert_eq!(response.status(), 200, "{token}");
            // A form post is refused.
            let status = client
                .post(format!("{base}/admin/api/ai-status/refresh"))
                .header(header::COOKIE, format!("{COOKIE}={token}"))
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body("a=b")
                .send()
                .await
                .unwrap()
                .status();
            assert_eq!(status, 415, "{token}");
        }
    }

    #[tokio::test]
    async fn profile_and_rule_edits_need_the_admin_role() {
        let (base, _admin) = serve().await;
        let client = reqwest::Client::new();
        let call = |method: reqwest::Method, path: &str, token: Option<&str>| {
            let mut request = client.request(method, format!("{base}{path}"));
            if let Some(token) = token {
                request = request.header(header::COOKIE, format!("{COOKIE}={token}"));
            }
            request
        };
        let rule = json!({ "scope": "global", "target": "", "body": "be brief" });
        let profile = json!({ "address": "Boss", "language": "English", "agents": [] });

        // Reads: any signed-in role, nobody else.
        for path in [
            "/admin/api/profile",
            "/admin/api/sessions",
            "/admin/api/sessions/s_x",
        ] {
            let status = call(reqwest::Method::GET, path, None)
                .send()
                .await
                .unwrap()
                .status();
            assert_eq!(status, 401, "{path} without a session");
        }
        let status = call(
            reqwest::Method::GET,
            "/admin/api/profile",
            Some("viewer-token"),
        )
        .send()
        .await
        .unwrap()
        .status();
        assert_eq!(status, 200);

        // Writes: the viewer is refused, the admin gets through.
        for token in [None, Some("viewer-token")] {
            let expected = if token.is_some() { 403 } else { 401 };
            let responses = [
                call(reqwest::Method::PUT, "/admin/api/profile", token).json(&profile),
                call(reqwest::Method::POST, "/admin/api/rules", token).json(&rule),
                call(reqwest::Method::PUT, "/admin/api/rules/1", token).json(&rule),
                call(reqwest::Method::DELETE, "/admin/api/rules/1", token),
            ];
            for request in responses {
                let status = request.send().await.unwrap().status();
                assert_eq!(status, expected);
            }
        }
        let response = call(
            reqwest::Method::PUT,
            "/admin/api/profile",
            Some("admin-token"),
        )
        .json(&profile)
        .send()
        .await
        .unwrap();
        assert_eq!(response.status(), 200);
        let response = call(
            reqwest::Method::POST,
            "/admin/api/rules",
            Some("admin-token"),
        )
        .json(&json!({ "scope": "global", "target": "x", "body": "b" }))
        .send()
        .await
        .unwrap();
        assert_eq!(response.status(), 400);
        let response = call(
            reqwest::Method::POST,
            "/admin/api/rules",
            Some("admin-token"),
        )
        .json(&rule)
        .send()
        .await
        .unwrap();
        assert_eq!(response.status(), 200);
        assert!(
            response
                .headers()
                .contains_key(header::CONTENT_SECURITY_POLICY)
        );
        let response = call(
            reqwest::Method::DELETE,
            "/admin/api/rules/1",
            Some("admin-token"),
        )
        .send()
        .await
        .unwrap();
        assert_eq!(response.status(), 200);

        // Bodies over 64 KB are refused.
        let huge = json!({ "address": "x".repeat(70 * 1024), "language": "", "agents": [] });
        let response = call(
            reqwest::Method::PUT,
            "/admin/api/profile",
            Some("admin-token"),
        )
        .json(&huge)
        .send()
        .await
        .unwrap();
        assert_eq!(response.status(), 413);
    }

    /// The Notes and To-do views: anyone signed in reads, `write` adds
    /// and edits; only notes are edited; a note-style to-do moves to the
    /// board.
    /// The owner's notes on tasks and the manual switch need `write`, the
    /// hand-off `agents`; nobody else gets through, and notes keep the
    /// author and the order.
    #[tokio::test]
    async fn task_notes_manual_and_hand_off_follow_the_roles() {
        let (base, admin) = serve().await;
        let client = reqwest::Client::new();
        let call = |method: reqwest::Method, path: &str, token: Option<&str>| {
            let mut request = client.request(method, format!("{base}{path}"));
            if let Some(token) = token {
                request = request.header(header::COOKIE, format!("{COOKIE}={token}"));
            }
            request
        };
        let task: serde_json::Value = call(
            reqwest::Method::POST,
            "/admin/api/tasks",
            Some("admin-token"),
        )
        .json(&json!({ "project": "shop", "title": "Hold me", "manual": true }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
        assert_eq!(task["manual"], true);
        let id = task["id"].as_i64().unwrap();
        for token in [None, Some("viewer-token")] {
            let expected = if token.is_some() { 403 } else { 401 };
            for request in [
                call(
                    reqwest::Method::POST,
                    &format!("/admin/api/tasks/{id}/notes"),
                    token,
                )
                .json(&json!({"body": "x"})),
                call(
                    reqwest::Method::POST,
                    &format!("/admin/api/tasks/{id}/hand-off"),
                    token,
                )
                .json(&json!({})),
                call(
                    reqwest::Method::PUT,
                    &format!("/admin/api/tasks/{id}"),
                    token,
                )
                .json(&json!({"action": "manual", "manual": false})),
            ] {
                assert_eq!(request.send().await.unwrap().status(), expected);
            }
        }
        for body in ["First, read the design.", "Then ask before pushing."] {
            let note = call(
                reqwest::Method::POST,
                &format!("/admin/api/tasks/{id}/notes"),
                Some("admin-token"),
            )
            .json(&json!({ "body": body }))
            .send()
            .await
            .unwrap();
            assert_eq!(note.status(), 200);
        }
        let empty = call(
            reqwest::Method::POST,
            &format!("/admin/api/tasks/{id}/notes"),
            Some("admin-token"),
        )
        .json(&json!({ "body": "  " }))
        .send()
        .await
        .unwrap();
        assert_eq!(empty.status(), 400);
        let board: serde_json::Value = call(
            reqwest::Method::GET,
            "/admin/api/board",
            Some("viewer-token"),
        )
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
        let notes = &board["task_notes"][id.to_string()];
        assert_eq!(notes[0]["body"], "First, read the design.");
        assert_eq!(notes[1]["body"], "Then ask before pushing.");
        assert_eq!(notes[0]["author"], "admin");
        // The switch, by the page.
        let changed: serde_json::Value = call(
            reqwest::Method::PUT,
            &format!("/admin/api/tasks/{id}"),
            Some("admin-token"),
        )
        .json(&json!({ "action": "manual", "manual": false }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
        assert_eq!(changed["manual"], false);
        assert!(!admin.db.task(id).unwrap().unwrap().manual);
        // No built-in agents here: the hand-off says so.
        let hand = call(
            reqwest::Method::POST,
            &format!("/admin/api/tasks/{id}/hand-off"),
            Some("admin-token"),
        )
        .json(&json!({}))
        .send()
        .await
        .unwrap();
        assert_eq!(hand.status(), 400);
    }

    #[tokio::test]
    async fn memory_composer_creates_typed_entries_for_the_signed_in_user() {
        let (base, admin) = serve().await;
        let cookie = format!("{COOKIE}=admin-token");
        let path = "/admin/api/entries";
        let mut form = json!({
            "project": " Shop ", "kind": "decision", "title": "Plans",
            "body": "Offer annual plans", "agent": "someone-else"
        });
        let response = post_with(&base, path, &cookie, form.clone()).await;
        assert_eq!(response.status(), 200);
        let entry: serde_json::Value = response.json().await.unwrap();
        assert_eq!(entry["kind"], "decision");
        assert_eq!(entry["project"], "shop");
        assert_eq!(entry["agent"], "admin");
        let actions = admin.db.activity(1).unwrap();
        assert_eq!(actions[0].entry_id, entry["id"].as_i64());
        assert_eq!(actions[0].project, "shop");
        for (key, invalid) in [
            ("kind", "unknown"),
            ("project", " "),
            ("body", ""),
            ("title", ""),
        ] {
            let original = form[key].take();
            form[key] = json!(invalid);
            assert_eq!(
                post_with(&base, path, &cookie, form.clone()).await.status(),
                400
            );
            form[key] = original;
        }
    }

    #[tokio::test]
    async fn notes_and_to_dos_follow_the_roles() {
        let (base, admin) = serve().await;
        let client = reqwest::Client::new();
        let call = |method: reqwest::Method, path: &str, token: Option<&str>| {
            let mut request = client.request(method, format!("{base}{path}"));
            if let Some(token) = token {
                request = request.header(header::COOKIE, format!("{COOKIE}={token}"));
            }
            request
        };
        let note = json!({ "project": "Shop", "title": "Idea", "body": "Annual plans" });
        for (method, path) in [
            (reqwest::Method::GET, "/admin/api/notes"),
            (reqwest::Method::GET, "/admin/api/todos"),
        ] {
            assert_eq!(
                call(method.clone(), path, None)
                    .send()
                    .await
                    .unwrap()
                    .status(),
                401
            );
            assert_eq!(
                call(method, path, Some("viewer-token"))
                    .send()
                    .await
                    .unwrap()
                    .status(),
                200
            );
        }
        for token in [None, Some("viewer-token")] {
            let expected = if token.is_some() { 403 } else { 401 };
            for request in [
                call(reqwest::Method::POST, "/admin/api/entries", token).json(&note),
                call(reqwest::Method::POST, "/admin/api/notes", token).json(&note),
                call(reqwest::Method::PUT, "/admin/api/notes/1", token)
                    .json(&json!({ "title": "x" })),
                call(
                    reqwest::Method::POST,
                    "/admin/api/todos/from-entry/1",
                    token,
                ),
            ] {
                assert_eq!(request.send().await.unwrap().status(), expected);
            }
        }
        // A project is required.
        let refused = call(
            reqwest::Method::POST,
            "/admin/api/notes",
            Some("admin-token"),
        )
        .json(&json!({ "project": " ", "title": "t", "body": "b" }))
        .send()
        .await
        .unwrap();
        assert_eq!(refused.status(), 400);
        let created: serde_json::Value = call(
            reqwest::Method::POST,
            "/admin/api/notes",
            Some("admin-token"),
        )
        .json(&note)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
        assert_eq!(
            (created["project"].as_str(), created["kind"].as_str()),
            (Some("shop"), Some("note"))
        );
        assert!(admin.embedder.take_wake());
        let id = created["id"].as_i64().unwrap();
        let listed: serde_json::Value = call(
            reqwest::Method::GET,
            "/admin/api/notes",
            Some("viewer-token"),
        )
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
        assert_eq!(listed["projects"][0]["project"], "shop");
        assert_eq!(listed["projects"][0]["count"], 1);
        let shop: serde_json::Value = call(
            reqwest::Method::GET,
            "/admin/api/notes?project=shop",
            Some("viewer-token"),
        )
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
        assert_eq!(shop["notes"][0]["title"], "Idea");
        let edited = call(
            reqwest::Method::PUT,
            &format!("/admin/api/notes/{id}"),
            Some("admin-token"),
        )
        .json(&json!({ "title": "Pricing" }))
        .send()
        .await
        .unwrap();
        assert_eq!(edited.status(), 200);
        assert!(admin.embedder.take_wake());
        // Not a note: not found here.
        let todo = admin
            .db
            .insert(&crate::db::NewEntry {
                project: "shop".into(),
                kind: "todo".into(),
                title: "Fix the cart".into(),
                body: "It loses items".into(),
                tags: String::new(),
                files: String::new(),
                agent: "codex".into(),
                path: "/w".into(),
                repo: String::new(),
                commit: String::new(),
                branch: String::new(),
                dirty: false,
                session_id: None,
            })
            .unwrap();
        let refused = call(
            reqwest::Method::PUT,
            &format!("/admin/api/notes/{}", todo.id),
            Some("admin-token"),
        )
        .json(&json!({ "title": "x" }))
        .send()
        .await
        .unwrap();
        assert_eq!(refused.status(), 404);
        // The to-do list holds the board's open tasks and the note-style
        // to-dos; a general one goes under `general`.
        call(
            reqwest::Method::POST,
            "/admin/api/tasks",
            Some("admin-token"),
        )
        .json(&json!({ "project": "general", "title": "Renew the domain" }))
        .send()
        .await
        .unwrap();
        let list: serde_json::Value = call(
            reqwest::Method::GET,
            "/admin/api/todos",
            Some("viewer-token"),
        )
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
        assert_eq!(list["general"], "general");
        assert_eq!(list["tasks"][0]["title"], "Renew the domain");
        assert_eq!(list["entries"][0]["id"], todo.id);
        let moved: serde_json::Value = call(
            reqwest::Method::POST,
            &format!("/admin/api/todos/from-entry/{}", todo.id),
            Some("admin-token"),
        )
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
        assert_eq!(moved["title"], "Fix the cart");
        assert_eq!(moved["project"], "shop");
        assert!(
            admin
                .db
                .get(todo.id)
                .unwrap()
                .unwrap()
                .body
                .contains(&format!("task #{}", moved["id"]))
        );
        let after_move: serde_json::Value = call(
            reqwest::Method::GET,
            "/admin/api/todos",
            Some("viewer-token"),
        )
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
        assert_eq!(after_move["total"], 2);
        assert_eq!(after_move["entries"], json!([]));
        let twice = call(
            reqwest::Method::POST,
            &format!("/admin/api/todos/from-entry/{}", todo.id),
            Some("admin-token"),
        )
        .send()
        .await
        .unwrap();
        assert_eq!(twice.status(), 400);
        assert_eq!(admin.db.tasks(None, &[], 100).unwrap().len(), 2);
        let refused = call(
            reqwest::Method::POST,
            &format!("/admin/api/todos/from-entry/{id}"),
            Some("admin-token"),
        )
        .send()
        .await
        .unwrap();
        assert_eq!(refused.status(), 400);
    }

    #[tokio::test]
    async fn board_reads_and_writes_follow_the_roles() {
        let (base, _admin) = serve().await;
        let client = reqwest::Client::new();
        let call = |method: reqwest::Method, path: String, token: Option<&str>| {
            let mut request = client.request(method, format!("{base}{path}"));
            if let Some(token) = token {
                request = request.header(header::COOKIE, format!("{COOKIE}={token}"));
            }
            request
        };
        let task =
            json!({ "project": "Shop", "title": "Fix checkout", "body": "b", "assignee": "" });
        let message = json!({ "kind": "message", "project": "shop", "to": "", "body": "hello" });
        let handoff = json!({ "kind": "handoff", "project": "shop", "body": "half done" });

        // Reads: any signed-in role, nobody else.
        let status = call(reqwest::Method::GET, "/admin/api/board".into(), None)
            .send()
            .await
            .unwrap()
            .status();
        assert_eq!(status, 401);
        let response = call(
            reqwest::Method::GET,
            "/admin/api/board".into(),
            Some("viewer-token"),
        )
        .send()
        .await
        .unwrap();
        assert_eq!(response.status(), 200);
        let board: serde_json::Value = response.json().await.unwrap();
        assert!(board["tasks"].as_array().unwrap().is_empty());
        assert!(board["messages"].as_array().unwrap().is_empty());
        assert_eq!(board["counts"]["open_tasks"], 0);

        // Writes: the viewer is refused, nobody else is not even signed in.
        for token in [None, Some("viewer-token")] {
            let expected = if token.is_some() { 403 } else { 401 };
            for request in [
                call(reqwest::Method::POST, "/admin/api/tasks".into(), token).json(&task),
                call(reqwest::Method::PUT, "/admin/api/tasks/1".into(), token)
                    .json(&json!({ "action": "done", "note": "" })),
                call(reqwest::Method::POST, "/admin/api/messages".into(), token).json(&message),
            ] {
                assert_eq!(request.send().await.unwrap().status(), expected);
            }
        }

        // The admin writes a task, and every write lands in the activity
        // feed under the admin's name.
        let response = call(
            reqwest::Method::POST,
            "/admin/api/tasks".into(),
            Some("admin-token"),
        )
        .json(&task)
        .send()
        .await
        .unwrap();
        assert_eq!(response.status(), 200);
        let created: serde_json::Value = response.json().await.unwrap();
        let id = created["id"].as_i64().unwrap();
        assert_eq!(created["status"], "open");
        assert_eq!(created["created_by"], "admin");
        assert_eq!(created["project"], "shop");

        // The admin moves the task along; ids that do not exist and
        // actions that do not apply are refused.
        let response = call(
            reqwest::Method::PUT,
            format!("/admin/api/tasks/{id}"),
            Some("admin-token"),
        )
        .json(&json!({ "action": "done", "note": "shipped" }))
        .send()
        .await
        .unwrap();
        assert_eq!(response.status(), 200);
        let done: serde_json::Value = response.json().await.unwrap();
        assert_eq!(done["status"], "done");
        assert_eq!(done["done_by"], "admin");
        assert_eq!(done["note"], "shipped");
        let response = call(
            reqwest::Method::PUT,
            format!("/admin/api/tasks/{id}"),
            Some("admin-token"),
        )
        .json(&json!({ "action": "done", "note": "" }))
        .send()
        .await
        .unwrap();
        assert_eq!(response.status(), 400);
        let response = call(
            reqwest::Method::PUT,
            format!("/admin/api/tasks/{id}"),
            Some("admin-token"),
        )
        .json(&json!({ "action": "reopen", "note": "" }))
        .send()
        .await
        .unwrap();
        assert_eq!(response.status(), 200);
        let response = call(
            reqwest::Method::PUT,
            format!("/admin/api/tasks/{id}"),
            Some("admin-token"),
        )
        .json(&json!({ "action": "fly", "note": "" }))
        .send()
        .await
        .unwrap();
        assert_eq!(response.status(), 400);
        let response = call(
            reqwest::Method::PUT,
            "/admin/api/tasks/999".into(),
            Some("admin-token"),
        )
        .json(&json!({ "action": "done", "note": "" }))
        .send()
        .await
        .unwrap();
        assert_eq!(response.status(), 404);

        // Messages: a handoff without a project is refused.
        let response = call(
            reqwest::Method::POST,
            "/admin/api/messages".into(),
            Some("admin-token"),
        )
        .json(&message)
        .send()
        .await
        .unwrap();
        assert_eq!(response.status(), 200);
        let sent: serde_json::Value = response.json().await.unwrap();
        assert_eq!(sent["from_agent"], "admin");
        let response = call(
            reqwest::Method::POST,
            "/admin/api/messages".into(),
            Some("admin-token"),
        )
        .json(&json!({ "kind": "handoff", "project": "", "body": "x" }))
        .send()
        .await
        .unwrap();
        assert_eq!(response.status(), 400);
        let response = call(
            reqwest::Method::POST,
            "/admin/api/messages".into(),
            Some("admin-token"),
        )
        .json(&handoff)
        .send()
        .await
        .unwrap();
        assert_eq!(response.status(), 200);

        // The viewer reads what the admin wrote, with the readers of each
        // message and the task totals.
        let response = call(
            reqwest::Method::GET,
            "/admin/api/board?project=shop".into(),
            Some("viewer-token"),
        )
        .send()
        .await
        .unwrap();
        assert_eq!(response.status(), 200);
        let board: serde_json::Value = response.json().await.unwrap();
        assert_eq!(board["tasks"].as_array().unwrap().len(), 1);
        assert_eq!(board["counts"]["open_tasks"], 1);
        let messages = board["messages"].as_array().unwrap();
        assert_eq!(messages.len(), 2);
        assert!(
            messages
                .iter()
                .all(|message| message["read_by"].as_array().is_some())
        );

        // The pulse payload carries the open task count too.
        let response = call(
            reqwest::Method::GET,
            "/admin/api/pulse".into(),
            Some("viewer-token"),
        )
        .header("x-lore-catch-up", "1")
        .send()
        .await
        .unwrap();
        let pulse: serde_json::Value = response.json().await.unwrap();
        assert_eq!(pulse["open_tasks"], 1);
        assert!(!pulse["activity"].as_array().unwrap().is_empty());
    }

    #[tokio::test]
    async fn files_follow_the_roles_and_download_safely() {
        use base64::Engine;
        let (base, _admin) = serve().await;
        let client = reqwest::Client::new();
        let call = |method: reqwest::Method, path: String, token: Option<&str>| {
            let mut request = client.request(method, format!("{base}{path}"));
            if let Some(token) = token {
                request = request.header(header::COOKIE, format!("{COOKIE}={token}"));
            }
            request
        };
        let page = json!({
            "project": "Shop", "path": "docs/page.html", "description": "a page that must not render",
            "kind": "doc", "encoding": "utf8", "content": "<script>alert(1)</script>",
        });

        // Reads: any signed-in role, nobody else.
        for path in [
            "/admin/api/files",
            "/admin/api/files/1",
            "/admin/api/files/1/download",
        ] {
            let status = call(reqwest::Method::GET, path.into(), None)
                .send()
                .await
                .unwrap()
                .status();
            assert_eq!(status, 401, "{path} without a session");
        }
        let response = call(
            reqwest::Method::GET,
            "/admin/api/files".into(),
            Some("viewer-token"),
        )
        .send()
        .await
        .unwrap();
        assert_eq!(response.status(), 200);
        let listed: serde_json::Value = response.json().await.unwrap();
        assert!(listed["files"].as_array().unwrap().is_empty());
        assert_eq!(listed["counts"]["files"], 0);

        // Writes: the viewer is refused, nobody else is not even signed in.
        for token in [None, Some("viewer-token")] {
            let expected = if token.is_some() { 403 } else { 401 };
            for request in [
                call(reqwest::Method::POST, "/admin/api/files".into(), token).json(&page),
                call(reqwest::Method::DELETE, "/admin/api/files/1".into(), token),
                call(
                    reqwest::Method::DELETE,
                    "/admin/api/files/1?all=true".into(),
                    token,
                ),
            ] {
                assert_eq!(request.send().await.unwrap().status(), expected);
            }
        }

        // The admin saves a file; the same content again makes no new version.
        let response = call(
            reqwest::Method::POST,
            "/admin/api/files".into(),
            Some("admin-token"),
        )
        .json(&page)
        .send()
        .await
        .unwrap();
        assert_eq!(response.status(), 200);
        let saved: serde_json::Value = response.json().await.unwrap();
        let id = saved["file"]["id"].as_i64().unwrap();
        assert_eq!(saved["unchanged"], false);
        assert_eq!(saved["file"]["agent"], "admin");
        assert_eq!(saved["file"]["project"], "shop");
        let response = call(
            reqwest::Method::POST,
            "/admin/api/files".into(),
            Some("admin-token"),
        )
        .json(&page)
        .send()
        .await
        .unwrap();
        let again: serde_json::Value = response.json().await.unwrap();
        assert_eq!(
            (again["unchanged"].as_bool(), again["file"]["id"].as_i64()),
            (Some(true), Some(id))
        );

        // Validation errors are a 400 with a reason: secrets, bad paths.
        for bad in [
            json!({ "project": "shop", "path": ".env", "description": "d", "content": "A=1" }),
            json!({ "project": "shop", "path": "../x", "description": "d", "content": "x" }),
            json!({ "project": "shop", "path": "x.md", "description": "", "content": "x" }),
        ] {
            let response = call(
                reqwest::Method::POST,
                "/admin/api/files".into(),
                Some("admin-token"),
            )
            .json(&bad)
            .send()
            .await
            .unwrap();
            assert_eq!(response.status(), 400);
            let body: serde_json::Value = response.json().await.unwrap();
            assert!(body["error"].as_str().is_some_and(|e| !e.is_empty()));
        }

        // A binary file fits under the upload limit as base64; a body over
        // 4 MiB is refused before it is read.
        let bytes: Vec<u8> = (0..=255u8).cycle().take(2 * 1024 * 1024).collect();
        let binary = json!({
            "project": "shop", "path": "assets/blob.bin", "description": "binary",
            "kind": "data", "encoding": "base64",
            "content": base64::engine::general_purpose::STANDARD.encode(&bytes),
        });
        let response = call(
            reqwest::Method::POST,
            "/admin/api/files".into(),
            Some("admin-token"),
        )
        .json(&binary)
        .send()
        .await
        .unwrap();
        assert_eq!(response.status(), 200);
        let binary_id = response.json::<serde_json::Value>().await.unwrap()["file"]["id"]
            .as_i64()
            .unwrap();
        let huge = json!({ "project": "shop", "path": "huge.txt", "description": "d",
                           "content": "x".repeat(5 * 1024 * 1024) });
        let response = call(
            reqwest::Method::POST,
            "/admin/api/files".into(),
            Some("admin-token"),
        )
        .json(&huge)
        .send()
        .await
        .unwrap();
        assert_eq!(response.status(), 413);
        // Other JSON routes keep the small limit.
        let response = call(
            reqwest::Method::POST,
            "/admin/api/tasks".into(),
            Some("admin-token"),
        )
        .json(&json!({ "project": "shop", "title": "t", "body": "x".repeat(100 * 1024) }))
        .send()
        .await
        .unwrap();
        assert_eq!(response.status(), 413);

        // The viewer reads the detail: text for a text file, none for a
        // binary one.
        let response = call(
            reqwest::Method::GET,
            format!("/admin/api/files/{id}"),
            Some("viewer-token"),
        )
        .send()
        .await
        .unwrap();
        assert_eq!(response.status(), 200);
        let detail: serde_json::Value = response.json().await.unwrap();
        assert_eq!(detail["text"], "<script>alert(1)</script>");
        assert_eq!(detail["truncated"], false);
        assert_eq!(detail["versions"].as_array().unwrap().len(), 1);
        let response = call(
            reqwest::Method::GET,
            format!("/admin/api/files/{binary_id}"),
            Some("viewer-token"),
        )
        .send()
        .await
        .unwrap();
        let detail: serde_json::Value = response.json().await.unwrap();
        assert!(detail["text"].is_null());

        // Downloads are always attachments that cannot be sniffed into HTML.
        let response = call(
            reqwest::Method::GET,
            format!("/admin/api/files/{id}/download"),
            Some("viewer-token"),
        )
        .send()
        .await
        .unwrap();
        assert_eq!(response.status(), 200);
        let headers = response.headers().clone();
        assert_eq!(headers[header::CONTENT_TYPE], "application/octet-stream");
        assert_eq!(
            headers[header::CONTENT_DISPOSITION],
            "attachment; filename=\"page.html\""
        );
        assert_eq!(headers[header::X_CONTENT_TYPE_OPTIONS], "nosniff");
        assert_eq!(
            response.bytes().await.unwrap().as_ref(),
            b"<script>alert(1)</script>"
        );
        let response = call(
            reqwest::Method::GET,
            format!("/admin/api/files/{binary_id}/download"),
            Some("admin-token"),
        )
        .send()
        .await
        .unwrap();
        assert_eq!(response.bytes().await.unwrap().as_ref(), bytes.as_slice());
        assert_eq!(download_name("a/b/we\"ird name;.txt"), "we_ird_name_.txt");
        assert_eq!(download_name(".."), "file");

        // The list, the search and the totals; the pulse carries the count.
        let response = call(
            reqwest::Method::GET,
            "/admin/api/files?project=shop&q=binary".into(),
            Some("viewer-token"),
        )
        .send()
        .await
        .unwrap();
        let found: serde_json::Value = response.json().await.unwrap();
        assert_eq!(found["files"].as_array().unwrap().len(), 1);
        assert_eq!(found["counts"]["files"], 2);
        let pulse: serde_json::Value = call(
            reqwest::Method::GET,
            "/admin/api/pulse".into(),
            Some("viewer-token"),
        )
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
        assert_eq!(pulse["files"], 2);

        // Deleting: one version, then every version of a path; unknown
        // ids are a 404.
        let second = json!({ "project": "shop", "path": "docs/page.html",
                             "description": "d", "content": "v2" });
        call(
            reqwest::Method::POST,
            "/admin/api/files".into(),
            Some("admin-token"),
        )
        .json(&second)
        .send()
        .await
        .unwrap();
        let response = call(
            reqwest::Method::DELETE,
            format!("/admin/api/files/{id}"),
            Some("admin-token"),
        )
        .send()
        .await
        .unwrap();
        assert_eq!(response.status(), 200);
        assert_eq!(
            response.json::<serde_json::Value>().await.unwrap()["deleted"],
            1
        );
        let response = call(
            reqwest::Method::DELETE,
            format!("/admin/api/files/{id}"),
            Some("admin-token"),
        )
        .send()
        .await
        .unwrap();
        assert_eq!(response.status(), 404);
        let response = call(
            reqwest::Method::DELETE,
            format!("/admin/api/files/{binary_id}?all=true"),
            Some("admin-token"),
        )
        .send()
        .await
        .unwrap();
        assert_eq!(response.status(), 200);
        let response = call(
            reqwest::Method::GET,
            "/admin/api/files".into(),
            Some("admin-token"),
        )
        .send()
        .await
        .unwrap();
        let listed: serde_json::Value = response.json().await.unwrap();
        assert_eq!(listed["files"].as_array().unwrap().len(), 1);
        assert_eq!(listed["files"][0]["version"], 2);
        assert_eq!(
            call(
                reqwest::Method::GET,
                "/admin/api/files/999".into(),
                Some("admin-token")
            )
            .send()
            .await
            .unwrap()
            .status(),
            404
        );
    }

    #[tokio::test]
    async fn integrations_reads_and_writes_follow_the_roles() {
        let (base, admin) = serve().await;
        let client = reqwest::Client::new();
        let call = |method: reqwest::Method, path: String, token: Option<&str>| {
            let mut request = client.request(method, format!("{base}{path}"));
            if let Some(token) = token {
                request = request.header(header::COOKIE, format!("{COOKIE}={token}"));
            }
            request
        };

        // Reads: any signed-in role, nobody else.
        let status = call(reqwest::Method::GET, "/admin/api/integrations".into(), None)
            .send()
            .await
            .unwrap()
            .status();
        assert_eq!(status, 401);
        let response = call(
            reqwest::Method::GET,
            "/admin/api/integrations".into(),
            Some("viewer-token"),
        )
        .send()
        .await
        .unwrap();
        assert_eq!(response.status(), 200);
        let first: serde_json::Value = response.json().await.unwrap();
        assert_eq!(first["vault_enabled"], true);
        assert_eq!(first["enabled"], true);
        // The five HTTP services, then the mailbox with its own levels
        // and its own default.
        let providers = first["providers"].as_array().unwrap();
        let ids: Vec<&str> = providers
            .iter()
            .map(|provider| provider["id"].as_str().unwrap())
            .collect();
        assert_eq!(
            ids,
            [
                "cloudflare",
                "github",
                "github_org",
                "gitlab",
                "dokploy",
                "mail"
            ]
        );
        assert_eq!(providers[1]["default_level"], "full");
        assert_eq!(providers[1]["levels"], json!(["off", "read", "full"]));
        assert_eq!(providers[5]["kind"], "mail");
        assert_eq!(providers[5]["default_level"], "full");
        assert_eq!(providers[5]["levels"], json!(["off", "read", "full"]));
        assert_eq!(providers[5]["configured"], false);
        assert!(first["permissions"].as_array().unwrap().is_empty());
        assert!(first["log"].as_array().unwrap().is_empty());
        let names: Vec<&str> = first["agents"]
            .as_array()
            .unwrap()
            .iter()
            .map(|agent| agent.as_str().unwrap())
            .collect();
        assert!(names.contains(&"claude"));

        // Writes: the viewer is refused, nobody else is not even signed in.
        let credential = json!({ "secret": "ghp_not-a-real-token-9999", "base_url": "" });
        for token in [None, Some("viewer-token")] {
            let expected = if token.is_some() { 403 } else { 401 };
            for request in [
                call(
                    reqwest::Method::PUT,
                    "/admin/api/integrations/github".into(),
                    token,
                )
                .json(&credential),
                call(
                    reqwest::Method::DELETE,
                    "/admin/api/integrations/github".into(),
                    token,
                ),
                call(
                    reqwest::Method::POST,
                    "/admin/api/integrations/github/test".into(),
                    token,
                ),
                call(
                    reqwest::Method::PUT,
                    "/admin/api/integrations/permissions".into(),
                    token,
                )
                .json(&json!({ "agent": "claude", "provider": "github", "level": "read" })),
                call(
                    reqwest::Method::PUT,
                    "/admin/api/integrations/enabled".into(),
                    token,
                )
                .json(&json!({ "enabled": false })),
            ] {
                assert_eq!(request.send().await.unwrap().status(), expected);
            }
        }

        // The admin stores a GitHub credential.
        let response = call(
            reqwest::Method::PUT,
            "/admin/api/integrations/github".into(),
            Some("admin-token"),
        )
        .json(&credential)
        .send()
        .await
        .unwrap();
        assert_eq!(response.status(), 200);
        // The stored credential never appears in the integrations JSON.
        let response = call(
            reqwest::Method::GET,
            "/admin/api/integrations".into(),
            Some("viewer-token"),
        )
        .send()
        .await
        .unwrap();
        assert_eq!(response.status(), 200);
        let shown: serde_json::Value = response.json().await.unwrap();
        let raw = serde_json::to_string(&shown).unwrap();
        assert!(
            !raw.contains("not-a-real-token"),
            "the credential leaked into the panel JSON"
        );
        let github = shown["providers"]
            .as_array()
            .unwrap()
            .iter()
            .find(|provider| provider["id"] == "github")
            .cloned()
            .unwrap();
        assert_eq!(github["configured"], true);
        assert_eq!(github["hint"], "9999");
        assert!(
            github["updated_at"]
                .as_str()
                .is_some_and(|at| !at.is_empty())
        );
        // The organization account is a provider of its own: not configured
        // by the personal credential, stored and removed on its own.
        let organization = |shown: &serde_json::Value| {
            shown["providers"]
                .as_array()
                .unwrap()
                .iter()
                .find(|provider| provider["id"] == "github_org")
                .cloned()
                .unwrap()
        };
        assert_eq!(organization(&shown)["configured"], false);
        assert_eq!(organization(&shown)["label"], "GitHub (organization)");
        assert_eq!(github["label"], "GitHub (personal)");
        let response = call(
            reqwest::Method::PUT,
            "/admin/api/integrations/github_org".into(),
            Some("admin-token"),
        )
        .json(&json!({ "secret": "ghp_organization-not-real-7777" }))
        .send()
        .await
        .unwrap();
        assert_eq!(response.status(), 200);
        let response = call(
            reqwest::Method::DELETE,
            "/admin/api/integrations/github_org".into(),
            Some("admin-token"),
        )
        .send()
        .await
        .unwrap();
        assert_eq!(response.status(), 200);
        let shown: serde_json::Value = call(
            reqwest::Method::GET,
            "/admin/api/integrations".into(),
            Some("viewer-token"),
        )
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
        assert!(
            !serde_json::to_string(&shown)
                .unwrap()
                .contains("organization-not-real")
        );
        assert_eq!(organization(&shown)["configured"], false);
        let still = shown["providers"]
            .as_array()
            .unwrap()
            .iter()
            .find(|provider| provider["id"] == "github")
            .cloned()
            .unwrap();
        assert_eq!(still["configured"], true);
        assert_eq!(still["hint"], "9999");

        // A gitlab credential with its server URL; the pasted /api/v4 form
        // is accepted. The URL alone cannot move the stored credential to
        // another server: it is sealed with it, so it must be entered again.
        let gitlab = json!({
            "secret": "glpat_not-real-either-88",
            "base_url": "https://git.example.com/api/v4/",
        });
        let response = call(
            reqwest::Method::PUT,
            "/admin/api/integrations/gitlab".into(),
            Some("admin-token"),
        )
        .json(&gitlab)
        .send()
        .await
        .unwrap();
        assert_eq!(response.status(), 200);
        let response = call(
            reqwest::Method::PUT,
            "/admin/api/integrations/gitlab".into(),
            Some("admin-token"),
        )
        .json(&json!({ "secret": "", "base_url": "https://git.example.de/" }))
        .send()
        .await
        .unwrap();
        assert_eq!(response.status(), 400);
        let body: serde_json::Value = response.json().await.unwrap();
        assert!(
            body["error"]
                .as_str()
                .is_some_and(|error| error.contains("enter the credential again")),
            "{body}"
        );
        let response = call(
            reqwest::Method::PUT,
            "/admin/api/integrations/gitlab".into(),
            Some("admin-token"),
        )
        .json(
            &json!({ "secret": "glpat_not-real-either-88", "base_url": "https://git.example.de/" }),
        )
        .send()
        .await
        .unwrap();
        assert_eq!(response.status(), 200);
        let shown: serde_json::Value = call(
            reqwest::Method::GET,
            "/admin/api/integrations".into(),
            Some("admin-token"),
        )
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
        let gitlab = shown["providers"]
            .as_array()
            .unwrap()
            .iter()
            .find(|provider| provider["id"] == "gitlab")
            .cloned()
            .unwrap();
        assert_eq!(gitlab["base_url"], "https://git.example.de");
        assert_eq!(gitlab["readable"], true);
        assert!(
            !serde_json::to_string(&shown)
                .unwrap()
                .contains("not-real-either"),
            "the credential leaked into the panel JSON"
        );

        // Validation: no secret and no URL; a secret that is too short; a
        // URL on a provider with a fixed base; a URL that is not https.
        for bad in [
            json!({ "secret": "", "base_url": "" }),
            json!({ "secret": "short", "base_url": "" }),
            json!({ "secret": "has a space in it", "base_url": "" }),
            json!({ "secret": "non-ascii-é-secret", "base_url": "" }),
            json!({ "secret": "valid-length-secret", "base_url": "https://example.com" }),
            json!({ "secret": "valid-length-secret", "base_url": "http://git.example.com" }),
        ] {
            let response = call(
                reqwest::Method::PUT,
                "/admin/api/integrations/github".into(),
                Some("admin-token"),
            )
            .json(&bad)
            .send()
            .await
            .unwrap();
            assert_eq!(response.status(), 400);
            let body: serde_json::Value = response.json().await.unwrap();
            assert!(
                body["error"]
                    .as_str()
                    .is_some_and(|error| !error.is_empty())
            );
        }
        // An unknown provider is a 404, on every route.
        for request in [
            call(
                reqwest::Method::PUT,
                "/admin/api/integrations/shop".into(),
                Some("admin-token"),
            )
            .json(&credential),
            call(
                reqwest::Method::DELETE,
                "/admin/api/integrations/shop".into(),
                Some("admin-token"),
            ),
            call(
                reqwest::Method::POST,
                "/admin/api/integrations/shop/test".into(),
                Some("admin-token"),
            ),
        ] {
            assert_eq!(request.send().await.unwrap().status(), 404);
        }

        // The permissions and the kill switch, as the admin sets them.
        let response = call(
            reqwest::Method::PUT,
            "/admin/api/integrations/permissions".into(),
            Some("admin-token"),
        )
        .json(&json!({ "agent": "Claude", "provider": "GitHub", "level": "READ" }))
        .send()
        .await
        .unwrap();
        assert_eq!(response.status(), 200);
        let response = call(
            reqwest::Method::PUT,
            "/admin/api/integrations/enabled".into(),
            Some("admin-token"),
        )
        .json(&json!({ "enabled": false }))
        .send()
        .await
        .unwrap();
        assert_eq!(response.status(), 200);
        let shown: serde_json::Value = call(
            reqwest::Method::GET,
            "/admin/api/integrations".into(),
            Some("viewer-token"),
        )
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
        assert_eq!(shown["enabled"], false);
        let rows = shown["permissions"].as_array().unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(
            (
                rows[0]["agent"].as_str().unwrap(),
                rows[0]["provider"].as_str().unwrap(),
                rows[0]["level"].as_str().unwrap()
            ),
            ("claude", "github", "read")
        );
        for bad in [
            json!({ "agent": "", "provider": "github", "level": "read" }),
            json!({ "agent": "claude", "provider": "github", "level": "sometimes" }),
            json!({ "agent": "claude", "provider": "github" }),
        ] {
            let response = call(
                reqwest::Method::PUT,
                "/admin/api/integrations/permissions".into(),
                Some("admin-token"),
            )
            .json(&bad)
            .send()
            .await
            .unwrap();
            assert_eq!(response.status(), 400);
        }
        let response = call(
            reqwest::Method::PUT,
            "/admin/api/integrations/permissions".into(),
            Some("admin-token"),
        )
        .json(&json!({ "agent": "claude", "provider": "shop", "level": "read" }))
        .send()
        .await
        .unwrap();
        assert_eq!(response.status(), 404);
        let response = call(
            reqwest::Method::PUT,
            "/admin/api/integrations/enabled".into(),
            Some("admin-token"),
        )
        .json(&json!({}))
        .send()
        .await
        .unwrap();
        assert_eq!(response.status(), 400);
        // Switched back on.
        let response = call(
            reqwest::Method::PUT,
            "/admin/api/integrations/enabled".into(),
            Some("admin-token"),
        )
        .json(&json!({ "enabled": true }))
        .send()
        .await
        .unwrap();
        assert_eq!(response.status(), 200);

        // The leak scan switches: on and closed by default, either one
        // settable alone, and an empty form refused.
        let shown: serde_json::Value = call(
            reqwest::Method::GET,
            "/admin/api/integrations".into(),
            Some("viewer-token"),
        )
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
        assert_eq!(
            (&shown["leak_scan"], &shown["allow_public_repos"]),
            (&json!(true), &json!(false))
        );
        for (body, expected) in [
            (json!({ "allow_public": true }), 200),
            (json!({ "scan": false }), 200),
            (json!({}), 400),
        ] {
            let response = call(
                reqwest::Method::PUT,
                "/admin/api/integrations/leakscan".into(),
                Some("admin-token"),
            )
            .json(&body)
            .send()
            .await
            .unwrap();
            assert_eq!(response.status(), expected, "{body}");
        }
        assert_eq!(
            admin.db.leak_scan_settings().unwrap(),
            crate::db::LeakScanSettings {
                scan: false,
                allow_public: true
            }
        );
        let response = call(
            reqwest::Method::PUT,
            "/admin/api/integrations/leakscan".into(),
            Some("viewer-token"),
        )
        .json(&json!({ "scan": true }))
        .send()
        .await
        .unwrap();
        assert_eq!(response.status(), 403);
        admin
            .db
            .set_leak_scan_settings(Some(true), Some(false))
            .unwrap();

        // A test call against a provider with nothing stored says so, and
        // records itself in the log with the admin's name.
        let response = call(
            reqwest::Method::POST,
            "/admin/api/integrations/cloudflare/test".into(),
            Some("admin-token"),
        )
        .send()
        .await
        .unwrap();
        assert_eq!(response.status(), 200);
        let tested: serde_json::Value = response.json().await.unwrap();
        assert_eq!(tested["ok"], false);
        assert!(
            tested["message"]
                .as_str()
                .is_some_and(|message| message.contains("No cloudflare credential"))
        );

        // Deleting: once, then a 404.
        let response = call(
            reqwest::Method::DELETE,
            "/admin/api/integrations/github".into(),
            Some("admin-token"),
        )
        .send()
        .await
        .unwrap();
        assert_eq!(response.status(), 200);
        let shown: serde_json::Value = call(
            reqwest::Method::GET,
            "/admin/api/integrations".into(),
            Some("viewer-token"),
        )
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
        let github = shown["providers"]
            .as_array()
            .unwrap()
            .iter()
            .find(|provider| provider["id"] == "github")
            .cloned()
            .unwrap();
        assert_eq!(github["configured"], false);
        assert_eq!(github["hint"], "");
        assert_eq!(
            call(
                reqwest::Method::DELETE,
                "/admin/api/integrations/github".into(),
                Some("admin-token"),
            )
            .send()
            .await
            .unwrap()
            .status(),
            404
        );
        // The refused test call left its row, under the admin's name.
        let log = shown["log"].as_array().unwrap();
        assert!(
            log.iter()
                .any(|row| row["agent"] == "admin" && row["provider"] == "cloudflare"),
            "the refused test was not logged"
        );
    }

    /// The mailbox goes through the same routes as the services, with its
    /// own form (host, port, account, password), its own levels and its
    /// own default; the password never comes back.
    #[tokio::test]
    async fn the_mailbox_is_stored_tested_and_granted_on_its_own_terms() {
        let (base, admin) = serve().await;
        let client = reqwest::Client::new();
        let call = |method: reqwest::Method, path: &str, token: &str| {
            client
                .request(method, format!("{base}{path}"))
                .header(header::COOKIE, format!("{COOKIE}={token}"))
        };
        // A port nothing listens on: the Test fails locally and never
        // reaches a real server.
        let closed = {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            listener.local_addr().unwrap().port()
        };
        let password = "mail app password 1";
        let good = json!({
            "host": "127.0.0.1", "port": closed, "account": "me@example.com", "secret": password
        });

        // The viewer may not store it.
        let response = call(
            reqwest::Method::PUT,
            "/admin/api/integrations/mail",
            "viewer-token",
        )
        .json(&good)
        .send()
        .await
        .unwrap();
        assert_eq!(response.status(), 403);
        for bad in [
            json!({ "host": "", "account": "me@example.com", "secret": password }),
            json!({ "host": "imaps://imap.example.com", "account": "me@example.com", "secret": password }),
            json!({ "host": "imap.example.com", "port": 0, "account": "me@example.com", "secret": password }),
            json!({ "host": "imap.example.com", "account": "", "secret": password }),
            json!({ "host": "imap.example.com", "account": "me@example.com", "secret": "" }),
            json!({ "host": "imap.example.com", "account": "me@example.com", "secret": "a\r\nb" }),
            json!({ "host": "imap.example.com", "account": "me@example.com", "secret": password, "base_url": "https://x.example" }),
        ] {
            let response = call(
                reqwest::Method::PUT,
                "/admin/api/integrations/mail",
                "admin-token",
            )
            .json(&bad)
            .send()
            .await
            .unwrap();
            assert_eq!(response.status(), 400, "{bad}");
            let text = response.text().await.unwrap();
            assert!(!text.contains(password), "{text}");
        }
        let response = call(
            reqwest::Method::PUT,
            "/admin/api/integrations/MAIL",
            "admin-token",
        )
        .json(&good)
        .send()
        .await
        .unwrap();
        assert_eq!(response.status(), 200);

        // Stored in the vault, sealed to host, port and account; the HTTP
        // path cannot read the row.
        let stored = admin.db.mail_vault().unwrap().unwrap();
        assert_eq!(
            (stored.host.as_str(), stored.port, stored.account.as_str()),
            ("127.0.0.1", closed, "me@example.com")
        );
        let (_, opened) = mail::Mailbox::open(&test_vault_key(), &stored).unwrap();
        assert_eq!(opened.expose(), password);
        assert!(admin.db.vault("mail").is_err());

        let shown = call(
            reqwest::Method::GET,
            "/admin/api/integrations",
            "viewer-token",
        )
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
        assert!(!shown.contains(password), "{shown}");
        let shown: serde_json::Value = serde_json::from_str(&shown).unwrap();
        let row = &shown["providers"][5];
        assert_eq!(row["id"], "mail");
        assert_eq!(row["configured"], true);
        assert_eq!(row["readable"], true);
        assert_eq!(row["host"], "127.0.0.1");
        assert_eq!(row["port"], closed);
        assert_eq!(row["account"], "me@example.com");
        assert_eq!(row["hint"], "");

        // Levels: off, read and full (replies).
        for (level, status) in [("sometimes", 400), ("full", 200), ("read", 200)] {
            let response = call(
                reqwest::Method::PUT,
                "/admin/api/integrations/permissions",
                "admin-token",
            )
            .json(&json!({ "agent": "claude", "provider": "mail", "level": level }))
            .send()
            .await
            .unwrap();
            assert_eq!(response.status(), status, "{level}");
        }
        assert_eq!(admin.db.ops_level("claude", "mail").unwrap(), "read");
        let response = call(
            reqwest::Method::PUT,
            "/admin/api/integrations/permissions",
            "viewer-token",
        )
        .json(&json!({ "agent": "claude", "provider": "mail", "level": "off" }))
        .send()
        .await
        .unwrap();
        assert_eq!(response.status(), 403);
        assert_eq!(admin.db.ops_level("claude", "mail").unwrap(), "read");

        // Test: logs in (here: fails to connect) and says so, logged as a
        // `folders` call of the administrator.
        let tested: serde_json::Value = call(
            reqwest::Method::POST,
            "/admin/api/integrations/mail/test",
            "admin-token",
        )
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
        assert_eq!(tested["ok"], false);
        // A loopback address is refused before anything connects, so Test
        // cannot be used to probe internal ports.
        assert!(
            tested["message"]
                .as_str()
                .unwrap()
                .contains("not a public one"),
            "{tested}"
        );
        let row = &admin.db.ops_log(1).unwrap()[0];
        assert_eq!(
            (
                row.provider.as_str(),
                row.method.as_str(),
                row.path.as_str()
            ),
            ("mail", "folders", "")
        );
        assert_eq!(row.outcome, "error");

        // Remove, then it is gone.
        for status in [200, 404] {
            let response = call(
                reqwest::Method::DELETE,
                "/admin/api/integrations/mail",
                "admin-token",
            )
            .send()
            .await
            .unwrap();
            assert_eq!(response.status(), status);
        }
        assert!(admin.db.mail_vault().unwrap().is_none());
        // The activity notes never carry the password.
        let activity = admin.db.activity(50).unwrap();
        assert!(activity.iter().all(|row| !row.summary.contains(password)));
    }

    #[tokio::test]
    async fn storing_a_credential_needs_the_vault() {
        let (base, _admin) = serve_with(None).await;
        let client = reqwest::Client::new();
        let response = client
            .put(format!("{base}/admin/api/integrations/github"))
            .header(header::COOKIE, format!("{COOKIE}=admin-token"))
            .json(&json!({ "secret": "valid-length-secret", "base_url": "" }))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 400);
        let body: serde_json::Value = response.json().await.unwrap();
        assert!(
            body["error"]
                .as_str()
                .is_some_and(|error| error.contains("LORE_VAULT_KEY")),
            "the error should name the variable: {body}"
        );
        // The panel says the vault is off.
        let shown: serde_json::Value = client
            .get(format!("{base}/admin/api/integrations"))
            .header(header::COOKIE, format!("{COOKIE}=viewer-token"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(shown["vault_enabled"], false);
    }

    /// A stored user with a real hash, and a live session for them under
    /// `token`.
    fn stored_user(admin: &Admin, name: &str, perms: &[&str], token: &str) -> db::User {
        let user = admin
            .db
            .add_user(&NewUser {
                username: name.into(),
                email: Some(format!("{name}@example.com")),
                password_hash: users::hash_password("a-long-password").unwrap(),
                permissions: Perms::parse(perms).unwrap(),
                created_by: "admin".into(),
            })
            .unwrap();
        sign_in(
            admin,
            token,
            SignedIn {
                username: user.username.clone(),
                user_id: Some(user.id),
                perms: user.perms(),
            },
        );
        user
    }

    fn has_session(admin: &Admin, token: &str) -> bool {
        admin.sessions().contains_key(token)
    }

    /// The session token a response sets, if it sets one.
    fn session_token_of(response: &reqwest::Response) -> Option<String> {
        response
            .headers()
            .get_all(header::SET_COOKIE)
            .iter()
            .filter_map(|value| value.to_str().ok())
            .find_map(|value| value.strip_prefix(&format!("{COOKIE}=")))
            .and_then(|rest| rest.split(';').next())
            .filter(|token| !token.is_empty())
            .map(str::to_string)
    }

    /// Makes a session look as if its sign-in was longer ago than the
    /// fresh window.
    fn make_stale(admin: &Admin, token: &str) {
        if let Some(session) = admin.sessions().get_mut(token) {
            session.authenticated_at = Instant::now()
                .checked_sub(FRESH_FOR + Duration::from_secs(1))
                .unwrap_or_else(Instant::now);
        }
    }

    async fn login(base: &str, body: serde_json::Value) -> reqwest::Response {
        reqwest::Client::new()
            .post(format!("{base}/admin/api/login"))
            .json(&body)
            .send()
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn sign_in_by_name_e_mail_or_password_alone() {
        let (base, admin) = serve().await;
        let user = stored_user(&admin, "luis", &["write"], "unused");
        stored_user(&admin, "gone", &[], "unused-2");
        admin
            .db
            .update_user(
                admin.db.user_login("gone").unwrap().unwrap().user.id,
                &UserPatch {
                    disabled: Some(true),
                    ..UserPatch::default()
                },
            )
            .unwrap();

        for (body, name, perms) in [
            (json!({ "password": "admin-password" }), "admin", 7),
            (json!({ "password": "viewer-password" }), "viewer", 0),
            (
                json!({ "username": "Admin", "password": "admin-password" }),
                "admin",
                7,
            ),
            (
                json!({ "username": "viewer", "password": "viewer-password" }),
                "viewer",
                0,
            ),
            (
                json!({ "username": "luis", "password": "a-long-password" }),
                "luis",
                1,
            ),
            (
                json!({ "username": "LUIS@example.com", "password": "a-long-password" }),
                "luis",
                1,
            ),
        ] {
            let response = login(&base, body.clone()).await;
            assert_eq!(response.status(), 200, "{body}");
            let cookie = response.headers()[header::SET_COOKIE]
                .to_str()
                .unwrap()
                .to_string();
            let answer: serde_json::Value = response.json().await.unwrap();
            assert_eq!(answer["username"], name);
            assert_eq!(answer["permissions"].as_array().unwrap().len(), perms);
            assert_eq!(answer["role"], if perms == 7 { "admin" } else { "viewer" });
            // The session endpoint says the same.
            let token = cookie.split(';').next().unwrap().to_string();
            let session: serde_json::Value = reqwest::Client::new()
                .get(format!("{base}/admin/api/session"))
                .header(header::COOKIE, token)
                .send()
                .await
                .unwrap()
                .json()
                .await
                .unwrap();
            assert_eq!(session["authenticated"], true);
            assert_eq!(session["username"], name);
            assert_eq!(session["stored"], name == "luis");
        }
        assert!(
            admin
                .db
                .user(user.id)
                .unwrap()
                .unwrap()
                .last_login_at
                .is_some()
        );

        // Wrong passwords, the built-in names swapped, an unknown user and a
        // disabled one: four failures, under the lock-out limit of five.
        for (body, status) in [
            (
                json!({ "username": "luis", "password": "wrong-password" }),
                401,
            ),
            (
                json!({ "username": "admin", "password": "viewer-password" }),
                401,
            ),
            (
                json!({ "username": "nobody", "password": "a-long-password" }),
                401,
            ),
            (
                json!({ "username": "gone", "password": "a-long-password" }),
                403,
            ),
        ] {
            let response = login(&base, body.clone()).await;
            assert_eq!(response.status(), status, "{body}");
            assert!(response.headers().get(header::SET_COOKIE).is_none());
            let text = response.text().await.unwrap();
            assert!(!text.contains("password\":"), "{text}");
        }
    }

    #[tokio::test]
    async fn avatars_are_served_and_agents_are_managed_with_the_agents_permission() {
        let (base, admin) = serve().await;
        let client = reqwest::Client::new();
        let response = client
            .get(format!("{base}/admin/avatars/nova.svg"))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 200);
        assert_eq!(response.headers()[header::CONTENT_TYPE], "image/svg+xml");
        assert!(
            response.headers()[header::CACHE_CONTROL]
                .to_str()
                .unwrap()
                .contains("max-age=31536000")
        );
        assert!(response.text().await.unwrap().starts_with("<svg"));
        for missing in ["nope.svg", "nova", "nova.png", "..%2Fadmin.svg"] {
            let response = client
                .get(format!("{base}/admin/avatars/{missing}"))
                .send()
                .await
                .unwrap();
            assert_eq!(response.status(), 404, "{missing}");
        }
        // Other pages are still never cached, nor are the scripts and
        // styles that change with a deploy (the terminal's protocol among
        // them): a reload always gets the deployed ones.
        for page in [
            "/admin",
            "/admin/app.js",
            "/admin/graph-worker.js",
            "/admin/locales.js",
            "/admin/i18n.js",
            "/admin/theme.js",
            "/admin/signin.js",
            "/admin/app.css",
            "/admin/builtin.js",
            "/admin/builtin.css",
            "/admin/bento.js",
            "/admin/bento.css",
            "/admin/galaxy.js",
            "/admin/terminal",
            "/admin/terminal.js",
            "/admin/terminal.css",
        ] {
            let response = client.get(format!("{base}{page}")).send().await.unwrap();
            assert_eq!(response.status(), 200, "{page}");
            assert_eq!(
                response.headers()[header::CACHE_CONTROL],
                "no-store",
                "{page}"
            );
        }

        let call = |method: reqwest::Method, path: &str, token: &str| {
            client
                .request(method, format!("{base}{path}"))
                .header(header::COOKIE, format!("{COOKIE}={token}"))
        };
        admin.db.execute_for_test(
            "INSERT INTO sessions (id, agent, project, title, status, started_at, last_seen_at)
                 VALUES ('s1', 'claude', 'p', 't', 'open', '2026-01-01T00:00:00Z',
                         '2026-01-01T00:00:00Z');",
        );
        // Reading: any signed-in user.
        let list: serde_json::Value =
            call(reqwest::Method::GET, "/admin/api/agents", "viewer-token")
                .send()
                .await
                .unwrap()
                .json()
                .await
                .unwrap();
        assert_eq!(list["manage"], false);
        assert_eq!(
            list["avatars"].as_array().unwrap().len(),
            crate::avatars::AVATARS.len()
        );
        let claude = &list["agents"][0];
        assert_eq!(claude["name"], "claude");
        assert_eq!(claude["env_token"], true);
        assert_eq!(claude["stats"]["open_sessions"], 1);
        // Changing: `agents` only.
        let change = json!({ "avatar": "wave", "note": "laptop", "disabled": true });
        let response = call(
            reqwest::Method::PUT,
            "/admin/api/agents/claude",
            "viewer-token",
        )
        .json(&change)
        .send()
        .await
        .unwrap();
        assert_eq!(response.status(), 403);
        for bad in [
            json!({ "avatar": "nope" }),
            json!({ "note": "x".repeat(301) }),
        ] {
            let response = call(
                reqwest::Method::PUT,
                "/admin/api/agents/claude",
                "admin-token",
            )
            .json(&bad)
            .send()
            .await
            .unwrap();
            assert_eq!(response.status(), 400, "{bad}");
        }
        let response = call(
            reqwest::Method::PUT,
            "/admin/api/agents/nobody",
            "admin-token",
        )
        .json(&change)
        .send()
        .await
        .unwrap();
        assert_eq!(response.status(), 404);
        let response = call(
            reqwest::Method::PUT,
            "/admin/api/agents/claude",
            "admin-token",
        )
        .json(&change)
        .send()
        .await
        .unwrap();
        assert_eq!(response.status(), 200);
        let row = admin.db.registry_agent("claude").unwrap().unwrap();
        assert_eq!(
            (row.avatar.as_str(), row.note.as_str(), row.disabled),
            ("wave", "laptop", true)
        );
        // Disabling closed the open session and left a note in the feed.
        let open = admin.db.sessions(Some("open"), None, 10).unwrap();
        assert!(open.is_empty());
        let feed = admin.db.activity(5).unwrap();
        assert!(
            feed.iter()
                .any(|a| a.tool == "disable" && a.summary.contains("disabled the agent claude"))
        );
        let response = call(
            reqwest::Method::PUT,
            "/admin/api/agents/claude",
            "admin-token",
        )
        .json(&json!({ "disabled": false }))
        .send()
        .await
        .unwrap();
        assert_eq!(response.status(), 200);
        assert!(
            admin
                .db
                .activity(5)
                .unwrap()
                .iter()
                .any(|a| a.tool == "enable")
        );
        // The brain's agent list carries the chosen avatar.
        let brain: serde_json::Value =
            call(reqwest::Method::GET, "/admin/api/pulse", "viewer-token")
                .send()
                .await
                .unwrap()
                .json()
                .await
                .unwrap();
        assert_eq!(brain["agents"][0]["avatar"], "wave");
        // An env-token agent has no OAuth authorization to delete.
        let response = call(
            reqwest::Method::DELETE,
            "/admin/api/agents/claude",
            "admin-token",
        )
        .send()
        .await
        .unwrap();
        assert_eq!(response.status(), 400);
        let response = call(
            reqwest::Method::POST,
            "/admin/api/agents/claude/revoke",
            "viewer-token",
        )
        .send()
        .await
        .unwrap();
        assert_eq!(response.status(), 403);
        let response = call(
            reqwest::Method::POST,
            "/admin/api/agents/claude/revoke",
            "admin-token",
        )
        .send()
        .await
        .unwrap();
        assert_eq!(response.status(), 200);
        assert!(
            admin
                .db
                .activity(5)
                .unwrap()
                .iter()
                .any(|a| a.tool == "revoke")
        );
    }

    #[tokio::test]
    async fn every_permission_guards_its_routes() {
        let extra = Router::new().route("/admin/api/unlisted", get(|| async { "open?" }));
        let (base, admin) = serve_router(Some(test_vault_key()), extra).await;
        for perm in Perm::ALL {
            stored_user(
                &admin,
                perm.id(),
                &[perm.id()],
                &format!("{}-token", perm.id()),
            );
        }
        stored_user(&admin, "reader", &[], "reader-token");
        let backup = admin.db.export().unwrap();
        let client = reqwest::Client::new();
        let call = |method: reqwest::Method, path: &str, token: &str| {
            client
                .request(method, format!("{base}{path}"))
                .header(header::COOKIE, format!("{COOKIE}={token}"))
        };
        let task = json!({ "project": "shop", "title": "t", "body": "", "assignee": "" });
        let profile = json!({ "address": "Boss", "language": "English", "agents": [] });
        let cases: Vec<(&str, reqwest::Method, &str, Option<serde_json::Value>)> = vec![
            (
                "write",
                reqwest::Method::POST,
                "/admin/api/tasks",
                Some(task),
            ),
            ("backup", reqwest::Method::GET, "/admin/api/export", None),
            (
                "restore",
                reqwest::Method::POST,
                "/admin/api/import?mode=merge",
                Some(serde_json::to_value(&backup).unwrap()),
            ),
            (
                "settings",
                reqwest::Method::PUT,
                "/admin/api/profile",
                Some(profile),
            ),
            (
                "integrations",
                reqwest::Method::PUT,
                "/admin/api/integrations/enabled",
                Some(json!({ "enabled": true })),
            ),
            ("users", reqwest::Method::GET, "/admin/api/users", None),
            (
                "agents",
                reqwest::Method::PUT,
                "/admin/api/agents/claude",
                Some(json!({ "note": "the laptop" })),
            ),
        ];
        for (perm, method, path, body) in &cases {
            for other in Perm::ALL.map(Perm::id).iter().chain(["reader"].iter()) {
                let mut request = call(method.clone(), path, &format!("{other}-token"));
                if let Some(body) = body {
                    request = request.json(body);
                }
                let status = request.send().await.unwrap().status();
                if other == perm {
                    assert_eq!(status, 200, "{perm} on {path}");
                } else {
                    assert_eq!(status, 403, "{other} on {path}");
                }
            }
        }
        // Reading needs only a session; the full backup needs `backup`.
        for path in [
            "/admin/api/brain",
            "/admin/api/board",
            "/admin/api/integrations",
        ] {
            assert_eq!(
                call(reqwest::Method::GET, path, "reader-token")
                    .send()
                    .await
                    .unwrap()
                    .status(),
                200
            );
        }
        assert_eq!(
            call(
                reqwest::Method::GET,
                "/admin/api/backup/full",
                "reader-token"
            )
            .send()
            .await
            .unwrap()
            .status(),
            403
        );
        assert_eq!(
            call(
                reqwest::Method::POST,
                "/admin/api/restore/full",
                "backup-token"
            )
            .body("x")
            .send()
            .await
            .unwrap()
            .status(),
            403
        );
        // A route nobody listed is closed, even to the built-in admin.
        let response = call(reqwest::Method::GET, "/admin/api/unlisted", "admin-token")
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 403);
        assert_eq!(
            access(&axum::http::Method::GET, "/admin/api/unlisted"),
            None
        );
        assert_eq!(
            access(&axum::http::Method::HEAD, "/admin/api/export"),
            Some(Access::Needs(Perm::Backup))
        );
        // Every route the table lists is distinct.
        for (i, (method, path, _)) in ROUTES.iter().enumerate() {
            assert!(
                !ROUTES[i + 1..]
                    .iter()
                    .any(|(m, p, _)| m == method && p == path),
                "{method} {path} listed twice"
            );
        }
    }

    #[tokio::test]
    async fn users_are_managed_with_the_users_permission() {
        let (base, admin) = serve().await;
        let me = stored_user(&admin, "boss", &["users", "write", "backup"], "boss-token");
        let client = reqwest::Client::new();
        let call = |method: reqwest::Method, path: String, token: &str| {
            client
                .request(method, format!("{base}{path}"))
                .header(header::COOKIE, format!("{COOKIE}={token}"))
        };

        // Malformed and reserved names, short passwords, unknown permissions.
        for bad in [
            json!({ "username": "admin", "password": "a-long-password" }),
            json!({ "username": "Viewer", "password": "a-long-password" }),
            json!({ "username": "x", "password": "a-long-password" }),
            json!({ "username": "has space", "password": "a-long-password" }),
            json!({ "username": "-dash", "password": "a-long-password" }),
            json!({ "username": "fine", "password": "short" }),
            json!({ "username": "fine", "email": "nope", "password": "a-long-password" }),
            json!({ "username": "fine", "password": "a-long-password", "permissions": ["root"] }),
            json!({ "username": "boss", "password": "a-long-password" }),
        ] {
            let response = call(
                reqwest::Method::POST,
                "/admin/api/users".into(),
                "boss-token",
            )
            .json(&bad)
            .send()
            .await
            .unwrap();
            assert_eq!(response.status(), 400, "{bad}");
            let text = response.text().await.unwrap();
            assert!(!text.contains("a-long-password"), "{text}");
        }

        let response = call(
            reqwest::Method::POST,
            "/admin/api/users".into(),
            "boss-token",
        )
        .json(&json!({ "username": "Ana", "email": "Ana@Example.com",
                           "password": "ana-password-1", "permissions": ["write", "backup"] }))
        .send()
        .await
        .unwrap();
        assert_eq!(response.status(), 200);
        let ana: serde_json::Value = response.json().await.unwrap();
        assert_eq!(ana["username"], "ana");
        assert_eq!(ana["email"], "ana@example.com");
        assert_eq!(ana["created_by"], "boss");
        assert!(ana.get("password_hash").is_none());
        let ana_id = ana["id"].as_i64().unwrap();

        let listed: serde_json::Value = call(
            reqwest::Method::GET,
            "/admin/api/users".into(),
            "boss-token",
        )
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
        let raw = listed.to_string();
        assert!(!raw.contains("argon2"), "a hash reached the page");
        assert_eq!(listed["users"].as_array().unwrap().len(), 2);
        assert_eq!(listed["builtin"].as_array().unwrap().len(), 2);
        assert_eq!(listed["permissions"].as_array().unwrap().len(), 7);

        // Sign Ana in twice; changing her permissions ends both sessions.
        for token in ["ana-1", "ana-2"] {
            sign_in(
                &admin,
                token,
                SignedIn {
                    username: "ana".into(),
                    user_id: Some(ana_id),
                    perms: Perms::parse(&["write", "backup"]).unwrap(),
                },
            );
        }
        let response = call(
            reqwest::Method::PUT,
            format!("/admin/api/users/{ana_id}"),
            "boss-token",
        )
        .json(&json!({ "permissions": ["write"] }))
        .send()
        .await
        .unwrap();
        assert_eq!(response.status(), 200);
        assert!(!has_session(&admin, "ana-1") && !has_session(&admin, "ana-2"));
        // An e-mail change alone keeps her sessions; a new password ends them.
        sign_in(
            &admin,
            "ana-3",
            SignedIn {
                username: "ana".into(),
                user_id: Some(ana_id),
                perms: Perms::parse(&["write"]).unwrap(),
            },
        );
        let response = call(
            reqwest::Method::PUT,
            format!("/admin/api/users/{ana_id}"),
            "boss-token",
        )
        .json(&json!({ "email": "" }))
        .send()
        .await
        .unwrap();
        assert_eq!(
            response.json::<serde_json::Value>().await.unwrap()["email"],
            serde_json::Value::Null
        );
        assert!(has_session(&admin, "ana-3"));
        let response = call(
            reqwest::Method::PUT,
            format!("/admin/api/users/{ana_id}"),
            "boss-token",
        )
        .json(&json!({ "password": "another-password" }))
        .send()
        .await
        .unwrap();
        assert_eq!(response.status(), 200);
        assert!(!has_session(&admin, "ana-3"));
        assert!(has_session(&admin, "boss-token"));
        let response = login(
            &base,
            json!({ "username": "ana", "password": "another-password" }),
        )
        .await;
        assert_eq!(response.status(), 200);

        // Self-lockout: boss cannot drop `users`, disable or delete himself.
        let mine = format!("/admin/api/users/{}", me.id);
        for body in [
            json!({ "permissions": ["write"] }),
            json!({ "disabled": true }),
        ] {
            let response = call(reqwest::Method::PUT, mine.clone(), "boss-token")
                .json(&body)
                .send()
                .await
                .unwrap();
            assert_eq!(response.status(), 400, "{body}");
        }
        let response = call(reqwest::Method::DELETE, mine.clone(), "boss-token")
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 400);
        // Dropping another permission is fine, and his session follows.
        let response = call(reqwest::Method::PUT, mine.clone(), "boss-token")
            .json(&json!({ "permissions": ["users", "write"] }))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 200);
        assert!(
            admin
                .signed_in(&{
                    let mut headers = HeaderMap::new();
                    headers.insert(
                        header::COOKIE,
                        format!("{COOKIE}=boss-token").parse().unwrap(),
                    );
                    headers
                })
                .is_some_and(
                    |user| user.perms.contains(Perm::Write) && !user.perms.contains(Perm::Backup)
                )
        );

        // Disabling and deleting Ana end her sessions.
        sign_in(
            &admin,
            "ana-4",
            SignedIn {
                username: "ana".into(),
                user_id: Some(ana_id),
                perms: Perms::none(),
            },
        );
        let response = call(
            reqwest::Method::PUT,
            format!("/admin/api/users/{ana_id}"),
            "boss-token",
        )
        .json(&json!({ "disabled": true }))
        .send()
        .await
        .unwrap();
        assert_eq!(response.status(), 200);
        assert!(!has_session(&admin, "ana-4"));
        sign_in(
            &admin,
            "ana-5",
            SignedIn {
                username: "ana".into(),
                user_id: Some(ana_id),
                perms: Perms::none(),
            },
        );
        let response = call(
            reqwest::Method::DELETE,
            format!("/admin/api/users/{ana_id}"),
            "boss-token",
        )
        .send()
        .await
        .unwrap();
        assert_eq!(response.status(), 200);
        assert!(!has_session(&admin, "ana-5"));
        assert_eq!(
            call(
                reqwest::Method::DELETE,
                format!("/admin/api/users/{ana_id}"),
                "boss-token"
            )
            .send()
            .await
            .unwrap()
            .status(),
            404
        );
        // The feed says who did what, never a password.
        let feed = admin.db.activity(50).unwrap();
        let notes: Vec<&str> = feed
            .iter()
            .filter(|row| row.tool == "users")
            .map(|row| row.summary.as_str())
            .collect();
        assert!(
            notes
                .iter()
                .any(|note| note.contains("boss added the user ana"))
        );
        assert!(
            notes
                .iter()
                .any(|note| note.contains("boss deleted the user ana"))
        );
        assert!(notes.iter().all(|note| !note.contains("another-password")));
    }

    #[tokio::test]
    async fn users_cannot_grant_or_touch_permissions_they_lack() {
        let (base, admin) = serve().await;
        stored_user(&admin, "boss", &["users"], "boss-token");
        let chief = stored_user(&admin, "chief", &["users", "integrations"], "chief-token");
        let ann = stored_user(&admin, "ann", &[], "ann-token");
        let client = reqwest::Client::new();
        let call = |method: reqwest::Method, path: String, token: &str| {
            client
                .request(method, format!("{base}{path}"))
                .header(header::COOKIE, format!("{COOKIE}={token}"))
        };
        let boss_id = admin.db.user_login("boss").unwrap().unwrap().user.id;
        let chief_path = format!("/admin/api/users/{}", chief.id);
        let ann_path = format!("/admin/api/users/{}", ann.id);
        let refused: Vec<(reqwest::Method, String, serde_json::Value)> = vec![
            // Granting what boss does not hold: to a new user, to himself,
            // to someone weaker.
            (
                reqwest::Method::POST,
                "/admin/api/users".into(),
                json!({ "username": "mole", "password": "a-long-password",
                        "permissions": ["integrations"] }),
            ),
            (
                reqwest::Method::PUT,
                format!("/admin/api/users/{boss_id}"),
                json!({ "permissions": ["users", "restore"] }),
            ),
            (
                reqwest::Method::PUT,
                ann_path.clone(),
                json!({ "permissions": ["agents"] }),
            ),
            // Touching a stronger user in any way.
            (
                reqwest::Method::PUT,
                chief_path.clone(),
                json!({ "password": "taken-over-now" }),
            ),
            (
                reqwest::Method::PUT,
                chief_path.clone(),
                json!({ "disabled": true }),
            ),
            (
                reqwest::Method::PUT,
                chief_path.clone(),
                json!({ "email": "boss@example.org" }),
            ),
            (
                reqwest::Method::PUT,
                chief_path.clone(),
                json!({ "permissions": ["users"] }),
            ),
            (reqwest::Method::DELETE, chief_path.clone(), json!({})),
        ];
        for (method, path, body) in refused {
            let mut request = call(method.clone(), path.clone(), "boss-token");
            if method != reqwest::Method::DELETE {
                request = request.json(&body);
            }
            let response = request.send().await.unwrap();
            assert_eq!(response.status(), 403, "{method} {path} {body}");
        }
        // Nothing changed.
        assert!(admin.db.user_login("mole").unwrap().is_none());
        let after = admin.db.user(chief.id).unwrap().unwrap();
        assert_eq!(after.perms(), chief.perms());
        assert!(!after.disabled && after.email == chief.email);
        assert!(has_session(&admin, "chief-token"));
        assert_eq!(
            admin.db.user(boss_id).unwrap().unwrap().perms(),
            Perms::parse(&["users"]).unwrap()
        );
        assert_eq!(
            admin.db.user(ann.id).unwrap().unwrap().perms(),
            Perms::none()
        );
        assert_eq!(
            login(
                &base,
                json!({ "username": "chief", "password": "a-long-password" })
            )
            .await
            .status(),
            200
        );
        // What boss holds he may grant, and weaker users he may change.
        let response = call(reqwest::Method::PUT, ann_path.clone(), "boss-token")
            .json(&json!({ "permissions": ["users"], "password": "fresh-new-password" }))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 200);
        // The built-in admin holds everything.
        let response = call(reqwest::Method::PUT, chief_path.clone(), "admin-token")
            .json(&json!({ "permissions": ["agents", "restore"] }))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 200);
        let response = call(reqwest::Method::DELETE, chief_path, "admin-token")
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 200);
    }

    #[tokio::test]
    async fn parallel_sign_ins_are_counted_before_the_password_is_checked() {
        let (base, admin) = serve().await;
        stored_user(&admin, "luis", &[], "luis-token");
        // Rounds of as many parallel attempts as there are Argon2 slots, so
        // only the counting can turn one away: five are checked, no more.
        let mut statuses = Vec::new();
        for _ in 0..4 {
            let round: Vec<_> = (0..ARGON_PERMITS)
                .map(|_| {
                    let base = base.clone();
                    tokio::spawn(async move {
                        login(
                            &base,
                            json!({ "username": "luis", "password": "wrong-password" }),
                        )
                        .await
                        .status()
                        .as_u16()
                    })
                })
                .collect();
            for attempt in round {
                statuses.push(attempt.await.unwrap());
            }
        }
        let checked = statuses.iter().filter(|status| **status == 401).count();
        assert_eq!(checked, 5, "{statuses:?}");
        assert!(statuses.iter().all(|status| matches!(status, 401 | 429)));
        // Still locked out, even with the right password.
        let response = login(
            &base,
            json!({ "username": "luis", "password": "a-long-password" }),
        )
        .await;
        assert_eq!(response.status(), 429);
    }

    #[tokio::test]
    async fn password_checks_wait_for_no_free_argon2_slot() {
        let (base, admin) = serve().await;
        stored_user(&admin, "luis", &[], "luis-token");
        let held = admin
            .argon
            .clone()
            .try_acquire_many_owned(ARGON_PERMITS as u32)
            .unwrap();
        let response = login(
            &base,
            json!({ "username": "luis", "password": "a-long-password" }),
        )
        .await;
        assert_eq!(response.status(), 429);
        assert!(response.headers().get(header::SET_COOKIE).is_none());
        let response = reqwest::Client::new()
            .put(format!("{base}/admin/api/password"))
            .header(header::COOKIE, format!("{COOKIE}=luis-token"))
            .json(&json!({ "current": "a-long-password", "password": "new-password-1" }))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 429);
        // The built-in passwords need no Argon2 slot.
        let response = login(&base, json!({ "password": "admin-password" })).await;
        assert_eq!(response.status(), 200);
        drop(held);
        let response = login(
            &base,
            json!({ "username": "luis", "password": "a-long-password" }),
        )
        .await;
        assert_eq!(response.status(), 200);
    }

    #[test]
    fn a_session_starts_with_the_user_as_stored_now() {
        let dir = crate::testdir::temp(format!("lore-admin-race-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let admin = Admin::new(
            Db::open(&dir.join("lore.db")).unwrap(),
            "admin-password".into(),
            None,
            None,
            false,
            Vec::new(),
            Events::new(),
            Embedder::disabled(),
            12,
            None,
            ops::Guard::default(),
        );
        let user = admin
            .db
            .add_user(&NewUser {
                username: "luis".into(),
                email: None,
                password_hash: "x".into(),
                permissions: Perms::parse(&["write", "users"]).unwrap(),
                created_by: "admin".into(),
            })
            .unwrap();
        // What the password check saw before the user was changed.
        let checked = SignedIn {
            username: "luis".into(),
            user_id: Some(user.id),
            perms: user.perms(),
        };
        admin
            .db
            .update_user(
                user.id,
                &UserPatch {
                    permissions: Some(Perms::parse(&["write"]).unwrap()),
                    ..UserPatch::default()
                },
            )
            .unwrap();
        let started = start_session(&admin, "t1", checked.clone())
            .unwrap()
            .unwrap();
        assert_eq!(started.perms, Perms::parse(&["write"]).unwrap());
        assert_eq!(
            admin.sessions().get("t1").unwrap().user.perms,
            Perms::parse(&["write"]).unwrap()
        );
        admin
            .db
            .update_user(
                user.id,
                &UserPatch {
                    disabled: Some(true),
                    ..UserPatch::default()
                },
            )
            .unwrap();
        assert!(
            start_session(&admin, "t2", checked.clone())
                .unwrap()
                .is_none()
        );
        assert!(!admin.sessions().contains_key("t2"));
        admin.db.delete_user(user.id).unwrap();
        assert!(start_session(&admin, "t3", checked).unwrap().is_none());
        // The built-in users have nothing stored to re-read.
        assert!(
            start_session(&admin, "t4", SignedIn::builtin_admin())
                .unwrap()
                .is_some()
        );
    }

    #[tokio::test]
    async fn a_restore_generation_rejects_delayed_session_and_reauth_results() {
        let (_base, admin) = serve().await;
        let stored = admin
            .db
            .add_user(&NewUser {
                username: "restore-user".into(),
                email: None,
                password_hash: "before-restore".into(),
                permissions: Perms::parse(&["write"]).unwrap(),
                created_by: "admin".into(),
            })
            .unwrap();
        let checked = SignedIn {
            username: stored.username,
            user_id: Some(stored.id),
            perms: Perms::parse(&["write"]).unwrap(),
        };
        let before = admin.auth_epoch();
        admin
            .db
            .update_user(
                stored.id,
                &UserPatch {
                    password_hash: Some("after-restore".into()),
                    ..Default::default()
                },
            )
            .unwrap();
        admin.invalidate_auth_state();
        for user in [checked, SignedIn::builtin_admin()] {
            assert!(
                start_session_with(
                    &admin,
                    before,
                    "late-proof",
                    user,
                    vec!["password"],
                    false,
                    None,
                )
                .unwrap()
                .is_none()
            );
        }
        assert!(admin.sessions().is_empty());
        assert!(
            start_session(&admin, "fresh-proof", SignedIn::builtin_admin())
                .unwrap()
                .is_some()
        );
        assert!(
            admin
                .rotate_session_at("fresh-proof", true, before)
                .is_none()
        );
        assert!(
            admin
                .rotate_session_at("fresh-proof", true, admin.auth_epoch())
                .is_some()
        );
    }

    #[tokio::test]
    async fn a_restore_generation_rejects_delayed_pending_signins_and_challenges() {
        let (_base, admin) = serve().await;
        let before = admin.auth_epoch();
        let ceremony = |epoch| security::Ceremony {
            epoch,
            challenge: [0; 32],
            kind: security::CeremonyKind::Passwordless,
            bound_to: "test-browser".into(),
            account: None,
            rp: RelyingParty {
                id: "example.com".into(),
                origin: "https://example.com".into(),
            },
            user_verification: true,
            allowed: Vec::new(),
            expires: Instant::now() + Duration::from_secs(60),
        };
        let existing = security::insert_ceremony(&admin, ceremony(before)).unwrap();
        admin.invalidate_auth_state();
        let pending = security::start_pending(
            &admin,
            before,
            "test-address",
            SignedIn::builtin_admin(),
            security::SecondFactors {
                any: true,
                totp: true,
                ..Default::default()
            },
        );
        assert_eq!(pending.status(), StatusCode::UNAUTHORIZED);
        assert!(admin.pending_map().is_empty());
        assert!(security::insert_ceremony(&admin, ceremony(before)).is_none());
        assert!(
            security::take_ceremony(&admin, &existing, Some("test-browser"), |_| true).is_none()
        );
        let current = admin.auth_epoch();
        assert!(security::insert_ceremony(&admin, ceremony(current)).is_some());
        let pending = security::start_pending(
            &admin,
            current,
            "test-address",
            SignedIn::builtin_admin(),
            security::SecondFactors {
                any: true,
                totp: true,
                ..Default::default()
            },
        );
        assert_eq!(pending.status(), StatusCode::OK);
        assert_eq!(admin.pending_map().len(), 1);
        admin.invalidate_auth_state();
        assert!(admin.pending_map().is_empty());
        assert!(admin.ceremony_map().is_empty());
    }

    #[tokio::test]
    async fn graphql_key_management_requires_full_access_and_discloses_a_key_once() {
        use reqwest::Method;
        let (base, admin) = serve().await;
        admin
            .db
            .insert(&crate::db::NewEntry {
                project: "shop".into(),
                kind: "note".into(),
                title: "Shop".into(),
                ..Default::default()
            })
            .unwrap();
        let path = "/admin/api/graphql/keys";
        let input = json!({"label":"Reports","projects":["shop"],"days":30});
        for method in [Method::GET, Method::POST] {
            let refused = send_as(method, &base, path, "viewer-token", input.clone()).await;
            assert_eq!(refused.status(), 403);
        }
        let created = send_as(Method::POST, &base, path, "admin-token", input).await;
        assert_eq!(created.status(), 200);
        assert_eq!(created.headers()["cache-control"], "no-store");
        let body: serde_json::Value = created.json().await.unwrap();
        let key = body["key"].as_str().unwrap();
        let digest = crate::oauth::token_hash(key);
        let (id, projects) = admin.db.graphql_grant(&digest).unwrap().unwrap();
        assert_eq!(projects, ["shop"]);
        let list = send_as(Method::GET, &base, path, "admin-token", json!({})).await;
        let text = list.text().await.unwrap();
        assert!(text.contains("Reports") && !text.contains(key) && !text.contains(&digest));
        let delete = format!("{path}/{id}");
        let refused = send_as(Method::DELETE, &base, &delete, "viewer-token", json!({})).await;
        assert_eq!(refused.status(), 403);
        assert!(admin.db.graphql_grant(&digest).unwrap().is_some());
        let revoked = send_as(Method::DELETE, &base, &delete, "admin-token", json!({})).await;
        assert_eq!(revoked.status(), 200);
        assert!(admin.db.graphql_grant(&digest).unwrap().is_none());
    }

    /// H11: a write from another site (a sibling subdomain included) is
    /// refused before anything happens, even with the session cookie; the
    /// page itself (same origin) and non-browser clients (no Origin) pass.
    /// Renaming a project from the page: the preview and the rename need
    /// `write` (the viewer is refused), a cross-site post is refused, and
    /// the rename moves the rows, records the feed line and the note, and
    /// leaves an alias the page can list and remove.
    #[tokio::test]
    async fn renaming_a_project_from_the_page_needs_write() {
        let (base, admin) = serve().await;
        sign_in(
            &admin,
            "writer-token",
            SignedIn {
                username: "wren".into(),
                user_id: Some(77),
                perms: Perms::parse(&["write"]).unwrap(),
            },
        );
        for title in ["one", "two"] {
            admin
                .db
                .insert(&crate::db::NewEntry {
                    project: "shop".into(),
                    kind: "update".into(),
                    title: title.into(),
                    body: "b".into(),
                    ..Default::default()
                })
                .unwrap();
        }
        admin
            .db
            .add_task(&crate::db::NewTask {
                project: "shop".into(),
                title: "t".into(),
                created_by: "codex".into(),
                ..Default::default()
            })
            .unwrap();
        let mut feed = admin.events.subscribe();
        let http = reqwest::Client::new();
        let as_user = |method: reqwest::Method, path: &str, token: &str| {
            http.request(method, format!("{base}{path}"))
                .header(header::COOKIE, format!("{COOKIE}={token}"))
                .header("sec-fetch-site", "same-origin")
        };
        let preview = "/admin/api/projects/rename?from=shop&to=store";
        let body = json!({ "from": "shop", "to": "store" });
        // The viewer: no preview, no rename, no alias removal; reading the
        // aliases is open to anyone signed in.
        for request in [
            as_user(reqwest::Method::GET, preview, "viewer-token"),
            as_user(
                reqwest::Method::POST,
                "/admin/api/projects/rename",
                "viewer-token",
            )
            .json(&body),
            as_user(
                reqwest::Method::DELETE,
                "/admin/api/projects/aliases/shop",
                "viewer-token",
            ),
        ] {
            assert_eq!(request.send().await.unwrap().status(), 403);
        }
        let response = as_user(
            reqwest::Method::GET,
            "/admin/api/projects/aliases",
            "viewer-token",
        )
        .send()
        .await
        .unwrap();
        assert_eq!(response.status(), 200);
        // The preview shows what moves.
        let response = as_user(reqwest::Method::GET, preview, "writer-token")
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 200);
        let shown: serde_json::Value = response.json().await.unwrap();
        assert_eq!(shown["moving"]["entries"], 2);
        assert_eq!(shown["moving"]["tasks"], 1);
        assert_eq!(shown["target_exists"], false);
        assert!(shown["refusal"].is_null());
        // Another site cannot post it.
        let response = http
            .post(format!("{base}/admin/api/projects/rename"))
            .header(header::COOKIE, format!("{COOKIE}=writer-token"))
            .header("sec-fetch-site", "cross-site")
            .json(&body)
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 403);
        assert_eq!(admin.db.recent(Some("shop"), None, 10).unwrap().len(), 2);
        // The writer renames it.
        let response = as_user(
            reqwest::Method::POST,
            "/admin/api/projects/rename",
            "writer-token",
        )
        .json(&body)
        .send()
        .await
        .unwrap();
        assert_eq!(response.status(), 200);
        let done: serde_json::Value = response.json().await.unwrap();
        assert_eq!(done["moved"]["entries"], 2);
        assert_eq!(done["alias_kept"], true);
        assert!(admin.db.recent(Some("shop"), None, 10).unwrap().is_empty());
        let moved = admin.db.recent(Some("store"), None, 10).unwrap();
        assert_eq!(moved.len(), 3);
        assert_eq!(moved[0].title, "project shop renamed to store by wren");
        assert_eq!(moved[0].tags, "rename");
        let activity = feed.recv().await.unwrap();
        assert_eq!(
            (activity.tool.as_str(), activity.project.as_str()),
            ("project_rename", "store")
        );
        // Again: refused, the name is an alias now.
        let response = as_user(
            reqwest::Method::POST,
            "/admin/api/projects/rename",
            "writer-token",
        )
        .json(&body)
        .send()
        .await
        .unwrap();
        assert_eq!(response.status(), 400);
        let refusal: serde_json::Value = response.json().await.unwrap();
        assert!(
            refusal["error"].as_str().unwrap().contains("alias"),
            "{refusal}"
        );
        // The alias, listed and removed.
        let listed: serde_json::Value = as_user(
            reqwest::Method::GET,
            "/admin/api/projects/aliases",
            "viewer-token",
        )
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
        assert_eq!(
            listed["aliases"],
            json!([{ "old": "shop", "project": "store" }])
        );
        assert_eq!(listed["shadowed"], json!([]));
        // The page's filters take the old name like an agent's calls do.
        for path in [
            "/admin/api/board?project=shop",
            "/admin/api/todos?project=Shop",
        ] {
            let shown: serde_json::Value = as_user(reqwest::Method::GET, path, "viewer-token")
                .send()
                .await
                .unwrap()
                .json()
                .await
                .unwrap();
            assert_eq!(
                shown["tasks"].as_array().map(Vec::len),
                Some(1),
                "{path}: {shown}"
            );
        }
        let response = as_user(
            reqwest::Method::DELETE,
            "/admin/api/projects/aliases/shop",
            "writer-token",
        )
        .send()
        .await
        .unwrap();
        assert_eq!(response.status(), 200);
        assert!(admin.db.project_aliases().unwrap().is_empty());
    }

    #[tokio::test]
    async fn cross_site_writes_are_refused_on_every_admin_route() {
        let (base, admin) = serve().await;
        let http = reqwest::Client::new();
        let cookie = format!("{COOKIE}=admin-token");
        // A full restore posted by a sibling site, as a no-cors form would.
        let response = http
            .post(format!("{base}/admin/api/restore/full"))
            .header(header::COOKIE, &cookie)
            .header(header::ORIGIN, "https://other.owner.example")
            .header("sec-fetch-site", "same-site")
            .body("not a database")
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 403);
        assert!(
            !std::fs::read_dir(admin.db.data_dir())
                .unwrap()
                .flatten()
                .any(|item| item
                    .file_name()
                    .to_string_lossy()
                    .starts_with("pre-restore-"))
        );
        // Sec-Fetch-Site alone says enough; an Origin of another host too.
        for (origin, site) in [
            (None, Some("cross-site")),
            (Some("https://evil.example"), None),
            (Some("null"), None),
        ] {
            let mut request = http
                .post(format!("{base}/admin/api/agents/someone/revoke"))
                .header(header::COOKIE, &cookie);
            if let Some(origin) = origin {
                request = request.header(header::ORIGIN, origin);
            }
            if let Some(site) = site {
                request = request.header("sec-fetch-site", site);
            }
            assert_eq!(
                request.send().await.unwrap().status(),
                403,
                "{origin:?} {site:?}"
            );
        }
        // The page's own request and a script's reach the handler.
        for origin in [Some(base.clone()), None] {
            let mut request = http
                .post(format!("{base}/admin/api/agents/someone/revoke"))
                .header(header::COOKIE, &cookie)
                .header("sec-fetch-site", "same-origin");
            if let Some(origin) = origin {
                request = request.header(header::ORIGIN, origin);
            }
            let response = request.send().await.unwrap();
            assert_ne!(response.status(), 403);
        }
        // Reading is not affected.
        let response = http
            .get(format!("{base}/admin/api/session"))
            .header(header::COOKIE, &cookie)
            .header("sec-fetch-site", "cross-site")
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 200);
    }

    #[tokio::test]
    async fn a_restore_that_fails_verification_rolls_back_and_names_the_safety_copy() {
        let (base, admin) = serve().await;
        let file = admin.db.temp_path("upload-source").unwrap();
        admin.db.snapshot_to(&file).unwrap();
        let bytes = std::fs::read(&file).unwrap();
        db::remove_database_files(&file);
        admin
            .db
            .insert(&crate::db::NewEntry {
                project: "recovery".into(),
                kind: "note".into(),
                title: "Written after the uploaded backup".into(),
                body: "must survive a failed restore".into(),
                ..Default::default()
            })
            .unwrap();
        admin
            .db
            .fail_after_load
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let response = reqwest::Client::new()
            .post(format!("{base}/admin/api/restore/full"))
            .header(header::COOKIE, format!("{COOKIE}=admin-token"))
            .body(bytes)
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 500);
        let answer: serde_json::Value = response.json().await.unwrap();
        assert_eq!(answer["check"], "rolled-back");
        let message = answer["error"].as_str().unwrap();
        assert!(!message.contains("nothing changed"), "{message}");
        let snapshot = std::fs::read_dir(admin.db.data_dir())
            .unwrap()
            .flatten()
            .map(|item| item.file_name().to_string_lossy().into_owned())
            .find(|name| name.starts_with("pre-restore-"))
            .unwrap();
        assert!(message.contains(&snapshot), "{message}");
        assert_eq!(
            admin.db.recent(Some("recovery"), None, 1).unwrap()[0].title,
            "Written after the uploaded backup"
        );
        assert!(!has_session(&admin, "admin-token"));
        assert!(!has_session(&admin, "viewer-token"));
    }

    #[tokio::test]
    async fn a_restore_ends_sessions_even_when_user_identity_and_permissions_match() {
        let (_base, admin) = serve().await;
        let user = stored_user(&admin, "unchanged-name", &["users"], "same-user-token");
        let file = admin.db.temp_path("same-user-restore").unwrap();
        admin.db.snapshot_to(&file).unwrap();
        admin
            .db
            .update_user(
                user.id,
                &UserPatch {
                    password_hash: Some(
                        users::hash_password("a-different-fixture-password").unwrap(),
                    ),
                    ..UserPatch::default()
                },
            )
            .unwrap();
        let bytes = std::fs::read(&file).unwrap();
        db::remove_database_files(&file);
        let response = full_restore(
            State(admin.clone()),
            Extension(SignedIn::builtin_admin()),
            HeaderMap::new(),
            Body::from(bytes),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            admin.db.user(user.id).unwrap().unwrap().perms(),
            user.perms()
        );
        assert!(!has_session(&admin, "same-user-token"));
        assert!(!has_session(&admin, "admin-token"));
        assert!(!has_session(&admin, "viewer-token"));
        assert!(!event_session_is_live(
            &admin,
            "same-user-token",
            &SignedIn {
                username: user.username.clone(),
                user_id: Some(user.id),
                perms: user.perms(),
            }
        ));
    }

    #[tokio::test]
    async fn a_detached_restore_keeps_its_slot_until_security_state_is_updated() {
        let (_base, admin) = serve().await;
        let path = admin.db.temp_path("detached-restore").unwrap();
        admin.db.snapshot_to(&path).unwrap();
        let marker = admin
            .db
            .insert(&crate::db::NewEntry {
                project: "after-backup".into(),
                kind: "note".into(),
                title: "Only in the current database".into(),
                body: "fixture".into(),
                ..Default::default()
            })
            .unwrap();
        // Hold finalization after the real SQLite replacement, then drop
        // its HTTP-style waiter. The job must still own the busy slot.
        let sessions = admin.sessions();
        let job = start_full_restore_job(
            admin.clone(),
            SignedIn::builtin_admin(),
            admin.try_busy().unwrap(),
            TempFile(path.clone()),
        );
        tokio::time::timeout(Duration::from_secs(5), async {
            while admin.db.get(marker.id).unwrap().is_some() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        drop(job);
        assert!(admin.try_busy().is_none());
        drop(sessions);
        tokio::time::timeout(Duration::from_secs(5), async {
            while admin.busy.load(Ordering::SeqCst) {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        assert!(!path.exists());
        assert!(!has_session(&admin, "admin-token"));
        assert!(
            admin
                .db
                .activity(10)
                .unwrap()
                .iter()
                .any(|item| item.tool == "restore")
        );
        assert!(admin.try_busy().is_some());
    }

    #[tokio::test]
    async fn an_abandoned_full_restore_upload_leaves_no_file() {
        let (_base, admin) = serve().await;
        let dir = admin.db.data_dir();
        let temp_files = || {
            std::fs::read_dir(&dir)
                .unwrap()
                .flatten()
                .filter(|item| item.file_name().to_string_lossy().starts_with(".lore-tmp-"))
                .count()
        };
        // An upload that sends one chunk and then stalls, the way a client
        // that went away looks to the handler until it is dropped.
        let (sender, receiver) = tokio::sync::mpsc::channel::<Result<Bytes, std::io::Error>>(1);
        sender
            .send(Ok(Bytes::from(vec![b'x'; 64 * 1024])))
            .await
            .unwrap();
        let body = Body::from_stream(ReceiverStream::new(receiver));
        let handler = full_restore(
            State(admin.clone()),
            Extension(SignedIn::builtin_admin()),
            HeaderMap::new(),
            body,
        );
        // The request is dropped mid-upload, as axum drops it when the
        // connection goes away.
        let dropped = tokio::time::timeout(Duration::from_millis(300), handler).await;
        assert!(dropped.is_err(), "the stalled upload finished");
        assert_eq!(temp_files(), 0, "the temporary file stayed behind");
        drop(sender);
        // And the next restore is not blocked by it.
        assert!(admin.try_busy().is_some());
    }

    #[tokio::test]
    async fn own_password_changes_need_the_current_one() {
        let (base, admin) = serve().await;
        stored_user(&admin, "luis", &[], "luis-token");
        sign_in(
            &admin,
            "luis-other",
            admin
                .signed_in(&{
                    let mut headers = HeaderMap::new();
                    headers.insert(
                        header::COOKIE,
                        format!("{COOKIE}=luis-token").parse().unwrap(),
                    );
                    headers
                })
                .unwrap(),
        );
        let client = reqwest::Client::new();
        let change = |token: &str, body: serde_json::Value| {
            client
                .put(format!("{base}/admin/api/password"))
                .header(header::COOKIE, format!("{COOKIE}={token}"))
                .json(&body)
        };
        let response = change(
            "luis-token",
            json!({ "current": "wrong-one!!", "password": "new-password-1" }),
        )
        .send()
        .await
        .unwrap();
        assert_eq!(response.status(), 400);
        let response = change(
            "luis-token",
            json!({ "current": "a-long-password", "password": "short" }),
        )
        .send()
        .await
        .unwrap();
        assert_eq!(response.status(), 400);
        // A built-in user's new password needs twelve characters.
        let response = change(
            "admin-token",
            json!({ "current": "admin-password", "password": "eleven-char" }),
        )
        .send()
        .await
        .unwrap();
        assert_eq!(response.status(), 400);
        // Not containing the user name, and not the same as before.
        for password in ["my-luis-password", "a-long-password"] {
            let response = change(
                "luis-token",
                json!({ "current": "a-long-password", "password": password }),
            )
            .send()
            .await
            .unwrap();
            assert_eq!(response.status(), 400, "{password}");
        }
        let response = change(
            "luis-token",
            json!({ "current": "a-long-password", "password": "new-password-1" }),
        )
        .send()
        .await
        .unwrap();
        assert_eq!(response.status(), 200);
        // This session moved to a new token; the others ended.
        let rotated = session_token_of(&response).unwrap();
        assert!(!has_session(&admin, "luis-token"));
        assert!(has_session(&admin, &rotated));
        assert!(!has_session(&admin, "luis-other"));
        assert_eq!(
            login(
                &base,
                json!({ "username": "luis", "password": "new-password-1" })
            )
            .await
            .status(),
            200
        );
    }

    #[tokio::test]
    async fn a_full_backup_downloads_and_restores_over_http() {
        let (source, source_admin) = serve().await;
        source_admin
            .db
            .insert(&crate::db::NewEntry {
                project: "shop".into(),
                kind: "note".into(),
                title: "Kept".into(),
                body: "in the full backup".into(),
                ..Default::default()
            })
            .unwrap();
        stored_user(&source_admin, "carried", &["users"], "carried-token");
        let client = reqwest::Client::new();
        let response = client
            .get(format!("{source}/admin/api/backup/full"))
            .header(header::COOKIE, format!("{COOKIE}=admin-token"))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 200);
        let disposition = response.headers()[header::CONTENT_DISPOSITION]
            .to_str()
            .unwrap()
            .to_string();
        assert!(
            disposition.starts_with("attachment; filename=\"lore-full-")
                && disposition.ends_with(".sqlite\"")
        );
        let file = response.bytes().await.unwrap();
        assert!(file.starts_with(b"SQLite format 3\0"));
        // The temporary copy is gone.
        let dir = source_admin.db.data_dir();
        assert!(
            std::fs::read_dir(&dir)
                .unwrap()
                .flatten()
                .all(|item| { !item.file_name().to_string_lossy().starts_with(".lore-tmp-") })
        );

        let (target, target_admin) = serve().await;
        let gone = stored_user(
            &target_admin,
            "gone",
            &Perm::ALL.map(Perm::id),
            "gone-token",
        );
        stored_user(&target_admin, "restorer", &["restore"], "restorer-token");
        let upload = |token: &str, body: Vec<u8>| {
            client
                .post(format!("{target}/admin/api/restore/full"))
                .header(header::COOKIE, format!("{COOKIE}={token}"))
                .header(header::CONTENT_TYPE, "application/octet-stream")
                .body(body)
        };
        // Refused uploads name the check and change nothing.
        for (body, check) in [
            (b"definitely not sqlite".to_vec(), "header"),
            (Vec::new(), "upload"),
        ] {
            let response = upload("admin-token", body).send().await.unwrap();
            assert_eq!(response.status(), 400);
            assert_eq!(
                response.json::<serde_json::Value>().await.unwrap()["check"],
                check
            );
        }
        assert_eq!(target_admin.db.users().unwrap().len(), 2);
        // `restore` alone is not enough for a whole database: it carries its
        // own users and tokens.
        let response = upload("restorer-token", file.to_vec())
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 403);
        assert_eq!(target_admin.db.users().unwrap().len(), 2);

        let response = upload("gone-token", file.to_vec()).send().await.unwrap();
        assert_eq!(response.status(), 200);
        let result: serde_json::Value = response.json().await.unwrap();
        assert_eq!(result["tables"]["entries"], 1);
        assert_eq!(result["tables"]["users"], 1);
        assert!(
            result["snapshot"]
                .as_str()
                .unwrap()
                .starts_with("pre-restore-")
        );
        let target_dir = target_admin.db.data_dir();
        assert!(
            target_dir
                .join(result["snapshot"].as_str().unwrap())
                .exists()
        );
        assert_eq!(
            target_admin.db.recent(None, None, 5).unwrap()[0].title,
            "Kept"
        );
        // Every account must authenticate against the restored credentials,
        // including built-in users with database-backed password/MFA state.
        assert!(!has_session(&target_admin, "gone-token"));
        assert!(!has_session(&target_admin, "admin-token"));
        assert!(!has_session(&target_admin, "viewer-token"));
        assert_eq!(result["sign_in_again"], true);
        assert!(
            target_admin
                .db
                .user(gone.id)
                .unwrap()
                .is_none_or(|user| user.username != "gone")
        );
        assert!(
            std::fs::read_dir(&target_dir)
                .unwrap()
                .flatten()
                .all(|item| { !item.file_name().to_string_lossy().starts_with(".lore-tmp-") })
        );
    }
    async fn put_json(
        base: &str,
        path: &str,
        token: &str,
        body: serde_json::Value,
    ) -> reqwest::Response {
        reqwest::Client::new()
            .put(format!("{base}{path}"))
            .header(header::COOKIE, format!("{COOKIE}={token}"))
            .json(&body)
            .send()
            .await
            .unwrap()
    }

    async fn send_as(
        method: reqwest::Method,
        base: &str,
        path: &str,
        token: &str,
        body: serde_json::Value,
    ) -> reqwest::Response {
        reqwest::Client::new()
            .request(method, format!("{base}{path}"))
            .header(header::COOKIE, format!("{COOKIE}={token}"))
            .json(&body)
            .send()
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn the_built_in_admin_changes_its_password_on_the_page_and_back() {
        let (base, admin) = serve().await;
        sign_in(&admin, "admin-other", SignedIn::builtin_admin());
        let response = put_json(
            &base,
            "/admin/api/password",
            "admin-token",
            json!({ "current": "admin-password", "password": "page-password-1" }),
        )
        .await;
        assert_eq!(response.status(), 200);
        let rotated = session_token_of(&response).unwrap();
        assert!(!has_session(&admin, "admin-token"));
        assert!(!has_session(&admin, "admin-other"));
        // The viewer stays signed in: another account.
        assert!(has_session(&admin, "viewer-token"));
        // The environment password no longer signs in; the page one does.
        let env = login(
            &base,
            json!({ "username": "admin", "password": "admin-password" }),
        )
        .await;
        assert_eq!(env.status(), 401);
        let empty = login(&base, json!({ "password": "admin-password" })).await;
        assert_eq!(empty.status(), 401);
        let page = login(
            &base,
            json!({ "username": "admin", "password": "page-password-1" }),
        )
        .await;
        assert_eq!(page.status(), 200);
        let page = login(&base, json!({ "password": "page-password-1" })).await;
        assert_eq!(page.status(), 200);
        let session: serde_json::Value = reqwest::Client::new()
            .get(format!("{base}/admin/api/session"))
            .header(header::COOKIE, format!("{COOKIE}={rotated}"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(session["username"], "admin");
        assert!(session["fresh_for"].as_u64().unwrap() > 0);

        // Going back to the environment password needs a fresh sign-in.
        make_stale(&admin, &rotated);
        let stale = send_as(
            reqwest::Method::DELETE,
            &base,
            "/admin/api/password",
            &rotated,
            json!({}),
        )
        .await;
        assert_eq!(stale.status(), 403);
        let body: serde_json::Value = stale.json().await.unwrap();
        assert_eq!(body["reauth"], true);
        sign_in(&admin, "admin-fresh", SignedIn::builtin_admin());
        let back = send_as(
            reqwest::Method::DELETE,
            &base,
            "/admin/api/password",
            "admin-fresh",
            json!({}),
        )
        .await;
        assert_eq!(back.status(), 200);
        assert!(session_token_of(&back).is_some());
        assert!(!has_session(&admin, &rotated));
        let env = login(
            &base,
            json!({ "username": "admin", "password": "admin-password" }),
        )
        .await;
        assert_eq!(env.status(), 200);
        let events = admin.db.auth_events(Some("admin"), 50).unwrap();
        let names: Vec<&str> = events.iter().map(|event| event.event.as_str()).collect();
        assert!(names.contains(&"password.changed") && names.contains(&"password.env_restored"));
        // A stored user has no environment password to go back to.
        stored_user(&admin, "luis", &[], "luis-token");
        let refused = send_as(
            reqwest::Method::DELETE,
            &base,
            "/admin/api/password",
            "luis-token",
            json!({}),
        )
        .await;
        assert_eq!(refused.status(), 400);
    }

    #[tokio::test]
    async fn the_built_in_passwords_never_overlap() {
        let (base, admin) = serve().await;
        // The viewer cannot take admin's password, environment or page.
        let response = put_json(
            &base,
            "/admin/api/password",
            "viewer-token",
            json!({ "current": "viewer-password", "password": "admin-password" }),
        )
        .await;
        assert_eq!(response.status(), 400);
        admin
            .db
            .set_builtin_password(
                ADMIN_USER,
                &users::hash_password("admin-page-pass").unwrap(),
                "admin",
            )
            .unwrap();
        let response = put_json(
            &base,
            "/admin/api/password",
            "viewer-token",
            json!({ "current": "viewer-password", "password": "admin-page-pass" }),
        )
        .await;
        assert_eq!(response.status(), 400);
        // Nor admin the viewer's.
        let response = put_json(
            &base,
            "/admin/api/builtin-users/admin/password",
            "admin-token",
            json!({ "password": "viewer-password" }),
        )
        .await;
        assert_eq!(response.status(), 400);
    }

    #[tokio::test]
    async fn who_may_set_a_built_in_password() {
        let (base, admin) = serve().await;
        stored_user(&admin, "boss", &Perm::ALL.map(Perm::id), "boss-token");
        stored_user(&admin, "clerk", &["write"], "clerk-token");
        // Admin's password: only admin itself, even for a user holding
        // every permission.
        let response = put_json(
            &base,
            "/admin/api/builtin-users/admin/password",
            "boss-token",
            json!({ "password": "taken-over-pass" }),
        )
        .await;
        assert_eq!(response.status(), 403);
        let body: serde_json::Value = response.json().await.unwrap();
        assert!(
            body["error"]
                .as_str()
                .unwrap()
                .contains("LORE_ADMIN_BREAK_GLASS")
        );
        // The viewer's: needs users.
        let response = put_json(
            &base,
            "/admin/api/builtin-users/viewer/password",
            "clerk-token",
            json!({ "password": "fresh-watch-password" }),
        )
        .await;
        assert_eq!(response.status(), 403);
        let response = put_json(
            &base,
            "/admin/api/builtin-users/nobody/password",
            "boss-token",
            json!({ "password": "fresh-watch-password" }),
        )
        .await;
        assert_eq!(response.status(), 404);
        // Fresh only.
        make_stale(&admin, "boss-token");
        let response = put_json(
            &base,
            "/admin/api/builtin-users/viewer/password",
            "boss-token",
            json!({ "password": "fresh-watch-password" }),
        )
        .await;
        assert_eq!(response.status(), 403);
        let response = put_json(
            &base,
            "/admin/api/builtin-users/viewer/password",
            "admin-token",
            json!({ "password": "fresh-watch-password" }),
        )
        .await;
        assert_eq!(response.status(), 200);
        // The viewer's sessions end; admin's do not.
        assert!(!has_session(&admin, "viewer-token"));
        assert!(has_session(&admin, "admin-token"));
        let old = login(
            &base,
            json!({ "username": "viewer", "password": "viewer-password" }),
        )
        .await;
        assert_eq!(old.status(), 401);
        let new = login(
            &base,
            json!({ "username": "viewer", "password": "fresh-watch-password" }),
        )
        .await;
        assert_eq!(new.status(), 200);
        let events = admin.db.auth_events(Some("viewer"), 10).unwrap();
        assert_eq!(events[0].event, "signin.ok");
        assert_eq!(events[1].event, "password.set_by_other");
        assert_eq!(events[1].actor, "admin");
    }

    #[tokio::test]
    async fn break_glass_lets_the_environment_admin_password_in() {
        let options = SignInOptions {
            break_glass: true,
            ..SignInOptions::default()
        };
        let (base, admin) = serve_custom(Some(test_vault_key()), Router::new(), options).await;
        admin
            .db
            .set_builtin_password(
                ADMIN_USER,
                &users::hash_password("admin-page-pass").unwrap(),
                "admin",
            )
            .unwrap();
        let response = login(
            &base,
            json!({ "username": "admin", "password": "admin-password" }),
        )
        .await;
        assert_eq!(response.status(), 200);
        let token = session_token_of(&response).unwrap();
        let body: serde_json::Value = response.json().await.unwrap();
        assert_eq!(body["break_glass"], true);
        let session: serde_json::Value = reqwest::Client::new()
            .get(format!("{base}/admin/api/session"))
            .header(header::COOKIE, format!("{COOKIE}={token}"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(session["break_glass"], true);
        let events = admin.db.auth_events(Some("admin"), 10).unwrap();
        assert!(
            events
                .iter()
                .any(|event| event.event == "signin.break_glass")
        );
        // The page password still works, without the banner.
        let response = login(
            &base,
            json!({ "username": "admin", "password": "admin-page-pass" }),
        )
        .await;
        let body: serde_json::Value = response.json().await.unwrap();
        assert_eq!(body["break_glass"], false);
        // Break-glass is admin's only: the viewer keeps its rules.
        admin
            .db
            .set_builtin_password(
                VIEWER_USER,
                &users::hash_password("viewer-page-pass").unwrap(),
                "admin",
            )
            .unwrap();
        let viewer = login(
            &base,
            json!({ "username": "viewer", "password": "viewer-password" }),
        )
        .await;
        assert_eq!(viewer.status(), 401);
    }

    #[tokio::test]
    async fn setting_another_users_password_needs_a_fresh_sign_in_and_the_rules() {
        let (base, admin) = serve().await;
        let user = stored_user(&admin, "luis", &[], "luis-token");
        make_stale(&admin, "admin-token");
        let path = format!("/admin/api/users/{}", user.id);
        let response = put_json(
            &base,
            &path,
            "admin-token",
            json!({ "password": "another-password-1" }),
        )
        .await;
        assert_eq!(response.status(), 403);
        // Other changes need no fresh sign-in.
        let response = put_json(
            &base,
            &path,
            "admin-token",
            json!({ "email": "l@example.com" }),
        )
        .await;
        assert_eq!(response.status(), 200);
        sign_in(&admin, "admin-fresh", SignedIn::builtin_admin());
        let response = put_json(
            &base,
            &path,
            "admin-fresh",
            json!({ "password": "luis-password-1" }),
        )
        .await;
        assert_eq!(response.status(), 400);
        let response = put_json(
            &base,
            &path,
            "admin-fresh",
            json!({ "password": "another-password-1" }),
        )
        .await;
        assert_eq!(response.status(), 200);
        assert!(!has_session(&admin, "luis-token"));
        let events = admin
            .db
            .auth_events(Some(&db::user_account(user.id)), 10)
            .unwrap();
        assert_eq!(events[0].event, "password.set_by_other");
    }
    /// The value of a cookie a response sets.
    fn cookie_of(response: &reqwest::Response, name: &str) -> Option<String> {
        response
            .headers()
            .get_all(header::SET_COOKIE)
            .iter()
            .filter_map(|value| value.to_str().ok())
            .find_map(|value| value.strip_prefix(&format!("{name}=")))
            .and_then(|rest| rest.split(';').next())
            .filter(|value| !value.is_empty())
            .map(str::to_string)
    }

    /// Gives an account an authenticator app; returns its key.
    fn give_totp(admin: &Admin, account: &str) -> Vec<u8> {
        let secret = crate::totp::new_secret().unwrap();
        let (nonce, sealed) = admin
            .vault
            .as_ref()
            .unwrap()
            .encrypt("totp", account, &secret);
        admin.db.set_totp(account, &nonce, &sealed, 0).unwrap();
        crate::totp::decode_secret(&secret).unwrap()
    }

    fn code_now(key: &[u8]) -> String {
        crate::totp::hotp(key, crate::totp::now() / crate::totp::PERIOD, 6)
    }

    /// Gives an account a passkey for the test server's address.
    fn give_passkey(admin: &Admin, account: &str) -> crate::webauthn::soft::Authenticator {
        let mut device = crate::webauthn::soft::Authenticator::es256();
        device.user_handle = Some(admin.db.webauthn_user_handle(account).unwrap());
        admin
            .db
            .add_credential(&db::NewCredential {
                account: account.into(),
                credential_id: device.credential_id.clone(),
                rp_id: "127.0.0.1".into(),
                public_key: device.cose_key(),
                alg: crate::webauthn::ALG_ES256,
                sign_count: 0,
                uv_initialized: true,
                backup_eligible: false,
                backup_state: false,
                discoverable: Some(true),
                transports: vec!["internal".into()],
                aaguid: vec![0; 16],
                attestation_fmt: "none".into(),
                name: "test key".into(),
            })
            .unwrap();
        device
    }

    async fn post_with(
        base: &str,
        path: &str,
        cookies: &str,
        body: serde_json::Value,
    ) -> reqwest::Response {
        reqwest::Client::new()
            .post(format!("{base}{path}"))
            .header(header::COOKIE, cookies)
            .json(&body)
            .send()
            .await
            .unwrap()
    }

    /// Signs in with a password and returns the pending cookie.
    async fn pending_for(base: &str, username: &str, password: &str) -> String {
        let response = login(base, json!({ "username": username, "password": password })).await;
        assert_eq!(response.status(), 200);
        let pending = cookie_of(&response, "lore_pending").expect("a pending sign-in");
        assert!(session_token_of(&response).is_none());
        let body: serde_json::Value = response.json().await.unwrap();
        assert_eq!(body["ok"], false);
        assert_eq!(body["second_factor"]["username"], username);
        format!("lore_pending={pending}")
    }

    fn challenge_of(options: &serde_json::Value) -> Vec<u8> {
        crate::webauthn::b64url_decode(options["publicKey"]["challenge"].as_str().unwrap()).unwrap()
    }

    #[tokio::test]
    async fn an_authenticator_app_is_asked_for_after_the_password() {
        let (base, admin) = serve().await;
        let user = stored_user(&admin, "luis", &[], "unused");
        let account = db::user_account(user.id);
        let key = give_totp(&admin, &account);
        let pending = pending_for(&base, "luis", "a-long-password").await;
        let session: serde_json::Value = reqwest::Client::new()
            .get(format!("{base}/admin/api/session"))
            .header(header::COOKIE, &pending)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(session["authenticated"], false);
        assert_eq!(session["second_factor_pending"]["methods"], json!(["totp"]));
        // A method the account does not have is refused outright.
        let response = post_with(
            &base,
            "/admin/api/login/second-factor",
            &pending,
            json!({ "method": "recovery", "code": "x" }),
        )
        .await;
        assert_eq!(response.status(), 400);
        // Five wrong codes end the pending sign-in.
        for attempt in 1..=5 {
            let response = post_with(
                &base,
                "/admin/api/login/second-factor",
                &pending,
                json!({ "method": "totp", "code": "000000" }),
            )
            .await;
            assert_eq!(response.status(), 401);
            let body: serde_json::Value = response.json().await.unwrap();
            assert_eq!(
                body["restart"].as_bool().unwrap_or(false),
                attempt == 5,
                "{attempt}"
            );
        }
        let response = post_with(
            &base,
            "/admin/api/login/second-factor",
            &pending,
            json!({ "method": "totp", "code": code_now(&key) }),
        )
        .await;
        assert_eq!(response.status(), 401);
        let body: serde_json::Value = response.json().await.unwrap();
        assert_eq!(body["restart"], true);
        // Again, with the right code.
        let pending = pending_for(&base, "luis", "a-long-password").await;
        let code = code_now(&key);
        let response = post_with(
            &base,
            "/admin/api/login/second-factor",
            &pending,
            json!({ "method": "totp", "code": code }),
        )
        .await;
        assert_eq!(response.status(), 200);
        let token = session_token_of(&response).unwrap();
        assert!(has_session(&admin, &token));
        assert_eq!(admin.sessions()[&token].methods, ["password", "totp"]);
        assert!(
            response
                .headers()
                .get_all(header::SET_COOKIE)
                .iter()
                .any(|value| value.to_str().unwrap().starts_with("lore_pending=;"))
        );
        // The same code cannot sign in twice.
        let pending = pending_for(&base, "luis", "a-long-password").await;
        let response = post_with(
            &base,
            "/admin/api/login/second-factor",
            &pending,
            json!({ "method": "totp", "code": code }),
        )
        .await;
        assert_eq!(response.status(), 401);
        let events: Vec<String> = admin
            .db
            .auth_events(Some(&account), 50)
            .unwrap()
            .into_iter()
            .map(|event| event.event)
            .collect();
        assert!(events.contains(&"signin.pending".to_string()));
        assert!(events.contains(&"signin.fail.second_factor".to_string()));
        // Cancelling drops the pending sign-in.
        let response = post_with(&base, "/admin/api/login/cancel", &pending, json!({})).await;
        assert_eq!(response.status(), 200);
        let response = post_with(
            &base,
            "/admin/api/login/second-factor",
            &pending,
            json!({ "method": "totp", "code": code_now(&key) }),
        )
        .await;
        assert_eq!(response.status(), 401);
    }

    #[tokio::test]
    async fn wrong_codes_lock_the_account_from_every_address() {
        let (base, admin) = serve().await;
        let user = stored_user(&admin, "luis", &[], "unused");
        let key = give_totp(&admin, &db::user_account(user.id));
        // Two pending sign-ins, five wrong codes each: the account's limit.
        for _ in 0..2 {
            let pending = pending_for(&base, "luis", "a-long-password").await;
            for _ in 0..5 {
                post_with(
                    &base,
                    "/admin/api/login/second-factor",
                    &pending,
                    json!({ "method": "totp", "code": "000000" }),
                )
                .await;
            }
        }
        // A third sign-in (the password limit is per address and the
        // password was right) meets the account limit even with the right
        // code.
        let pending = pending_for(&base, "luis", "a-long-password").await;
        let response = post_with(
            &base,
            "/admin/api/login/second-factor",
            &pending,
            json!({ "method": "totp", "code": code_now(&key) }),
        )
        .await;
        assert_eq!(response.status(), 429);
        assert!(response.headers().contains_key(header::RETRY_AFTER));
    }

    #[tokio::test]
    async fn a_recovery_code_signs_in_once() {
        let (base, admin) = serve().await;
        let user = stored_user(&admin, "luis", &[], "unused");
        let account = db::user_account(user.id);
        give_totp(&admin, &account);
        let (codes, hashes) = crate::totp::new_recovery_codes(&account).unwrap();
        admin.db.replace_recovery_codes(&account, &hashes).unwrap();
        // Another account's code is no code here.
        let (other, _) = crate::totp::new_recovery_codes("admin").unwrap();
        let pending = pending_for(&base, "luis", "a-long-password").await;
        let response = post_with(
            &base,
            "/admin/api/login/second-factor",
            &pending,
            json!({ "method": "recovery", "code": other[0] }),
        )
        .await;
        assert_eq!(response.status(), 401);
        let response = post_with(
            &base,
            "/admin/api/login/second-factor",
            &pending,
            json!({ "method": "recovery", "code": codes[3].to_uppercase().replace('-', " ") }),
        )
        .await;
        assert_eq!(response.status(), 200);
        let body: serde_json::Value = response.json().await.unwrap();
        assert_eq!(body["recovery_left"], 9);
        let pending = pending_for(&base, "luis", "a-long-password").await;
        let response = post_with(
            &base,
            "/admin/api/login/second-factor",
            &pending,
            json!({ "method": "recovery", "code": codes[3] }),
        )
        .await;
        assert_eq!(response.status(), 401);
    }

    #[tokio::test]
    async fn a_passkey_serves_as_the_second_step() {
        let (base, admin) = serve().await;
        let user = stored_user(&admin, "luis", &[], "unused");
        let account = db::user_account(user.id);
        let mut device = give_passkey(&admin, &account);
        let pending = pending_for(&base, "luis", "a-long-password").await;
        let options: serde_json::Value = post_with(
            &base,
            "/admin/api/login/second-factor/passkey-options",
            &pending,
            json!({}),
        )
        .await
        .json()
        .await
        .unwrap();
        assert_eq!(options["publicKey"]["userVerification"], "preferred");
        assert_eq!(options["publicKey"]["rpId"], "127.0.0.1");
        assert_eq!(
            options["publicKey"]["allowCredentials"][0]["id"],
            crate::webauthn::b64url_encode(&device.credential_id)
        );
        // User presence alone is enough for a second step.
        let answer = device.assert(
            &challenge_of(&options),
            &base,
            "127.0.0.1",
            crate::webauthn::soft::Flags::UP,
        );
        // Another pending sign-in cannot use this challenge.
        let other = pending_for(&base, "luis", "a-long-password").await;
        let response = post_with(
            &base,
            "/admin/api/login/second-factor",
            &other,
            json!({ "method": "passkey", "ceremony": options["ceremony"], "credential": answer }),
        )
        .await;
        assert_eq!(response.status(), 401);
        // And a challenge is single use: it went with that attempt.
        let response = post_with(
            &base,
            "/admin/api/login/second-factor",
            &pending,
            json!({ "method": "passkey", "ceremony": options["ceremony"], "credential": answer }),
        )
        .await;
        assert_eq!(response.status(), 401);
        let options: serde_json::Value = post_with(
            &base,
            "/admin/api/login/second-factor/passkey-options",
            &pending,
            json!({}),
        )
        .await
        .json()
        .await
        .unwrap();
        let answer = device.assert(
            &challenge_of(&options),
            &base,
            "127.0.0.1",
            crate::webauthn::soft::Flags::UP,
        );
        let response = post_with(
            &base,
            "/admin/api/login/second-factor",
            &pending,
            json!({ "method": "passkey", "ceremony": options["ceremony"], "credential": answer }),
        )
        .await;
        assert_eq!(response.status(), 200);
        let token = session_token_of(&response).unwrap();
        assert_eq!(admin.sessions()[&token].methods, ["password", "passkey"]);
        assert!(
            admin.db.credentials(&account).unwrap()[0]
                .last_used_at
                .is_some()
        );
    }

    #[tokio::test]
    async fn a_passkey_alone_signs_in_with_user_verification() {
        let (base, admin) = serve().await;
        let user = stored_user(&admin, "luis", &["write"], "unused");
        let account = db::user_account(user.id);
        let mut device = give_passkey(&admin, &account);
        let options_for = || async {
            let response =
                post_with(&base, "/admin/api/login/passkey/options", "", json!({})).await;
            assert_eq!(response.status(), 200);
            let binding = cookie_of(&response, "lore_webauthn").unwrap();
            let options: serde_json::Value = response.json().await.unwrap();
            assert_eq!(options["publicKey"]["userVerification"], "required");
            assert_eq!(options["publicKey"]["allowCredentials"], json!([]));
            (format!("lore_webauthn={binding}"), options)
        };
        // Without user verification: refused.
        let (binding, options) = options_for().await;
        let answer = device.assert(
            &challenge_of(&options),
            &base,
            "127.0.0.1",
            crate::webauthn::soft::Flags::UP,
        );
        let response = post_with(
            &base,
            "/admin/api/login/passkey",
            &binding,
            json!({ "ceremony": options["ceremony"], "credential": answer }),
        )
        .await;
        assert_eq!(response.status(), 401);
        let body: serde_json::Value = response.json().await.unwrap();
        assert_eq!(body["error"], security::PASSKEY_REFUSED);
        // Bound to the browser that asked: another cookie cannot finish it.
        let (_, options) = options_for().await;
        let answer = device.assert(
            &challenge_of(&options),
            &base,
            "127.0.0.1",
            crate::webauthn::soft::Flags::UP_UV,
        );
        let response = post_with(
            &base,
            "/admin/api/login/passkey",
            "lore_webauthn=someone-else",
            json!({ "ceremony": options["ceremony"], "credential": answer }),
        )
        .await;
        assert_eq!(response.status(), 401);
        // With user verification: signed in, as the stored user.
        let (binding, options) = options_for().await;
        let answer = device.assert(
            &challenge_of(&options),
            &base,
            "127.0.0.1",
            crate::webauthn::soft::Flags::UP_UV,
        );
        let response = post_with(
            &base,
            "/admin/api/login/passkey",
            &binding,
            json!({ "ceremony": options["ceremony"], "credential": answer }),
        )
        .await;
        assert_eq!(response.status(), 200);
        let token = session_token_of(&response).unwrap();
        let body: serde_json::Value = response.json().await.unwrap();
        assert_eq!(body["username"], "luis");
        assert_eq!(admin.sessions()[&token].methods, ["passkey-uv"]);
        // The same answer again: the challenge is gone.
        let response = post_with(
            &base,
            "/admin/api/login/passkey",
            &binding,
            json!({ "ceremony": options["ceremony"], "credential": answer }),
        )
        .await;
        assert_eq!(response.status(), 401);
        // A disabled user is told so.
        admin
            .db
            .update_user(
                user.id,
                &UserPatch {
                    disabled: Some(true),
                    ..UserPatch::default()
                },
            )
            .unwrap();
        let (binding, options) = options_for().await;
        let answer = device.assert(
            &challenge_of(&options),
            &base,
            "127.0.0.1",
            crate::webauthn::soft::Flags::UP_UV,
        );
        let response = post_with(
            &base,
            "/admin/api/login/passkey",
            &binding,
            json!({ "ceremony": options["ceremony"], "credential": answer }),
        )
        .await;
        assert_eq!(response.status(), 403);
    }

    #[tokio::test]
    async fn a_user_changed_between_the_steps_is_refused() {
        let (base, admin) = serve().await;
        let user = stored_user(&admin, "luis", &[], "unused");
        let account = db::user_account(user.id);
        let key = give_totp(&admin, &account);
        let pending = pending_for(&base, "luis", "a-long-password").await;
        admin
            .db
            .update_user(
                user.id,
                &UserPatch {
                    disabled: Some(true),
                    ..UserPatch::default()
                },
            )
            .unwrap();
        let response = post_with(
            &base,
            "/admin/api/login/second-factor",
            &pending,
            json!({ "method": "totp", "code": code_now(&key) }),
        )
        .await;
        assert_eq!(response.status(), 403);
        // An administrator resetting the user ends the pending sign-in too.
        admin
            .db
            .update_user(
                user.id,
                &UserPatch {
                    disabled: Some(false),
                    ..UserPatch::default()
                },
            )
            .unwrap();
        let pending = pending_for(&base, "luis", "a-long-password").await;
        admin.end_sessions_of(user.id, None, None);
        let response = post_with(
            &base,
            "/admin/api/login/second-factor",
            &pending,
            json!({ "method": "totp", "code": code_now(&key) }),
        )
        .await;
        assert_eq!(response.status(), 401);
    }

    #[tokio::test]
    async fn an_unreadable_app_refuses_the_password_alone() {
        // The secret was stored under another vault key: sign-in fails
        // closed, offering nothing it can check.
        let (base, admin) = serve().await;
        let user = stored_user(&admin, "luis", &[], "unused");
        let account = db::user_account(user.id);
        let other = VaultKey::from_env_value(&"cd".repeat(32)).unwrap().unwrap();
        let (nonce, sealed) = other.encrypt("totp", &account, &crate::totp::new_secret().unwrap());
        admin.db.set_totp(&account, &nonce, &sealed, 0).unwrap();
        let response = login(
            &base,
            json!({ "username": "luis", "password": "a-long-password" }),
        )
        .await;
        // Nothing usable here: refused, never a session or a pending step.
        assert_eq!(response.status(), 403);
        assert!(session_token_of(&response).is_none());
        assert!(cookie_of(&response, "lore_pending").is_none());
        let body: serde_json::Value = response.json().await.unwrap();
        assert!(
            body["error"]
                .as_str()
                .unwrap()
                .contains("cannot be checked at this address")
        );
    }

    #[tokio::test]
    async fn gateway_bell_only_returns_actionable_requests_to_managers() {
        let (base, admin) = serve_configured(
            None,
            Router::new(),
            SignInOptions::default(),
            None,
            Admin::with_gateway,
        )
        .await;
        let path = "/admin/api/gateway/notifications";
        assert_eq!(
            get_as(&base, path, "").await.status(),
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            get_as(&base, path, "viewer-token").await.status(),
            StatusCode::FORBIDDEN
        );
        // Exercise the two local inboxes without needing a relay or live peers.
        let db = rusqlite::Connection::open(admin.db.data_dir().join("gateway-node.sqlite")).unwrap();
        db.execute_batch(
            "INSERT INTO capability_notices
                (id,peer,alias,inbound,package,capabilities,hours,state,until) VALUES
                ('one','peer','First',1,'null','[]',2,'pending',unixepoch()+3600),
                ('sent','peer','Sent',0,'null','[]',1,'pending',unixepoch()+3600),
                ('old','peer','Expired',1,'null','[]',1,'pending',unixepoch()-60);
             INSERT INTO notifications
                (id,peer,alias,inbound,template,scopes,hours,state,until) VALUES
                ('two','peer','Second',1,'null','[]',1,'pending',unixepoch()+3600),
                ('done','peer','Approved',1,'null','[]',1,'approved',unixepoch()+3600);",
        )
        .unwrap();
        drop(db);
        let response = get_as(&base, path, "admin-token").await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response.json::<serde_json::Value>().await.unwrap(),
            json!([
                {"id":"one","kind":"access","alias":"First","hours":2},
                {"id":"two","kind":"text","alias":"Second","hours":1}
            ])
        );
        let page = get_as(&base, "/admin/gateway", "admin-token").await.text().await.unwrap();
        assert!(page.contains("Connect to a Gateway"));
        assert!(page.contains("Host a Gateway"));
        assert!(page.contains(">Standalone</span>"));
        assert!(!page.contains(">Create invitation</button>"));
        assert!(page.contains(r#"id="notifications-access-one""#));
        assert!(page.contains(r#"id="notifications-text-two""#));
    }

    #[tokio::test]
    async fn gateway_forms_keep_their_same_origin_header() {
        let (base, _) = serve().await;
        for (path, expected) in [("/admin", "no-referrer"), ("/admin/gateway", "same-origin")] {
            let response = get_as(&base, path, "admin-token").await;
            assert_eq!(response.status(), StatusCode::OK);
            assert_eq!(response.headers()[header::REFERRER_POLICY], expected);
        }
    }

    #[tokio::test]
    async fn every_write_route_refuses_a_cross_site_request() {
        let (base, _admin) = serve().await;
        let http = reqwest::Client::new();
        for (method, path, _) in ROUTES
            .iter()
            .chain(builtin::ROUTES)
            .chain(aistatus::ROUTES)
            .chain(gateway::ROUTES)
            .chain(whatsapp::ROUTES)
        {
            if *method == "GET" {
                continue;
            }
            let url = format!(
                "{base}{}",
                path.replace("{id}", "1")
                    .replace("{name}", "x")
                    .replace("{provider}", "github")
                    .replace("{file}", "x")
            );
            let response = http
                .request(reqwest::Method::from_bytes(method.as_bytes()).unwrap(), url)
                .header(header::COOKIE, format!("{COOKIE}=admin-token"))
                .header("sec-fetch-site", "cross-site")
                .json(&json!({}))
                .send()
                .await
                .unwrap();
            assert_eq!(response.status(), 403, "{method} {path}");
        }
    }
    async fn get_as(base: &str, path: &str, token: &str) -> reqwest::Response {
        reqwest::Client::new()
            .get(format!("{base}{path}"))
            .header(header::COOKIE, format!("{COOKIE}={token}"))
            .send()
            .await
            .unwrap()
    }

    /// Registers a passkey over HTTP for the session `token`; returns the
    /// device, the response body and the rotated token.
    async fn register_passkey(
        base: &str,
        token: &str,
        name: &str,
        flags: crate::webauthn::soft::Flags,
    ) -> (
        crate::webauthn::soft::Authenticator,
        serde_json::Value,
        String,
    ) {
        let options = send_as(
            reqwest::Method::POST,
            base,
            "/admin/api/security/passkeys/options",
            token,
            json!({ "name": name }),
        )
        .await;
        assert_eq!(options.status(), 200);
        let options: serde_json::Value = options.json().await.unwrap();
        let public = &options["publicKey"];
        assert_eq!(public["rp"]["id"], "127.0.0.1");
        assert_eq!(public["authenticatorSelection"]["residentKey"], "preferred");
        assert_eq!(public["attestation"], "none");
        assert_eq!(public["pubKeyCredParams"].as_array().unwrap().len(), 3);
        let mut device = crate::webauthn::soft::Authenticator::es256();
        device.user_handle = crate::webauthn::b64url_decode(public["user"]["id"].as_str().unwrap());
        let answer = device.register(&challenge_of(&options), base, "127.0.0.1", flags);
        let response = send_as(
            reqwest::Method::POST,
            base,
            "/admin/api/security/passkeys",
            token,
            json!({ "ceremony": options["ceremony"], "credential": answer }),
        )
        .await;
        assert_eq!(response.status(), 200);
        let rotated = session_token_of(&response).unwrap();
        (device, response.json().await.unwrap(), rotated)
    }

    #[tokio::test]
    async fn passkeys_are_added_renamed_and_removed_from_the_profile() {
        let (base, admin) = serve().await;
        let user = stored_user(&admin, "luis", &[], "luis-token");
        let account = db::user_account(user.id);
        let luis = admin.sessions()["luis-token"].user.clone();
        sign_in(&admin, "luis-other", luis);
        let (mut device, body, token) = register_passkey(
            &base,
            "luis-token",
            "Laptop",
            crate::webauthn::soft::Flags::UP_UV,
        )
        .await;
        assert_eq!(body["passkey"]["name"], "Laptop");
        assert_eq!(body["passkey"]["usable_here"], true);
        assert_eq!(body["passkey"]["passwordless"], true);
        // The first factor comes with ten recovery codes; sessions rotate.
        assert_eq!(body["recovery_codes"].as_array().unwrap().len(), 10);
        assert!(!has_session(&admin, "luis-token"));
        assert!(!has_session(&admin, "luis-other"));
        assert!(has_session(&admin, &token));
        // The same authenticator again is refused (and was excluded).
        let options: serde_json::Value = send_as(
            reqwest::Method::POST,
            &base,
            "/admin/api/security/passkeys/options",
            &token,
            json!({ "name": "Again" }),
        )
        .await
        .json()
        .await
        .unwrap();
        assert_eq!(
            options["publicKey"]["excludeCredentials"][0]["id"],
            crate::webauthn::b64url_encode(&device.credential_id)
        );
        let answer = device.register(
            &challenge_of(&options),
            &base,
            "127.0.0.1",
            crate::webauthn::soft::Flags::UP_UV,
        );
        let response = send_as(
            reqwest::Method::POST,
            &base,
            "/admin/api/security/passkeys",
            &token,
            json!({ "ceremony": options["ceremony"], "credential": answer }),
        )
        .await;
        assert_eq!(response.status(), 409);
        // A second passkey brings no new codes.
        let (_, body, token) =
            register_passkey(&base, &token, "Key", crate::webauthn::soft::Flags::UP).await;
        assert!(body.get("recovery_codes").is_none());
        // The Security section lists them.
        let security: serde_json::Value = get_as(&base, "/admin/api/security", &token)
            .await
            .json()
            .await
            .unwrap();
        assert_eq!(security["passkeys"].as_array().unwrap().len(), 2);
        assert_eq!(security["recovery"]["left"], 10);
        assert_eq!(security["second_factor_required"], true);
        assert_eq!(security["password"]["source"], "stored");
        assert_eq!(security["rp_id"], "127.0.0.1");
        let id = security["passkeys"][0]["id"].as_i64().unwrap();
        // Renaming needs no fresh sign-in.
        make_stale(&admin, &token);
        let response = put_json(
            &base,
            &format!("/admin/api/security/passkeys/{id}"),
            &token,
            json!({ "name": "Work laptop" }),
        )
        .await;
        assert_eq!(response.status(), 200);
        let response = put_json(
            &base,
            &format!("/admin/api/security/passkeys/{id}"),
            &token,
            json!({ "name": "" }),
        )
        .await;
        assert_eq!(response.status(), 400);
        // Removing does.
        let path = format!("/admin/api/security/passkeys/{id}");
        let response = send_as(reqwest::Method::DELETE, &base, &path, &token, json!({})).await;
        assert_eq!(response.status(), 403);
        // The registered passkey confirms it is you (user verification).
        let options: serde_json::Value = send_as(
            reqwest::Method::POST,
            &base,
            "/admin/api/security/reauth/options",
            &token,
            json!({}),
        )
        .await
        .json()
        .await
        .unwrap();
        assert_eq!(options["publicKey"]["userVerification"], "required");
        let answer = device.assert(
            &challenge_of(&options),
            &base,
            "127.0.0.1",
            crate::webauthn::soft::Flags::UP_UV,
        );
        let response = send_as(
            reqwest::Method::POST,
            &base,
            "/admin/api/security/reauth",
            &token,
            json!({ "ceremony": options["ceremony"], "credential": answer }),
        )
        .await;
        assert_eq!(response.status(), 200);
        let token = session_token_of(&response).unwrap();
        let response = send_as(reqwest::Method::DELETE, &base, &path, &token, json!({})).await;
        assert_eq!(response.status(), 200);
        let token = session_token_of(&response).unwrap();
        let other = admin.db.credentials(&account).unwrap()[0].id;
        let response = send_as(
            reqwest::Method::DELETE,
            &base,
            &format!("/admin/api/security/passkeys/{other}"),
            &token,
            json!({}),
        )
        .await;
        assert_eq!(response.status(), 200);
        // The last factor took the recovery codes with it.
        assert_eq!(admin.db.recovery_remaining(&account).unwrap(), (0, 0));
        let events: Vec<String> = admin
            .db
            .auth_events(Some(&account), 50)
            .unwrap()
            .into_iter()
            .map(|e| e.event)
            .collect();
        for event in [
            "passkey.added",
            "passkey.renamed",
            "passkey.removed",
            "reauth.ok",
            "recovery.generated",
        ] {
            assert!(events.contains(&event.to_string()), "{event}");
        }
    }

    #[tokio::test]
    async fn an_authenticator_app_is_set_up_with_a_confirming_code() {
        let (base, admin) = serve().await;
        let user = stored_user(&admin, "luis", &[], "luis-token");
        let account = db::user_account(user.id);
        let response = send_as(
            reqwest::Method::POST,
            &base,
            "/admin/api/security/totp/setup",
            "luis-token",
            json!({}),
        )
        .await;
        assert_eq!(response.status(), 200);
        let setup: serde_json::Value = response.json().await.unwrap();
        assert!(
            setup["qr"]
                .as_str()
                .unwrap()
                .starts_with("data:image/svg+xml;base64,")
        );
        assert!(
            setup["uri"]
                .as_str()
                .unwrap()
                .starts_with("otpauth://totp/lore%20%28127.0.0.1%29:luis?secret=")
        );
        let key = crate::totp::decode_secret(setup["secret"].as_str().unwrap()).unwrap();
        let response = send_as(
            reqwest::Method::POST,
            &base,
            "/admin/api/security/totp/confirm",
            "luis-token",
            json!({ "code": "000000" }),
        )
        .await;
        assert_eq!(response.status(), 400);
        let code = code_now(&key);
        let response = send_as(
            reqwest::Method::POST,
            &base,
            "/admin/api/security/totp/confirm",
            "luis-token",
            json!({ "code": code }),
        )
        .await;
        assert_eq!(response.status(), 200);
        let token = session_token_of(&response).unwrap();
        let body: serde_json::Value = response.json().await.unwrap();
        assert_eq!(body["recovery_codes"].as_array().unwrap().len(), 10);
        // A second setup while one is enabled is refused.
        let response = send_as(
            reqwest::Method::POST,
            &base,
            "/admin/api/security/totp/setup",
            &token,
            json!({}),
        )
        .await;
        assert_eq!(response.status(), 409);
        // The confirming code cannot sign in; the next step's code can.
        let pending = pending_for(&base, "luis", "a-long-password").await;
        let response = post_with(
            &base,
            "/admin/api/login/second-factor",
            &pending,
            json!({ "method": "totp", "code": code }),
        )
        .await;
        assert_eq!(response.status(), 401);
        let next = crate::totp::hotp(&key, crate::totp::now() / crate::totp::PERIOD + 1, 6);
        let response = post_with(
            &base,
            "/admin/api/login/second-factor",
            &pending,
            json!({ "method": "totp", "code": next }),
        )
        .await;
        assert_eq!(response.status(), 200);
        // The secret is stored sealed, never in clear.
        let row = admin.db.totp(&account).unwrap().unwrap();
        let secret = setup["secret"].as_str().unwrap().replace(' ', "");
        assert!(!String::from_utf8_lossy(&row.secret).contains(&secret));
        // New recovery codes replace the old ones.
        let response = send_as(
            reqwest::Method::POST,
            &base,
            "/admin/api/security/recovery-codes",
            &token,
            json!({}),
        )
        .await;
        assert_eq!(response.status(), 200);
        let token = session_token_of(&response).unwrap();
        let response = send_as(
            reqwest::Method::DELETE,
            &base,
            "/admin/api/security/totp",
            &token,
            json!({}),
        )
        .await;
        assert_eq!(response.status(), 200);
        assert!(admin.db.totp(&account).unwrap().is_none());
        assert_eq!(admin.db.recovery_remaining(&account).unwrap(), (0, 0));
        let token = session_token_of(&response).unwrap();
        let response = send_as(
            reqwest::Method::POST,
            &base,
            "/admin/api/security/recovery-codes",
            &token,
            json!({}),
        )
        .await;
        assert_eq!(response.status(), 409);
    }

    #[tokio::test]
    async fn whatsapp_admin_settings_contacts_and_messages_work_and_seal_deepseek_key() {
        // Saving a key must discover the models available to that key. Run
        // the real provider adapter against a local fixture, without a
        // WhatsApp process or an external provider account.
        let models = Router::new().route("/models", axum::routing::get(|headers: HeaderMap| async move {
            assert_eq!(headers[header::AUTHORIZATION], "Bearer sk-test-deepseek-wa-key-7890"); // lore:allow-secret (fake test value)
            Json(json!({"data": [{"id": "deepseek-flash"}]}))
        }));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let models_url = format!("http://{}/models", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, models).await.unwrap(); });
        let (base, admin) = serve_configured(
            Some(test_vault_key()), Router::new(), SignInOptions::default(), None,
            |admin| {
                let hub = crate::whatsapp::WhatsappHub::new(
                    admin.db.clone(), admin.db.data_dir(), admin.events.clone(),
                    admin.vault.clone(), admin.guard.clone(), crate::whatsapp::EnvFallbacks::default(),
                ).with_test_models_url(models_url);
                admin.with_whatsapp(hub)
            },
        ).await;
        sign_in(&admin, "wa-admin", SignedIn::builtin_admin());

        // Save personal phone + DeepSeek API key.
        let res = send_as(
            reqwest::Method::PUT,
            &base,
            "/admin/api/whatsapp/settings",
            "wa-admin",
            json!({
                "enabled": true,
                "assistant_enabled": true,
                "owner_phone": "+90 000 222 3344",
                "deepseek_model": "deepseek-v4-flash",
                "deepseek_key": "sk-test-deepseek-wa-key-7890", // lore:allow-secret (fake test value)
                "system_prompt": "Her zaman Türkçe yanıt ver."
            }),
        )
        .await;
        assert_eq!(res.status(), 200);

        // The canonical vault owns the only encrypted copy; WhatsApp stores
        // a reference and the legacy credential columns remain empty.
        let selected = admin.db.model_key_selection("whatsapp", "deepseek").unwrap().flatten().unwrap();
        let stored_key = admin.db.model_key(&selected).unwrap().unwrap();
        assert!(!stored_key.nonce.is_empty());
        assert!(!String::from_utf8_lossy(&stored_key.secret).contains("sk-test-deepseek-wa-key-7890")); // lore:allow-secret (fake test value)
        assert_eq!(crate::modelkeys::open(admin.vault.as_ref().unwrap(), &stored_key).unwrap().expose(), "sk-test-deepseek-wa-key-7890"); // lore:allow-secret (fake test value)
        let settings = admin.db.whatsapp_settings().unwrap();
        assert!(settings.secret.is_empty() && settings.secret_nonce.is_empty());

        // Save and list a contact in Rehber.
        let res = send_as(
            reqwest::Method::POST,
            &base,
            "/admin/api/whatsapp/contacts",
            "wa-admin",
            json!({
                "phone": "+900008889900",
                "name": "Ayşe Demir",
                "tags": "ekip",
                "notes": "Proje yöneticisi"
            }),
        )
        .await;
        assert_eq!(res.status(), 200);

        // Overview returns normalized owner_phone, normalized `deepseek-flash`,
        // key hint `7890`, and NEVER exposes the raw API key!
        let res = get_as(&base, "/admin/api/whatsapp", "wa-admin").await;
        assert_eq!(res.status(), 200);
        let raw = res.text().await.unwrap();
        assert!(!raw.contains("sk-test-deepseek-wa-key-7890"), "{raw}"); // lore:allow-secret (fake test value)
        let body: serde_json::Value = serde_json::from_str(&raw).unwrap();
        assert_eq!(body["settings"]["owner_phone"], "+900002223344");
        assert_eq!(body["settings"]["deepseek_model"], "deepseek-flash");
        assert_eq!(body["settings"]["has_deepseek_key"], true);
        assert_eq!(body["settings"]["deepseek_hint"], "7890");
        assert_eq!(body["contacts"][0]["name"], "Ayşe Demir");

        // Delete contact.
        let res = send_as(
            reqwest::Method::POST,
            &base,
            "/admin/api/whatsapp/contacts/delete",
            "wa-admin",
            json!({ "phone": "+900008889900" }),
        )
        .await;
        assert_eq!(res.status(), 200);
        let del: serde_json::Value = res.json().await.unwrap();
        assert_eq!(del["deleted"], true);

        // "This is me" on a message whose number WhatsApp hid: the sender's
        // @lid becomes the owner's, the personal number stays.
        let record = |msg_id: &str, direction: &str, phone: &str, lid: &str| {
            admin
                .db
                .record_whatsapp_message(&crate::db::NewWhatsappMessage {
                    msg_id: msg_id.into(),
                    chat_jid: if phone.is_empty() {
                        lid.into()
                    } else {
                        format!("{}@s.whatsapp.net", &phone[1..])
                    },
                    phone: phone.into(),
                    direction: direction.into(),
                    sender_phone: if direction == "in" {
                        phone.into()
                    } else {
                        String::new()
                    },
                    sender_lid: lid.into(),
                    push_name: "Ben".into(),
                    is_group: false,
                    body: "naber".into(),
                    media_kind: String::new(),
                    reply_to_id: String::new(),
                    source: "whatsapp".into(),
                    timestamp: "2026-11-29T21:15:45Z".into(),
                })
                .unwrap();
            admin
                .db
                .whatsapp_messages(&crate::db::WhatsappMessageFilter {
                    limit: 50,
                    ..Default::default()
                })
                .unwrap()
                .into_iter()
                .find(|m| m.msg_id == msg_id)
                .unwrap()
                .id
        };
        let mark = |id: i64| {
            send_as(
                reqwest::Method::POST,
                &base,
                "/admin/api/whatsapp/owner",
                "wa-admin",
                json!({ "id": id }),
            )
        };
        let hidden = record("LID-1", "in", "", "4455667788@lid");
        assert_eq!(mark(hidden).await.status(), 200);
        let settings = admin.db.whatsapp_settings().unwrap();
        assert_eq!(settings.owner_lid, "4455667788@lid");
        assert_eq!(settings.owner_phone, "+900002223344");

        // An outgoing message names no one.
        let out = record("OUT-1", "out", "+900008889900", "");
        assert_eq!(mark(out).await.status(), 400);

        // A sender whose number is known becomes the personal number, and
        // the old @lid address goes with the old number.
        let known = record("PN-1", "in", "+900007776655", "");
        assert_eq!(mark(known).await.status(), 200);
        let settings = admin.db.whatsapp_settings().unwrap();
        assert_eq!(settings.owner_phone, "+900007776655");
        assert_eq!(settings.owner_lid, "");

        // The confirmation password: one word, kept only as a hash.
        let password = |value: &str| {
            send_as(
                reqwest::Method::POST,
                &base,
                "/admin/api/whatsapp/password",
                "wa-admin",
                json!({ "password": value }),
            )
        };
        assert_eq!(password("kisa").await.status(), 400);
        assert_eq!(password("iki kelime").await.status(), 400);
        assert_eq!(password("gizli-sifre-42").await.status(), 200);
        let hash = admin.db.whatsapp_settings().unwrap().pin_hash;
        assert!(hash.starts_with("$argon2") && !hash.contains("gizli"));
        assert!(crate::users::verify_password("gizli-sifre-42", &hash));
        let overview: serde_json::Value = get_as(&base, "/admin/api/whatsapp", "wa-admin")
            .await
            .json()
            .await
            .unwrap();
        assert_eq!(overview["settings"]["has_password"], true);
        assert!(!overview.to_string().contains("argon2"));
        assert_eq!(password("").await.status(), 200);
        assert!(admin.db.whatsapp_settings().unwrap().pin_hash.is_empty());
    }

    #[tokio::test]
    async fn the_authenticator_app_needs_the_vault() {
        let (base, _admin) = serve_with(None).await;
        let response = send_as(
            reqwest::Method::POST,
            &base,
            "/admin/api/security/totp/setup",
            "admin-token",
            json!({}),
        )
        .await;
        assert_eq!(response.status(), 409);
        let body: serde_json::Value = response.json().await.unwrap();
        assert!(body["error"].as_str().unwrap().contains("LORE_VAULT_KEY"));
    }

    #[tokio::test]
    async fn a_stored_database_password_never_follows_a_new_address() {
        let (base, admin) = serve().await;
        sign_in(&admin, "admin-db", SignedIn::builtin_admin());
        let response = send_as(
            reqwest::Method::POST,
            &base,
            "/admin/api/databases",
            "admin-db",
            json!({ "name": "shop", "kind": "postgres", "host": "10.0.1.5", "username": "app",
                    "password": "stored-db-password-1", "database": "shop" }),
        )
        .await;
        assert_eq!(response.status(), 200);
        let body: serde_json::Value = response.json().await.unwrap();
        assert!(!body.to_string().contains("stored-db-password-1"));
        let id = body["connection"]["id"].as_i64().unwrap();
        let path = format!("/admin/api/databases/{id}");
        let edit = |host: &str, port: u16, extra: serde_json::Value| {
            let mut form = json!({ "name": "shop", "kind": "postgres", "host": host, "port": port,
                                   "username": "app", "database": "shop" });
            for (k, v) in extra.as_object().unwrap() {
                form[k] = v.clone();
            }
            form
        };
        // Notes or user may change without the password.
        let response = send_as(
            reqwest::Method::PUT,
            &base,
            &path,
            "admin-db",
            edit("10.0.1.5", 5432, json!({"notes": "n"})),
        )
        .await;
        assert_eq!(response.status(), 200);
        // A new host or port without the password is refused…
        for (host, port, extra) in [
            ("203.0.113.9", 5432, json!({})),
            ("10.0.1.5", 6543, json!({})),
            ("10.0.1.5", 5432, json!({"tls": true})),
        ] {
            let response = send_as(
                reqwest::Method::PUT,
                &base,
                &path,
                "admin-db",
                edit(host, port, extra),
            )
            .await;
            assert_eq!(response.status(), 400, "{host}:{port}");
            let body: serde_json::Value = response.json().await.unwrap();
            assert!(
                body["error"].as_str().unwrap().contains("password again"),
                "{body}"
            );
        }
        // …and allowed with it, or with the password removed.
        let response = send_as(
            reqwest::Method::PUT,
            &base,
            &path,
            "admin-db",
            edit(
                "203.0.113.9",
                5432,
                json!({"password": "another-password-1"}),
            ),
        )
        .await;
        assert_eq!(response.status(), 200);
        let response = send_as(
            reqwest::Method::PUT,
            &base,
            &path,
            "admin-db",
            edit("203.0.113.10", 5432, json!({"clear_password": true})),
        )
        .await;
        assert_eq!(response.status(), 200);
        let body: serde_json::Value = response.json().await.unwrap();
        assert_eq!(body["connection"]["has_password"], false);
    }

    /// Wallets: a key goes in (import) and out (export) only with a fresh
    /// sign-in, deleting needs one and the typed name, export needs every
    /// permission and is never cached, and no list or log carries a key.
    #[tokio::test]
    async fn wallet_keys_need_a_fresh_sign_in_and_never_leak() {
        let (base, admin) = serve().await;
        let hardhat = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80"; // lore:allow-secret (fake test value)
        sign_in(&admin, "admin-w", SignedIn::builtin_admin());
        // Creating needs no fresh sign-in; the answer has no key.
        let response = send_as(reqwest::Method::POST, &base, "/admin/api/wallets", "admin-w", json!({"name": "base hot", "chain": "evm"})).await;
        assert_eq!(response.status(), 200);
        let created: serde_json::Value = response.json().await.unwrap();
        let sol = send_as(reqwest::Method::POST, &base, "/admin/api/wallets", "admin-w", json!({"name": "sol", "chain": "solana"})).await;
        assert_eq!(sol.status(), 200);
        // A stale session may not import, export or delete, nor switch
        // agents' signing on.
        make_stale(&admin, "admin-w");
        let id = created["wallet"]["id"].as_i64().unwrap();
        for (method, path, body) in [
            (reqwest::Method::POST, "/admin/api/wallets/import".to_string(), json!({"name": "hh", "chain": "evm", "secret": hardhat})),
            (reqwest::Method::POST, format!("/admin/api/wallets/{id}/export"), json!({})),
            (reqwest::Method::DELETE, format!("/admin/api/wallets/{id}"), json!({"confirm_name": "base hot"})),
            (reqwest::Method::PUT, "/admin/api/wallets/enabled".to_string(), json!({"enabled": true})),
        ] {
            let response = send_as(method.clone(), &base, &path, "admin-w", body).await;
            assert_eq!(response.status(), 403, "{method} {path}");
            let body: serde_json::Value = response.json().await.unwrap();
            assert_eq!(body["reauth"], true, "{method} {path}");
        }
        // Switching off needs none.
        let off = send_as(reqwest::Method::PUT, &base, "/admin/api/wallets/enabled", "admin-w", json!({"enabled": false})).await;
        assert_eq!(off.status(), 200);
        // Fresh again: import, export (no-store), rename, delete.
        sign_in(&admin, "admin-w", SignedIn::builtin_admin());
        let imported = send_as(reqwest::Method::POST, &base, "/admin/api/wallets/import", "admin-w", json!({"name": "hh", "chain": "evm", "secret": hardhat})).await;
        assert_eq!(imported.status(), 200);
        let imported: serde_json::Value = imported.json().await.unwrap();
        assert_eq!(imported["wallet"]["address"], "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266");
        assert!(!imported.to_string().contains(&hardhat[2..]));
        // The same key twice is refused; a bad key's error does not echo it.
        let again = send_as(reqwest::Method::POST, &base, "/admin/api/wallets/import", "admin-w", json!({"name": "hh2", "chain": "evm", "secret": hardhat})).await;
        assert_eq!(again.status(), 409);
        let bad = send_as(reqwest::Method::POST, &base, "/admin/api/wallets/import", "admin-w", json!({"name": "x", "chain": "evm", "secret": "0x1234deadbeef"})).await; // lore:allow-secret (fake test value)
        assert_eq!(bad.status(), 400);
        assert!(!bad.text().await.unwrap().contains("1234deadbeef"));
        let hh = imported["wallet"]["id"].as_i64().unwrap();
        let export = send_as(reqwest::Method::POST, &base, &format!("/admin/api/wallets/{hh}/export"), "admin-w", json!({})).await;
        assert_eq!(export.status(), 200);
        assert!(export.headers()[header::CACHE_CONTROL].to_str().unwrap().contains("no-store"));
        let export: serde_json::Value = export.json().await.unwrap();
        assert_eq!(export["forms"][0]["key"], hardhat);
        // A user with integrations but not every permission may not export.
        stored_user(&admin, "ops", &["integrations"], "ops-token");
        let refused = send_as(reqwest::Method::POST, &base, &format!("/admin/api/wallets/{hh}/export"), "ops-token", json!({})).await;
        assert_eq!(refused.status(), 403);
        // Renamed, agents find it by the new name.
        let renamed = send_as(reqwest::Method::PUT, &base, &format!("/admin/api/wallets/{hh}"), "admin-w", json!({"name": "Treasury"})).await;
        assert_eq!(renamed.status(), 200);
        assert_eq!(admin.db.wallet_by_reference("treasury").unwrap().unwrap().info.id, hh);
        // The list and the log never carry a key.
        let list = send_as(reqwest::Method::GET, &base, "/admin/api/wallets", "admin-w", json!({})).await.text().await.unwrap();
        let log = send_as(reqwest::Method::GET, &base, "/admin/api/wallets/events", "admin-w", json!({})).await.text().await.unwrap();
        for text in [&list, &log] {
            assert!(!text.contains(&hardhat[2..]), "{text}");
            assert!(!text.contains("secret"), "{text}");
        }
        assert!(log.contains("\"export\""));
        // Deleting needs the exact name.
        let wrong = send_as(reqwest::Method::DELETE, &base, &format!("/admin/api/wallets/{hh}"), "admin-w", json!({"confirm_name": "treasury"})).await;
        assert_eq!(wrong.status(), 400);
        let gone = send_as(reqwest::Method::DELETE, &base, &format!("/admin/api/wallets/{hh}"), "admin-w", json!({"confirm_name": "Treasury"})).await;
        assert_eq!(gone.status(), 200);
        assert!(admin.db.wallet(hh).unwrap().is_none());
        // A wallets level of full needs a fresh sign-in too; off does not.
        make_stale(&admin, "admin-w");
        let level = send_as(reqwest::Method::PUT, &base, "/admin/api/integrations/permissions", "admin-w", json!({"agent": "codex", "provider": "wallets", "level": "full"})).await;
        assert_eq!(level.status(), 403);
        let level = send_as(reqwest::Method::PUT, &base, "/admin/api/integrations/permissions", "admin-w", json!({"agent": "codex", "provider": "wallets", "level": "off"})).await;
        assert_eq!(level.status(), 200);
    }

    #[tokio::test]
    async fn every_fresh_route_asks_to_confirm_and_reauth_makes_it_fresh() {
        let (base, admin) = serve().await;
        let user = stored_user(&admin, "luis", &Perm::ALL.map(Perm::id), "luis-token");
        let account = db::user_account(user.id);
        let key = give_totp(&admin, &account);
        let (codes, hashes) = crate::totp::new_recovery_codes(&account).unwrap();
        admin.db.replace_recovery_codes(&account, &hashes).unwrap();
        make_stale(&admin, "luis-token");
        for (method, path) in FRESH_ROUTES
            .iter()
            .chain(databases::FRESH_ROUTES)
            .chain(whatsapp::FRESH_ROUTES)
            .chain(wallets::FRESH_ROUTES)
        {
            let path = path.replace("{id}", "1").replace("{name}", "viewer");
            let response = send_as(
                reqwest::Method::from_bytes(method.as_bytes()).unwrap(),
                &base,
                &path,
                "luis-token",
                json!({}),
            )
            .await;
            assert_eq!(response.status(), 403, "{method} {path}");
            let body: serde_json::Value = response.json().await.unwrap_or_default();
            assert_eq!(body["reauth"], true, "{method} {path}");
        }
        // A read or write grant on a database needs a fresh sign-in; off
        // does not.
        let response = send_as(
            reqwest::Method::PUT,
            &base,
            "/admin/api/databases/1/access",
            "luis-token",
            json!({ "agent": "codex", "level": "write" }),
        )
        .await;
        assert_eq!(response.status(), 403);
        let response = send_as(
            reqwest::Method::PUT,
            &base,
            "/admin/api/databases/1/access",
            "luis-token",
            json!({ "agent": "codex", "level": "read" }),
        )
        .await;
        assert_eq!(response.status(), 403);
        let response = send_as(
            reqwest::Method::PUT,
            &base,
            "/admin/api/databases/1/access",
            "luis-token",
            json!({ "agent": "codex", "level": "off" }),
        )
        .await;
        assert_eq!(
            response.status(),
            404,
            "no connection 1, but no reauth either"
        );
        // The password alone does not confirm an account with a second step.
        let response = send_as(
            reqwest::Method::POST,
            &base,
            "/admin/api/security/reauth",
            "luis-token",
            json!({ "password": "a-long-password" }),
        )
        .await;
        assert_eq!(response.status(), 400);
        let response = send_as(
            reqwest::Method::POST,
            &base,
            "/admin/api/security/reauth",
            "luis-token",
            json!({ "password": "wrong-password", "code": code_now(&key) }),
        )
        .await;
        assert_eq!(response.status(), 400);
        let response = send_as(
            reqwest::Method::POST,
            &base,
            "/admin/api/security/reauth",
            "luis-token",
            json!({ "password": "a-long-password", "code": code_now(&key) }),
        )
        .await;
        assert_eq!(response.status(), 200);
        let token = session_token_of(&response).unwrap();
        assert!(!has_session(&admin, "luis-token"));
        let body: serde_json::Value = response.json().await.unwrap();
        assert_eq!(body["fresh_for"], 600);
        let response = send_as(
            reqwest::Method::POST,
            &base,
            "/admin/api/security/recovery-codes",
            &token,
            json!({}),
        )
        .await;
        assert_eq!(response.status(), 200);
        // A recovery code confirms too.
        let token = session_token_of(&response).unwrap();
        make_stale(&admin, &token);
        let codes: Vec<String> = codes;
        let response = send_as(
            reqwest::Method::POST,
            &base,
            "/admin/api/security/reauth",
            &token,
            json!({ "password": "a-long-password", "recovery_code": codes[0] }),
        )
        .await;
        // The old codes were replaced a moment ago.
        assert_eq!(response.status(), 400);
        let mut fresh_codes = Vec::new();
        let (shown, hashes) = crate::totp::new_recovery_codes(&account).unwrap();
        admin.db.replace_recovery_codes(&account, &hashes).unwrap();
        fresh_codes.extend(shown);
        // The per-address limit (5 per 15 minutes) counts these attempts;
        // start from a clean slate for the last one.
        admin.logins.reset("127.0.0.1");
        let response = send_as(
            reqwest::Method::POST,
            &base,
            "/admin/api/security/reauth",
            &token,
            json!({ "password": "a-long-password", "recovery_code": fresh_codes[0] }),
        )
        .await;
        assert_eq!(response.status(), 200);
        // An account without a second factor confirms with its password.
        stored_user(&admin, "plain", &[], "plain-token");
        make_stale(&admin, "plain-token");
        let response = send_as(
            reqwest::Method::POST,
            &base,
            "/admin/api/security/reauth",
            "plain-token",
            json!({ "password": "a-long-password" }),
        )
        .await;
        assert_eq!(response.status(), 200);
    }

    #[tokio::test]
    async fn second_factors_are_reset_by_someone_who_may_manage_the_user() {
        let (base, admin) = serve().await;
        let clerk = stored_user(&admin, "clerk", &["write"], "clerk-token");
        let boss = stored_user(&admin, "boss", &["users", "write"], "boss-token");
        let chief = stored_user(&admin, "chief", &Perm::ALL.map(Perm::id), "chief-token");
        for user in [&clerk, &chief] {
            give_totp(&admin, &db::user_account(user.id));
        }
        give_totp(&admin, "admin");
        // The users list shows who has what.
        let list: serde_json::Value = get_as(&base, "/admin/api/users", "boss-token")
            .await
            .json()
            .await
            .unwrap();
        let clerk_row = list["users"]
            .as_array()
            .unwrap()
            .iter()
            .find(|u| u["username"] == "clerk")
            .unwrap()
            .clone();
        assert_eq!(clerk_row["second_factors"]["totp"], true);
        assert_eq!(list["builtin"][0]["password_source"], "environment");
        assert_eq!(list["builtin"][0]["second_factors"]["totp"], true);
        let reset = |id: i64| format!("/admin/api/users/{id}/second-factors");
        // A stronger user: refused.
        let response = send_as(
            reqwest::Method::DELETE,
            &base,
            &reset(chief.id),
            "boss-token",
            json!({}),
        )
        .await;
        assert_eq!(response.status(), 403);
        // Yourself: in your own Security section.
        let response = send_as(
            reqwest::Method::DELETE,
            &base,
            &reset(boss.id),
            "boss-token",
            json!({}),
        )
        .await;
        assert_eq!(response.status(), 400);
        // A weaker user: done, and their sessions end.
        let response = send_as(
            reqwest::Method::DELETE,
            &base,
            &reset(clerk.id),
            "boss-token",
            json!({}),
        )
        .await;
        assert_eq!(response.status(), 200);
        assert!(!has_session(&admin, "clerk-token"));
        assert!(
            admin
                .db
                .totp(&db::user_account(clerk.id))
                .unwrap()
                .is_none()
        );
        let events = admin
            .db
            .auth_events(Some(&db::user_account(clerk.id)), 5)
            .unwrap();
        assert_eq!(
            (events[0].event.as_str(), events[0].actor.as_str()),
            ("second_factors.reset", "boss")
        );
        // The built-in admin's: only admin itself.
        let response = send_as(
            reqwest::Method::DELETE,
            &base,
            "/admin/api/builtin-users/admin/second-factors",
            "chief-token",
            json!({}),
        )
        .await;
        assert_eq!(response.status(), 403);
        let response = send_as(
            reqwest::Method::DELETE,
            &base,
            "/admin/api/builtin-users/admin/second-factors",
            "admin-token",
            json!({}),
        )
        .await;
        assert_eq!(response.status(), 200);
        assert!(admin.db.totp("admin").unwrap().is_none());
        // The sign-in log is readable with `users`.
        let response = get_as(&base, "/admin/api/auth-events?limit=500", "boss-token").await;
        assert_eq!(response.status(), 200);
        let response = get_as(&base, "/admin/api/auth-events", "clerk-token").await;
        assert_eq!(response.status(), 401);
    }

    #[tokio::test]
    async fn a_full_restore_brings_the_backups_credentials() {
        let (source, source_admin) = serve().await;
        source_admin
            .db
            .set_builtin_password(
                ADMIN_USER,
                &users::hash_password("admin-page-pass").unwrap(),
                "admin",
            )
            .unwrap();
        give_totp(&source_admin, "admin");
        let client = reqwest::Client::new();
        let file = get_as(&source, "/admin/api/backup/full", "admin-token")
            .await
            .bytes()
            .await
            .unwrap()
            .to_vec();
        let (target, target_admin) = serve().await;
        let upload = |body: Vec<u8>| {
            client
                .post(format!("{target}/admin/api/restore/full"))
                .header(header::COOKIE, format!("{COOKIE}=admin-token"))
                .header(header::CONTENT_TYPE, "application/octet-stream")
                .body(body)
                .send()
        };
        // A pending sign-in on the target, cleared by the restore.
        target_admin
            .db
            .replace_recovery_codes("admin", &["x".into()])
            .unwrap();
        let pending = pending_for(&target, "admin", "admin-password").await;
        let response = upload(file.clone()).await.unwrap();
        assert_eq!(response.status(), 200);
        assert!(target_admin.pending_map().is_empty());
        let _ = pending;
        // The backup's page password and app came with it.
        let env = login(
            &target,
            json!({ "username": "admin", "password": "admin-password" }),
        )
        .await;
        assert_eq!(env.status(), 401);
        let page = login(
            &target,
            json!({ "username": "admin", "password": "admin-page-pass" }),
        )
        .await;
        let body: serde_json::Value = page.json().await.unwrap();
        assert_eq!(body["second_factor"]["methods"], json!(["totp"]));
        // A backup from before schema 10 has none: the environment
        // password signs in again, without a second step.
        let path = crate::testdir::temp(format!("lore-old-backup-{}.sqlite", std::process::id()));
        std::fs::write(&path, &file).unwrap();
        {
            let conn = rusqlite::Connection::open(&path).unwrap();
            conn.execute_batch(
                "DROP TABLE builtin_passwords; DROP TABLE webauthn_users;
                 DROP TABLE webauthn_credentials; DROP TABLE totp_secrets;
                 DROP TABLE recovery_codes; DROP TABLE auth_events;
                 UPDATE meta SET value = '9' WHERE key = 'schema_version';",
            )
            .unwrap();
        }
        let old = std::fs::read(&path).unwrap();
        let _ = std::fs::remove_file(&path);
        sign_in(&target_admin, "admin-token", SignedIn::builtin_admin());
        let response = upload(old).await.unwrap();
        assert_eq!(response.status(), 200);
        let env = login(
            &target,
            json!({ "username": "admin", "password": "admin-password" }),
        )
        .await;
        assert_eq!(env.status(), 200);
        let body: serde_json::Value = env.json().await.unwrap();
        assert_eq!(body["ok"], true);
        assert!(target_admin.db.totp("admin").unwrap().is_none());
    }
    #[test]
    fn the_sign_in_pages_have_no_inline_script_or_style() {
        let consent = include_str!("../assets/consent.html");
        for (name, page) in [("admin.html", PAGE), ("consent.html", consent)] {
            assert!(!page.contains(" style="), "{name} has a style attribute");
            assert!(!page.contains("<style"), "{name} has a style element");
            for script in page.split("<script").skip(1) {
                assert!(
                    script.trim_start().starts_with("src=\"/admin/"),
                    "{name}: inline script"
                );
            }
            // The second-step card, the same on both pages, and the shared
            // script before the page's own.
            for id in [
                "second-factor",
                "sf-passkey",
                "sf-code",
                "sf-recovery",
                "sf-cancel",
                "passkey-button",
            ] {
                assert!(page.contains(&format!("id=\"{id}\"")), "{name} lacks #{id}");
            }
            let shared = page.find("/admin/signin.js").unwrap();
            let own = page
                .find("/admin/app.js")
                .or_else(|| page.find("/admin/consent.js"))
                .unwrap();
            assert!(shared < own, "{name} loads signin.js too late");
        }
        for script in [SCRIPT, SIGNIN_SCRIPT, CONSENT_SCRIPT, UNLOCK_SCRIPT] {
            assert!(!script.contains("innerHTML") && !script.contains("insertAdjacentHTML"));
        }
    }
    /// The admin router with reCAPTCHA on, verified at `verify_url`.
    async fn serve_with_captcha(verify_url: &str) -> String {
        static SERVERS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let dir = crate::testdir::temp(format!(
            "lore-captcha-test-{}-{}",
            std::process::id(),
            SERVERS.fetch_add(1, Ordering::SeqCst)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let admin = Arc::new(
            Admin::new(
                Db::open(&dir.join("lore.db")).unwrap(),
                "admin-password".into(),
                None,
                Some(Recaptcha {
                    site_key: "site".into(),
                    secret: "secret".into(),
                    min_score: 0.5,
                }),
                false,
                vec![],
                Events::new(),
                Embedder::disabled(),
                12,
                None,
                ops::Guard::default(),
            )
            .with_recaptcha_verify_url(verify_url),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let app = router(admin);
        tokio::spawn(async move {
            axum::serve(
                listener,
                app.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await
            .unwrap();
        });
        base
    }

    #[tokio::test]
    async fn an_unreachable_recaptcha_is_named_and_tried_twice() {
        // Nothing listens on port 1: both tries fail, and the answer says
        // what happened instead of blaming the user.
        let base = serve_with_captcha("http://127.0.0.1:1/siteverify").await;
        let response = login(
            &base,
            json!({ "username": "admin", "password": "admin-password", "captcha": "t" }),
        )
        .await;
        assert_eq!(response.status(), 503);
        let body: serde_json::Value = response.json().await.unwrap();
        assert_eq!(
            body["error"],
            "The sign-in check could not reach Google's reCAPTCHA service; try again."
        );
        // A verifier that fails once, then answers: the second try passes.
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counted = calls.clone();
        let verifier = Router::new().route(
            "/siteverify",
            post(move || {
                let counted = counted.clone();
                async move {
                    if counted.fetch_add(1, Ordering::SeqCst) == 0 {
                        StatusCode::BAD_GATEWAY.into_response()
                    } else {
                        Json(json!({ "success": true, "score": 0.9, "action": "login" }))
                            .into_response()
                    }
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/siteverify", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, verifier).await.unwrap() });
        let base = serve_with_captcha(&url).await;
        let response = login(
            &base,
            json!({ "username": "admin", "password": "admin-password", "captcha": "t" }),
        )
        .await;
        assert_eq!(response.status(), 200);
        assert_eq!(calls.load(Ordering::SeqCst), 2);
        // A token Google refuses is still "looked automated".
        let refusing = Router::new().route(
            "/siteverify",
            post(|| async { Json(json!({ "success": false })) }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/siteverify", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, refusing).await.unwrap() });
        let base = serve_with_captcha(&url).await;
        let response = login(
            &base,
            json!({ "username": "admin", "password": "admin-password", "captcha": "t" }),
        )
        .await;
        assert_eq!(response.status(), 403);
        let body: serde_json::Value = response.json().await.unwrap();
        assert_eq!(body["error"], "The request looked automated. Try again.");
    }
    // Attack tests of the security review of 2026-11-28, turned around:
    // each asserts that the attack now fails.

    /// Sends `count` wrong app codes at once with one pending cookie.
    async fn parallel_wrong_codes(base: &str, pending: &str, count: u32, offset: u32) -> Vec<u16> {
        let client = reqwest::Client::new();
        let mut handles = Vec::new();
        for i in 0..count {
            let client = client.clone();
            let url = format!("{base}/admin/api/login/second-factor");
            let pending = pending.to_string();
            handles.push(tokio::spawn(async move {
                client
                    .post(url)
                    .header(header::COOKIE, pending)
                    .json(
                        &json!({ "method": "totp", "code": format!("{:06}", 100000 + offset + i) }),
                    )
                    .send()
                    .await
                    .map(|r| r.status().as_u16())
                    .unwrap_or(0)
            }));
        }
        let mut statuses = Vec::new();
        for handle in handles {
            statuses.push(handle.await.unwrap());
        }
        statuses
    }

    fn codes_checked(admin: &Admin, account: &str) -> usize {
        admin
            .db
            .auth_events(Some(account), 5000)
            .unwrap()
            .into_iter()
            .filter(|event| event.event == "signin.fail.second_factor")
            .count()
    }

    #[tokio::test]
    async fn parallel_code_guesses_are_counted_before_they_are_checked() {
        let (base, admin) = serve().await;
        let user = stored_user(&admin, "luis", &[], "unused");
        let account = db::user_account(user.id);
        give_totp(&admin, &account);
        // 400 wrong codes at once on one pending sign-in: at most five are
        // checked.
        let pending = pending_for(&base, "luis", "a-long-password").await;
        let statuses = parallel_wrong_codes(&base, &pending, 400, 0).await;
        assert!(
            statuses
                .iter()
                .all(|status| *status == 401 || *status == 429),
            "{statuses:?}"
        );
        let checked = codes_checked(&admin, &account);
        assert!(
            checked <= 5,
            "{checked} codes checked on one pending sign-in"
        );
        // More pending sign-ins at once: at most ten per account and window.
        let mut pendings = Vec::new();
        for _ in 0..3 {
            pendings.push(pending_for(&base, "luis", "a-long-password").await);
        }
        let mut attacks = Vec::new();
        for (n, pending) in pendings.iter().enumerate() {
            let (base, pending) = (base.clone(), pending.clone());
            attacks.push(tokio::spawn(async move {
                parallel_wrong_codes(&base, &pending, 100, 1000 * (n as u32 + 1)).await
            }));
        }
        for attack in attacks {
            attack.await.unwrap();
        }
        let checked = codes_checked(&admin, &account);
        assert!(
            checked <= 10,
            "{checked} codes checked for one account in one window"
        );
    }

    #[tokio::test]
    async fn reauth_attempts_count_on_the_session() {
        let (base, admin) = serve().await;
        let user = stored_user(&admin, "luis", &[], "luis-token");
        let account = db::user_account(user.id);
        let key = give_totp(&admin, &account);
        // Five wrong confirmations (the address limit cleared in between, as
        // with many addresses) use up this session's limit.
        for n in 0..5 {
            admin.logins.reset("127.0.0.1");
            let response = send_as(
                reqwest::Method::POST,
                &base,
                "/admin/api/security/reauth",
                "luis-token",
                json!({ "password": "a-long-password", "code": format!("{:06}", 200000 + n) }),
            )
            .await;
            assert_eq!(response.status(), 400);
        }
        admin.logins.reset("127.0.0.1");
        let response = send_as(
            reqwest::Method::POST,
            &base,
            "/admin/api/security/reauth",
            "luis-token",
            json!({ "password": "a-long-password", "code": code_now(&key) }),
        )
        .await;
        assert_eq!(response.status(), 429);
    }

    #[tokio::test]
    async fn a_passkey_for_another_host_still_asks_for_a_second_step() {
        let (base, admin) = serve().await;
        let user = stored_user(&admin, "luis", &[], "unused");
        // A passkey made at 127.0.0.1, no recovery code.
        give_passkey(&admin, &db::user_account(user.id));
        // The same server under another host name: refused, not a session.
        let other = base.replace("127.0.0.1", "localhost");
        let response = login(
            &other,
            json!({ "username": "luis", "password": "a-long-password" }),
        )
        .await;
        assert_eq!(response.status(), 403);
        assert!(session_token_of(&response).is_none());
        let body: serde_json::Value = response.json().await.unwrap();
        assert!(
            body["error"].as_str().unwrap().contains("127.0.0.1"),
            "{body}"
        );
        // At the passkey's own host it asks for the second step.
        let response = login(
            &base,
            json!({ "username": "luis", "password": "a-long-password" }),
        )
        .await;
        assert!(session_token_of(&response).is_none());
        assert!(cookie_of(&response, "lore_pending").is_some());
    }

    #[tokio::test]
    async fn a_stale_session_cannot_add_change_or_delete_users() {
        let (base, admin) = serve().await;
        give_totp(&admin, "admin");
        let victim = stored_user(&admin, "victim", &["write"], "victim-token");
        make_stale(&admin, "admin-token");
        let response = send_as(reqwest::Method::POST, &base, "/admin/api/users", "admin-token",
            json!({ "username": "mallory", "email": "", "password": "mallory-password-1",
                "permissions": ["write","backup","restore","settings","integrations","agents","users"] })).await;
        assert_eq!(response.status(), 403);
        let body: serde_json::Value = response.json().await.unwrap();
        assert_eq!(body["reauth"], true);
        let response = login(
            &base,
            json!({ "username": "mallory", "password": "mallory-password-1" }),
        )
        .await;
        assert!(session_token_of(&response).is_none());
        let path = format!("/admin/api/users/{}", victim.id);
        for body in [
            json!({ "permissions": ["write", "users"] }),
            json!({ "disabled": true }),
        ] {
            let response = put_json(&base, &path, "admin-token", body.clone()).await;
            assert_eq!(response.status(), 403, "{body}");
        }
        let response = send_as(
            reqwest::Method::DELETE,
            &base,
            &path,
            "admin-token",
            json!({}),
        )
        .await;
        assert_eq!(response.status(), 403);
        // The full backup download too.
        let response = get_as(&base, "/admin/api/backup/full", "admin-token").await;
        assert_eq!(response.status(), 403);
        assert!(
            admin
                .db
                .user(victim.id)
                .unwrap()
                .is_some_and(|user| !user.disabled)
        );
    }

    #[tokio::test]
    async fn a_password_change_does_not_make_a_session_fresh() {
        let (base, admin) = serve().await;
        let user = stored_user(&admin, "luis", &["users"], "luis-token");
        let account = db::user_account(user.id);
        give_totp(&admin, &account);
        make_stale(&admin, "luis-token");
        // With a second step, changing the password needs a fresh session.
        let response = put_json(
            &base,
            "/admin/api/password",
            "luis-token",
            json!({ "current": "a-long-password", "password": "another-long-password-9" }),
        )
        .await;
        assert_eq!(response.status(), 403);
        // Without one (an account with no second step) it works, and the
        // new token is not fresh.
        stored_user(&admin, "plain", &[], "plain-token");
        make_stale(&admin, "plain-token");
        let response = put_json(
            &base,
            "/admin/api/password",
            "plain-token",
            json!({ "current": "a-long-password", "password": "another-long-password-9" }),
        )
        .await;
        assert_eq!(response.status(), 200);
        let token = session_token_of(&response).unwrap();
        assert_eq!(admin.sessions()[&token].fresh_for(), 0);
        let response = send_as(
            reqwest::Method::POST,
            &base,
            "/admin/api/security/totp/setup",
            &token,
            json!({}),
        )
        .await;
        assert_eq!(response.status(), 403);
        assert!(admin.db.totp(&account).unwrap().is_some());
    }

    #[tokio::test]
    async fn refused_passkey_attempts_cannot_flush_the_sign_in_log() {
        let (base, admin) = serve().await;
        admin
            .db
            .record_auth_event("admin", "", "signin.break_glass", "1.2.3.4", "")
            .unwrap();
        let client = reqwest::Client::new();
        for _ in 0..5100 {
            client
                .post(format!("{base}/admin/api/login/passkey"))
                .json(&json!({ "ceremony": "x" }))
                .send()
                .await
                .unwrap();
        }
        let kept = admin.db.auth_events(None, 20_000).unwrap();
        assert!(kept.iter().any(|event| event.event == "signin.break_glass"));
        // One address's refusals are logged once per window.
        let limited = kept
            .iter()
            .filter(|event| event.event == "signin.limited")
            .count();
        assert_eq!(limited, 1);
    }
    /// Signs in with a password and sends five wrong app codes to that
    /// pending sign-in, three times: the account's second-step limit (ten)
    /// is used up, as a stranger who knows the password could do.
    async fn exhaust_account_limit(base: &str, admin: &Admin, username: &str) {
        for round in 0..3 {
            admin.logins.reset("127.0.0.1");
            let pending = pending_for(base, username, "a-long-password").await;
            for n in 0..5 {
                post_with(
                    base,
                    "/admin/api/login/second-factor",
                    &pending,
                    json!({ "method": "totp", "code": format!("{:06}", 300000 + round * 10 + n) }),
                )
                .await;
            }
        }
        // The owner comes from another address.
        admin.logins.reset("127.0.0.1");
    }

    #[tokio::test]
    async fn a_stranger_with_the_password_cannot_lock_the_owner_out() {
        let (base, admin) = serve().await;
        let user = stored_user(&admin, "luis", &[], "luis-token");
        let account = db::user_account(user.id);
        let key = give_totp(&admin, &account);
        let mut device = give_passkey(&admin, &account);
        exhaust_account_limit(&base, &admin, "luis").await;
        // The account limit is used up for codes...
        let pending = pending_for(&base, "luis", "a-long-password").await;
        let response = post_with(
            &base,
            "/admin/api/login/second-factor",
            &pending,
            json!({ "method": "totp", "code": code_now(&key) }),
        )
        .await;
        assert_eq!(response.status(), 429);
        // ...but a passkey still finishes a new sign-in.
        let options: serde_json::Value = post_with(
            &base,
            "/admin/api/login/second-factor/passkey-options",
            &pending,
            json!({}),
        )
        .await
        .json()
        .await
        .unwrap();
        let answer = device.assert(
            &challenge_of(&options),
            &base,
            "127.0.0.1",
            crate::webauthn::soft::Flags::UP,
        );
        let response = post_with(
            &base,
            "/admin/api/login/second-factor",
            &pending,
            json!({ "method": "passkey", "ceremony": options["ceremony"], "credential": answer }),
        )
        .await;
        assert_eq!(response.status(), 200);
        // The owner's existing session re-authenticates with a passkey...
        exhaust_account_limit(&base, &admin, "luis").await;
        make_stale(&admin, "luis-token");
        let options: serde_json::Value = send_as(
            reqwest::Method::POST,
            &base,
            "/admin/api/security/reauth/options",
            "luis-token",
            json!({}),
        )
        .await
        .json()
        .await
        .unwrap();
        let answer = device.assert(
            &challenge_of(&options),
            &base,
            "127.0.0.1",
            crate::webauthn::soft::Flags::UP_UV,
        );
        let response = send_as(
            reqwest::Method::POST,
            &base,
            "/admin/api/security/reauth",
            "luis-token",
            json!({ "ceremony": options["ceremony"], "credential": answer }),
        )
        .await;
        assert_eq!(response.status(), 200);
        let token = session_token_of(&response).unwrap();
        // ...and with the password and the right code.
        make_stale(&admin, &token);
        let response = send_as(
            reqwest::Method::POST,
            &base,
            "/admin/api/security/reauth",
            &token,
            json!({ "password": "a-long-password", "code": code_now(&key) }),
        )
        .await;
        assert_eq!(response.status(), 200);
    }

    #[tokio::test]
    async fn an_app_only_owner_keeps_his_session_and_can_change_the_password() {
        let (base, admin) = serve().await;
        let user = stored_user(&admin, "tina", &[], "tina-token");
        let account = db::user_account(user.id);
        let key = give_totp(&admin, &account);
        exhaust_account_limit(&base, &admin, "tina").await;
        // A new sign-in with the right code waits out the window: that is
        // the rate limit doing its job.
        let pending = pending_for(&base, "tina", "a-long-password").await;
        let response = post_with(
            &base,
            "/admin/api/login/second-factor",
            &pending,
            json!({ "method": "totp", "code": code_now(&key) }),
        )
        .await;
        assert_eq!(response.status(), 429);
        // Her existing session confirms and rotates the leaked password.
        admin.logins.reset("127.0.0.1");
        make_stale(&admin, "tina-token");
        let response = send_as(
            reqwest::Method::POST,
            &base,
            "/admin/api/security/reauth",
            "tina-token",
            json!({ "password": "a-long-password", "code": code_now(&key) }),
        )
        .await;
        assert_eq!(response.status(), 200);
        let token = session_token_of(&response).unwrap();
        let response = put_json(
            &base,
            "/admin/api/password",
            &token,
            json!({ "current": "a-long-password", "password": "a-fresh-new-password-7" }),
        )
        .await;
        assert_eq!(response.status(), 200);
        let response = login(
            &base,
            json!({ "username": "tina", "password": "a-long-password" }),
        )
        .await;
        assert_eq!(response.status(), 401);
    }

    #[test]
    fn a_full_limit_log_keeps_accounts_and_marks_what_it_drops() {
        let dir = crate::testdir::temp(format!("lore-limits-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let admin = Admin::new(
            Db::open(&dir.join("lore.db")).unwrap(),
            "admin-password".into(),
            None,
            None,
            false,
            vec![],
            Events::new(),
            Embedder::disabled(),
            12,
            None,
            ops::Guard::default(),
        );
        for n in 0..LIMIT_NOTES_KEPT {
            admin.limits_noted.lock().unwrap().insert(
                format!("\n10.0.{}.{}\npasskey", n / 256, n % 256),
                Instant::now(),
            );
        }
        // An account's refusal still gets in, displacing an anonymous one.
        limited_event(&admin, "user:1", "luis", "10.9.9.9", "second factor");
        // Anonymous ones past the cap leave one marker, once.
        limited_event(&admin, "", "", "10.8.8.8", "passkey");
        limited_event(&admin, "", "", "10.8.8.9", "passkey");
        let events = admin.db.auth_events(None, 10).unwrap();
        assert!(events.iter().any(|e| e.account == "user:1"));
        let markers = events
            .iter()
            .filter(|e| e.detail.starts_with("suppressed"))
            .count();
        assert_eq!(markers, 1);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// A server for the address-binding tests: `X-Forwarded-For` is
    /// believed (from any peer, or under `proxy`), so a request can come
    /// from any address.
    async fn serve_bound(
        mode: IpBind,
        proxy: Option<crate::auth::ProxyTrust>,
    ) -> (String, Arc<Admin>) {
        serve_full(
            None,
            Router::new(),
            SignInOptions {
                session_ip_bind: mode,
                ..SignInOptions::default()
            },
            Some(proxy.unwrap_or(crate::auth::ProxyTrust::Any)),
        )
        .await
    }

    /// Signs in as admin from `from` (no header when `None`); the cookie.
    async fn login_from(base: &str, from: Option<&str>) -> reqwest::Response {
        let mut request = reqwest::Client::new()
            .post(format!("{base}/admin/api/login"))
            .json(&json!({ "password": "admin-password" }));
        if let Some(from) = from {
            request = request.header("x-forwarded-for", from);
        }
        request.send().await.unwrap()
    }

    async fn cookie_from(base: &str, from: &str) -> String {
        let response = login_from(base, Some(from)).await;
        assert_eq!(response.status(), 200, "sign-in from {from}");
        format!("{COOKIE}={}", session_token_of(&response).unwrap())
    }

    /// `GET path` with `cookie`, from `from` (no header when `None`).
    async fn get_from(
        base: &str,
        path: &str,
        cookie: &str,
        from: Option<&str>,
    ) -> (u16, serde_json::Value) {
        let mut request = reqwest::Client::new()
            .get(format!("{base}{path}"))
            .header(header::COOKIE, cookie);
        if let Some(from) = from {
            request = request.header("x-forwarded-for", from);
        }
        let response = request.send().await.unwrap();
        let status = response.status().as_u16();
        (status, response.json().await.unwrap_or_default())
    }

    #[tokio::test]
    async fn a_bound_admin_session_survives_cloudflare_edge_rotation() {
        let proxy = crate::auth::ProxyTrust::Listed {
            trusted: crate::auth::parse_trusted_proxies("127.0.0.1").unwrap(),
            cloudflare: crate::auth::parse_trusted_proxies("198.51.100.0/24").unwrap(),
            hosts: None,
            never: Vec::new(),
        };
        let (base, _) = serve_bound(IpBind::Exact, Some(proxy)).await;
        let client = reqwest::Client::new();
        let visitor = "2001:db8::7";
        let login = client
            .post(format!("{base}/admin/api/login"))
            .header("x-forwarded-for", "198.51.100.1")
            .header("cf-connecting-ip", visitor)
            .json(&json!({ "password": "admin-password" }))
            .send()
            .await
            .unwrap();
        assert_eq!(login.status(), 200);
        let cookie = format!("{COOKIE}={}", session_token_of(&login).unwrap());
        let profile = |address: &str| {
            client
                .get(format!("{base}/admin/api/profile"))
                .header(header::COOKIE, &cookie)
                .header("x-forwarded-for", "198.51.100.2")
                .header("cf-connecting-ip", address)
                .send()
        };
        assert_eq!(profile(visitor).await.unwrap().status(), 200);
        let changed = profile("2001:db8::8").await.unwrap();
        assert_eq!(changed.status(), 401);
        let body: serde_json::Value = changed.json().await.unwrap();
        assert_eq!(body["signed_out"], "address");
    }

    #[tokio::test]
    async fn a_session_used_from_another_address_ends() {
        let (base, admin) = serve_bound(IpBind::Exact, None).await;
        let a = "203.0.113.5";
        let b = "198.51.100.7";
        let cookie = cookie_from(&base, a).await;
        let token = cookie.split_once('=').unwrap().1.to_string();
        assert_eq!(admin.sessions()[&token].address, Some(a.parse().unwrap()));

        // From where it was signed in: fine, again and again.
        for _ in 0..2 {
            assert_eq!(
                get_from(&base, "/admin/api/profile", &cookie, Some(a))
                    .await
                    .0,
                200
            );
        }
        // From elsewhere: refused, and the session is over.
        let (status, body) = get_from(&base, "/admin/api/profile", &cookie, Some(b)).await;
        assert_eq!(status, 401);
        assert_eq!(body["signed_out"], "address");
        assert!(!has_session(&admin, &token));
        // The owner, back at the first address, is signed out too and is
        // told why.
        let (status, body) = get_from(&base, "/admin/api/profile", &cookie, Some(a)).await;
        assert_eq!(status, 401);
        assert_eq!(body["signed_out"], "address");
        let (status, session) = get_from(&base, "/admin/api/session", &cookie, Some(a)).await;
        assert_eq!(status, 200);
        assert_eq!(session["authenticated"], false);
        assert_eq!(session["signed_out"], "address");
        // A plain signed-out page has no reason to show.
        let (_, session) = get_from(&base, "/admin/api/session", "", Some(a)).await;
        assert!(session["signed_out"].is_null());
        // A fresh sign-in works again, and is not marked.
        let again = cookie_from(&base, a).await;
        let (_, session) = get_from(&base, "/admin/api/session", &again, Some(a)).await;
        assert_eq!(session["authenticated"], true);
        assert!(session["signed_out"].is_null());

        // The sign-in log has it, with both addresses and the account...
        let events = admin.db.auth_events(Some(ADMIN_USER), 50).unwrap();
        let mismatch = events
            .iter()
            .find(|event| event.event == "session.ip_mismatch")
            .expect("the mismatch is in the sign-in log");
        assert_eq!(mismatch.ip, b);
        assert!(
            mismatch.detail.contains(a) && mismatch.detail.contains(b),
            "{}",
            mismatch.detail
        );
        assert_eq!(mismatch.actor, ADMIN_USER);
        // ... once: a session ends once.
        assert_eq!(
            events
                .iter()
                .filter(|event| event.event == "session.ip_mismatch")
                .count(),
            1
        );
        // ... and anonymous noise cannot push it out.
        for _ in 0..5_050 {
            admin
                .db
                .record_auth_event("", "", "signin.fail.password", "192.0.2.1", "x")
                .unwrap();
        }
        let all = admin.db.auth_events(None, 20_000).unwrap();
        assert!(all.iter().any(|event| event.event == "session.ip_mismatch"));
    }

    #[tokio::test]
    async fn prefix_mode_keeps_the_network_and_off_mode_ignores_it() {
        let (base, _admin) = serve_bound(IpBind::Prefix, None).await;
        let cookie = cookie_from(&base, "203.0.113.5").await;
        for same in ["203.0.113.5", "203.0.113.250", "::ffff:203.0.113.9"] {
            assert_eq!(
                get_from(&base, "/admin/api/profile", &cookie, Some(same))
                    .await
                    .0,
                200,
                "{same}"
            );
        }
        assert_eq!(
            get_from(&base, "/admin/api/profile", &cookie, Some("203.0.114.5"))
                .await
                .0,
            401
        );
        assert_eq!(
            get_from(&base, "/admin/api/profile", &cookie, Some("203.0.113.5"))
                .await
                .0,
            401
        );

        let cookie = cookie_from(&base, "2001:db8:1:2::1").await;
        assert_eq!(
            get_from(
                &base,
                "/admin/api/profile",
                &cookie,
                Some("2001:db8:1:2:abcd::9")
            )
            .await
            .0,
            200
        );
        assert_eq!(
            get_from(
                &base,
                "/admin/api/profile",
                &cookie,
                Some("2001:db8:1:3::1")
            )
            .await
            .0,
            401
        );

        let (base, admin) = serve_bound(IpBind::Off, None).await;
        let cookie = cookie_from(&base, "203.0.113.5").await;
        for elsewhere in ["198.51.100.7", "2001:db8::1", "203.0.113.5"] {
            assert_eq!(
                get_from(&base, "/admin/api/profile", &cookie, Some(elsewhere))
                    .await
                    .0,
                200,
                "{elsewhere}"
            );
        }
        assert!(
            !admin
                .db
                .auth_events(None, 50)
                .unwrap()
                .iter()
                .any(|event| event.event == "session.ip_mismatch")
        );
    }

    #[tokio::test]
    async fn an_ipv4_mapped_address_is_the_ipv4_one() {
        let (base, _admin) = serve_bound(IpBind::Exact, None).await;
        let cookie = cookie_from(&base, "::ffff:203.0.113.5").await;
        assert_eq!(
            get_from(&base, "/admin/api/profile", &cookie, Some("203.0.113.5"))
                .await
                .0,
            200
        );
        let cookie = cookie_from(&base, "203.0.113.6").await;
        assert_eq!(
            get_from(
                &base,
                "/admin/api/profile",
                &cookie,
                Some("::ffff:203.0.113.6")
            )
            .await
            .0,
            200
        );
    }

    /// The terminal's WebSocket and the event stream go through the same
    /// check: from another address the upgrade is refused.
    #[tokio::test]
    async fn streams_from_another_address_are_refused() {
        let (base, admin) = serve_bound(IpBind::Exact, None).await;
        let upgrade = |cookie: &str, from: &str| {
            reqwest::Client::new()
                .get(format!("{base}/admin/api/builtin/claude-builtin/terminal"))
                .header(header::COOKIE, cookie.to_string())
                .header("x-forwarded-for", from)
                .header(header::ORIGIN, base.clone())
                .header(header::CONNECTION, "Upgrade")
                .header(header::UPGRADE, "websocket")
                .header(header::SEC_WEBSOCKET_VERSION, "13")
                .header(header::SEC_WEBSOCKET_KEY, "dGhlIHNhbXBsZSBub25jZQ==")
                .send()
        };
        let cookie = cookie_from(&base, "203.0.113.5").await;
        // From the address it was signed in from, the guard lets it on to
        // the handler (which has no built-in agents to open here).
        let response = upgrade(&cookie, "203.0.113.5").await.unwrap();
        assert_ne!(response.status(), 401);
        assert!(has_session(&admin, cookie.split_once('=').unwrap().1));
        let response = upgrade(&cookie, "198.51.100.7").await.unwrap();
        assert_eq!(response.status(), 401);
        assert!(!has_session(&admin, cookie.split_once('=').unwrap().1));

        let cookie = cookie_from(&base, "203.0.113.5").await;
        let events = |from: &str| {
            reqwest::Client::new()
                .get(format!("{base}/admin/api/events"))
                .header(header::COOKIE, cookie.clone())
                .header("x-forwarded-for", from.to_string())
                .send()
        };
        assert_eq!(events("198.51.100.7").await.unwrap().status(), 401);
        assert_eq!(events("203.0.113.5").await.unwrap().status(), 401);
    }

    /// Behind a listed proxy that sends no `X-Forwarded-For`, lore cannot
    /// tell the address: that request is answered as signed out, the
    /// session is kept (a broken proxy must not end every session), and a
    /// sign-in is refused with a sentence saying why.
    #[tokio::test]
    async fn an_unknown_address_is_never_a_match_and_ends_nothing() {
        let proxy = crate::auth::ProxyTrust::Listed {
            cloudflare: Vec::new(),
            trusted: crate::auth::parse_trusted_proxies("127.0.0.1").unwrap(),
            hosts: None,
            never: Vec::new(),
        };
        let (base, admin) = serve_bound(IpBind::Exact, Some(proxy)).await;
        let cookie = cookie_from(&base, "203.0.113.5").await;
        let token = cookie.split_once('=').unwrap().1.to_string();

        let (status, body) = get_from(&base, "/admin/api/profile", &cookie, None).await;
        assert_eq!(status, 503);
        assert_eq!(body["address_unknown"], true);
        let (_, session) = get_from(&base, "/admin/api/session", &cookie, None).await;
        assert_eq!(session["authenticated"], false);
        assert!(has_session(&admin, &token));
        assert_eq!(
            get_from(&base, "/admin/api/profile", &cookie, Some("203.0.113.5"))
                .await
                .0,
            200
        );
        assert!(
            !admin
                .db
                .auth_events(None, 50)
                .unwrap()
                .iter()
                .any(|event| event.event == "session.ip_mismatch")
        );

        let response = login_from(&base, None).await;
        assert_eq!(response.status(), 503);
        assert!(session_token_of(&response).is_none());

        // Signing out still works without an address.
        let response = reqwest::Client::new()
            .post(format!("{base}/admin/api/logout"))
            .header(header::COOKIE, cookie.clone())
            .header(header::ORIGIN, base.clone())
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 200);
        assert!(!has_session(&admin, &token));

        // With the binding off, the same proxy still lets one sign in.
        let proxy = crate::auth::ProxyTrust::Listed {
            cloudflare: Vec::new(),
            trusted: crate::auth::parse_trusted_proxies("127.0.0.1").unwrap(),
            hosts: None,
            never: Vec::new(),
        };
        let (base, _admin) = serve_bound(IpBind::Off, Some(proxy)).await;
        let response = login_from(&base, None).await;
        assert_eq!(response.status(), 200);
        let cookie = format!("{COOKIE}={}", session_token_of(&response).unwrap());
        assert_eq!(
            get_from(&base, "/admin/api/profile", &cookie, None).await.0,
            200
        );
    }
}
