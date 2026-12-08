use super::*;
use axum::Form;
use axum::response::{Html, Redirect};
use lore_gateway::{
    node::{Node, gateway_url},
    protocol::{Peer, Scope, Template, now},
};
use std::fmt::Write as _;

const PAGE: &str = "/admin/gateway";
const MAP: &str = "/admin/gateway/map";
const ACTION: &str = "/admin/gateway/action";
const STYLE_PATH: &str = "/admin/gateway.css";
const SCRIPT_PATH: &str = "/admin/gateway.js";
pub(super) const STYLE: &str = include_str!("../../assets/gateway.css");
pub(super) const SCRIPT: &str = include_str!("../../assets/gateway.js");

pub(super) const ROUTES: &[(&str, &str, Access)] = &[
    ("GET", PAGE, Access::Everything),
    ("GET", MAP, Access::SignedIn),
    // Static shell assets contain no Gateway data, like the other admin assets.
    ("GET", STYLE_PATH, Access::Public),
    ("GET", SCRIPT_PATH, Access::Public),
    ("POST", ACTION, Access::Everything),
];

pub(super) fn routes() -> Router<Arc<Admin>> {
    Router::new()
        .route(PAGE, get(settings))
        .route(MAP, get(map))
        .route(
            STYLE_PATH,
            get(|| async { asset("text/css; charset=utf-8", STYLE) }),
        )
        .route(
            SCRIPT_PATH,
            get(|| async { asset("text/javascript; charset=utf-8", SCRIPT) }),
        )
        .route(ACTION, post(action).layer(DefaultBodyLimit::max(8192)))
}

pub(super) fn start(db: &Db) -> lore_gateway::Result<Arc<Node>> {
    let node = Arc::new(Node::open(&db.data_dir().join("gateway-node.sqlite"))?);
    let worker = node.clone();
    let db = db.clone();
    tokio::spawn(async move {
        let mut timer = tokio::time::interval(Duration::from_secs(20));
        timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            timer.tick().await;
            if worker.settings().is_ok_and(|settings| settings.connected)
                && let Ok(counts) = db.gateway_counts()
            {
                // Do not send the gateway URL, headers or the peer's envelope to server logs.
                let _ = worker.sync(counts).await;
            }
        }
    });
    Ok(node)
}

#[derive(Default, Deserialize)]
struct PageQuery {
    peer: Option<String>,
}

async fn settings(State(admin): State<Arc<Admin>>, Query(query): Query<PageQuery>) -> Response {
    let Some(node) = &admin.gateway else {
        return page(
            "Lore Gateway",
            "<p>Gateway settings are unavailable on this server.</p>",
        );
    };
    match render_settings(node, query.peer.as_deref()).await {
        Ok(html) => page("Lore Gateway", &html),
        Err(_) => page("Lore Gateway", "<p>Gateway data is unavailable.</p>"),
    }
}

async fn map(State(admin): State<Arc<Admin>>, Extension(user): Extension<SignedIn>) -> Response {
    let result = match &admin.gateway {
        Some(node) if node.settings().is_ok_and(|settings| settings.connected) => {
            node.directory().await
        }
        _ => {
            return page(
                "Discover Lore",
                "<p>Connect this server under Gateway settings to discover other Lore servers.</p>",
            );
        }
    };
    match result {
        Ok(peers) => page("Discover Lore", &render_map(&peers, user.perms.is_all())),
        Err(_) => page(
            "Discover Lore",
            "<p>The gateway is temporarily unavailable.</p>",
        ),
    }
}

fn page(title: &str, content: &str) -> Response {
    // Deep links and native form responses use the exact same Lore shell.
    // The panel controller also reads this slot for in-page navigation.
    let panel = format!(
        r#"<div data-gateway-page="{}">{content}</div>"#,
        escaped(title)
    );
    let mut response = Html(super::PAGE.replacen("<!-- gateway-content -->", &panel, 1))
        .into_response();
    // Native form POSTs need their Origin for the admin write check.
    // The default no-referrer policy would make the browser send Origin: null.
    response.headers_mut().insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("same-origin"),
    );
    response
}

fn escaped(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

fn hidden(field: &str, value: &str) -> String {
    format!(
        r#"<input type="hidden" name="{field}" value="{}">"#,
        escaped(value)
    )
}

fn form(kind: &str) -> String {
    format!(
        r#"<form method="post" action="{ACTION}">{}"#,
        hidden("kind", kind)
    )
}

fn render_map(peers: &[Peer], can_request: bool) -> String {
    if peers.is_empty() {
        return "<p>No Lore servers are listed yet.</p>".to_owned();
    }
    let scale = peers
        .iter()
        .map(|p| p.memories.max(p.projects))
        .max()
        .unwrap_or(1)
        .max(1);
    let mut out = String::from(r#"<section class="sky" aria-label="Connected Lore servers">"#);
    for peer in peers {
        let _ = write!(
            out,
            r#"<details class="star"><summary><span class="point" aria-hidden="true"></span>{}</summary><div class="system"><label>Memories <meter min="0" max="{scale}" value="{}"></meter><b>{}</b></label><label>Projects <meter min="0" max="{scale}" value="{}"></meter><b>{}</b></label>"#,
            escaped(&peer.alias),
            peer.memories,
            peer.memories,
            peer.projects,
            peer.projects
        );
        if can_request {
            let _ = write!(
                out,
                r#"<a href="{PAGE}?peer={}#request">Request access</a>"#,
                escaped(&peer.id)
            );
        }
        out.push_str("</div></details>");
    }
    out.push_str("</section>");
    out
}

async fn render_settings(node: &Node, peer: Option<&str>) -> lore_gateway::Result<String> {
    let (settings, notices, exports, operations) = node.status_for_page()?;
    let mut out = String::new();
    out.push_str(r#"<section class="panel"><h2>Connection</h2>"#);
    out.push_str(&form("configure").replacen("<form ", "<form class=\"connection\" ", 1));
    let alias = escaped(&settings.alias);
    let url = escaped(&settings.url);
    let enabled = if settings.connected { "checked" } else { "" };
    let listed = if settings.listed { "checked" } else { "" };
    let _ = write!(
        out,
        r#"<label class="check"><input type="checkbox" name="enabled" {enabled}> Enable Lore Gateway</label><div class="connection-fields"><label>Gateway URL<input name="url" type="url" value="{url}" placeholder="https://"></label><label>Display name<input name="alias" value="{alias}" maxlength="32" autocomplete="off"></label><label>One-time invitation <input type="password" name="invite" autocomplete="off" maxlength="43"></label><label class="check"><input type="checkbox" name="listed" {listed}> List this server on the map</label></div><button>Save connection</button></form>"#
    );
    if let Some(fingerprint) = settings.fingerprint {
        let _ = write!(
            out,
            "<p>Server fingerprint <code>{}</code></p>",
            escaped(&fingerprint)
        );
    }
    out.push_str("</section>");

    if settings.connected
        && let Some(peer) = peer
        && let Ok(peers) = node.directory().await
        && let Some(peer) = peers.iter().find(|p| p.id == peer)
    {
        let _ = write!(
            out,
            r#"<section id="request" class="panel"><h2>Request access to {}</h2>{}"#,
            escaped(&peer.alias),
            form("request")
        );
        out.push_str(&hidden("peer", &peer.id));
        out.push_str(r#"<label>Preset<select name="template"><option value="discovery">Project names and memory titles</option><option value="titles">Memory titles only</option><option value="text">Memory text only</option><option value="custom">Choose operations</option></select></label>"#);
        for scope in Scope::ALL {
            let _ = write!(
                out,
                r#"<label class="check"><input type="checkbox" name="scope" value="{}"> {} (custom)</label>"#,
                scope.key(),
                scope.label()
            );
        }
        out.push_str(r#"<label>Hours<input name="hours" type="number" value="1" min="1" max="8" required></label><button>Send request</button></form></section>"#);
    }

    let pending = notices
        .iter()
        .filter(|notice| notice.inbound && notice.state == "pending")
        .count();
    let _ = write!(
        out,
        r#"<section id="notifications" class="panel"><div class="section-head"><h2>Notifications ({pending} pending)</h2><a href="{PAGE}#notifications">Refresh</a></div>"#
    );
    if notices.is_empty() {
        out.push_str("<p>No permission requests yet.</p>");
    }
    for notice in notices {
        let direction = if notice.inbound { "Incoming" } else { "Sent" };
        let label = notice
            .template
            .map(Template::label)
            .unwrap_or("Custom operations");
        let scopes: Vec<&str> = notice.scopes.iter().map(|s| s.label()).collect();
        let _ = write!(
            out,
            "<article><h3>{}</h3><p>{direction} · {} · {label}</p><p>{}</p>",
            escaped(&notice.alias),
            escaped(&notice.state),
            scopes.join(", ")
        );
        if matches!(notice.state.as_str(), "pending" | "approved") {
            let minutes = ((notice.until - now()).max(0) + 59) / 60;
            let _ = write!(out, "<p>{minutes} min remaining</p>");
        }
        if notice.inbound && notice.state == "pending" {
            let max = u16::from(notice.hours) * 60;
            let _ = write!(out, "<p>Requested duration {} hour(s)</p>", notice.hours);
            out.push_str(&form("approve"));
            out.push_str(&hidden("id", &notice.id));
            out.push_str("<fieldset><legend>Choose the specific records to share</legend>");
            for record in exports
                .iter()
                .filter(|record| notice.scopes.contains(&record.scope))
            {
                let _ = write!(
                    out,
                    r#"<label class="check"><input type="checkbox" name="record" value="{}"> {} · {}</label>"#,
                    escaped(&record.id),
                    record.scope.label(),
                    escaped(&record.value.chars().take(80).collect::<String>())
                );
            }
            let _ = write!(
                out,
                r#"</fieldset><label>Approval duration in minutes<input type="number" name="minutes" min="1" max="{max}" value="{}" required></label><label>Sender fingerprint obtained from the sender through a trusted channel<input name="fingerprint" maxlength="43" required autocomplete="off"></label><button>Approve selected records</button></form>"#,
                max.min(60)
            );
            out.push_str(&form("deny"));
            out.push_str(&hidden("id", &notice.id));
            out.push_str("<button>Deny</button></form>");
        }
        if notice.inbound && notice.state == "approved" {
            out.push_str(&form("revoke"));
            out.push_str(&hidden("id", &notice.id));
            out.push_str("<button>Revoke permission</button></form>");
        }
        if !notice.inbound && notice.state == "approved" {
            for scope in notice.scopes {
                out.push_str(&form("invoke"));
                out.push_str(&hidden("id", &notice.id));
                out.push_str(&hidden("operation", scope.key()));
                let _ = write!(out, "<button>Read {}</button></form>", scope.label());
            }
        }
        out.push_str("</article>");
    }
    out.push_str("</section>");

    if !operations.is_empty() {
        out.push_str(r#"<section class="panel"><h2>Operation results</h2>"#);
        for operation in operations {
            let _ = write!(
                out,
                "<article><h3>{} · {}</h3><p>{}</p>",
                escaped(&operation.alias),
                operation.scope.label(),
                escaped(&operation.status)
            );
            for record in operation.records {
                let _ = write!(out, "<p class=\"record\">{}</p>", escaped(&record));
            }
            out.push_str("</article>");
        }
        out.push_str("</section>");
    }
    out.push_str(r#"<section class="panel"><h2>Shareable records</h2><p>Add only text you have reviewed for private names and addresses. Each permission approval selects specific records.</p>"#);
    out.push_str(&form("export"));
    out.push_str("<label>Type<select name=\"operation\">");
    for scope in Scope::ALL {
        let _ = write!(
            out,
            r#"<option value="{}">{}</option>"#,
            scope.key(),
            scope.label()
        );
    }
    out.push_str(r#"</select></label><label>Text<textarea name="text" rows="3" maxlength="1000" required></textarea></label><button>Add record</button></form>"#);
    for record in exports {
        out.push_str(&form("remove"));
        out.push_str(&hidden("id", &record.id));
        let _ = write!(
            out,
            "<p>{} · {}</p><button>Remove</button></form>",
            record.scope.label(),
            escaped(&record.value)
        );
    }
    out.push_str("</section>");
    Ok(out)
}

async fn action(
    State(admin): State<Arc<Admin>>,
    Form(fields): Form<Vec<(String, String)>>,
) -> Response {
    let Some(node) = &admin.gateway else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let result = apply(node, &admin.db, &fields).await;
    match result {
        Ok(()) => Redirect::to(
            if fields
                .iter()
                .any(|(key, value)| key == "kind" && value == "configure")
            {
                PAGE
            } else {
                "/admin/gateway#notifications"
            },
        )
        .into_response(),
        Err(err) => {
            // Do not expose HTTP client errors, which can include the upstream URL.
            let message = if err.downcast_ref::<reqwest::Error>().is_some() {
                "The gateway could not be reached.".to_owned()
            } else {
                err.to_string()
            };
            page(
                "Gateway action failed",
                &format!(
                    r#"<p role="alert">{}</p><p><a href="{PAGE}">Back to Gateway</a></p>"#,
                    escaped(&message)
                ),
            )
        }
    }
}

async fn apply(node: &Node, db: &Db, fields: &[(String, String)]) -> lore_gateway::Result<()> {
    let one = |key: &str| {
        fields
            .iter()
            .find(|(field, _)| field == key)
            .map_or("", |(_, value)| value)
    };
    let all = |key: &str| {
        fields
            .iter()
            .filter(|(field, _)| field == key)
            .map(|(_, value)| value.clone())
            .collect::<Vec<_>>()
    };
    match one("kind") {
        "configure" => {
            let enabled = one("enabled") == "on";
            // Check the URL before looking at the local memory database.
            if enabled {
                gateway_url(one("url"))?;
            }
            let counts = if enabled {
                db.gateway_counts()?
            } else {
                (0, 0)
            };
            node.configure(
                one("url"),
                enabled,
                one("alias"),
                one("listed") == "on",
                one("invite"),
                counts,
            )
            .await
        }
        "request" => {
            let peer = node
                .directory()
                .await?
                .into_iter()
                .find(|p| p.id == one("peer"))
                .ok_or("peer is unavailable")?;
            let template = match one("template") {
                "discovery" => Some(Template::DiscoveryV1),
                "titles" => Some(Template::MemoryTitlesV1),
                "text" => Some(Template::MemoryTextV1),
                "custom" => None,
                _ => return Err("invalid request preset".into()),
            };
            let scopes = match template {
                Some(template) => template.scopes().to_vec(),
                None => all("scope")
                    .iter()
                    .map(|scope| Scope::parse(scope))
                    .collect::<lore_gateway::Result<Vec<_>>>()?,
            };
            node.request(&peer, &scopes, template, one("hours").parse()?)
        }
        "approve" => node.decide(
            one("id"),
            one("minutes").parse()?,
            &all("record"),
            one("fingerprint"),
        ),
        "deny" => node.decide(one("id"), 0, &[], ""),
        "revoke" => node.revoke(one("id")),
        "invoke" => node.invoke(one("id"), Scope::parse(one("operation"))?),
        "export" => node.export(Scope::parse(one("operation"))?, one("text")),
        "remove" => node.remove_export(one("id")),
        _ => Err("invalid gateway action".into()),
    }
}
