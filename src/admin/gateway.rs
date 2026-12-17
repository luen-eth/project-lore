use super::*;
mod hosting;
use axum::Form;
use axum::response::{Html, Redirect};
use lore_gateway::{
    node::{Node, gateway_url},
    protocol::{Peer, Scope, Template, now, capabilities::{Capability, Package, Resource, ResourceKind, Call}},
};
use std::fmt::Write as _;

const PAGE: &str = "/admin/gateway";
const MAP: &str = "/admin/gateway/map";
const NOTIFICATIONS: &str = "/admin/api/gateway/notifications";
const ACTION: &str = "/admin/gateway/action";
const STYLE_PATH: &str = "/admin/gateway.css";
const SCRIPT_PATH: &str = "/admin/gateway.js";
const MAP_SCRIPT_PATH: &str = "/admin/gateway-map.js";
pub(super) const STYLE: &str = include_str!("../../assets/gateway.css");
pub(super) const SCRIPT: &str = include_str!("../../assets/gateway.js");
pub(super) const MAP_SCRIPT: &str = include_str!("../../assets/gateway-map.js");

pub(super) const ROUTES: &[(&str, &str, Access)] = &[
    ("GET", PAGE, Access::Everything),
    ("GET", NOTIFICATIONS, Access::Everything),
    ("GET", MAP, Access::SignedIn),
    // Static shell assets contain no Gateway data, like the other admin assets.
    ("GET", STYLE_PATH, Access::Public),
    ("GET", SCRIPT_PATH, Access::Public),
    ("GET", MAP_SCRIPT_PATH, Access::Public),
    ("POST", ACTION, Access::Everything),
];

pub(super) fn routes() -> Router<Arc<Admin>> {
    Router::new()
        .route(PAGE, get(settings))
        .route(NOTIFICATIONS, get(notifications))
        .route(MAP, get(map))
        .route(
            STYLE_PATH,
            get(|| async { asset("text/css; charset=utf-8", STYLE) }),
        )
        .route(
            SCRIPT_PATH,
            get(|| async { asset("text/javascript; charset=utf-8", SCRIPT) }),
        )
        .route(
            MAP_SCRIPT_PATH,
            get(|| async { asset("text/javascript; charset=utf-8", MAP_SCRIPT) }),
        )
        .route(ACTION, post(action).layer(DefaultBodyLimit::max(24576)))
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

/// Started once after Admin has its runner and vault. The relay sync remains
/// in `start`; this worker consumes only already-authenticated, approved calls.
pub(super) fn spawn_operations_worker(admin: Arc<Admin>) {
    let Some(node) = admin.gateway.clone() else { return };
    tokio::spawn(async move {
        let mut timer = tokio::time::interval(Duration::from_secs(2));
        timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            timer.tick().await;
            if crate::shutdown::is_stopping() { break; }
            if let Some(runner) = &admin.task_runner {
                let _ = runner.stop_revoked_gateway_tasks().await;
            }
            let Ok(calls) = node.take_capability_calls() else { continue };
            for incoming in calls {
                let result = crate::gateway_ops::execute(
                    &admin.db, admin.vault.as_ref(), &admin.guard, admin.task_runner.as_ref(),
                    &node, &incoming.grant, &incoming.call, None,
                ).await;
                let (status, value) = match result {
                    Ok(value) => ("complete", value),
                    // Provider error bodies/addresses are never sent back.
                    Err(_) => ("failed", serde_json::json!({"error":"The operation was refused or could not finish. Check its permission and the target service."})),
                };
                let _ = node.finish_capability_call(&incoming.id, status, value);
            }
        }
    });
}

#[derive(Default, Deserialize)]
struct PageQuery {
    peer: Option<String>,
}

async fn settings(State(admin): State<Arc<Admin>>, Query(query): Query<PageQuery>) -> Response {
    if let Some(node) = &admin.gateway
        && let Ok(html) = render_settings(node, query.peer.as_deref(), &admin).await
    {
        return page("Lore Network", &html);
    }
    // An unreadable client database must not prevent shutting down the relay.
    let mut html = String::from("<p>Gateway data is unavailable.</p>");
    hosting::render(&mut html, &admin, false);
    page("Lore Network", &html)
}

// Read the local inbox only. The bell never needs the directory, exported
// records, resource names, approval forms or operation results.
async fn notifications(State(admin): State<Arc<Admin>>) -> Response {
    let Some(node) = admin.gateway.clone() else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let result = tokio::task::spawn_blocking(move || -> lore_gateway::Result<_> {
        let mut pending = Vec::new();
        for notice in node.capability_notices()? {
            if notice.inbound && notice.state == "pending" {
                pending.push(json!({
                    "id": notice.id, "alias": notice.alias, "hours": notice.hours, "kind": "access"
                }));
            }
        }
        for notice in node.notifications()? {
            if notice.inbound && notice.state == "pending" {
                pending.push(json!({
                    "id": notice.id, "alias": notice.alias, "hours": notice.hours, "kind": "text"
                }));
            }
        }
        Ok(pending)
    }).await;
    match result {
        Ok(Ok(pending)) => Json(pending).into_response(),
        _ => StatusCode::SERVICE_UNAVAILABLE.into_response(),
    }
}

async fn map(State(admin): State<Arc<Admin>>, Extension(user): Extension<SignedIn>) -> Response {
    let Some(node) = &admin.gateway else {
        return page("Discover Lore", "<p>Gateway is unavailable on this server.</p>");
    };
    let Ok(settings) = node.settings() else {
        return page("Discover Lore", "<p>Gateway data is unavailable.</p>");
    };
    let own_counts = admin.db.gateway_counts().ok();
    let (peers, notice) = if settings.connected {
        match node.directory().await {
            Ok(peers) => (peers, None),
            Err(_) => (
                Vec::new(),
                Some("The gateway could not be reached. Only this Lore is shown; refresh to try again."),
            ),
        }
    } else {
        (
            Vec::new(),
            Some("Connect this Lore under Connection and sharing to discover other Lore servers."),
        )
    };
    page(
        "Discover Lore",
        &render_map(
            &peers,
            &settings.alias,
            own_counts,
            settings.fingerprint.as_deref(),
            user.perms.is_all(),
            notice,
        ),
    )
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

fn render_map(
    peers: &[Peer],
    own_alias: &str,
    own_counts: Option<(u32, u32)>,
    own_id: Option<&str>,
    can_request: bool,
    notice: Option<&str>,
) -> String {
    // The directory is already permission-filtered. Keep its public projection:
    // name and two counts, plus the existing administrator-only request link.
    // A server may list itself; its authenticated local card appears only once.
    let mut others = peers.iter().filter(|peer| Some(peer.id.as_str()) != own_id).collect::<Vec<_>>();
    others.sort_by(|left, right| left.alias.cmp(&right.alias).then(left.id.cmp(&right.id)));
    let mut out = format!(
        r#"<section data-gateway-map aria-labelledby="gateway-map-heading"><div class="section-head"><div><h2 id="gateway-map-heading">Lore network</h2><p>Your Lore and {} other visible server(s)</p></div><a href="{MAP}">Refresh map</a></div><p class="gateway-map-note">Each preview uses only that Lore’s project and memory counts. Reading records requires permission.</p>"#,
        others.len()
    );
    if let Some(message) = notice {
        let _ = write!(out, r#"<p class="gateway-map-notice" role="status">{}</p>"#, escaped(message));
    } else if others.is_empty() {
        out.push_str("<p class=\"gateway-map-notice\">No other Lore servers are listed yet.</p>");
    }
    out.push_str(r#"<div class="gateway-map-toolbar" data-map-controls hidden><div class="gateway-map-tools"><button type="button" class="ghost small" data-map-reset>Reset view</button><button type="button" class="ghost small" data-map-zoom="in" aria-label="Zoom in">+</button><button type="button" class="ghost small" data-map-zoom="out" aria-label="Zoom out">−</button><button type="button" class="ghost small" data-map-motion aria-pressed="false">Pause rotation</button></div><span class="muted small-text" id="gateway-map-help">Drag to rotate · scroll or pinch to zoom · select a graph</span></div><div class="gateway-map-stage" data-map-stage hidden><canvas data-map-canvas tabindex="0" role="img" aria-label="Interactive 3D map of visible Lore servers. Arrow keys rotate; plus and minus zoom; Home resets. The server list below provides the same information." aria-describedby="gateway-map-help"></canvas></div><div class="gateway-map-selection" data-map-selection hidden><p data-map-selected role="status" aria-live="polite"></p><button type="button" class="ghost small" data-map-details>Show in list</button></div><p class="muted small-text" data-map-status>The server list is available below, with or without the visual map.</p><div class="gateway-map-list" aria-label="Visible Lore servers">"#);
    let own_alias = if own_alias.trim().is_empty() { "This Lore" } else { own_alias };
    render_map_card(&mut out, own_alias, own_counts, true, None);
    for peer in others {
        render_map_card(
            &mut out,
            &peer.alias,
            Some((peer.memories, peer.projects)),
            false,
            can_request.then_some(peer.id.as_str()),
        );
    }
    out.push_str("</div></section>");
    out
}

fn render_map_card(
    out: &mut String,
    alias: &str,
    counts: Option<(u32, u32)>,
    own: bool,
    request_peer: Option<&str>,
) {
    let (memories, projects) = counts.map(|(memories, projects)| (memories.to_string(), projects.to_string()))
        .unwrap_or_default();
    let _ = write!(
        out,
        r#"<details class="gateway-map-card" data-gateway-node data-memories="{memories}" data-projects="{projects}" data-own="{own}"><summary><span class="gateway-map-dot" aria-hidden="true"></span><span class="gateway-map-name">{}</span>{}</summary><div class="gateway-map-card-body"><dl><div><dt>Memories</dt><dd>{}</dd></div><div><dt>Projects</dt><dd>{}</dd></div></dl>"#,
        escaped(alias),
        if own { "<span class=\"pill\">This Lore</span>" } else { "" },
        if memories.is_empty() { "Unavailable" } else { &memories },
        if projects.is_empty() { "Unavailable" } else { &projects },
    );
    if let Some(peer) = request_peer {
        let _ = write!(out, r#"<a href="{PAGE}?peer={}#request">Request access</a>"#, escaped(peer));
    }
    out.push_str("</div></details>");
}

async fn render_settings(node: &Node, peer: Option<&str>, admin: &Admin) -> lore_gateway::Result<String> {
    let runner = admin.task_runner.as_ref();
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
        r#"<label class="check"><input type="checkbox" name="enabled" {enabled}> Connect to a Gateway</label><div class="connection-fields"><label>Gateway URL<input name="url" type="url" value="{url}" placeholder="https://"></label><label>Display name<input name="alias" value="{alias}" maxlength="32" autocomplete="off"></label><label>One-time invitation <input type="password" name="invite" autocomplete="off" maxlength="43"></label><label class="check"><input type="checkbox" name="listed" {listed}> List this server on the map</label></div><button>Save connection</button></form>"#
    );
    if let Some(fingerprint) = settings.fingerprint {
        let _ = write!(
            out,
            "<p>Server fingerprint <code>{}</code></p>",
            escaped(&fingerprint)
        );
    }
    out.push_str("</section>");

    hosting::render(&mut out, admin, settings.connected);

    if settings.connected
        && let Some(peer) = peer
        && let Ok(peers) = node.directory().await
        && let Some(peer) = peers.iter().find(|p| p.id == peer)
    {
        render_capability_request(&mut out, peer);
        out.push_str("<details class=\"panel\"><summary>Request reviewed text from an older Lore node</summary>");
        out.push_str(&form("request"));
        out.push_str(&hidden("peer", &peer.id));
        out.push_str(r#"<label>Preset<select name="template"><option value="discovery">Project names and memory titles</option><option value="titles">Memory titles only</option><option value="text">Memory text only</option><option value="custom">Choose operations</option></select></label>"#);
        for scope in Scope::ALL {
            let _=write!(out,r#"<label class="check"><input type="checkbox" name="scope" value="{}">{} (custom)</label>"#,scope.key(),scope.label());
        }
        out.push_str(r#"<label>Hours<input name="hours" type="number" value="1" min="1" max="8" required></label><button>Request reviewed text</button></form></details>"#);
    }
    render_capabilities(&mut out, node, runner)?;
    out.push_str("<details class=\"panel\"><summary>Reviewed text sharing (legacy)</summary>");

    let pending = notices
        .iter()
        .filter(|notice| notice.inbound && notice.state == "pending")
        .count();
    let _ = write!(
        out,
        r#"<section id="legacy-notifications" class="panel"><div class="section-head"><h2>Text-sharing notifications ({pending} pending)</h2><a href="{PAGE}#notifications">Refresh</a></div>"#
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
            r#"<article id="notifications-text-{}"><h3>{}</h3><p>{direction} · {} · {label}</p><p>{}</p>"#,
            escaped(&notice.id),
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
    out.push_str("</section></details>");
    Ok(out)
}

async fn action(
    State(admin): State<Arc<Admin>>,
    Form(fields): Form<Vec<(String, String)>>,
) -> Response {
    if let Some((_, kind)) = fields.iter().find(|(key, _)| key == "kind")
        && kind.starts_with("host_")
    {
        return hosting::action(&admin, kind, &fields);
    }
    let Some(node) = &admin.gateway else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let result = apply(node, &admin.db, &fields, admin.task_runner.as_ref()).await;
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

async fn apply(node: &Node, db: &Db, fields: &[(String, String)], runner: Option<&Arc<crate::taskrunner::TaskRunner>>) -> lore_gateway::Result<()> {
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
        "capability_request" => {
            let peer = node.directory().await?.into_iter().find(|p|p.id==one("peer"))
                .ok_or("peer is unavailable")?;
            let package = if one("package")=="custom" {None} else {Some(Package::parse(one("package"))?)};
            let capabilities = match package {
                Some(package)=>package.capabilities().to_vec(),
                None=>all("capability").iter().map(|s|Capability::parse(s)).collect::<lore_gateway::Result<Vec<_>>>()?,
            };
            node.request_capabilities(&peer, package, &capabilities, one("hours").parse()?)
        },
        "capability_approve" => {
            let capabilities=all("capability").iter().map(|s|Capability::parse(s)).collect::<lore_gateway::Result<Vec<_>>>()?;
            let resources=all("resource").iter().map(|s|Resource::parse(s)).collect::<lore_gateway::Result<Vec<_>>>()?;
            if capabilities.contains(&Capability::TaskStart) {
                let runner = runner.ok_or("isolated Gateway tasks are unavailable")?;
                for resource in resources.iter().filter(|r| r.kind == ResourceKind::Agent) {
                    runner.gateway_task_support(&resource.id).map_err(|e| -> lore_gateway::Error {e.into()})?;
                }
            }
            node.decide_capabilities(one("id"),&capabilities,&resources,one("minutes").parse()?,one("fingerprint"))
        },
        "capability_deny"=>node.decide_capabilities(one("id"),&[],&[],0,""),
        "capability_revoke"=>node.revoke_capabilities(one("id")),
        "capability_resource_add"=>{
            let resource=Resource{kind:ResourceKind::parse(one("resource_kind"))?,id:one("resource_id").trim().to_string()};
            if resource.kind==ResourceKind::Agent && db.builtin_agent(&resource.id)?.is_none(){return Err("choose an existing built-in agent".into());}
            node.add_capability_resource(&resource)
        },
        "capability_resource_remove"=>node.remove_capability_resource(one("resource")),
        "capability_invoke"=>{
            let capability=Capability::parse(one("capability"))?;
            let resource=Resource::parse(one("resource"))?;
            let mut arguments=serde_json::Map::new();
            for (key,value) in fields.iter().filter(|(k,_)|k.starts_with("arg_")) {
                let key=key.trim_start_matches("arg_");
                if value.is_empty() {continue;}
                let value=match key{
                    "number"|"ttl"=>serde_json::Value::from(value.parse::<u64>()?),
                    "proxied"=>serde_json::Value::from(value=="true"),
                    _=>serde_json::Value::String(value.clone()),
                };
                if arguments.insert(key.to_string(),value).is_some(){return Err("duplicate operation argument".into());}
            }
            let call=Call{capability,resource,arguments:serde_json::Value::Object(arguments)};
            node.invoke_capability(one("id"),&call)?;Ok(())
        },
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

fn render_capability_request(out:&mut String, peer:&Peer) {
    let _=write!(out,r#"<section id="request" class="panel"><h2>Request access to {}</h2><p>The target owner chooses the exact resources and may reduce the operations and duration.</p>{}"#,escaped(&peer.alias),form("capability_request"));
    out.push_str(&hidden("peer",&peer.id));
    out.push_str(r#"<label>Permission package<select name="package" data-cap-package><option value="agent_status_v1">Agent Status</option><option value="integration_read_v1">Integration Read</option><option value="task_v1">Task</option><option value="full_access_v1">Full Access</option><option value="custom">Custom</option></select></label><p class="small-text">Full Access covers the listed Gateway operations on approved resources. Keys, SSH, wallets, mail and local Lore memories stay private.</p><fieldset data-cap-custom><legend>Operations for a Custom request</legend>"#);
    for cap in Capability::ALL {let _=write!(out,r#"<label class="check"><input type="checkbox" name="capability" value="{}">{}</label>"#,cap.key(),cap.label());}
    out.push_str(r#"</fieldset><label>Hours<input name="hours" type="number" value="1" min="1" max="8" required></label><button>Send permission request</button></form></section>"#);
}

fn render_capabilities(out:&mut String,node:&Node,runner:Option<&Arc<crate::taskrunner::TaskRunner>>)->lore_gateway::Result<()> {
    let resources=node.capability_resources()?;
    let task_agents: std::collections::HashSet<_> = resources.iter()
        .filter(|r| r.kind == ResourceKind::Agent && runner.is_some_and(|runner| runner.gateway_task_support(&r.id).is_ok()))
        .map(|r| r.id.as_str()).collect();
    let notices=node.capability_notices()?;
    let pending=notices.iter().filter(|n|n.inbound&&n.state=="pending").count();
    let _=write!(out,r#"<section id="notifications" class="panel"><div class="section-head"><h2>Permission notifications ({pending} pending)</h2><a href="{PAGE}#notifications">Refresh</a></div>"#);
    if notices.is_empty(){out.push_str("<p>No capability permission requests yet. Select a Lore in Discover Lore to request access.</p>");}
    for notice in notices {
        let label=notice.package.map(Package::label).unwrap_or("Custom");
        let _=write!(out,r#"<article id="notifications-access-{}"><h3>{}</h3><p>{} · {label} · {}</p><p>{}</p>"#,escaped(&notice.id),escaped(&notice.alias),if notice.inbound{"Incoming"}else{"Sent"},escaped(&notice.state),notice.capabilities.iter().map(|c|c.label()).collect::<Vec<_>>().join(", "));
        if notice.state=="approved"{let _=write!(out,"<p>{} minutes remaining</p>",((notice.until-now()).max(0)+59)/60);}
        if notice.inbound&&notice.state=="pending" {
            out.push_str(&form("capability_approve"));out.push_str(&hidden("id",&notice.id));
            out.push_str("<fieldset><legend>Approve only these operations</legend>");
            let task_selected = notice.capabilities.contains(&Capability::TaskStart) && !task_agents.is_empty();
            for cap in &notice.capabilities {
                let attributes = if *cap == Capability::TaskStart && task_agents.is_empty() {"disabled"} else {"checked"};
                let _=write!(out,r#"<label class="check"><input type="checkbox" name="capability" value="{}" {attributes}>{}</label>"#,cap.key(),cap.label());
            }
            if notice.capabilities.contains(&Capability::TaskStart) {
                out.push_str("<p class=\"small-text\">Isolated tasks currently support connected Claude Code 2.1.328+ runners in API mode with a synchronized Anthropic key. Shell, file tools, hooks, plugins and session resume are disabled. Other agents remain available for status only.</p>");
            }
            out.push_str("</fieldset><fieldset><legend>Choose exact shared resources</legend>");
            for resource in resources.iter().filter(|r|notice.capabilities.iter().any(|c|c.accepts(r))) {
                let key=escaped(&resource.key());
                let (data, disabled, note) = if resource.kind == ResourceKind::Agent {
                    if task_agents.contains(resource.id.as_str()) {(r#"data-cap-agent-supported="true""#, "", "")}
                    else {(r#"data-cap-agent-supported="false""#, if task_selected {"disabled"} else {""}, " (status only)")}
                } else {("", "", "")};
                let _=write!(out,r#"<label class="check"><input type="checkbox" name="resource" value="{key}" {data} {disabled}>{key}{note}</label>"#);
            }
            if resources.is_empty(){out.push_str("<p>Add a resource in Shared resources below before approving.</p>");}
            let max=u16::from(notice.hours)*60;
            let _=write!(out,r#"</fieldset><label>Approval duration in minutes<input name="minutes" type="number" min="1" max="{max}" value="{}" required></label><label>Sender fingerprint, verified through a trusted channel<input name="fingerprint" maxlength="43" required autocomplete="off"></label><button>Approve selected access</button></form>"#,max.min(60));
            out.push_str(&form("capability_deny"));out.push_str(&hidden("id",&notice.id));out.push_str("<button class=\"ghost\">Deny</button></form>");
        }
        if notice.state=="approved" {
            out.push_str("<p>Approved resources:</p><ul>");for r in &notice.resources{let _=write!(out,"<li><code>{}</code></li>",escaped(&r.key()));}out.push_str("</ul>");
            if notice.inbound{out.push_str(&form("capability_revoke"));out.push_str(&hidden("id",&notice.id));out.push_str("<button>Revoke access and stop its tasks</button></form>");}
            else {for cap in &notice.capabilities{render_capability_invoke(out,&notice.id,*cap,&notice.resources);}}
        }
        out.push_str("</article>");
    }
    out.push_str("</section><section class=\"panel\"><h2>Operation results</h2>");
    let operations=node.capability_operations()?;
    if operations.is_empty(){out.push_str("<p>No capability results yet. Calls and replies travel on the next Gateway sync.</p>");}
    for operation in operations {
        let _=write!(out,"<article><h3>{} · {}</h3><p>{}</p><pre class=\"gateway-result\">{}</pre>",operation.call.capability.label(),escaped(&operation.status),escaped(&operation.call.resource.key()),escaped(&serde_json::to_string_pretty(&operation.result)?));
        if operation.call.capability==Capability::TaskStart&&operation.status=="complete"
            &&let Some(run)=operation.result["run_id"].as_str(){
            out.push_str(&form("capability_invoke"));out.push_str(&hidden("id",&operation.grant_id));out.push_str(&hidden("capability",Capability::TaskRead.key()));out.push_str(&hidden("resource",&operation.call.resource.key()));out.push_str(&hidden("arg_run_id",run));out.push_str("<button>Refresh task result</button></form>");
        }
        out.push_str("</article>");
    }
    out.push_str("</section><section class=\"panel\"><h2>Shared resources</h2><p>Adding a resource makes it available for your future approvals. Each request still needs your explicit approval. Removing it immediately removes access from existing grants.</p>");
    out.push_str(&form("capability_resource_add"));out.push_str(r#"<label>Resource type<select name="resource_kind"><option value="agent">Built-in agent</option><option value="github">Personal GitHub repository</option><option value="github_org">Organization GitHub repository</option><option value="dokploy_application">Dokploy application</option><option value="dokploy_compose">Dokploy compose service</option><option value="cloudflare_zone">Cloudflare DNS zone</option></select></label><label>Resource ID<input name="resource_id" maxlength="201" required placeholder="Agent name, owner/repository, or exact service ID"></label><button>Add shared resource</button></form>"#);
    for resource in &resources {
        out.push_str(&form("capability_resource_remove"));out.push_str(&hidden("resource",&resource.key()));
        let note = if resource.kind != ResourceKind::Agent {""} else if task_agents.contains(resource.id.as_str()) {" · isolated tasks supported"} else {" · status only; isolated tasks unavailable"};
        let _=write!(out,"<p><code>{}</code>{note}</p><button class=\"ghost\">Remove shared resource</button></form>",escaped(&resource.key()));
    }
    out.push_str("</section>");Ok(())
}

fn input(out:&mut String,name:&str,label:&str,max:usize){let _=write!(out,r#"<label>{label}<input name="arg_{name}" maxlength="{max}"></label>"#);}
fn render_capability_invoke(out:&mut String,grant:&str,cap:Capability,resources:&[Resource]){
    let applicable:Vec<_>=resources.iter().filter(|r|cap.accepts(r)).collect();if applicable.is_empty(){return;}
    let _=write!(out,"<details class=\"gateway-operation\"><summary>{}</summary>{}",cap.label(),form("capability_invoke"));
    out.push_str(&hidden("id",grant));out.push_str(&hidden("capability",cap.key()));
    out.push_str("<label>Approved resource<select name=\"resource\">");
    for r in applicable{let key=escaped(&r.key());let _=write!(out,r#"<option value="{key}">{key}</option>"#);}out.push_str("</select></label>");
    match cap{
        Capability::AgentStatus=>{},
        Capability::TaskStart=>out.push_str(r#"<label>Task<textarea name="arg_message" rows="5" maxlength="6000" required></textarea></label><p class="small-text">The agent works only through this grant's approved operations. Task does not add GitHub write, deployment or DNS change rights.</p>"#),
        Capability::TaskRead=>input(out,"run_id","Task run ID",100),
        Capability::GithubRead=>{out.push_str(r#"<label>Read<select name="arg_action"><option value="info">Repository information</option><option value="issues">Open issues</option><option value="pulls">Open pull requests</option><option value="file">One text file</option></select></label>"#);input(out,"path","File path (for one text file)",500);},
        Capability::GithubWrite=>{
            out.push_str(r#"<label>Write<select name="arg_action"><option value="create_issue">Create issue</option><option value="comment_issue">Comment on issue</option><option value="put_file">Create or update text file</option></select></label>"#);
            input(out,"title","Issue title",240);input(out,"number","Issue number (for comment)",20);
            out.push_str(r#"<label>Issue body or comment<textarea name="arg_body" rows="3" maxlength="6000"></textarea></label>"#);
            input(out,"path","File path",500);input(out,"message","Commit message",240);input(out,"sha","Existing file SHA (when updating)",40);
            out.push_str(r#"<label>New file contents<textarea name="arg_content" rows="5" maxlength="6000"></textarea></label>"#);
        },
        Capability::DokployRead=>out.push_str(&hidden("arg_action","info")),
        Capability::DokployDeploy=>out.push_str(&hidden("arg_action","deploy")),
        Capability::CloudflareRead=>out.push_str(r#"<label>Read<select name="arg_action"><option value="info">Zone information</option><option value="dns">DNS records</option></select></label>"#),
        Capability::CloudflareDnsWrite=>{
            out.push_str(r#"<label>Change<select name="arg_action"><option value="create">Create record</option><option value="update">Update record</option><option value="delete">Delete record</option></select></label>"#);
            input(out,"record_id","Record ID (update or delete)",100);input(out,"type","Record type (A, AAAA, CNAME, TXT or NS)",10);input(out,"name","Record name",253);input(out,"content","Record content",4000);input(out,"ttl","TTL (1 for automatic)",5);
            out.push_str(r#"<label>Proxy mode<select name="arg_proxied"><option value="">Provider default</option><option value="false">DNS only</option><option value="true">Proxied</option></select></label>"#);
        },
    }
    let _=write!(out,"<button>{}</button></form></details>",if cap.writes(){"Run approved operation"}else{"Read approved resource"});
}
