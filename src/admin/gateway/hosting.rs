use super::{Admin, PAGE, Redirect, Response, escaped, form, hidden, page};
use axum::response::IntoResponse;
use lore_gateway::relay::{Host, HostStatus};
use std::{fmt::Write as _, sync::MutexGuard};

fn host(admin: &Admin) -> Option<MutexGuard<'_, Host>> {
    admin.gateway_host.as_ref()?.lock().ok()
}

fn role(client: bool, hosting: bool) -> &'static str {
    match (client, hosting) {
        (false, false) => "Standalone",
        (true, false) => "Client",
        (false, true) => "Gateway",
        (true, true) => "Hybrid",
    }
}

pub(super) fn render(out: &mut String, admin: &Admin, client: bool) {
    if let Some(status) = host(admin).and_then(|host| host.status().ok()) {
        panel(out, status, client);
    } else {
        out.push_str(r#"<section class="panel" id="hosting"><p>Gateway hosting is unavailable.</p></section>"#);
    }
}

fn panel(out: &mut String, status: HostStatus, client: bool) {
    let online = status
        .members
        .iter()
        .filter(|m| m.online && !m.blocked)
        .count();
    let _ = write!(
        out,
        r#"<section class="panel" id="hosting">
        <div class="section-head"><h2>Gateway hosting</h2><span class="pill">{}</span></div>
        <p>Hosting accepts invited Lore servers. It never forwards requests to another gateway.</p>
        {}<label class="check"><input type="checkbox" name="enabled" {}>Host a Gateway</label>
        <div class="connection-fields">
        <label>Public HTTPS address<input type="url" name="origin" maxlength="512" placeholder="https://" value="{}"></label>
        <p>Route a separate HTTPS hostname to the private gateway listener.</p>
        <label>Requests per minute per node<input name="limit" type="number" min="1" max="120" value="{}"></label>
        </div><button>Save hosting</button></form>"#,
        role(client, status.address.is_some()),
        form("host_configure").replacen("<form ", "<form class=\"connection\" ", 1),
        if status.enabled { "checked" } else { "" },
        escaped(&status.origin),
        status.per_minute
    );
    if let Some(address) = status.address {
        let _ = write!(
            out,
            r#"<p>Listening on <code>{address}</code></p>
            <p>Invite only · <b>{}</b> unused invitations</p>
            {}<button>Create invitation</button></form>"#,
            status.invitations,
            form("host_invite")
        );
    } else if status.enabled {
        out.push_str("<p>Gateway is offline. Check LORE_GATEWAY_BIND and save again.</p>");
    }
    if !status.members.is_empty() {
        let _ = write!(
            out,
            r#"<div class="section-head"><h2>Registered nodes <b>({})</b></h2>
            <a href="{PAGE}#hosting">Refresh</a></div>"#,
            status.members.len()
        );
        if status.address.is_some() {
            let _ = write!(out, "<p>Online nodes <b>{online}</b></p>");
        }
        out.push_str("<p>Blocking a node clears its queued messages.</p>");
        for member in status.members {
            let (kind, label) = if member.blocked {
                ("host_unblock", "Unblock")
            } else {
                ("host_block", "Block")
            };
            let state = if member.blocked {
                "Blocked"
            } else if member.online && status.address.is_some() {
                "Online"
            } else {
                "Offline"
            };
            let _ = write!(
                out,
                r#"<article><div class="section-head"><h3>{}</h3><span class="pill">{state}</span></div>
                <code>{}</code>{}{}<button>{label}</button></form></article>"#,
                escaped(&member.alias),
                escaped(&member.id),
                form(kind),
                hidden("node", &member.id)
            );
        }
    }
    out.push_str("</section>");
}

fn failure(message: &str) -> Response {
    page(
        "Lore Network",
        &format!(r#"<p role="alert">{message}</p><a href="{PAGE}#hosting">Back to hosting</a>"#),
    )
}

pub(super) fn action(admin: &Admin, kind: &str, fields: &[(String, String)]) -> Response {
    let Some(mut host) = host(admin) else {
        return failure("Gateway hosting is unavailable.");
    };
    let one = |name: &str| {
        fields
            .iter()
            .find(|(key, _)| key == name)
            .map_or("", |(_, value)| value.as_str())
    };
    let result = match kind {
        "host_configure" => host.configure(
            one("enabled") == "on",
            one("origin"),
            one("limit").parse().unwrap_or_default(),
        ),
        "host_invite" => {
            let Ok(status) = host.status() else {
                return failure("Gateway hosting is unavailable.");
            };
            let Ok(code) = host.invite() else {
                return failure(
                    "Could not issue an invitation. Check hosting and the invitation limit.",
                );
            };
            // Only the POST response contains this secret. Never redirect with it.
            return page(
                "Lore Network",
                &format!(
                    r#"<section class="panel" id="hosting">
                <h2>One-time invitation</h2><p>Share this code privately. It expires in 24 hours.</p>
                <p>Gateway URL <code>{}</code></p><p><code>{}</code></p>
                <a href="{PAGE}#hosting">Back to hosting</a></section>"#,
                    escaped(&status.origin),
                    escaped(&code)
                ),
            );
        }
        "host_block" | "host_unblock" => host.set_blocked(one("node"), kind == "host_block"),
        _ => return failure("Unknown hosting action."),
    };
    if result.is_err() {
        return failure("Could not save hosting. Check the HTTPS address, limit and listener.");
    }
    Redirect::to("/admin/gateway#hosting").into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roles_are_independent() {
        assert_eq!(role(false, false), "Standalone");
        assert_eq!(role(true, false), "Client");
        assert_eq!(role(false, true), "Gateway");
        assert_eq!(role(true, true), "Hybrid");
    }
}
