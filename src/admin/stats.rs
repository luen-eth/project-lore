//! The admin page's server-stats widget: its script and style, and the
//! `stats` events of the admin stream (see `crate::stats`). Every signed-in
//! user, the viewer too, sees them: they are host figures (CPU, memory,
//! disk, lore's own process), not secrets, and the stream itself needs a
//! session.

use super::*;

pub(super) const SCRIPT: &str = include_str!("../../assets/stats.js");
pub(super) const STYLE: &str = include_str!("../../assets/stats.css");

/// The widget's routes and who may reach them; `access` reads this table
/// after the main one.
pub(super) const ROUTES: &[(&str, &str, Access)] = &[
    ("GET", "/admin/stats.js", Access::Public),
    ("GET", "/admin/stats.css", Access::Public),
];

pub(super) fn routes() -> Router<Arc<Admin>> {
    Router::new()
        .route(
            "/admin/stats.js",
            get(|| async { asset("text/javascript; charset=utf-8", SCRIPT) }),
        )
        .route(
            "/admin/stats.css",
            get(|| async { asset("text/css; charset=utf-8", STYLE) }),
        )
}

/// The `stats` events for one open page: the last sample when it is
/// recent, then one per sample. Holding the stream keeps the sampler
/// running; dropping it (the page closed) lets it go idle.
pub(super) fn events(admin: &Admin) -> impl Stream<Item = Result<Event, Infallible>> + use<> {
    let (latest, receiver) = admin.stats.subscribe();
    tokio_stream::iter(latest)
        .chain(BroadcastStream::new(receiver).filter_map(|message| message.ok()))
        .filter_map(|sample| {
            let event = Event::default().event("stats").json_data(&*sample).ok()?;
            Some(Ok(event))
        })
}
