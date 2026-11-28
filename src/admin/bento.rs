//! The admin page's Bento layout: the overview grid, the top bar's views,
//! the Agents and Settings menus (`bento.js`, `bento.css`) and the calm
//! "Galaxy" memory graph (`galaxy.js`). Plain assets, public like the
//! page's other scripts and styles: they hold no data, and everything they
//! show comes from the signed-in API.

use super::*;

pub(super) const SCRIPT: &str = include_str!("../../assets/bento.js");
pub(super) const STYLE: &str = include_str!("../../assets/bento.css");
pub(super) const GALAXY: &str = include_str!("../../assets/galaxy.js");

/// The layout's routes and who may reach them; `access` reads this table
/// after the main one.
pub(super) const ROUTES: &[(&str, &str, Access)] = &[
    ("GET", "/admin/bento.js", Access::Public),
    ("GET", "/admin/bento.css", Access::Public),
    ("GET", "/admin/galaxy.js", Access::Public),
];

pub(super) fn routes() -> Router<Arc<Admin>> {
    Router::new()
        .route(
            "/admin/bento.js",
            get(|| async { asset("text/javascript; charset=utf-8", SCRIPT) }),
        )
        .route(
            "/admin/bento.css",
            get(|| async { asset("text/css; charset=utf-8", STYLE) }),
        )
        .route(
            "/admin/galaxy.js",
            get(|| async { asset("text/javascript; charset=utf-8", GALAXY) }),
        )
}
