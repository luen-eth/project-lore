//! The admin page's Bento layout: the overview grid, the sidebar's views,
//! the Agents and Settings menus (`bento.js`, `bento.css`) and the calm
//! "Galaxy" memory graph (`galaxy.js`). Plain assets, public like the
//! page's other scripts and styles: they hold no data, and everything they
//! show comes from the signed-in API.

use super::*;

pub(super) const SCRIPT: &str = include_str!("../../assets/bento.js");
pub(super) const STYLE: &str = include_str!("../../assets/bento.css");
pub(super) const GALAXY: &str = include_str!("../../assets/galaxy.js");

pub(super) const GEIST: &[u8] = include_bytes!("../../assets/geist-latin.woff2");
pub(super) const GEIST_EXT: &[u8] = include_bytes!("../../assets/geist-latin-ext.woff2");

/// The layout's routes and who may reach them; `access` reads this table
/// after the main one.
pub(super) const ROUTES: &[(&str, &str, Access)] = &[
    ("GET", "/admin/bento.js", Access::Public),
    ("GET", "/admin/bento.css", Access::Public),
    ("GET", "/admin/geist-latin.woff2", Access::Public),
    ("GET", "/admin/geist-latin-ext.woff2", Access::Public),
    ("GET", "/admin/galaxy.js", Access::Public),
];

pub(super) fn routes() -> Router<Arc<Admin>> {
    Router::new()
        .route(
            "/admin/geist-latin.woff2",
            get(|| async { ([(header::CONTENT_TYPE, "font/woff2")], GEIST) }),
        )
        .route(
            "/admin/geist-latin-ext.woff2",
            get(|| async { ([(header::CONTENT_TYPE, "font/woff2")], GEIST_EXT) }),
        )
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
