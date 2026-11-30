//! The built-in agent avatars: small SVG files compiled into the binary and
//! served at `/admin/avatars/<id>.svg`. An agent without a chosen avatar
//! gets a stable one derived from its name, from the first ten; lore's own
//! WhatsApp assistant gets the robot.

/// Every avatar, as (id, SVG). The ids are what the registry stores.
pub const AVATARS: &[(&str, &str)] = &[
    ("orbit", include_str!("../assets/avatars/orbit.svg")),
    ("comet", include_str!("../assets/avatars/comet.svg")),
    ("nova", include_str!("../assets/avatars/nova.svg")),
    ("prism", include_str!("../assets/avatars/prism.svg")),
    ("wave", include_str!("../assets/avatars/wave.svg")),
    ("ember", include_str!("../assets/avatars/ember.svg")),
    ("lattice", include_str!("../assets/avatars/lattice.svg")),
    ("crescent", include_str!("../assets/avatars/crescent.svg")),
    ("pulsar", include_str!("../assets/avatars/pulsar.svg")),
    ("hexa", include_str!("../assets/avatars/hexa.svg")),
    // Not in the hashed pool, so adding it moved no agent's default.
    ("robot", include_str!("../assets/avatars/robot.svg")),
    // More to choose from (2026-11-30); outside the hashed pool too, so
    // no agent's default changes.
    ("planet", include_str!("../assets/avatars/planet.svg")),
    ("spiral", include_str!("../assets/avatars/spiral.svg")),
    ("atom", include_str!("../assets/avatars/atom.svg")),
    ("sun", include_str!("../assets/avatars/sun.svg")),
    ("rocket", include_str!("../assets/avatars/rocket.svg")),
    ("satellite", include_str!("../assets/avatars/satellite.svg")),
    ("bolt", include_str!("../assets/avatars/bolt.svg")),
    ("gem", include_str!("../assets/avatars/gem.svg")),
    ("leaf", include_str!("../assets/avatars/leaf.svg")),
    ("flame", include_str!("../assets/avatars/flame.svg")),
    ("cube", include_str!("../assets/avatars/cube.svg")),
    ("compass", include_str!("../assets/avatars/compass.svg")),
    ("infinity", include_str!("../assets/avatars/infinity.svg")),
    ("eclipse", include_str!("../assets/avatars/eclipse.svg")),
];

/// How many of `AVATARS`, from the start, a name's default is drawn from.
const HASHED: usize = 10;

/// Agents whose default is fixed rather than drawn from their name.
const NAMED: &[(&str, &str)] = &[("whatsapp", "robot")];

/// The avatar ids, in the order the pickers show them.
pub fn ids() -> Vec<&'static str> {
    AVATARS.iter().map(|(id, _)| *id).collect()
}

/// Whether `id` names a built-in avatar.
pub fn is_known(id: &str) -> bool {
    AVATARS.iter().any(|(known, _)| *known == id)
}

/// The SVG of one avatar.
pub fn svg(id: &str) -> Option<&'static str> {
    AVATARS
        .iter()
        .find(|(known, _)| *known == id)
        .map(|(_, svg)| *svg)
}

/// The avatar an agent shows when nobody chose one: FNV-1a over the name's
/// UTF-8 bytes, modulo the number of avatars. The page computes the same
/// for names it has no record of, so both always agree.
pub fn default_for(name: &str) -> &'static str {
    if let Some((_, id)) = NAMED.iter().find(|(agent, _)| *agent == name) {
        return id;
    }
    let mut hash: u32 = 0x811c_9dc5;
    for byte in name.as_bytes() {
        hash ^= u32::from(*byte);
        hash = hash.wrapping_mul(0x0100_0193);
    }
    AVATARS[(hash % HASHED as u32) as usize].0
}

/// The avatar an agent shows: its chosen one when that is a known id, else
/// the default for its name.
pub fn effective(name: &str, chosen: &str) -> &'static str {
    AVATARS
        .iter()
        .find(|(id, _)| *id == chosen)
        .map(|(id, _)| *id)
        .unwrap_or_else(|| default_for(name))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn distinct_avatars_that_are_svg() {
        assert_eq!(AVATARS.len(), HASHED + 15);
        let mut seen = std::collections::HashSet::new();
        for (id, svg) in AVATARS {
            assert!(seen.insert(*id), "{id} twice");
            assert!(id.len() <= 10 && id.chars().all(|c| c.is_ascii_lowercase()));
            assert!(svg.trim_start().starts_with("<svg") && svg.trim_end().ends_with("</svg>"));
            // No text and no script inside an avatar.
            assert!(!svg.contains("<text") && !svg.contains("<script"));
        }
    }

    #[test]
    fn the_default_is_stable_and_known() {
        // The page's JavaScript computes the same FNV-1a: these values are
        // pinned so a change on either side is noticed.
        for (name, id) in [
            ("claude", "prism"),
            ("codex", "lattice"),
            ("cursor", "comet"),
            ("gemini", "pulsar"),
            ("shared", "nova"),
            ("ünï", "lattice"),
            ("whatsapp", "robot"),
        ] {
            assert_eq!(default_for(name), id, "{name}");
        }
        assert_eq!(effective("claude", "nova"), "nova");
        assert_eq!(effective("claude", "nope"), default_for("claude"));
        assert_eq!(effective("claude", ""), default_for("claude"));
    }
}
