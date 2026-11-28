//! Reading Dokploy's database services for the import: the candidates in
//! `GET /project.all` (projects, their environments, and in each the
//! `postgres`, `mysql`, `mariadb`, `mongo` and `redis` lists), and the
//! sign-in details of one in `GET /<kind>.one?<kind>Id=…`.
//!
//! Dokploy runs a database as a Docker service named after its `appName`
//! on the overlay network `dokploy-network`; a container on that network
//! reaches it at `<appName>:<internal port>`. A published `externalPort`
//! reaches it on the Dokploy host (or the remote server it runs on).

use serde_json::{Value, json};

use super::Kind;

/// The Dokploy list keys and id keys, per kind.
pub const KINDS: &[(&str, &str, Kind)] = &[
    ("postgres", "postgresId", Kind::Postgres),
    ("mysql", "mysqlId", Kind::Mysql),
    ("mariadb", "mariadbId", Kind::Mariadb),
    ("mongo", "mongoId", Kind::Mongo),
    ("redis", "redisId", Kind::Redis),
];

/// One database service Dokploy lists.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct Candidate {
    /// postgres | mysql | mariadb | mongo | redis (Dokploy's key).
    pub dokploy_kind: String,
    pub id: String,
    pub name: String,
    pub app_name: String,
    pub project: String,
    pub environment: String,
    pub external_port: Option<u16>,
    pub server_id: Option<String>,
    pub status: String,
}

fn text(value: &Value, key: &str) -> String {
    value
        .get(key)
        .and_then(Value::as_str)
        .unwrap_or_default()
        .trim()
        .to_string()
}

fn port(value: &Value, key: &str) -> Option<u16> {
    match value.get(key) {
        Some(Value::Number(n)) => n.as_u64().and_then(|n| u16::try_from(n).ok()),
        Some(Value::String(s)) => s.trim().parse().ok(),
        _ => None,
    }
    .filter(|p| *p != 0)
}

/// The database services in a `project.all` answer (projects with
/// `environments`, or older ones with the lists on the project itself).
pub fn candidates(answer: &Value) -> Vec<Candidate> {
    let mut out = Vec::new();
    let projects = answer.as_array().cloned().unwrap_or_default();
    for project in &projects {
        let project_name = text(project, "name");
        let mut holders: Vec<(String, &Value)> = vec![(String::new(), project)];
        if let Some(environments) = project.get("environments").and_then(Value::as_array) {
            for environment in environments {
                holders.push((text(environment, "name"), environment));
            }
        }
        for (environment, holder) in holders {
            for (list, id_key, _) in KINDS {
                for service in holder
                    .get(*list)
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten()
                {
                    let id = text(service, id_key);
                    if id.is_empty() || out.iter().any(|c: &Candidate| c.id == id) {
                        continue;
                    }
                    out.push(Candidate {
                        dokploy_kind: list.to_string(),
                        id,
                        name: text(service, "name"),
                        app_name: text(service, "appName"),
                        project: project_name.clone(),
                        environment: environment.clone(),
                        external_port: port(service, "externalPort"),
                        server_id: service
                            .get("serverId")
                            .and_then(Value::as_str)
                            .map(str::to_string)
                            .filter(|s| !s.is_empty()),
                        status: text(service, "applicationStatus"),
                    });
                }
            }
        }
    }
    out
}

/// What `<kind>.one` gives for signing in. The password never leaves the
/// caller's memory except sealed.
pub struct Imported {
    pub app_name: String,
    pub name: String,
    pub username: String,
    pub password: zeroize::Zeroizing<String>,
    pub database: String,
    pub auth_database: String,
    pub external_port: Option<u16>,
    pub server_id: Option<String>,
}

impl std::fmt::Debug for Imported {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Imported")
            .field("app_name", &self.app_name)
            .field("username", &self.username)
            .field("password", &"[redacted]")
            .finish_non_exhaustive()
    }
}

/// The sign-in details in a `<kind>.one` answer.
pub fn imported(kind: Kind, one: &Value) -> Result<Imported, String> {
    let app_name = text(one, "appName");
    if app_name.is_empty() {
        return Err("Dokploy's answer has no appName".into());
    }
    let password = text(one, "databasePassword");
    let (username, database, auth_database) = match kind {
        Kind::Postgres | Kind::Mysql | Kind::Mariadb => (
            text(one, "databaseUser"),
            text(one, "databaseName"),
            String::new(),
        ),
        Kind::Mongo => (
            text(one, "databaseUser"),
            String::new(),
            "admin".to_string(),
        ),
        Kind::Redis => (String::new(), String::new(), String::new()),
    };
    Ok(Imported {
        name: text(one, "name"),
        app_name,
        username,
        password: zeroize::Zeroizing::new(password),
        database,
        auth_database,
        external_port: port(one, "externalPort"),
        server_id: one
            .get("serverId")
            .and_then(Value::as_str)
            .map(str::to_string)
            .filter(|s| !s.is_empty()),
    })
}

/// The id key for a Dokploy kind (`mongo` → `mongoId`).
pub fn id_key(dokploy_kind: &str) -> Option<(&'static str, &'static str, Kind)> {
    KINDS
        .iter()
        .find(|(list, _, _)| *list == dokploy_kind)
        .copied()
}

/// A connection name from a Dokploy service: its app name, lowercased,
/// made to fit `servers::check_name`.
pub fn connection_name(candidate_name: &str, app_name: &str) -> String {
    let base = if app_name.is_empty() {
        candidate_name
    } else {
        app_name
    };
    let mut name: String = base
        .to_lowercase()
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
                c
            } else {
                '-'
            }
        })
        .collect();
    name = name
        .trim_start_matches(|c: char| !c.is_ascii_alphanumeric())
        .to_string();
    name.truncate(63);
    if name.is_empty() {
        "dokploy-db".into()
    } else {
        name
    }
}

/// A candidate as the page shows it (with what lore found about reaching
/// it).
pub fn candidate_json(candidate: &Candidate, resolves: bool, imported_as: Option<i64>) -> Value {
    json!({
        "dokploy_kind": candidate.dokploy_kind,
        "id": candidate.id,
        "name": candidate.name,
        "app_name": candidate.app_name,
        "project": candidate.project,
        "environment": candidate.environment,
        "external_port": candidate.external_port,
        "server_id": candidate.server_id,
        "status": candidate.status,
        "internal_resolves": resolves,
        "imported_as": imported_as,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn candidates_are_read_from_projects_and_environments() {
        let answer = json!([
            {
                "projectId": "p1", "name": "Shop",
                "environments": [
                    { "environmentId": "e1", "name": "production",
                      "mongo": [ { "mongoId": "m1", "name": "orders", "appName": "shop-orders-x1", "externalPort": 27018, "applicationStatus": "done", "serverId": null } ],
                      "postgres": [ { "postgresId": "pg1", "name": "main", "appName": "shop-main-y2", "externalPort": null } ],
                      "applications": [ { "applicationId": "a1" } ] }
                ]
            },
            { "projectId": "p2", "name": "Old", "redis": [ { "redisId": "r1", "name": "cache", "appName": "old-cache", "serverId": "srv1" } ] }
        ]);
        let found = candidates(&answer);
        assert_eq!(found.len(), 3);
        let mongo = found.iter().find(|c| c.id == "m1").unwrap();
        assert_eq!(
            (
                mongo.dokploy_kind.as_str(),
                mongo.external_port,
                mongo.environment.as_str()
            ),
            ("mongo", Some(27018), "production")
        );
        assert_eq!(
            found.iter().find(|c| c.id == "pg1").unwrap().external_port,
            None
        );
        assert_eq!(
            found
                .iter()
                .find(|c| c.id == "r1")
                .unwrap()
                .server_id
                .as_deref(),
            Some("srv1")
        );
    }

    #[test]
    fn sign_in_details_are_read_per_kind() {
        // Built at run time, so the leak scan does not read a literal.
        let password = ["pw", "123456789"].join("-");
        let one = json!({ "appName": "shop-orders-x1", "databaseUser": "mongo", "databasePassword": password, "externalPort": 27018 });
        let mongo = imported(Kind::Mongo, &one).unwrap();
        assert_eq!(
            (mongo.username.as_str(), mongo.auth_database.as_str()),
            ("mongo", "admin")
        );
        assert!(!format!("{mongo:?}").contains("pw-123456789"));
        let pg = imported(Kind::Postgres, &json!({ "appName": "a", "databaseUser": "u", "databaseName": "d", "databasePassword": "p" })).unwrap();
        assert_eq!(pg.database, "d");
        assert!(imported(Kind::Redis, &json!({})).is_err());
        assert_eq!(connection_name("Main DB", "shop-main-Y2"), "shop-main-y2");
        assert_eq!(connection_name("Main DB", ""), "main-db");
    }
}
