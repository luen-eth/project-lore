//! One read-only schema. HTTP accepts only a GraphQL application key.
//! MCP executes the same schema in process for the authenticated chat's project.
use crate::{
    auth,
    db::{Db, Entry, Task},
    leakscan, oauth,
    ops::Guard,
};
use async_graphql::{
    Context, EmptyMutation, EmptySubscription, Enum, ID, Object, Request, Result, Schema,
    SimpleObject,
};
use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, State},
    http::{StatusCode, header},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::post,
};
use std::{
    net::SocketAddr,
    sync::{Arc, OnceLock},
    time::Duration,
};

const MAX_REQUEST: usize = 32 * 1024;
const MAX_RESULT: usize = 1024 * 1024;
const UNAVAILABLE: &str = "Query unavailable";
const FORBIDDEN: &str = "Project unavailable";

#[derive(Clone)]
struct Scope {
    db: Db,
    guard: Guard,
    projects: Vec<String>,
}

impl Scope {
    fn text(&self, value: &str) -> String {
        leakscan::redact_formats(&self.guard.redact(value, ""))
    }

    fn project(&self, input: &str) -> Result<String> {
        let name = input.trim().to_lowercase();
        if name.is_empty() || !self.projects.contains(&name) {
            return Err(FORBIDDEN.into());
        }
        Ok(name)
    }

    fn entry(&self, e: Entry) -> Memory {
        Memory {
            id: e.id.into(),
            project: e.project,
            title: self.text(&e.title),
            body: self.text(&e.body),
            kind: e.kind,
            agent: self.text(&e.agent),
            tags: self.text(&e.tags),
            created_at: e.created_at,
            updated_at: e.updated_at,
        }
    }

    fn task(&self, t: Task) -> WorkItem {
        WorkItem {
            id: t.id.into(),
            project: t.project,
            title: self.text(&t.title),
            body: self.text(&t.body),
            status: t.status,
            assignee: self.text(&t.assignee),
            created_at: t.created_at,
            updated_at: t.updated_at,
        }
    }
}

#[derive(SimpleObject)]
struct Project {
    name: String,
}

#[derive(SimpleObject)]
struct Memory {
    id: ID,
    project: String,
    title: String,
    body: String,
    kind: String,
    agent: String,
    tags: String,
    created_at: String,
    updated_at: Option<String>,
}

#[derive(SimpleObject)]
struct WorkItem {
    id: ID,
    project: String,
    title: String,
    body: String,
    status: String,
    assignee: String,
    created_at: String,
    updated_at: String,
}

#[derive(SimpleObject)]
struct TodoPage {
    tasks: Vec<WorkItem>,
    pending: Vec<Memory>,
}

#[derive(Enum, Copy, Clone, PartialEq, Eq)]
enum TaskStatus {
    Open,
    Claimed,
    Done,
    Cancelled,
}

fn page(limit: Option<i32>) -> Result<usize> {
    match limit.unwrap_or(10) {
        v @ 1..=50 => Ok(v as usize),
        _ => Err("limit must be between 1 and 50".into()),
    }
}

async fn read<T: Send + 'static>(
    ctx: &Context<'_>,
    project: String,
    f: impl FnOnce(&Scope, &str) -> anyhow::Result<T> + Send + 'static,
) -> Result<T> {
    let scope = ctx.data::<Scope>()?.clone();
    let name = scope.project(&project)?;
    tokio::task::spawn_blocking(move || f(&scope, &name))
        .await
        .map_err(|_| UNAVAILABLE)?
        .map_err(|_| UNAVAILABLE.into())
}

struct Query;

#[Object]
impl Query {
    async fn projects(&self, ctx: &Context<'_>) -> Result<Vec<Project>> {
        Ok(ctx
            .data::<Scope>()?
            .projects
            .iter()
            .map(|name| Project { name: name.clone() })
            .collect())
    }

    #[graphql(complexity = "10 + child_complexity")]
    async fn memories(
        &self,
        ctx: &Context<'_>,
        project: String,
        kind: Option<String>,
        limit: Option<i32>,
    ) -> Result<Vec<Memory>> {
        let n = page(limit)?;
        if kind
            .as_ref()
            .is_some_and(|k| !crate::db::KINDS.contains(&k.as_str()))
        {
            return Err("Unknown memory kind".into());
        }
        read(ctx, project, move |s, p| {
            Ok(s.db
                .recent(Some(p), kind.as_deref(), n)?
                .into_iter()
                .map(|e| s.entry(e))
                .collect())
        })
        .await
    }

    #[graphql(complexity = "10 + child_complexity")]
    async fn memory(&self, ctx: &Context<'_>, project: String, id: ID) -> Result<Option<Memory>> {
        let id = id.0.parse::<i64>().map_err(|_| "Invalid memory ID")?;
        read(ctx, project, move |s, p| {
            Ok(s.db.graphql_entry(p, id)?.map(|e| s.entry(e)))
        })
        .await
    }

    #[graphql(complexity = "10 + child_complexity")]
    async fn notes(
        &self,
        ctx: &Context<'_>,
        project: String,
        limit: Option<i32>,
    ) -> Result<Vec<Memory>> {
        self.memories(ctx, project, Some("note".into()), limit)
            .await
    }

    #[graphql(complexity = "25 + child_complexity")]
    async fn search(
        &self,
        ctx: &Context<'_>,
        project: String,
        query: String,
        limit: Option<i32>,
    ) -> Result<Vec<Memory>> {
        let n = page(limit)?;
        if query.trim().is_empty() || query.len() > 512 {
            return Err("Expected a search term up to 512 bytes".into());
        }
        read(ctx, project, move |s, p| {
            Ok(s.db
                .search(query.trim(), None, Some(p), None, n, 1.0)?
                .into_iter()
                .map(|hit| s.entry(hit.entry))
                .collect())
        })
        .await
    }

    #[graphql(complexity = "10 + child_complexity")]
    async fn tasks(
        &self,
        ctx: &Context<'_>,
        project: String,
        status: Option<TaskStatus>,
        limit: Option<i32>,
    ) -> Result<Vec<WorkItem>> {
        let n = page(limit)?;
        let filter: &'static [&str] = match status {
            Some(TaskStatus::Open) => &["open"],
            Some(TaskStatus::Claimed) => &["claimed"],
            Some(TaskStatus::Done) => &["done"],
            Some(TaskStatus::Cancelled) => &["cancelled"],
            None => &[],
        };
        read(ctx, project, move |s, p| {
            Ok(s.db
                .tasks(Some(p), filter, n)?
                .into_iter()
                .map(|t| s.task(t))
                .collect())
        })
        .await
    }

    #[graphql(complexity = "15 + child_complexity")]
    async fn todos(
        &self,
        ctx: &Context<'_>,
        project: String,
        limit: Option<i32>,
    ) -> Result<TodoPage> {
        let n = page(limit)?;
        read(ctx, project, move |s, p| {
            let (tasks, pending, _) = s.db.todo_page(Some(p), "open", n, 0)?;
            Ok(TodoPage {
                tasks: tasks.into_iter().map(|t| s.task(t)).collect(),
                pending: pending.into_iter().map(|e| s.entry(e)).collect(),
            })
        })
        .await
    }
}

fn schema() -> &'static Schema<Query, EmptyMutation, EmptySubscription> {
    static SCHEMA: OnceLock<Schema<Query, EmptyMutation, EmptySubscription>> = OnceLock::new();
    SCHEMA.get_or_init(|| {
        Schema::build(Query, EmptyMutation, EmptySubscription)
            .disable_introspection()
            .limit_depth(4)
            .limit_recursive_depth(32)
            .limit_directives(8)
            .limit_complexity(100)
            .finish()
    })
}

async fn execute(scope: Scope, req: Request) -> serde_json::Value {
    use serde_json::json;
    let Ok(reply) =
        tokio::time::timeout(Duration::from_secs(8), schema().execute(req.data(scope))).await
    else {
        return json!({"errors":[{"message":"Query timed out"}]});
    };
    match serde_json::to_vec(&reply) {
        Ok(data) if data.len() <= MAX_RESULT => serde_json::from_slice(&data).unwrap_or_default(),
        _ => json!({"errors":[{"message":"Response too large. Request fewer fields or records."}]}),
    }
}

pub async fn for_agent(
    db: Db,
    guard: Guard,
    project: String,
    query: String,
    variables: Option<serde_json::Value>,
) -> Result<String, String> {
    let payload = serde_json::json!({"query":query,"variables":variables.unwrap_or_else(||serde_json::json!({}))});
    if project.trim().is_empty()
        || serde_json::to_vec(&payload)
            .map_err(|_| "Invalid query")?
            .len()
            > MAX_REQUEST
    {
        return Err("An active project and a query up to 32 KiB are required".into());
    }
    let req = serde_json::from_value(payload).map_err(|_| "Invalid GraphQL request")?;
    Ok(execute(
        Scope {
            db,
            guard,
            projects: vec![project],
        },
        req,
    )
    .await
    .to_string())
}

#[derive(Clone)]
struct HttpState {
    auth: Arc<auth::McpAuth>,
    guard: Guard,
}

pub fn router(auth: Arc<auth::McpAuth>, guard: Guard) -> Router {
    let state = HttpState { auth, guard };
    Router::new()
        .route(
            "/graphql",
            post(graphql).layer(DefaultBodyLimit::max(MAX_REQUEST)),
        )
        .route_layer(middleware::from_fn_with_state(state, authorize))
}

async fn graphql(
    axum::Extension(scope): axum::Extension<Scope>,
    Json(request): Json<Request>,
) -> Json<serde_json::Value> {
    Json(execute(scope, request).await)
}

async fn authorize(
    State(state): State<HttpState>,
    mut request: axum::extract::Request,
    next: Next,
) -> Response {
    use axum::extract::ConnectInfo;
    let auth = state.auth;
    let headers = request.headers();
    if oauth::public_origin(headers, auth.trust_proxy, &auth.allowed_hosts).is_none() {
        return StatusCode::BAD_REQUEST.into_response();
    }
    let peer = request
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|c| c.0);
    let ip = auth::client_ip(headers, peer, auth.trust_proxy);
    if let Some(wait) = auth.failures.blocked(&ip) {
        return auth::too_many_requests(wait);
    }
    let token = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split_once(' '))
        .filter(|(s, t)| {
            s.eq_ignore_ascii_case("bearer") && t.starts_with("lore_gql_") && t.len() == 52
        });
    let db = auth.db.clone();
    let grant = if let Some((_, key)) = token {
        let digest = oauth::token_hash(key);
        let check = db.clone();
        let hash = digest.clone();
        match tokio::task::spawn_blocking(move || check.graphql_grant(&hash)).await {
            Ok(Ok(value)) => value.map(|v| (digest, v)),
            _ => return StatusCode::SERVICE_UNAVAILABLE.into_response(),
        }
    } else {
        None
    };
    let Some((digest, (id, projects))) = grant else {
        if let Some(wait) = auth.failures.hit(&ip) {
            return auth::too_many_requests(wait);
        }
        return (
            StatusCode::UNAUTHORIZED,
            [(header::WWW_AUTHENTICATE, "Bearer")],
        )
            .into_response();
    };
    if let Some(wait) = auth.requests.hit(&format!("graphql:{id}")) {
        return auth::too_many_requests(wait);
    }
    request.extensions_mut().insert(Scope {
        db: db.clone(),
        guard: state.guard,
        projects,
    });
    let mut response = next.run(request).await;
    // A revoke, merge or full restore during execution invalidates the response too.
    if !matches!(
        tokio::task::spawn_blocking(move || db.graphql_grant(&digest)).await,
        Ok(Ok(Some(_)))
    ) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    response.headers_mut().insert(
        header::CACHE_CONTROL,
        header::HeaderValue::from_static("no-store"),
    );
    response
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::{NewEntry, NewTask, RenameRequest};
    use serde_json::json;

    fn fixture(name: &str) -> Db {
        let db = Db::open(&crate::testdir::temp(name).join("lore.db")).unwrap();
        for project in ["shop", "private"] {
            for kind in ["note", "update", "todo"] {
                db.insert(&NewEntry {
                    project: project.into(),
                    title: format!("{project} {kind}"),
                    body: "sunflower".into(),
                    kind: kind.into(),
                    agent: "Lyra".into(),
                    ..Default::default()
                })
                .unwrap();
            }
            db.add_task(&NewTask {
                project: project.into(),
                title: format!("{project} order"),
                created_by: "Lyra".into(),
                ..Default::default()
            })
            .unwrap();
        }
        db
    }

    #[tokio::test]
    async fn project_reads_are_scoped_bounded_and_side_effect_free() {
        let db = fixture("graphql-queries");
        let run = |q: &str| {
            for_agent(
                db.clone(),
                Guard::default(),
                "shop".into(),
                q.to_owned(),
                None,
            )
        };
        let q = r#"{ projects {name}
         memories(project:"shop",limit:2){id title}
         memory(project:"shop",id:4){body}
         tasks(project:"shop",status:OPEN){title}
         notes(project:"shop"){title}
         todos(project:"shop"){tasks{title} pending{title}}
         search(project:"shop",query:"sunflower"){title} }"#;
        let reply = run(q).await.unwrap();
        assert!(!reply.contains("private"));
        let v: serde_json::Value = serde_json::from_str(&reply).unwrap();
        assert!(v.get("errors").is_none(), "{v}");
        let d = &v["data"];
        assert_eq!(d["projects"], json!([{"name":"shop"}]));
        assert_eq!(d["memories"].as_array().unwrap().len(), 2);
        assert_eq!(d["memory"], json!(null));
        assert_eq!(d["notes"][0]["title"], "shop note");
        assert_eq!(d["tasks"][0]["title"], "shop order");
        assert_eq!(d["todos"]["pending"][0]["title"], "shop todo");
        assert_eq!(d["todos"]["tasks"], d["tasks"]);
        assert_eq!(d["search"].as_array().unwrap().len(), 3);
        for query in [
            r#"{ tasks(project:"private") { title } }"#,
            r#"{ memories(project:"shop",limit:51){body} }"#,
            r#"{ memory(project:"shop",id:1){path} }"#,
            r#"{ tasks(project:"") { title } }"#,
            "mutation { delete }",
            "subscription { projects { name } }",
        ] {
            let value = run(query).await.unwrap();
            assert!(
                value.contains("errors") && !value.contains("private order"),
                "{value}"
            );
        }
        let costly = (0..12)
            .map(|n| format!("t{n}: tasks(project:\"shop\") {{ title }}"))
            .collect::<Vec<_>>()
            .join(" ");
        assert!(
            run(&format!("{{{costly}}}"))
                .await
                .unwrap()
                .contains("errors")
        );
    }

    #[tokio::test]
    async fn http_uses_only_its_own_opaque_revocable_keys() {
        let db = fixture("graphql-http");
        assert!(db.issue_graphql_key("app", vec![], 3).is_err());
        assert!(db.issue_graphql_key("app", vec!["shop".into()], 0).is_err());
        assert!(
            db.issue_graphql_key("app", vec!["unknown".into()], 2)
                .is_err()
        );
        let token = db.issue_graphql_key("app", vec!["shop".into()], 2).unwrap();
        let keys = db.graphql_keys().unwrap();
        assert!(!serde_json::to_string(&keys).unwrap().contains(&token));
        assert!(!leakscan::redact_formats(&token).contains(&token));
        let auth = Arc::new(auth::McpAuth::new(vec![], db.clone(), false));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/graphql", listener.local_addr().unwrap());
        let server = tokio::spawn(async move {
            axum::serve(listener, router(auth, Guard::default()))
                .await
                .unwrap();
        });
        let http = reqwest::Client::new();
        let post = |key: &str| {
            http.post(&url).bearer_auth(key).json(&json!({
                "query":"query List($p:String!){tasks(project:$p){title}}","variables":{"p":"shop"}
            }))
        };
        for bad in ["", "lore_term_example", "some-mcp-token"] {
            assert_eq!(post(bad).send().await.unwrap().status(), 401);
        }
        assert_eq!(
            http.get(&url)
                .bearer_auth(&token)
                .send()
                .await
                .unwrap()
                .status(),
            405
        );
        let response = post(&token).send().await.unwrap();
        assert_eq!(response.status(), 200);
        assert_eq!(response.headers()["cache-control"], "no-store");
        assert_eq!(
            response.json::<serde_json::Value>().await.unwrap()["data"]["tasks"][0]["title"],
            "shop order"
        );
        db.revoke_graphql_key(keys[0].id).unwrap();
        assert_eq!(post(&token).send().await.unwrap().status(), 401);
        server.abort();
    }

    #[test]
    fn renames_and_restores_never_extend_a_grant() {
        let db = fixture("graphql-grants");
        let token = db
            .issue_graphql_key("test", vec!["shop".into()], 30)
            .unwrap();
        let hash = oauth::token_hash(&token);
        assert!(db.graphql_grant(&hash).unwrap().is_some());
        let snapshot = crate::testdir::temp("graphql-grants").join("backup.db");
        db.snapshot_to(&snapshot).unwrap();
        crate::db::check_full_backup(&snapshot).unwrap();
        crate::db::prepare_full_backup(&snapshot).unwrap();
        assert!(
            Db::open(&snapshot)
                .unwrap()
                .graphql_grant(&hash)
                .unwrap()
                .is_none()
        );
        db.rename_project(&RenameRequest {
            from: "shop".into(),
            to: "new-shop".into(),
            by: "admin".into(),
            page: true,
            keep_alias: true,
            ..Default::default()
        })
        .unwrap()
        .unwrap();
        assert!(db.graphql_grant(&hash).unwrap().is_none());
    }
}
