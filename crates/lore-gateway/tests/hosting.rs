#![cfg(feature = "server")]

use lore_gateway::{
    protocol::*,
    relay::{Host, router},
};
use reqwest::{Client, StatusCode};
const ORIGIN: &str = "https://gateway.example.org";

#[tokio::test]
async fn host_is_opt_in_and_does_not_expose_operator_or_lore_routes() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("gateway.sqlite");
    let bind = "127.0.0.1:0";
    let mut host = Host::open(&path, bind.into()).unwrap();
    host.resume().unwrap();
    assert!(!host.status().unwrap().enabled);
    assert!(host.invite().is_err());
    for bad in [
        "http://gateway.example.org",
        "https://localhost",
        "https://example.org/admin",
    ] {
        assert!(host.configure(true, bad, 120).is_err());
    }
    assert!(host.configure(true, ORIGIN, 121).is_err());
    assert!(host.status().unwrap().address.is_none());
    host.configure(true, ORIGIN, 1).unwrap();
    let addr = host.status().unwrap().address.unwrap();
    let base = format!("http://{addr}");
    let client = Client::new();
    for route in ["/admin", "/mcp", "/v1/invites"] {
        assert_eq!(
            client
                .post(format!("{base}{route}"))
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::NOT_FOUND
        );
    }
    let enrollment = Enrollment {
        invite: host.invite().unwrap(),
        id: random::<32>().unwrap(),
        token: random::<32>().unwrap(),
        profile: Profile {
            alias: "My Lore".into(),
            listed: true,
            memories: 0,
            projects: 0,
        },
    };
    let enroll = |req: &Enrollment| client.post(format!("{base}/v1/enroll")).json(req).send();
    assert_eq!(
        enroll(&enrollment).await.unwrap().status(),
        StatusCode::NO_CONTENT
    );
    assert_eq!(host.status().unwrap().invitations, 0);
    let mut replay = enrollment;
    let id = replay.id.clone();
    replay.id = random::<32>().unwrap();
    assert_eq!(
        enroll(&replay).await.unwrap().status(),
        StatusCode::UNAUTHORIZED
    );
    let map = || {
        client
            .get(format!("{base}/v1/map"))
            .bearer_auth(&replay.token)
            .send()
    };
    assert_eq!(map().await.unwrap().status(), StatusCode::OK);
    // A minute boundary can roll over between requests.
    let second = map().await.unwrap().status();
    assert!(
        second == StatusCode::TOO_MANY_REQUESTS
            || (second == StatusCode::OK
                && map().await.unwrap().status() == StatusCode::TOO_MANY_REQUESTS)
    );
    host.configure(true, ORIGIN, 120).unwrap();
    assert_eq!(host.status().unwrap().address, Some(addr));
    host.set_blocked(&id, true).unwrap();
    assert_eq!(map().await.unwrap().status(), StatusCode::UNAUTHORIZED);
    assert!(host.status().unwrap().members[0].blocked);
    host.set_blocked(&id, false).unwrap();
    assert_eq!(map().await.unwrap().status(), StatusCode::OK);
    host.configure(false, "", 0).unwrap();
    assert!(host.invite().is_err());
    assert!(!map().await.is_ok_and(|r| r.status().is_success()));
    drop(host);
    let mut host = Host::open(&path, bind.into()).unwrap();
    host.resume().unwrap();
    assert!(host.status().unwrap().address.is_none());
    host.configure(true, ORIGIN, 75).unwrap();
    drop(host);
    let mut host = Host::open(&path, bind.into()).unwrap();
    host.resume().unwrap();
    let state = host.status().unwrap();
    assert!(state.address.is_some());
    assert_eq!(state.origin, ORIGIN);
    assert_eq!(state.per_minute, 75);
    assert_eq!(state.members[0].id, id);
}

#[tokio::test]
async fn old_database_migrates_without_enabling_host_and_failed_bind_is_atomic() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("gateway.sqlite");
    let admin = random::<32>().unwrap();
    drop(router(&path, &admin).unwrap());
    let old = rusqlite::Connection::open(&path).unwrap();
    old.execute_batch(
        "DROP TABLE hosting; DROP TABLE blocked;
        INSERT INTO peers(id,token,alias,listed,memories,projects,lease)
        VALUES('kept',X'42','Legacy',0,1,1,0);",
    )
    .unwrap();
    drop(old);
    let busy = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let mut host = Host::open(&path, busy.local_addr().unwrap().to_string()).unwrap();
    host.resume().unwrap();
    assert!(host.configure(true, ORIGIN, 120).is_err());
    let state = host.status().unwrap();
    assert!(!state.enabled);
    assert_eq!(state.members[0].alias, "Legacy");
}
