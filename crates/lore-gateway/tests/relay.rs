#![cfg(feature = "server")]

use lore_gateway::{protocol::*, relay};
use reqwest::StatusCode;

async fn join(
    client: &reqwest::Client,
    base: &str,
    admin: &str,
    alias: &str,
    listed: bool,
) -> (Identity, String) {
    let invite = client
        .post(format!("{base}/v1/invites"))
        .bearer_auth(admin)
        .send()
        .await
        .unwrap()
        .json::<Invite>()
        .await
        .unwrap();
    let identity = Identity::from_seed(&random::<32>().unwrap()).unwrap();
    let request = Enrollment {
        invite: invite.code,
        id: identity.id(),
        token: random::<32>().unwrap(),
        profile: Profile {
            alias: alias.into(),
            listed,
            memories: 4,
            projects: 2,
        },
    };
    let response = client
        .post(format!("{base}/v1/enroll"))
        .json(&request)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::NO_CONTENT);
    (identity, request.token)
}

#[tokio::test]
async fn authenticated_opt_in_directory_and_recipient_only_ciphertext() {
    let db = tempfile::tempdir().unwrap();
    let admin = random::<32>().unwrap();
    let app = relay::router(&db.path().join("relay.db"), &admin).unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async { axum::serve(listener, app).await.unwrap() });
    let client = reqwest::Client::new();
    assert_eq!(
        client
            .get(format!("{base}/v1/map"))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::UNAUTHORIZED
    );
    let (sender, from) = join(&client, &base, &admin, "North Lore", false).await;
    let (target, to) = join(&client, &base, &admin, "South Lore", true).await;
    let map = client
        .get(format!("{base}/v1/map"))
        .bearer_auth(&from)
        .send()
        .await
        .unwrap()
        .json::<Vec<Peer>>()
        .await
        .unwrap();
    assert_eq!(map.len(), 1);
    assert_eq!(map[0].alias, "South Lore");
    let map = client
        .get(format!("{base}/v1/map"))
        .bearer_auth(&to)
        .send()
        .await
        .unwrap()
        .json::<Vec<Peer>>()
        .await
        .unwrap();
    assert!(map.is_empty());

    let packet = sender
        .seal(
            &target.id(),
            &Message::Request {
                alias: "North Lore".into(),
                scopes: vec![Scope::MemoryTitles],
                template: None,
                hours: 1,
                until: now() + REQUEST_SECONDS,
            },
        )
        .unwrap();
    for _ in 0..2 {
        assert_eq!(
            client
                .post(format!("{base}/v1/messages"))
                .bearer_auth(&from)
                .json(&packet)
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::ACCEPTED
        );
    }
    let fetch = |token: &str| client.get(format!("{base}/v1/messages")).bearer_auth(token);
    assert!(
        fetch(&from)
            .send()
            .await
            .unwrap()
            .json::<Vec<Envelope>>()
            .await
            .unwrap()
            .is_empty()
    );
    let inbox = fetch(&to)
        .send()
        .await
        .unwrap()
        .json::<Vec<Envelope>>()
        .await
        .unwrap();
    assert_eq!(inbox.len(), 1);
    assert!(target.open(&inbox[0]).is_ok());
    assert!(sender.open(&inbox[0]).is_err());

    let ack = relay::Acknowledgement {
        from: sender.id(),
        id: packet.id,
    };
    client
        .post(format!("{base}/v1/ack"))
        .bearer_auth(&from)
        .json(&ack)
        .send()
        .await
        .unwrap();
    assert_eq!(
        fetch(&to)
            .send()
            .await
            .unwrap()
            .json::<Vec<Envelope>>()
            .await
            .unwrap()
            .len(),
        1
    );
    client
        .post(format!("{base}/v1/ack"))
        .bearer_auth(&to)
        .json(&ack)
        .send()
        .await
        .unwrap();
    assert!(
        fetch(&to)
            .send()
            .await
            .unwrap()
            .json::<Vec<Envelope>>()
            .await
            .unwrap()
            .is_empty()
    );
    server.abort();
}
