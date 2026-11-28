//! A small Chrome DevTools Protocol client over one WebSocket (the
//! browser-level socket browser-host relays), with flat sessions.
//!
//! Hand-written on tokio-tungstenite and serde_json rather than a CDP
//! crate: lore uses some thirty methods, and the crates bring a second
//! WebSocket stack, an HTTP client and megabytes of generated protocol.
//!
//! `call` sends a command and waits for its answer (30 s at most);
//! `send` sends one whose answer nobody waits for. Events, and the frames
//! browser-host adds itself (`{"op":…}`), arrive in order on the channel
//! `connect` returns. Whoever reads that channel must never wait on a
//! `call`: the reader would wait on it in turn.

use std::{
    collections::HashMap,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

use futures_util::{SinkExt, StreamExt};
use serde_json::{Value, json};
use tokio::sync::{mpsc, oneshot};
use tokio_tungstenite::tungstenite::Message;

/// Largest event parsed; screencast frames are well under it.
pub const EVENT_MAX: usize = 2 * 1024 * 1024;

/// How long a command may take.
pub const CALL_TIMEOUT: Duration = Duration::from_secs(30);

/// What arrives besides answers.
#[derive(Debug, Clone)]
pub enum Incoming {
    /// A CDP event, with the flat session it belongs to (none for the
    /// browser itself).
    Event {
        method: String,
        session: Option<String>,
        params: Value,
    },
    /// A frame of browser-host's own (`{"op":"memory",…}`).
    Host(Value),
}

type Waiter = oneshot::Sender<Result<Value, String>>;

/// The client: cheap to share.
pub struct Cdp {
    out: mpsc::UnboundedSender<Message>,
    pending: Arc<Mutex<HashMap<u64, Waiter>>>,
    next: AtomicU64,
    closed: tokio::sync::watch::Receiver<bool>,
}

impl Cdp {
    /// Takes over a connected socket: a writer and a reader task, and the
    /// channel of events.
    pub fn connect<S>(
        socket: tokio_tungstenite::WebSocketStream<S>,
    ) -> (Arc<Self>, mpsc::Receiver<Incoming>)
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
    {
        let (mut sink, mut stream) = socket.split();
        let (out, mut outgoing) = mpsc::unbounded_channel::<Message>();
        let (events_tx, events) = mpsc::channel::<Incoming>(4096);
        let pending: Arc<Mutex<HashMap<u64, Waiter>>> = Arc::default();
        let (closed_tx, closed) = tokio::sync::watch::channel(false);
        let closed_tx = Arc::new(closed_tx);
        {
            let closed_tx = closed_tx.clone();
            tokio::spawn(async move {
                while let Some(message) = outgoing.recv().await {
                    let close = matches!(message, Message::Close(_));
                    if sink.send(message).await.is_err() || close {
                        break;
                    }
                }
                let _ = sink.close().await;
                let _ = closed_tx.send(true);
            });
        }
        {
            let pending = pending.clone();
            tokio::spawn(async move {
                while let Some(Ok(message)) = stream.next().await {
                    let Message::Text(text) = message else {
                        if matches!(message, Message::Close(_)) {
                            break;
                        }
                        continue;
                    };
                    // An event (a console message, an exception) is the page's to
                    // size: one over EVENT_MAX is dropped unparsed. Answers to
                    // lore's own calls (a screenshot) may be larger.
                    if text.len() > EVENT_MAX && !text.as_str().starts_with("{\"id\":") {
                        tracing::warn!(bytes = text.len(), "a browser event too large was dropped");
                        continue;
                    }
                    let Ok(value) = serde_json::from_str::<Value>(text.as_str()) else {
                        continue;
                    };
                    if let Some(id) = value.get("id").and_then(Value::as_u64) {
                        let waiter = pending
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .remove(&id);
                        if let Some(waiter) = waiter {
                            let answer = match value.get("error") {
                                Some(error) => Err(error
                                    .get("message")
                                    .and_then(Value::as_str)
                                    .unwrap_or("the browser refused the command")
                                    .to_string()),
                                None => Ok(value.get("result").cloned().unwrap_or(Value::Null)),
                            };
                            let _ = waiter.send(answer);
                        }
                        continue;
                    }
                    let incoming = if let Some(method) = value.get("method").and_then(Value::as_str)
                    {
                        Incoming::Event {
                            method: method.to_string(),
                            session: value
                                .get("sessionId")
                                .and_then(Value::as_str)
                                .map(str::to_string),
                            params: value.get("params").cloned().unwrap_or(Value::Null),
                        }
                    } else if value.get("op").is_some() {
                        Incoming::Host(value)
                    } else {
                        continue;
                    };
                    if events_tx.send(incoming).await.is_err() {
                        break;
                    }
                }
                // Every waiting call learns the connection is gone.
                for (_, waiter) in pending.lock().unwrap_or_else(|e| e.into_inner()).drain() {
                    let _ = waiter.send(Err("the browser connection closed".into()));
                }
                let _ = closed_tx.send(true);
            });
        }
        (
            Arc::new(Self {
                out,
                pending,
                next: AtomicU64::new(1),
                closed,
            }),
            events,
        )
    }

    fn frame(&self, id: u64, session: Option<&str>, method: &str, params: Value) -> Message {
        let mut frame = json!({ "id": id, "method": method, "params": params });
        if let Some(session) = session {
            frame["sessionId"] = Value::String(session.to_string());
        }
        Message::text(frame.to_string())
    }

    /// Sends a command and waits for its result.
    pub async fn call(
        &self,
        session: Option<&str>,
        method: &str,
        params: Value,
    ) -> Result<Value, String> {
        self.call_within(session, method, params, CALL_TIMEOUT)
            .await
    }

    pub async fn call_within(
        &self,
        session: Option<&str>,
        method: &str,
        params: Value,
        timeout: Duration,
    ) -> Result<Value, String> {
        if self.is_closed() {
            return Err("the browser connection closed".into());
        }
        let id = self.next.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = oneshot::channel();
        self.pending
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(id, tx);
        if self
            .out
            .send(self.frame(id, session, method, params))
            .is_err()
        {
            self.pending
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&id);
            return Err("the browser connection closed".into());
        }
        match tokio::time::timeout(timeout, rx).await {
            Ok(Ok(answer)) => answer,
            Ok(Err(_)) => Err("the browser connection closed".into()),
            Err(_) => {
                self.pending
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .remove(&id);
                Err(format!(
                    "the browser did not answer {method} in {} s",
                    timeout.as_secs()
                ))
            }
        }
    }

    /// Sends a command without waiting for its answer.
    pub fn send(&self, session: Option<&str>, method: &str, params: Value) {
        let id = self.next.fetch_add(1, Ordering::Relaxed);
        let _ = self.out.send(self.frame(id, session, method, params));
    }

    /// Closes the socket.
    pub fn close(&self) {
        let _ = self.out.send(Message::Close(None));
    }

    pub fn is_closed(&self) -> bool {
        *self.closed.borrow()
    }

    /// Resolves once the connection is gone.
    #[cfg(test)]
    pub async fn closed(&self) {
        let mut closed = self.closed.clone();
        let _ = closed.wait_for(|closed| *closed).await;
    }

    /// How many calls wait for an answer (for the tests).
    #[cfg(test)]
    pub fn waiting(&self) -> usize {
        self.pending.lock().unwrap().len()
    }
}

#[cfg(test)]
pub mod fake {
    //! A scripted CDP server for the tests: it answers methods with
    //! canned results, records what it was sent, and can push events.

    use super::*;
    use tokio::net::TcpListener;

    pub type Script =
        Arc<dyn Fn(&str, &Value, &mpsc::UnboundedSender<Value>) -> Option<Value> + Send + Sync>;

    pub struct Fake {
        pub url: String,
        pub sent: Arc<Mutex<Vec<Value>>>,
        pub push: mpsc::UnboundedSender<Value>,
    }

    /// Starts a server that accepts one connection. `script` answers a
    /// method (`None`: never answers).
    pub async fn start(script: Script) -> Fake {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("ws://{}/host", listener.local_addr().unwrap());
        let sent: Arc<Mutex<Vec<Value>>> = Arc::default();
        let (push, mut pushed) = mpsc::unbounded_channel::<Value>();
        let log = sent.clone();
        let pusher = push.clone();
        tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut ws = tokio_tungstenite::accept_async(stream).await.unwrap();
            loop {
                tokio::select! {
                    message = ws.next() => {
                        let Some(Ok(message)) = message else { return };
                        let Message::Text(text) = message else { continue };
                        let value: Value = serde_json::from_str(text.as_str()).unwrap();
                        log.lock().unwrap().push(value.clone());
                        // browser-host's start frame.
                        if value.get("op").and_then(Value::as_str) == Some("start") {
                            let _ = ws.send(Message::text(r#"{"ok":true,"version":"Fake/1"}"#)).await;
                            continue;
                        }
                        let method = value["method"].as_str().unwrap_or("").to_string();
                        if let Some(result) = script(&method, &value["params"], &pusher) {
                            let mut answer = json!({"id": value["id"], "result": result});
                            if let Some(session) = value.get("sessionId") {
                                answer["sessionId"] = session.clone();
                            }
                            if result.get("__error").is_some() {
                                answer = json!({"id": value["id"], "error": {"message": result["__error"]}});
                            }
                            let _ = ws.send(Message::text(answer.to_string())).await;
                        }
                    }
                    event = pushed.recv() => {
                        let Some(event) = event else { return };
                        let _ = ws.send(Message::text(event.to_string())).await;
                    }
                }
            }
        });
        Fake { url, sent, push }
    }

    impl Fake {
        pub fn methods(&self) -> Vec<String> {
            self.sent
                .lock()
                .unwrap()
                .iter()
                .filter_map(|v| v["method"].as_str().map(str::to_string))
                .collect()
        }

        pub fn sent_of(&self, method: &str) -> Vec<Value> {
            self.sent
                .lock()
                .unwrap()
                .iter()
                .filter(|v| v["method"] == method)
                .cloned()
                .collect()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn connect(url: &str) -> (Arc<Cdp>, mpsc::Receiver<Incoming>) {
        let (socket, _) = tokio_tungstenite::connect_async(url).await.unwrap();
        Cdp::connect(socket)
    }

    #[tokio::test]
    async fn answers_are_matched_by_id_and_events_keep_their_session() {
        let script: fake::Script = Arc::new(|method, params, _| match method {
            "Browser.getVersion" => Some(json!({"product": "Fake/1"})),
            "Echo" => Some(params.clone()),
            "Fails" => Some(json!({"__error": "no such thing"})),
            _ => None,
        });
        let server = fake::start(script).await;
        let (cdp, mut events) = connect(&server.url).await;
        let (a, b) = tokio::join!(
            cdp.call(None, "Echo", json!({"n": 1})),
            cdp.call(Some("S1"), "Echo", json!({"n": 2}))
        );
        assert_eq!(a.unwrap()["n"], 1);
        assert_eq!(b.unwrap()["n"], 2);
        assert_eq!(
            cdp.call(None, "Browser.getVersion", json!({}))
                .await
                .unwrap()["product"],
            "Fake/1"
        );
        assert_eq!(
            cdp.call(None, "Fails", json!({})).await.unwrap_err(),
            "no such thing"
        );
        let sent = server.sent_of("Echo");
        assert_eq!(sent[1]["sessionId"], "S1");
        assert!(sent[0].get("sessionId").is_none());
        server
            .push
            .send(json!({"method": "Page.loadEventFired", "sessionId": "S1", "params": {"timestamp": 1}}))
            .unwrap();
        server
            .push
            .send(json!({"op": "memory", "current": 5}))
            .unwrap();
        match events.recv().await.unwrap() {
            Incoming::Event {
                method, session, ..
            } => {
                assert_eq!(method, "Page.loadEventFired");
                assert_eq!(session.as_deref(), Some("S1"));
            }
            other => panic!("{other:?}"),
        }
        assert!(matches!(events.recv().await.unwrap(), Incoming::Host(v) if v["current"] == 5));
    }

    #[tokio::test]
    async fn a_silent_method_times_out_and_a_closed_socket_fails_every_call() {
        let script: fake::Script = Arc::new(|_, _, _| None);
        let server = fake::start(script).await;
        let (cdp, _events) = connect(&server.url).await;
        let error = cdp
            .call_within(None, "Never", json!({}), Duration::from_millis(200))
            .await
            .unwrap_err();
        assert!(error.contains("did not answer"), "{error}");
        assert_eq!(cdp.waiting(), 0);
        let waiting = {
            let cdp = cdp.clone();
            tokio::spawn(async move { cdp.call(None, "Never", json!({})).await })
        };
        tokio::time::sleep(Duration::from_millis(100)).await;
        drop(server);
        cdp.close();
        let error = waiting.await.unwrap().unwrap_err();
        assert!(error.contains("closed"), "{error}");
        cdp.closed().await;
        assert!(cdp.is_closed());
    }
}
