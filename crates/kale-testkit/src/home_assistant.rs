//! Home Assistant's WebSocket API and service endpoint, as far as KALE uses them.

use axum::{
    Json, Router,
    extract::{
        Path, State, WebSocketUpgrade,
        ws::{Message, WebSocket},
    },
    http::{HeaderMap, StatusCode},
    response::Response,
    routing::{any, post},
};
use parking_lot::Mutex;
use serde_json::{Value, json};
use std::sync::Arc;
use tokio::{net::TcpListener, sync::broadcast, task::JoinHandle};

#[derive(Clone)]
enum Signal {
    State { old: Value, new: Value },
    Drop,
}

struct Shared {
    token: String,
    states: Value,
    signals: broadcast::Sender<Signal>,
    calls: Mutex<Vec<(String, String, Value)>>,
    subscribers: Mutex<usize>,
}

pub struct HomeAssistant {
    pub url: String,
    shared: Arc<Shared>,
    task: JoinHandle<()>,
}

impl Drop for HomeAssistant {
    fn drop(&mut self) {
        self.task.abort();
        let _ = self.shared.signals.send(Signal::Drop);
    }
}

impl HomeAssistant {
    pub async fn start(token: &str, states: Value) -> Self {
        let shared = Arc::new(Shared {
            token: token.to_owned(),
            states,
            signals: broadcast::channel(256).0,
            calls: Mutex::default(),
            subscribers: Mutex::default(),
        });
        let app = Router::new()
            .route("/api/websocket", any(upgrade))
            .route("/api/services/{domain}/{service}", post(service))
            .with_state(shared.clone());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let task = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        Self { url, shared, task }
    }

    pub fn push_state(&self, old: Value, new: Value) {
        let _ = self.shared.signals.send(Signal::State { old, new });
    }

    /// Service calls received, as (domain, service, body).
    pub fn calls(&self) -> Vec<(String, String, Value)> {
        self.shared.calls.lock().clone()
    }

    /// How many clients have subscribed to state changes so far, reconnects included.
    pub fn subscribers(&self) -> usize {
        *self.shared.subscribers.lock()
    }

    pub fn drop_connections(&self) {
        let _ = self.shared.signals.send(Signal::Drop);
    }
}

async fn service(
    State(shared): State<Arc<Shared>>,
    Path((domain, service)): Path<(String, String)>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> StatusCode {
    let expected = format!("Bearer {}", shared.token);
    if headers.get("authorization").is_none_or(|v| v != expected.as_str()) {
        return StatusCode::UNAUTHORIZED;
    }
    shared.calls.lock().push((domain, service, body));
    StatusCode::OK
}

async fn upgrade(State(shared): State<Arc<Shared>>, ws: WebSocketUpgrade) -> Response {
    ws.on_upgrade(move |socket| async move {
        session(socket, shared).await;
    })
}

async fn session(mut socket: WebSocket, shared: Arc<Shared>) -> Option<()> {
    let text = |v: Value| Message::Text(v.to_string().into());
    socket.send(text(json!({ "type": "auth_required", "ha_version": "2026.12.1" }))).await.ok()?;
    let auth: Value = serde_json::from_str(socket.recv().await?.ok()?.to_text().ok()?).ok()?;
    if auth["type"] != "auth" || auth["access_token"] != shared.token.as_str() {
        let refusal = json!({ "type": "auth_invalid", "message": "Invalid access token or password" });
        socket.send(text(refusal)).await.ok()?;
        return None;
    }
    let mut signals = shared.signals.subscribe();
    socket.send(text(json!({ "type": "auth_ok", "ha_version": "2026.12.1" }))).await.ok()?;
    let mut subscription = None;
    let mut last_id = 0;
    loop {
        tokio::select! {
            signal = signals.recv() => match signal.ok()? {
                Signal::Drop => return None,
                Signal::State { old, new } => {
                    let Some(id) = &subscription else { continue };
                    let data = json!({ "entity_id": new["entity_id"], "old_state": old, "new_state": new });
                    let event = json!({ "id": id, "type": "event", "event": { "event_type": "state_changed", "data": data } });
                    socket.send(text(event)).await.ok()?;
                }
            },
            message = socket.recv() => {
                let Message::Text(body) = message?.ok()? else { continue };
                let request: Value = serde_json::from_str(&body).ok()?;
                // The real server closes connections that reuse or decrease identifiers.
                let id = request["id"].as_u64()?;
                assert!(id > last_id, "message identifiers must increase");
                last_id = id;
                let answer = match request["type"].as_str()? {
                    "get_states" => json!({ "id": id, "type": "result", "success": true, "result": shared.states }),
                    "subscribe_events" => {
                        assert_eq!(request["event_type"], "state_changed");
                        subscription = Some(id);
                        json!({ "id": id, "type": "result", "success": true, "result": null })
                    }
                    "ping" => json!({ "id": id, "type": "pong" }),
                    other => json!({ "id": id, "type": "result", "success": false, "error": { "code": "unknown_command", "message": other } }),
                };
                socket.send(text(answer)).await.ok()?;
                if request["type"] == "subscribe_events" {
                    *shared.subscribers.lock() += 1;
                }
            }
        }
    }
}
