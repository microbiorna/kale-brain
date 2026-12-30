//! HTTP and WebSocket API, plus the dashboard's static files.

use crate::{
    auth::{Auth, LoginError, Role},
    door::Peer,
    runtime::{Delivery, Handle, LedgerAccess, Request},
};
use axum::{
    Json, Router,
    body::Bytes,
    extract::{
        ConnectInfo, DefaultBodyLimit, Path, Query, Request as HttpRequest, State, WebSocketUpgrade,
        ws::{Message, WebSocket},
    },
    http::{HeaderMap, HeaderValue, StatusCode, header},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use futures_util::{SinkExt, StreamExt};
use kale_core::ledger::{Hash32, verify_reader};
use kale_engine::{Command, CommandError};
use kale_physical::vault::VaultError;
use kale_sim::{Scenario, run_drill};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::{path::PathBuf, sync::Arc, time::Duration};
use tokio::sync::{Mutex, broadcast::error::RecvError};
use tower_http::services::{ServeDir, ServeFile};

#[derive(Clone)]
pub struct AppState {
    pub handle: Handle,
    pub auth: Arc<Auth>,
    pub secure: bool,
    /// Drills are CPU-heavy, so they run one at a time.
    drill: Arc<Mutex<()>>,
}

impl AppState {
    pub fn new(handle: Handle, auth: Arc<Auth>, secure: bool) -> Self {
        Self { handle, auth, secure, drill: Arc::default() }
    }
}

/// An error the client can show. The code is stable, the message is for people reading logs.
struct ApiError(StatusCode, &'static str, String);

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.0, Json(json!({ "error": self.1, "message": self.2 }))).into_response()
    }
}

fn gone() -> ApiError {
    ApiError(StatusCode::SERVICE_UNAVAILABLE, "shutting_down", "the service is shutting down".into())
}
fn missing(what: &str) -> ApiError {
    ApiError(StatusCode::NOT_FOUND, "not_found", format!("{what} not found"))
}
fn internal(detail: String) -> ApiError {
    tracing::error!(%detail, "request failed");
    ApiError(StatusCode::INTERNAL_SERVER_ERROR, "internal", detail)
}

type ApiResult<T> = Result<T, ApiError>;

pub fn router(state: AppState, dashboard: PathBuf) -> Router {
    let operator = Router::new()
        .route("/live", get(live))
        .route("/snapshot", get(snapshot))
        .route("/command", post(command))
        .route("/devices/{id}/dna", get(dna))
        .route("/cameras/{id}/image", get(camera_image))
        .route("/incidents/{id}/bundle", get(bundle))
        .route("/clips", get(clips))
        .route("/clips/{id}", get(clip).delete(delete_clip))
        .route("/clips/{id}/frames/{n}", get(clip_frame))
        .route("/ledger", get(ledger))
        .route("/ledger/verify", post(verify))
        .route("/ledger/witness", get(witness))
        .route("/scenarios", get(scenarios))
        .route("/scenarios/{id}", post(start_scenario))
        .route("/drill", post(drill))
        .route_layer(middleware::from_fn_with_state(state.clone(), operators_only));
    let sensors = Router::new()
        .route("/ingest/wifi", post(ingest_wifi))
        .route("/ingest/ble", post(ingest_ble))
        .route("/ingest/audio/{microphone}", post(ingest_audio))
        .route_layer(middleware::from_fn_with_state(state.clone(), any_role));
    let open = Router::new().route("/health", get(health)).route("/session", post(login).delete(logout));
    let api = operator.merge(sensors).merge(open).fallback(async || missing("endpoint"));

    let index = dashboard.join("index.html");
    let router = Router::new().nest("/api", api);
    let router = if index.exists() {
        router.fallback_service(ServeDir::new(&dashboard).fallback(ServeFile::new(index)))
    } else {
        router.fallback(async || {
            (
                StatusCode::NOT_FOUND,
                "The dashboard has not been built. Run: cd apps/dashboard && bun install && bun run build\n",
            )
        })
    };
    router
        .layer(DefaultBodyLimit::max(2 << 20))
        .layer(middleware::from_fn_with_state(state.clone(), front_door))
        .with_state(state)
}

/// Runs before everything else: refuses foreign host names and origins and hardens responses.
async fn front_door(State(state): State<AppState>, request: HttpRequest, next: Next) -> Response {
    let headers = request.headers();
    if !state.auth.host_is_acceptable(headers) {
        return (StatusCode::MISDIRECTED_REQUEST, "unknown host name, see server.allowed_hosts\n")
            .into_response();
    }
    let upgrade = headers.contains_key(header::UPGRADE);
    if !state.auth.origin_is_acceptable(request.method(), headers, upgrade) {
        return ApiError(
            StatusCode::FORBIDDEN,
            "foreign_origin",
            "the request came from another site".into(),
        )
        .into_response();
    }
    let api = request.uri().path().starts_with("/api/");
    let mut response = next.run(request).await;
    let headers = response.headers_mut();
    let mut set = |name, value| {
        headers.insert(name, HeaderValue::from_static(value));
    };
    set(
        header::CONTENT_SECURITY_POLICY,
        "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' blob:; font-src 'self'; \
         connect-src 'self'; manifest-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
    );
    set(header::X_CONTENT_TYPE_OPTIONS, "nosniff");
    set(header::X_FRAME_OPTIONS, "DENY");
    set(header::REFERRER_POLICY, "no-referrer");
    set(header::HeaderName::from_static("permissions-policy"), "camera=(), microphone=(), geolocation=()");
    set(header::HeaderName::from_static("cross-origin-opener-policy"), "same-origin");
    if api {
        set(header::CACHE_CONTROL, "no-store");
    }
    response
}

fn unauthorised() -> Response {
    ApiError(StatusCode::UNAUTHORIZED, "sign_in", "sign in with the operator token".into()).into_response()
}

async fn operators_only(State(state): State<AppState>, request: HttpRequest, next: Next) -> Response {
    match state.auth.role(request.headers()) {
        Some(Role::Operator) => next.run(request).await,
        Some(Role::Sensor) => {
            ApiError(StatusCode::FORBIDDEN, "sensor_token", "this token may only deliver data".into())
                .into_response()
        }
        None => unauthorised(),
    }
}

async fn any_role(State(state): State<AppState>, request: HttpRequest, next: Next) -> Response {
    if state.auth.role(request.headers()).is_some() { next.run(request).await } else { unauthorised() }
}

/// Healthy means that detection is running, not merely that the web server answers.
async fn health(State(state): State<AppState>, headers: HeaderMap) -> (StatusCode, Json<serde_json::Value>) {
    let answer = tokio::time::timeout(Duration::from_secs(3), state.handle.ask(Request::Ping)).await;
    let (code, status) = match answer {
        Ok(Some(())) => (StatusCode::OK, "ok"),
        _ => (StatusCode::SERVICE_UNAVAILABLE, "stalled"),
    };
    let body = json!({
        "status": status,
        "version": env!("CARGO_PKG_VERSION"),
        "demo": state.handle.demo,
        "auth_required": state.auth.required(),
        "signed_in": state.auth.role(&headers) == Some(Role::Operator),
    });
    (code, Json(body))
}

#[derive(Deserialize)]
struct Login {
    token: String,
}

async fn login(
    State(state): State<AppState>,
    ConnectInfo(Peer(peer)): ConnectInfo<Peer>,
    Json(body): Json<Login>,
) -> ApiResult<Response> {
    match state.auth.login(&body.token, peer.ip()) {
        Ok(id) => {
            Ok((StatusCode::NO_CONTENT, [(header::SET_COOKIE, Auth::cookie(&id, state.secure))])
                .into_response())
        }
        Err(LoginError::Wrong) => {
            Err(ApiError(StatusCode::UNAUTHORIZED, "wrong_token", "wrong token".into()))
        }
        Err(LoginError::TooManyAttempts) => {
            Err(ApiError(StatusCode::TOO_MANY_REQUESTS, "too_many_attempts", "wait a minute".into()))
        }
    }
}

async fn logout(State(state): State<AppState>, headers: HeaderMap) -> Response {
    state.auth.logout(&headers);
    (
        StatusCode::NO_CONTENT,
        [(header::SET_COOKIE, "kale_session=; Path=/; Max-Age=0; HttpOnly; SameSite=Strict")],
    )
        .into_response()
}

async fn live(State(state): State<AppState>, headers: HeaderMap, upgrade: WebSocketUpgrade) -> Response {
    // The dashboard only listens on this connection.
    upgrade.max_message_size(4 << 10).on_upgrade(move |socket| async move {
        follow(socket, state, headers).await;
    })
}

/// Sends a full snapshot, then every change. A client that falls behind gets a new snapshot.
/// Signing out ends the stream; an open dashboard on the wall keeps its session alive.
async fn follow(socket: WebSocket, state: AppState, headers: HeaderMap) -> Option<()> {
    let AppState { handle, auth, .. } = state;
    let (mut tx, mut rx) = socket.split();
    // Subscribe first so that nothing is lost between snapshot and stream.
    let mut updates = handle.subscribe();
    let snapshot = handle.ask(Request::Snapshot).await?;
    tx.send(Message::Text(snapshot.as_ref().into())).await.ok()?;
    let mut ping = tokio::time::interval(Duration::from_secs(20));
    loop {
        if auth.role(&headers) != Some(Role::Operator) {
            return None;
        }
        tokio::select! {
            update = updates.recv() => {
                let text = match update {
                    Ok(text) => text,
                    Err(RecvError::Lagged(_)) => handle.ask(Request::Snapshot).await?,
                    Err(RecvError::Closed) => return None,
                };
                tx.send(Message::Text(text.as_ref().into())).await.ok()?;
            }
            incoming = rx.next() => match incoming? {
                Ok(Message::Close(_)) | Err(_) => return None,
                Ok(_) => {}
            },
            _ = ping.tick() => tx.send(Message::Ping(Bytes::new())).await.ok()?,
        }
    }
}

async fn snapshot(State(state): State<AppState>) -> ApiResult<Response> {
    let text = state.handle.ask(Request::Snapshot).await.ok_or_else(gone)?;
    Ok(([(header::CONTENT_TYPE, "application/json")], text.to_string()).into_response())
}

async fn command(State(state): State<AppState>, Json(command): Json<Command>) -> ApiResult<StatusCode> {
    match state.handle.ask(|reply| Request::Command { command, reply }).await.ok_or_else(gone)? {
        Ok(()) => Ok(StatusCode::NO_CONTENT),
        Err(CommandError::NotFound(what)) => Err(missing(&what)),
        Err(CommandError::Invalid(why)) => Err(ApiError(StatusCode::UNPROCESSABLE_ENTITY, "invalid", why)),
    }
}

async fn dna(State(state): State<AppState>, Path(id): Path<String>) -> ApiResult<Response> {
    let device = id.as_str().into();
    let view = state.handle.ask(|reply| Request::Dna { device, reply }).await.ok_or_else(gone)?;
    view.map(|v| Json(v).into_response()).ok_or_else(|| missing("profile"))
}

fn jpeg(bytes: Vec<u8>) -> Response {
    ([(header::CONTENT_TYPE, "image/jpeg")], bytes).into_response()
}

/// 204 means the Privacy Shield keeps the camera dark, or no picture has arrived yet.
async fn camera_image(State(state): State<AppState>, Path(id): Path<String>) -> ApiResult<Response> {
    let camera = id.as_str().into();
    let image = state.handle.ask(|reply| Request::Image { camera, reply }).await.ok_or_else(gone)?;
    Ok(image.map_or_else(|| StatusCode::NO_CONTENT.into_response(), jpeg))
}

async fn bundle(State(state): State<AppState>, Path(id): Path<String>) -> ApiResult<Response> {
    let incident = kale_core::IncidentId::new(&id);
    let result = state.handle.ask(|reply| Request::Bundle { incident, reply }).await.ok_or_else(gone)?;
    let bundle = result.ok_or_else(|| missing("incident"))?.map_err(internal)?;
    let name: String = id.chars().filter(|c| c.is_ascii_alphanumeric() || *c == '-').collect();
    let disposition = format!("attachment; filename=\"{name}.kale-evidence.json\"");
    Ok(([(header::CONTENT_DISPOSITION, disposition)], Json(bundle)).into_response())
}

/// Runs vault work on a blocking thread; clips are read from disk and decrypted there.
async fn with_vault<T: Send + 'static>(
    state: &AppState,
    work: impl FnOnce(&mut kale_physical::vault::Vault) -> Result<T, VaultError> + Send + 'static,
) -> ApiResult<T> {
    let vault = state.handle.vault.clone().ok_or_else(|| missing("vault"))?;
    let result = tokio::task::spawn_blocking(move || work(&mut vault.lock()))
        .await
        .map_err(|e| internal(e.to_string()))?;
    result.map_err(|e| match e {
        VaultError::NotFound(_) => missing("clip"),
        other => internal(other.to_string()),
    })
}

async fn clips(State(state): State<AppState>) -> ApiResult<Response> {
    let list =
        with_vault(&state, |v| Ok((v.list().rev().cloned().collect::<Vec<_>>(), v.used_bytes()))).await?;
    Ok(Json(json!({ "clips": list.0, "used_bytes": list.1 })).into_response())
}

async fn clip(State(state): State<AppState>, Path(id): Path<String>) -> ApiResult<Response> {
    let info =
        with_vault(&state, move |v| v.list().find(|c| c.id == id).cloned().ok_or(VaultError::NotFound(id)))
            .await?;
    Ok(Json(info).into_response())
}

async fn clip_frame(
    State(state): State<AppState>,
    Path((id, n)): Path<(String, usize)>,
) -> ApiResult<Response> {
    let mut clip = with_vault(&state, move |v| v.load(&id)).await?;
    if n >= clip.frames.len() {
        return Err(missing("frame"));
    }
    Ok(jpeg(clip.frames.swap_remove(n)))
}

async fn delete_clip(State(state): State<AppState>, Path(id): Path<String>) -> ApiResult<StatusCode> {
    with_vault(&state, move |v| v.delete(&id)).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
struct Page {
    #[serde(default)]
    from: u64,
    #[serde(default = "page_size")]
    limit: usize,
}

fn page_size() -> usize {
    500
}

/// Raw entries. Payloads are strings so that a browser can hash exactly the sealed bytes.
async fn ledger(State(state): State<AppState>, Query(page): Query<Page>) -> ApiResult<Response> {
    let (from, limit) = (page.from, page.limit.min(2_000));
    let entries = state.handle.ask(|reply| Request::Ledger { from, limit, reply }).await.ok_or_else(gone)?;
    Ok(Json(entries.map_err(internal)?).into_response())
}

async fn verify(State(state): State<AppState>) -> ApiResult<Response> {
    let access = state.handle.ask(Request::LedgerAccess).await.ok_or_else(gone)?.map_err(internal)?;
    let started = std::time::Instant::now();
    let report = tokio::task::spawn_blocking(move || {
        let LedgerAccess { reader, key, head } = access;
        verify_reader(reader.as_ref(), &key, head)
    })
    .await
    .map_err(|e| internal(e.to_string()))?
    .map_err(|e| internal(e.to_string()))?;
    #[derive(Serialize)]
    struct Timed {
        #[serde(flatten)]
        report: kale_core::ledger::VerifyReport,
        took_ms: u64,
    }
    Ok(Json(Timed { report, took_ms: started.elapsed().as_millis() as u64 }).into_response())
}

#[derive(Deserialize)]
struct WitnessQuery {
    seq: u64,
    hash: Hash32,
}

/// The dashboard remembers the last head it saw and asks whether today's ledger still contains it.
async fn witness(State(state): State<AppState>, Query(q): Query<WitnessQuery>) -> ApiResult<Response> {
    let known = state
        .handle
        .ask(|reply| Request::Witness { seq: q.seq, hash: q.hash, reply })
        .await
        .ok_or_else(gone)?;
    Ok(Json(json!({ "contained": known })).into_response())
}

async fn scenarios() -> Response {
    let list: Vec<_> = Scenario::ALL
        .into_iter()
        .map(|s| {
            let (hour, minute) = s.begins_at();
            json!({ "id": s, "title": s.title(), "story": s.story(), "attack": s.is_attack(), "local_time": format!("{hour:02}:{minute:02}"), "seconds": s.seconds() })
        })
        .collect();
    Json(list).into_response()
}

#[derive(Deserialize)]
struct Playback {
    /// Multiplies the scenario's own playback speed.
    #[serde(default = "normal")]
    speed: f64,
}

fn normal() -> f64 {
    1.0
}

async fn start_scenario(
    State(state): State<AppState>,
    Path(id): Path<Scenario>,
    Query(q): Query<Playback>,
) -> ApiResult<StatusCode> {
    let speed = if q.speed.is_finite() && q.speed > 0.0 { q.speed } else { 1.0 };
    let result = state
        .handle
        .ask(|reply| Request::StartScenario { scenario: id, speed, reply })
        .await
        .ok_or_else(gone)?;
    result.map_err(|why| ApiError(StatusCode::CONFLICT, "scenario_refused", why.into()))?;
    Ok(StatusCode::ACCEPTED)
}

/// Plays every scenario against the live rule set inside a sandbox.
async fn drill(State(state): State<AppState>) -> ApiResult<Response> {
    let Ok(_running) = state.drill.try_lock() else {
        return Err(ApiError(StatusCode::CONFLICT, "drill_running", "a drill is already running".into()));
    };
    let rules = state.handle.rules.clone();
    let reports = tokio::task::spawn_blocking(move || {
        let runtime =
            tokio::runtime::Builder::new_current_thread().enable_all().build().map_err(|e| e.to_string())?;
        runtime.block_on(run_drill(&rules, 7)).map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| internal(e.to_string()))?
    .map_err(internal)?;
    Ok(Json(reports).into_response())
}

async fn deliver(state: &AppState, delivery: Delivery) -> ApiResult<StatusCode> {
    if state.handle.deliver(delivery).await { Ok(StatusCode::ACCEPTED) } else { Err(gone()) }
}

fn bad_body(why: &str) -> ApiError {
    ApiError(StatusCode::UNPROCESSABLE_ENTITY, "invalid", why.into())
}

/// One 802.11 management frame, with or without a radiotap header.
async fn ingest_wifi(State(state): State<AppState>, body: Bytes) -> ApiResult<StatusCode> {
    let frame = kale_physical::rf::wifi::strip_radiotap(&body)
        .map_or_else(|| body.clone(), |inner| body.slice_ref(inner));
    deliver(&state, Delivery::Wifi(frame)).await
}

#[derive(Deserialize)]
struct Advert {
    address: kale_core::MacAddr,
    rssi: i16,
    /// AD structures in hexadecimal.
    data: String,
}

async fn ingest_ble(State(state): State<AppState>, Json(advert): Json<Advert>) -> ApiResult<StatusCode> {
    let data = hex::decode(&advert.data).map_err(|_| bad_body("data must be hexadecimal"))?;
    deliver(&state, Delivery::Ble { address: advert.address, rssi: advert.rssi, data: data.into() }).await
}

/// Raw 16 kHz mono PCM, 16 bit little endian. Classified in memory and dropped.
async fn ingest_audio(
    State(state): State<AppState>,
    Path(microphone): Path<String>,
    body: Bytes,
) -> ApiResult<StatusCode> {
    let (samples, rest) = body.as_chunks::<2>();
    if samples.len() < 4_000 || !rest.is_empty() {
        return Err(bad_body("expected at least 250 ms of 16-bit samples"));
    }
    let pcm = samples.iter().map(|b| i16::from_le_bytes(*b)).collect();
    deliver(&state, Delivery::Audio { microphone: microphone.as_str().into(), pcm }).await
}
