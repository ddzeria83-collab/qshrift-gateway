use axum::{
    body::Body,
    extract::{DefaultBodyLimit, State},
    http::{header, HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use futures_util::StreamExt;
use qshrift_core::KeyRing;
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    collections::HashMap,
    convert::Infallible,
    env,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use subtle::ConstantTimeEq;
use tokio::sync::{mpsc, Mutex};

const MAX_BODY_BYTES: usize = 256 * 1024;
const MAX_TEXT_CHARS: usize = 64 * 1024;
const TOKEN_PREFIX: &str = "q.qsh:";
const MAX_TOKEN_BUFFER: usize = 512;

#[derive(Default)]
struct Metrics {
    requests_total: AtomicU64,
    secrets_redacted_total: AtomicU64,
    auth_failures_total: AtomicU64,
    rate_limited_total: AtomicU64,
}

#[derive(Serialize)]
struct MetricsResponse {
    requests_total: u64,
    secrets_redacted_total: u64,
    auth_failures_total: u64,
    rate_limited_total: u64,
}

struct ClientState {
    key_hash: [u8; 32],
    client_log_id: String,
    limit_per_min: u32,
    count: u32,
    window_start: Instant,
}

#[derive(Clone)]
struct AppState {
    keyring: Arc<KeyRing>,
    clients: Arc<Mutex<Vec<ClientState>>>,
    combined_secret_regex: Arc<Regex>,
    qsh_token_pattern: Arc<Regex>,
    http_client: reqwest::Client,
    upstream_llm_url: Option<Arc<String>>,
    upstream_api_key: Option<Arc<String>>,
    metrics: Arc<Metrics>,
    admin_key_hash: Option<[u8; 32]>,
}

#[derive(Serialize)]
struct HealthResponse {
    status: &'static str,
    version: &'static str,
    active_key_id: String,
    proxy_enabled: bool,
}

#[derive(Deserialize)]
struct SealRequest {
    password: String,
}

#[derive(Serialize)]
struct SealResponse {
    token: String,
}

#[derive(Deserialize)]
struct VerifyRequest {
    token: String,
    password: String,
}

#[derive(Serialize)]
struct VerifyResponse {
    valid: bool,
}

#[derive(Deserialize)]
struct RedactRequest {
    text: String,
}

#[derive(Serialize)]
struct RedactResponse {
    sanitized_text: String,
    redacted_count: usize,
}

#[derive(Deserialize)]
struct RestoreRequest {
    text: String,
}

#[derive(Serialize)]
struct RestoreResponse {
    restored_text: String,
}

#[derive(Serialize)]
struct ErrorResponse {
    error: String,
}

fn audit_log(event: &str, client_log_id: &str, status: &str, count: usize) {
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    println!(
        r#"{{"ts":{},"event":"{}","client":"{}","status":"{}","count":{}}}"#,
        ts, event, client_log_id, status, count
    );
}

async fn check_auth_and_rate_limit(
    headers: &HeaderMap,
    clients: &Arc<Mutex<Vec<ClientState>>>,
    metrics: &Arc<Metrics>,
) -> Result<([u8; 32], String), (StatusCode, Json<ErrorResponse>)> {
    let auth_header = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");

    let api_key = auth_header
        .strip_prefix("Bearer ")
        .map(str::trim)
        .filter(|k| !k.is_empty())
        .ok_or_else(|| {
            (
                StatusCode::UNAUTHORIZED,
                Json(ErrorResponse {
                    error: "Missing or invalid Authorization header".to_string(),
                }),
            )
        })?;

    let incoming_hash = blake3::hash(api_key.as_bytes());
    let mut list = clients.lock().await;

    let mut matched_idx = None;
    for (idx, state) in list.iter().enumerate() {
        if bool::from(state.key_hash.ct_eq(incoming_hash.as_bytes())) {
            matched_idx = Some(idx);
        }
    }

    let idx = matched_idx.ok_or_else(|| {
        metrics.auth_failures_total.fetch_add(1, Ordering::Relaxed);
        (
            StatusCode::UNAUTHORIZED,
            Json(ErrorResponse {
                error: "Invalid API key".to_string(),
            }),
        )
    })?;

    let client = &mut list[idx];

    if client.window_start.elapsed() >= Duration::from_secs(60) {
        client.window_start = Instant::now();
        client.count = 0;
    }

    if client.count >= client.limit_per_min {
        metrics.rate_limited_total.fetch_add(1, Ordering::Relaxed);
        return Err((
            StatusCode::TOO_MANY_REQUESTS,
            Json(ErrorResponse {
                error: format!("Rate limit exceeded ({} req/min)", client.limit_per_min),
            }),
        ));
    }

    client.count += 1;
    Ok((client.key_hash, client.client_log_id.clone()))
}

fn validate_text_len(text: &str) -> Result<(), (StatusCode, Json<ErrorResponse>)> {
    if text.len() > MAX_TEXT_CHARS {
        return Err((
            StatusCode::PAYLOAD_TOO_LARGE,
            Json(ErrorResponse {
                error: format!("Input exceeds maximum allowed size ({} bytes)", MAX_TEXT_CHARS),
            }),
        ));
    }
    Ok(())
}

/// Single-pass redaction to prevent double-encryption of overlapping matches.
fn redact_text(text: &str, state: &AppState, owner_aad: &[u8]) -> (String, usize) {
    let mut count = 0;
    let sanitized = state
        .combined_secret_regex
        .replace_all(text, |caps: &regex::Captures| {
            let matched = &caps[0];
            match state.keyring.seal_for(matched, owner_aad) {
                Ok(token) => {
                    count += 1;
                    token
                }
                Err(_) => matched.to_string(),
            }
        })
        .to_string();
    (sanitized, count)
}

fn restore_text(text: &str, state: &AppState, owner_aad: &[u8]) -> (String, usize) {
    let mut count = 0;
    let restored = state
        .qsh_token_pattern
        .replace_all(text, |caps: &regex::Captures| {
            let token = &caps[0];
            match state.keyring.open_for(token, owner_aad) {
                Ok(plaintext) => {
                    count += 1;
                    plaintext.to_string()
                }
                Err(_) => token.to_string(),
            }
        })
        .to_string();
    (restored, count)
}

/// Finds the longest suffix of `s` that is a proper prefix of `TOKEN_PREFIX`.
fn partial_prefix_len(s: &str) -> usize {
    let max_len = (TOKEN_PREFIX.len() - 1).min(s.len());
    for len in (1..=max_len).rev() {
        if s.ends_with(&TOKEN_PREFIX[..len]) {
            return len;
        }
    }
    0
}

/// Buffers incomplete `q.qsh:...` tokens across SSE delta chunks and restores complete ones.
fn process_sse_delta(
    pending: &mut String,
    incoming: &str,
    state: &AppState,
    owner_aad: &[u8],
) -> String {
    pending.push_str(incoming);
    let (restored, _) = restore_text(pending, state, owner_aad);
    *pending = restored;

    if pending.len() > MAX_TOKEN_BUFFER {
        let out = pending.clone();
        pending.clear();
        return out;
    }

    if let Some(pos) = pending.rfind(TOKEN_PREFIX) {
        let emit = pending[..pos].to_string();
        let rest = pending[pos..].to_string();
        *pending = rest;
        return emit;
    }

    let hold = partial_prefix_len(pending);
    if hold > 0 {
        let split = pending.len() - hold;
        let emit = pending[..split].to_string();
        let rest = pending[split..].to_string();
        *pending = rest;
        return emit;
    }

    let out = pending.clone();
    pending.clear();
    out
}

fn redact_json_recursive(val: &mut Value, state: &AppState, owner_aad: &[u8], total: &mut usize) {
    match val {
        Value::String(s) => {
            let (sanitized, count) = redact_text(s, state, owner_aad);
            *total += count;
            *s = sanitized;
        }
        Value::Array(arr) => {
            for item in arr.iter_mut() {
                redact_json_recursive(item, state, owner_aad, total);
            }
        }
        Value::Object(map) => {
            let old_map = std::mem::take(map);
            for (k, mut v) in old_map {
                let (new_k, kc) = redact_text(&k, state, owner_aad);
                *total += kc;
                redact_json_recursive(&mut v, state, owner_aad, total);
                map.insert(new_k, v);
            }
        }
        _ => {}
    }
}

fn restore_json_recursive(val: &mut Value, state: &AppState, owner_aad: &[u8]) {
    match val {
        Value::String(s) => {
            let (restored, _) = restore_text(s, state, owner_aad);
            *s = restored;
        }
        Value::Array(arr) => {
            for item in arr.iter_mut() {
                restore_json_recursive(item, state, owner_aad);
            }
        }
        Value::Object(map) => {
            for (_, v) in map.iter_mut() {
                restore_json_recursive(v, state, owner_aad);
            }
        }
        _ => {}
    }
}

async fn handle_metrics(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<MetricsResponse>, (StatusCode, Json<ErrorResponse>)> {
    if let Some(admin_hash) = state.admin_key_hash {
        let auth_header = headers
            .get("authorization")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        let token = auth_header.strip_prefix("Bearer ").map(str::trim).unwrap_or("");
        let incoming = blake3::hash(token.as_bytes());
        if !bool::from(admin_hash.ct_eq(incoming.as_bytes())) {
            state.metrics.auth_failures_total.fetch_add(1, Ordering::Relaxed);
            return Err((
                StatusCode::UNAUTHORIZED,
                Json(ErrorResponse {
                    error: "Admin API key required".to_string(),
                }),
            ));
        }
    } else {
        let _ = check_auth_and_rate_limit(&headers, &state.clients, &state.metrics).await?;
    }
    Ok(Json(MetricsResponse {
        requests_total: state.metrics.requests_total.load(Ordering::Relaxed),
        secrets_redacted_total: state.metrics.secrets_redacted_total.load(Ordering::Relaxed),
        auth_failures_total: state.metrics.auth_failures_total.load(Ordering::Relaxed),
        rate_limited_total: state.metrics.rate_limited_total.load(Ordering::Relaxed),
    }))
}

async fn handle_health(State(state): State<AppState>) -> Json<HealthResponse> {
    Json(HealthResponse {
        status: "ok",
        version: env!("CARGO_PKG_VERSION"),
        active_key_id: state.keyring.active_kid().to_string(),
        proxy_enabled: state.upstream_llm_url.is_some(),
    })
}

async fn handle_seal(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(payload): Json<SealRequest>,
) -> Result<Json<SealResponse>, (StatusCode, Json<ErrorResponse>)> {
    let (owner_aad, log_id) = check_auth_and_rate_limit(&headers, &state.clients, &state.metrics).await?;
    validate_text_len(&payload.password)?;
    if payload.password.is_empty() {
        audit_log("seal", &log_id, "bad_request", 0);
        return Err((
            StatusCode::BAD_REQUEST,
            Json(ErrorResponse {
                error: "Password cannot be empty".to_string(),
            }),
        ));
    }
    match state.keyring.seal_for(&payload.password, &owner_aad) {
        Ok(token) => {
            audit_log("seal", &log_id, "ok", 1);
            Ok(Json(SealResponse { token }))
        }
        Err(e) => {
            audit_log("seal", &log_id, "error", 0);
            Err((
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ErrorResponse {
                    error: e.to_string(),
                }),
            ))
        }
    }
}

async fn handle_verify(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(payload): Json<VerifyRequest>,
) -> Result<Json<VerifyResponse>, (StatusCode, Json<ErrorResponse>)> {
    let (owner_aad, log_id) = check_auth_and_rate_limit(&headers, &state.clients, &state.metrics).await?;
    validate_text_len(&payload.password)?;
    match state.keyring.open_for(&payload.token, &owner_aad) {
        Ok(decrypted) => {
            let h1 = blake3::hash(decrypted.as_bytes());
            let h2 = blake3::hash(payload.password.as_bytes());
            let valid = bool::from(h1.as_bytes().ct_eq(h2.as_bytes()));
            audit_log("verify", &log_id, if valid { "valid" } else { "invalid" }, 1);
            Ok(Json(VerifyResponse { valid }))
        }
        Err(_) => {
            audit_log("verify", &log_id, "invalid_token", 0);
            Ok(Json(VerifyResponse { valid: false }))
        }
    }
}

async fn handle_redact(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(payload): Json<RedactRequest>,
) -> Result<Json<RedactResponse>, (StatusCode, Json<ErrorResponse>)> {
    let (owner_aad, log_id) = check_auth_and_rate_limit(&headers, &state.clients, &state.metrics).await?;
    validate_text_len(&payload.text)?;
    let (sanitized_text, redacted_count) = redact_text(&payload.text, &state, &owner_aad);
    state.metrics.requests_total.fetch_add(1, Ordering::Relaxed);
    state.metrics.secrets_redacted_total.fetch_add(redacted_count as u64, Ordering::Relaxed);
    audit_log("redact", &log_id, "ok", redacted_count);
    Ok(Json(RedactResponse {
        sanitized_text,
        redacted_count,
    }))
}

async fn handle_restore(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(payload): Json<RestoreRequest>,
) -> Result<Json<RestoreResponse>, (StatusCode, Json<ErrorResponse>)> {
    let (owner_aad, log_id) = check_auth_and_rate_limit(&headers, &state.clients, &state.metrics).await?;
    validate_text_len(&payload.text)?;
    let (restored_text, restored_count) = restore_text(&payload.text, &state, &owner_aad);
    audit_log("restore", &log_id, "ok", restored_count);
    Ok(Json(RestoreResponse { restored_text }))
}

async fn handle_chat_completions(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(mut body): Json<Value>,
) -> Result<Response, (StatusCode, Json<ErrorResponse>)> {
    let (owner_aad, log_id) = check_auth_and_rate_limit(&headers, &state.clients, &state.metrics).await?;

    let upstream_url = match &state.upstream_llm_url {
        Some(url) => url.as_str(),
        None => {
            audit_log("proxy_chat", &log_id, "proxy_disabled", 0);
            return Err((
                StatusCode::SERVICE_UNAVAILABLE,
                Json(ErrorResponse {
                    error: "UPSTREAM_LLM_URL is not configured".to_string(),
                }),
            ));
        }
    };

    let is_stream = body
        .get("stream")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);

    let mut total_redacted = 0;
    redact_json_recursive(&mut body, &state, &owner_aad, &mut total_redacted);

    let mut req = state.http_client.post(upstream_url).json(&body);
    if let Some(key) = &state.upstream_api_key {
        req = req.bearer_auth(key.as_str());
    }

    let resp = req.send().await.map_err(|e| {
        audit_log("proxy_chat", &log_id, "upstream_error", total_redacted);
        (
            StatusCode::BAD_GATEWAY,
            Json(ErrorResponse {
                error: format!("Upstream LLM error: {}", e),
            }),
        )
    })?;

    let status = resp.status();
    if !status.is_success() {
        let err_text = resp.text().await.unwrap_or_default();
        audit_log("proxy_chat", &log_id, "upstream_non_2xx", total_redacted);
        return Err((
            StatusCode::from_u16(status.as_u16()).unwrap_or(StatusCode::BAD_GATEWAY),
            Json(ErrorResponse { error: err_text }),
        ));
    }

    if is_stream {
        state.metrics.requests_total.fetch_add(1, Ordering::Relaxed);
        state.metrics.secrets_redacted_total.fetch_add(total_redacted as u64, Ordering::Relaxed);
        audit_log("proxy_chat_stream", &log_id, "ok", total_redacted);
        let (tx, rx) = mpsc::channel::<Result<String, Infallible>>(32);
        let state_clone = state.clone();
        let owner_vec = owner_aad.to_vec();

        tokio::spawn(async move {
            let mut stream = resp.bytes_stream();
            let mut line_buf: Vec<u8> = Vec::new();
            let mut pending = String::new();

            while let Some(chunk_res) = stream.next().await {
                let chunk = match chunk_res {
                    Ok(c) => c,
                    Err(_) => break,
                };
                line_buf.extend_from_slice(&chunk);

                while let Some(nl_pos) = line_buf.iter().position(|&b| b == b'\n') {
                    let raw_line = line_buf.drain(..=nl_pos).collect::<Vec<u8>>();
                    let line = String::from_utf8_lossy(&raw_line)
                        .trim_end_matches(|c| c == '\r' || c == '\n')
                        .to_string();

                    if let Some(data) = line.strip_prefix("data: ") {
                        if data.trim() == "[DONE]" {
                            if !pending.is_empty() {
                                let flush = serde_json::json!({
                                    "choices": [{"index": 0, "delta": {"content": pending}}]
                                });
                                let _ = tx.send(Ok(format!("data: {}\n\n", flush))).await;
                                pending.clear();
                            }
                            let _ = tx.send(Ok("data: [DONE]\n\n".to_string())).await;
                            return;
                        }

                        if let Ok(mut json_val) = serde_json::from_str::<Value>(data) {
                            if let Some(choices) =
                                json_val.get_mut("choices").and_then(|c| c.as_array_mut())
                            {
                                for choice in choices.iter_mut() {
                                    if let Some(content) = choice
                                        .get_mut("delta")
                                        .and_then(|d| d.get_mut("content"))
                                        .and_then(|c| c.as_str())
                                        .map(|s| s.to_string())
                                    {
                                        let emitted = process_sse_delta(
                                            &mut pending,
                                            &content,
                                            &state_clone,
                                            &owner_vec,
                                        );
                                        if let Some(delta_obj) =
                                            choice.get_mut("delta").and_then(|d| d.as_object_mut())
                                        {
                                            delta_obj.insert(
                                                "content".to_string(),
                                                Value::String(emitted),
                                            );
                                        }
                                    }
                                }
                            }
                            let _ = tx.send(Ok(format!("data: {}\n\n", json_val))).await;
                        } else {
                            let _ = tx.send(Ok(format!("{}\n", line))).await;
                        }
                    } else if line.is_empty() {
                        continue;
                    } else {
                        let _ = tx.send(Ok(format!("{}\n", line))).await;
                    }
                }
            }
            if !pending.is_empty() {
                let flush = serde_json::json!({
                    "choices": [{"index": 0, "delta": {"content": pending}}]
                });
                let _ = tx.send(Ok(format!("data: {}\n\n", flush))).await;
            }
        });

        let body_stream = tokio_stream_from_mpsc(rx);
        let resp = Response::builder()
            .status(StatusCode::OK)
            .header(header::CONTENT_TYPE, "text/event-stream")
            .header(header::CACHE_CONTROL, "no-cache")
            .body(Body::from_stream(body_stream))
            .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response());
        return Ok(resp);
    }

    let mut resp_json: Value = resp.json().await.map_err(|e| {
        (
            StatusCode::BAD_GATEWAY,
            Json(ErrorResponse {
                error: format!("Invalid JSON from upstream LLM: {}", e),
            }),
        )
    })?;

    if let Some(choices) = resp_json.get_mut("choices") {
        restore_json_recursive(choices, &state, &owner_aad);
    }

    state.metrics.requests_total.fetch_add(1, Ordering::Relaxed);
    state.metrics.secrets_redacted_total.fetch_add(total_redacted as u64, Ordering::Relaxed);
    audit_log("proxy_chat", &log_id, "ok", total_redacted);
    Ok(Json(resp_json).into_response())
}

fn tokio_stream_from_mpsc<T: Send + 'static>(
    rx: mpsc::Receiver<T>,
) -> impl futures_util::Stream<Item = T> {
    futures_util::stream::unfold(rx, |mut rx| async move {
        rx.recv().await.map(|item| (item, rx))
    })
}

#[tokio::main]
async fn main() {
    let keys_env = env::var("QSHRIFT_KEYS").unwrap_or_else(|_| {
        let single = env::var("QSHRIFT_MASTER_KEY")
            .expect("Set QSHRIFT_KEYS (k1:secret1,k2:secret2) or QSHRIFT_MASTER_KEY");
        let kid = env::var("QSHRIFT_KEY_ID").unwrap_or_else(|_| "k1".to_string());
        format!("{}:{}", kid, single)
    });
    let active_kid = env::var("QSHRIFT_ACTIVE_KEY_ID").ok();
    let keyring = KeyRing::from_env_str(&keys_env, active_kid.as_deref())
        .expect("Failed to initialize KeyRing with Argon2id");

    let raw_keys = env::var("QSHRIFT_API_KEYS")
        .expect("QSHRIFT_API_KEYS must be set (e.g. key1:60,key2:10)");

    let mut clients_vec = Vec::new();
    let mut seen = HashMap::new();
    for entry in raw_keys.split(',') {
        let parts: Vec<&str> = entry.trim().split(':').collect();
        if parts.len() == 2 {
            let api_key = parts[0].trim();
            if !api_key.is_empty() && !seen.contains_key(api_key) {
                if let Ok(limit) = parts[1].trim().parse::<u32>() {
                    let hash = blake3::hash(api_key.as_bytes());
                    let hash_bytes = *hash.as_bytes();
                    let log_id = hash.to_hex()[..8].to_string();
                    seen.insert(api_key.to_string(), ());
                    clients_vec.push(ClientState {
                        key_hash: hash_bytes,
                        client_log_id: log_id,
                        limit_per_min: limit,
                        count: 0,
                        window_start: Instant::now(),
                    });
                }
            }
        }
    }
    if clients_vec.is_empty() {
        panic!("No valid API keys parsed from QSHRIFT_API_KEYS");
    }

    // Single combined regex prevents double-encryption and catches JSON secrets & github_pat_
    let combined_pattern = [
        r"(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
        r#"(?i)["'][a-z0-9_-]*(?:password|secret|api_key|token)[a-z0-9_-]*["']\s*:\s*(?:"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*')"#,
        r"Bearer\s+[A-Za-z0-9\-._~+/]+=*",
        r#"(?i)[a-z0-9_]*(?:password|secret|api_key)[a-z0-9_]*\s*[:=]\s*(?:"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|[^\s,;]+)"#,
        r"[a-zA-Z][a-zA-Z0-9+.-]*://[^/\s:@]*:[^/\s@]+@",
        r"github_pat_[a-zA-Z0-9_]{20,}",
        r"gh[pousr]_[a-zA-Z0-9]{20,}",
        r"sk-[a-zA-Z0-9_-]{16,}",
        r"AKIA[0-9A-Z]{16}",
        r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}",
        r"\beyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b",
        r"\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}\b",
        r"\bAIza[0-9A-Za-z_-]{35}\b",
        r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b",
        r#"(?i)\b(?:token|pwd|passwd|pass)\s*[:=]\s*(?:"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|[^\s,;]+)"#,
        r"\b[A-Z]{2}\d{2}(?:[ ]?[A-Z0-9]{4}){2,7}(?:[ ]?[A-Z0-9]{1,4})?\b",
        r"\+995[ -]?5\d{2}(?:[ -]?\d{2}){3}\b",
        r"(?i)(?:პირადი\s*ნომერი|პ/ნ|personal_id|id_number|\bID)\s*[:=]?\s*\d{11}\b",
        r"\+995[ -]?5\d{2}[ -]?\d{2}[ -]?\d{2}[ -]?\d{2}\b",
        r"(?i)(?:პირადი\s*ნომერი|პ/ნ|personal_id|id_number)\s*[:=]?\s*\d{11}\b",
        r"\b(?:\d[ -]*?){13,19}\b",
        r"\b[a-fA-F0-9]{32,64}\b",
    ]
    .join("|");

    let full_pattern = match env::var("QSHRIFT_CUSTOM_REGEX") {
        Ok(custom) if !custom.trim().is_empty() => format!("{}|{}", combined_pattern, custom.trim()),
        _ => combined_pattern,
    };

    let combined_secret_regex = Regex::new(&full_pattern).expect("valid combined regex");
    let qsh_token_pattern =
        Regex::new(r"q\.qsh:v3:[a-zA-Z0-9_-]+:[A-Za-z0-9+/=]+\.").expect("valid token regex");

    let http_client = reqwest::Client::builder()
        .timeout(Duration::from_secs(30))
        .build()
        .expect("failed to build HTTP client");

    let state = AppState {
        keyring: Arc::new(keyring),
        clients: Arc::new(Mutex::new(clients_vec)),
        combined_secret_regex: Arc::new(combined_secret_regex),
        qsh_token_pattern: Arc::new(qsh_token_pattern),
        http_client,
        upstream_llm_url: env::var("UPSTREAM_LLM_URL").ok().map(Arc::new),
        upstream_api_key: env::var("UPSTREAM_API_KEY").ok().map(Arc::new),
        metrics: Arc::new(Metrics::default()),
        admin_key_hash: env::var("QSHRIFT_ADMIN_KEY")
            .ok()
            .filter(|k| !k.trim().is_empty())
            .map(|k| *blake3::hash(k.trim().as_bytes()).as_bytes()),
    };

    let app = Router::new()
        .route("/health", get(handle_health))
        .route("/v1/metrics", get(handle_metrics))
        .route("/v1/seal", post(handle_seal))
        .route("/v1/verify", post(handle_verify))
        .route("/v1/redact", post(handle_redact))
        .route("/v1/restore", post(handle_restore))
        .route("/v1/chat/completions", post(handle_chat_completions))
        .layer(DefaultBodyLimit::max(MAX_BODY_BYTES))
        .with_state(state);

    let listener = tokio::net::TcpListener::bind("0.0.0.0:8080")
        .await
        .expect("Failed to bind port 8080");

    println!(
        "Qshrift AI Security Gateway v{} running on http://0.0.0.0:8080",
        env!("CARGO_PKG_VERSION")
    );
    axum::serve(listener, app).await.expect("server error");
}
