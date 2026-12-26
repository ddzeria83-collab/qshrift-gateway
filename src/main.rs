use axum::{
    extract::State,
    http::{HeaderMap, StatusCode},
    routing::{get, post},
    Json, Router,
};
use qshrift_core::KeyRing;
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    collections::HashMap,
    env,
    sync::{Arc, Mutex},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

struct ClientState {
    limit_per_min: u32,
    count: u32,
    window_start: Instant,
}

#[derive(Clone)]
struct AppState {
    keyring: Arc<KeyRing>,
    clients: Arc<Mutex<HashMap<String, ClientState>>>,
    secret_patterns: Arc<Vec<Regex>>,
    qsh_token_pattern: Arc<Regex>,
    http_client: reqwest::Client,
    upstream_llm_url: Option<Arc<String>>,
    upstream_api_key: Option<Arc<String>>,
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

fn audit_log(event: &str, client_id: &str, status: &str, count: usize) {
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let masked = if client_id.len() > 8 {
        &client_id[..8]
    } else {
        "anon"
    };
    println!(
        r#"{{"ts":{},"event":"{}","client":"{}***","status":"{}","count":{}}}"#,
        ts, event, masked, status, count
    );
}

fn check_auth_and_rate_limit(
    headers: &HeaderMap,
    clients: &Arc<Mutex<HashMap<String, ClientState>>>,
) -> Result<String, (StatusCode, Json<ErrorResponse>)> {
    let auth_header = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");

    let api_key = match auth_header.strip_prefix("Bearer ") {
        Some(k) => k.trim(),
        None => {
            return Err((
                StatusCode::UNAUTHORIZED,
                Json(ErrorResponse {
                    error: "Missing or invalid Authorization header".to_string(),
                }),
            ));
        }
    };

    let mut map = clients.lock().unwrap();
    let client = match map.get_mut(api_key) {
        Some(c) => c,
        None => {
            return Err((
                StatusCode::UNAUTHORIZED,
                Json(ErrorResponse {
                    error: "Invalid API key".to_string(),
                }),
            ));
        }
    };

    if client.window_start.elapsed() >= Duration::from_secs(60) {
        client.window_start = Instant::now();
        client.count = 0;
    }

    if client.count >= client.limit_per_min {
        return Err((
            StatusCode::TOO_MANY_REQUESTS,
            Json(ErrorResponse {
                error: format!("Rate limit exceeded ({} req/min)", client.limit_per_min),
            }),
        ));
    }

    client.count += 1;
    Ok(api_key.to_string())
}

fn redact_text(text: &str, state: &AppState) -> (String, usize) {
    let mut result = text.to_string();
    let mut count = 0;
    for re in state.secret_patterns.iter() {
        result = re
            .replace_all(&result, |caps: &regex::Captures| {
                let matched = &caps[0];
                match state.keyring.seal(matched) {
                    Ok(token) => {
                        count += 1;
                        token
                    }
                    Err(_) => matched.to_string(),
                }
            })
            .to_string();
    }
    (result, count)
}

fn restore_text(text: &str, state: &AppState) -> (String, usize) {
    let mut count = 0;
    let restored = state
        .qsh_token_pattern
        .replace_all(text, |caps: &regex::Captures| {
            let token = &caps[0];
            match state.keyring.open(token) {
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
    let client_id = check_auth_and_rate_limit(&headers, &state.clients)?;
    if payload.password.is_empty() {
        audit_log("seal", &client_id, "bad_request", 0);
        return Err((
            StatusCode::BAD_REQUEST,
            Json(ErrorResponse {
                error: "Password cannot be empty".to_string(),
            }),
        ));
    }
    match state.keyring.seal(&payload.password) {
        Ok(token) => {
            audit_log("seal", &client_id, "ok", 1);
            Ok(Json(SealResponse { token }))
        }
        Err(e) => {
            audit_log("seal", &client_id, "error", 0);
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
    let client_id = check_auth_and_rate_limit(&headers, &state.clients)?;
    match state.keyring.open(&payload.token) {
        Ok(decrypted) => {
            let h1 = blake3::hash(decrypted.as_bytes());
            let h2 = blake3::hash(payload.password.as_bytes());
            let valid = h1 == h2;
            audit_log("verify", &client_id, if valid { "valid" } else { "invalid" }, 1);
            Ok(Json(VerifyResponse { valid }))
        }
        Err(_) => {
            audit_log("verify", &client_id, "invalid_token", 0);
            Ok(Json(VerifyResponse { valid: false }))
        }
    }
}

async fn handle_redact(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(payload): Json<RedactRequest>,
) -> Result<Json<RedactResponse>, (StatusCode, Json<ErrorResponse>)> {
    let client_id = check_auth_and_rate_limit(&headers, &state.clients)?;
    let (sanitized_text, redacted_count) = redact_text(&payload.text, &state);
    audit_log("redact", &client_id, "ok", redacted_count);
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
    let client_id = check_auth_and_rate_limit(&headers, &state.clients)?;
    let (restored_text, restored_count) = restore_text(&payload.text, &state);
    audit_log("restore", &client_id, "ok", restored_count);
    Ok(Json(RestoreResponse { restored_text }))
}

/// OpenAI-compatible AI proxy: redacts secrets in `messages`, forwards to upstream LLM, restores tokens in response.
async fn handle_chat_completions(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(mut body): Json<Value>,
) -> Result<Json<Value>, (StatusCode, Json<ErrorResponse>)> {
    let client_id = check_auth_and_rate_limit(&headers, &state.clients)?;

    let upstream_url = match &state.upstream_llm_url {
        Some(url) => url.as_str(),
        None => {
            audit_log("proxy_chat", &client_id, "proxy_disabled", 0);
            return Err((
                StatusCode::SERVICE_UNAVAILABLE,
                Json(ErrorResponse {
                    error: "UPSTREAM_LLM_URL is not configured".to_string(),
                }),
            ));
        }
    };

    let mut total_redacted = 0;
    if let Some(messages) = body.get_mut("messages").and_then(|m| m.as_array_mut()) {
        for msg in messages.iter_mut() {
            if let Some(content) = msg.get_mut("content").and_then(|c| c.as_str()) {
                let (sanitized, count) = redact_text(content, &state);
                total_redacted += count;
                msg["content"] = Value::String(sanitized);
            }
        }
    }

    let mut req = state.http_client.post(upstream_url).json(&body);
    if let Some(key) = &state.upstream_api_key {
        req = req.bearer_auth(key.as_str());
    }

    let resp = req.send().await.map_err(|e| {
        audit_log("proxy_chat", &client_id, "upstream_error", total_redacted);
        (
            StatusCode::BAD_GATEWAY,
            Json(ErrorResponse {
                error: format!("Upstream LLM error: {}", e),
            }),
        )
    })?;

    let status = resp.status();
    let mut resp_json: Value = resp.json().await.map_err(|e| {
        (
            StatusCode::BAD_GATEWAY,
            Json(ErrorResponse {
                error: format!("Invalid JSON from upstream LLM: {}", e),
            }),
        )
    })?;

    if !status.is_success() {
        audit_log("proxy_chat", &client_id, "upstream_non_2xx", total_redacted);
        return Err((
            StatusCode::from_u16(status.as_u16()).unwrap_or(StatusCode::BAD_GATEWAY),
            Json(ErrorResponse {
                error: resp_json.to_string(),
            }),
        ));
    }

    if let Some(choices) = resp_json.get_mut("choices").and_then(|c| c.as_array_mut()) {
        for choice in choices.iter_mut() {
            if let Some(content) = choice
                .get_mut("message")
                .and_then(|m| m.get("content"))
                .and_then(|c| c.as_str())
            {
                let (restored, _) = restore_text(content, &state);
                choice["message"]["content"] = Value::String(restored);
            }
        }
    }

    audit_log("proxy_chat", &client_id, "ok", total_redacted);
    Ok(Json(resp_json))
}

#[tokio::main]
async fn main() {
    // Supports QSHRIFT_KEYS="k1:secret1,k2:secret2" for rotation, with fallback to QSHRIFT_MASTER_KEY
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

    let mut clients_map = HashMap::new();
    for entry in raw_keys.split(',') {
        let parts: Vec<&str> = entry.trim().split(':').collect();
        if parts.len() == 2 {
            if let Ok(limit) = parts[1].parse::<u32>() {
                clients_map.insert(
                    parts[0].to_string(),
                    ClientState {
                        limit_per_min: limit,
                        count: 0,
                        window_start: Instant::now(),
                    },
                );
            }
        }
    }
    if clients_map.is_empty() {
        panic!("No valid API keys parsed from QSHRIFT_API_KEYS");
    }

    let secret_patterns = vec![
        Regex::new(r"sk-[a-zA-Z0-9_-]{16,}").unwrap(),
        Regex::new(r"ghp_[a-zA-Z0-9]{20,}").unwrap(),
        Regex::new(r"AKIA[0-9A-Z]{16}").unwrap(),
        Regex::new(r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}").unwrap(),
        Regex::new(r"Bearer\s+[A-Za-z0-9\-._~+/]+=*").unwrap(),
        Regex::new(r"(?i)(password|secret|api_key)\s*[:=]\s*[^\s,;]+").unwrap(),
        Regex::new(r"\b[a-fA-F0-9]{32,64}\b").unwrap(),
    ];

    let qsh_token_pattern = Regex::new(r"q\.qsh:v2:[a-zA-Z0-9_-]+:[A-Za-z0-9+/=]+").unwrap();

    let state = AppState {
        keyring: Arc::new(keyring),
        clients: Arc::new(Mutex::new(clients_map)),
        secret_patterns: Arc::new(secret_patterns),
        qsh_token_pattern: Arc::new(qsh_token_pattern),
        http_client: reqwest::Client::new(),
        upstream_llm_url: env::var("UPSTREAM_LLM_URL").ok().map(Arc::new),
        upstream_api_key: env::var("UPSTREAM_API_KEY").ok().map(Arc::new),
    };

    let app = Router::new()
        .route("/health", get(handle_health))
        .route("/v1/seal", post(handle_seal))
        .route("/v1/verify", post(handle_verify))
        .route("/v1/redact", post(handle_redact))
        .route("/v1/restore", post(handle_restore))
        .route("/v1/chat/completions", post(handle_chat_completions))
        .with_state(state);

    let listener = tokio::net::TcpListener::bind("0.0.0.0:8080")
        .await
        .expect("Failed to bind port 8080");

    println!(
        "Qshrift AI Security Gateway v{} running on http://0.0.0.0:8080",
        env!("CARGO_PKG_VERSION")
    );
    axum::serve(listener, app).await.unwrap();
}
