use axum::{
    extract::State,
    http::{HeaderMap, StatusCode},
    routing::post,
    Json, Router,
};
use qshrift_core::{open_qsh, seal_qsh};
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::{
    collections::HashMap,
    env,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

struct ClientState {
    limit_per_min: u32,
    count: u32,
    window_start: Instant,
}

#[derive(Clone)]
struct AppState {
    master_secret: Arc<String>,
    clients: Arc<Mutex<HashMap<String, ClientState>>>,
    secret_patterns: Arc<Vec<Regex>>,
    qsh_token_pattern: Arc<Regex>,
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

fn check_auth_and_rate_limit(
    headers: &HeaderMap,
    clients: &Arc<Mutex<HashMap<String, ClientState>>>,
) -> Result<(), (StatusCode, Json<ErrorResponse>)> {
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
    Ok(())
}

async fn handle_seal(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(payload): Json<SealRequest>,
) -> Result<Json<SealResponse>, (StatusCode, Json<ErrorResponse>)> {
    check_auth_and_rate_limit(&headers, &state.clients)?;

    if payload.password.is_empty() {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(ErrorResponse {
                error: "Password cannot be empty".to_string(),
            }),
        ));
    }

    match seal_qsh(&payload.password, &state.master_secret) {
        Ok(token) => Ok(Json(SealResponse { token })),
        Err(e) => Err((
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ErrorResponse {
                error: e.to_string(),
            }),
        )),
    }
}

async fn handle_verify(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(payload): Json<VerifyRequest>,
) -> Result<Json<VerifyResponse>, (StatusCode, Json<ErrorResponse>)> {
    check_auth_and_rate_limit(&headers, &state.clients)?;

    match open_qsh(&payload.token, &state.master_secret) {
        Ok(decrypted) => {
            let h1 = blake3::hash(decrypted.as_bytes());
            let h2 = blake3::hash(payload.password.as_bytes());
            Ok(Json(VerifyResponse { valid: h1 == h2 }))
        }
        Err(_) => Ok(Json(VerifyResponse { valid: false })),
    }
}

async fn handle_redact(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(payload): Json<RedactRequest>,
) -> Result<Json<RedactResponse>, (StatusCode, Json<ErrorResponse>)> {
    check_auth_and_rate_limit(&headers, &state.clients)?;

    let mut result = payload.text;
    let mut redacted_count = 0;

    for re in state.secret_patterns.iter() {
        result = re
            .replace_all(&result, |caps: &regex::Captures| {
                let matched = &caps[0];
                match seal_qsh(matched, &state.master_secret) {
                    Ok(token) => {
                        redacted_count += 1;
                        token
                    }
                    Err(_) => matched.to_string(),
                }
            })
            .to_string();
    }

    Ok(Json(RedactResponse {
        sanitized_text: result,
        redacted_count,
    }))
}

async fn handle_restore(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(payload): Json<RestoreRequest>,
) -> Result<Json<RestoreResponse>, (StatusCode, Json<ErrorResponse>)> {
    check_auth_and_rate_limit(&headers, &state.clients)?;

    let restored = state
        .qsh_token_pattern
        .replace_all(&payload.text, |caps: &regex::Captures| {
            let token = &caps[0];
            match open_qsh(token, &state.master_secret) {
                Ok(plaintext) => plaintext.to_string(),
                Err(_) => token.to_string(),
            }
        })
        .to_string();

    Ok(Json(RestoreResponse {
        restored_text: restored,
    }))
}

#[tokio::main]
async fn main() {
    let master_secret = env::var("QSHRIFT_MASTER_KEY")
        .expect("QSHRIFT_MASTER_KEY must be set");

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

    let qsh_token_pattern = Regex::new(r"q\.qsh:[A-Za-z0-9+/=]+").unwrap();

    let state = AppState {
        master_secret: Arc::new(master_secret),
        clients: Arc::new(Mutex::new(clients_map)),
        secret_patterns: Arc::new(secret_patterns),
        qsh_token_pattern: Arc::new(qsh_token_pattern),
    };

    let app = Router::new()
        .route("/v1/seal", post(handle_seal))
        .route("/v1/verify", post(handle_verify))
        .route("/v1/redact", post(handle_redact))
        .route("/v1/restore", post(handle_restore))
        .with_state(state);

    let listener = tokio::net::TcpListener::bind("0.0.0.0:8080")
        .await
        .expect("Failed to bind port 8080");

    println!("Qshrift AI Security Gateway (DLP Proxy) running on http://0.0.0.0:8080");
    axum::serve(listener, app).await.unwrap();
}
