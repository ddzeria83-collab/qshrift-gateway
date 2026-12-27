# Qshrift AI Security Gateway (v0.5.2)

Self-hosted redaction proxy and encrypted token vault built in Rust (`Axum`). It intercepts common secret patterns before sending text to upstream LLMs, sealing them into per-client authenticated `q.qsh:v3:` tokens using `ChaCha20-Poly1305` (with AAD client binding) and startup `Argon2id` key derivation.

> **Security Note:** Regex-based DLP cannot guarantee detection of every possible secret format. Treat Qshrift as an additional defense layer, not a complete replacement for secret hygiene.

## Key Features
- **Per-Client Authenticated Vault (`/v1/seal`, `/v1/verify`, `/v1/restore`)**: Tokens use `q.qsh:v3:<kid>:<base64>.` format bound to the sealing client's key hash via ChaCha20-Poly1305 AAD (prevents cross-client IDOR).
- **Real Key Rotation**: Supports `QSHRIFT_KEYS=k1:secret1,k2:secret2` and `QSHRIFT_ACTIVE_KEY_ID`. Argon2id derives KEKs once at startup.
- **Single-Pass Redaction (`/v1/redact`)**: Detects common API keys (`sk-`, `ghp_`, `gho_`, `github_pat_`, `AKIA`), private keys, emails, Bearer tokens, JSON/quoted/unquoted key-value secrets, URL credentials (`scheme://user:pass@`), and 32-64 char hex strings.
- **OpenAI-Compatible Proxy (`/v1/chat/completions`)**: Recursively redacts `messages` and `tools`, forwards to `UPSTREAM_LLM_URL` (30s timeout), and restores tokens in the response. *(Note: `stream: true` SSE streaming is not yet supported).*
- **Health & Audit Logs (`GET /health`)**: Exposes service status, version, active key ID, and proxy flag; logs masked JSON audit events using hashed client IDs.

## Quick Start (Docker / Podman Compose)

1. Configure `.env`:
```env
QSHRIFT_DOMAIN=api.yourdomain.com
QSHRIFT_KEYS=k1:your-strong-master-secret
QSHRIFT_ACTIVE_KEY_ID=k1
QSHRIFT_API_KEYS=qsh_live_client1:60,qsh_live_client2:120
UPSTREAM_LLM_URL=[https://api.openai.com/v1/chat/completions](https://api.openai.com/v1/chat/completions)
UPSTREAM_API_KEY=sk-your-upstream-key
