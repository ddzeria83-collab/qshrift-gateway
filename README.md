# Qshrift AI Security Gateway (q.qsh v1)

Zero-trust DLP proxy and cryptographic vault API built in Rust (Axum). It intercepts sensitive data before they reach AI models and seals them into tamper-proof q.qsh: tokens using ChaCha20-Poly1305 and BLAKE3.

## Quick Start (Docker / Podman Compose)

1. Generate a master key:
openssl rand -hex 32

2. Create .env:
QSHRIFT_DOMAIN=api.yourdomain.com
QSHRIFT_MASTER_KEY=your-64-hex-master-key
QSHRIFT_API_KEYS=qsh_live_client1:60,qsh_live_client2:120

3. Run with Caddy (automatic HTTPS):
docker compose up -d --build

## API Endpoints

All requests require: Authorization: Bearer <API_KEY>

- POST /v1/seal     - {"password": "secret"}
- POST /v1/verify   - {"token": "q.qsh:...", "password": "secret"}
- POST /v1/redact   - {"text": "..."}
- POST /v1/restore  - {"text": "..."}
