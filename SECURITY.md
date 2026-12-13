# Security Policy

VEZA (`1.0.0`) focuses on client-side confidentiality for 1-on-1 text communication combined with explicit fail-closed server validation.

---

## Cryptographic Scope & Threat Boundaries

- **1-on-1 Text Chat (Client-Side E2EE):** Direct text messages are encrypted on-device with Protocol v3 (`X25519` 2-DH key agreement, `HKDF-SHA256`, `XChaCha20-Poly1305` AEAD bound to conversation, sender, and recipient AAD, plus `Ed25519` sender signatures). The backend validates encrypted payload structure and rejects plaintext message submissions.
- **Attachment & Voice Payloads (TLS + Server Authorization + Integrity):** Attachment metadata envelopes are encrypted inside direct messages, whereas uploaded binary media files (`/api/v1/files`) are **not** client-side E2EE encrypted; they rely on HTTPS/TLS in transit, cookie session authentication, active non-deleted/non-expired attachment and avatar authorization checks, SHA-256 and byte-length download verification before sending response headers, and Google Drive storage access controls (`./veza setup` defaults new OAuth installations to least-privilege `drive.file` with an app-created folder).
- **Prekey & Backup Controls:** `GET /api/v1/crypto/prekeys/{userID}` is strictly read-only and never consumes one-time prekeys; explicit OTPK claiming requires rate-limited, block-checked `POST /api/v1/crypto/prekeys/{userID}/claim`. Passphrase key backups bind `ownerUserId` and verify all X25519/Ed25519/signed-prekey private-to-public derivations and Ed25519 signatures.
- **Session & Export Controls:** Sessions use `HttpOnly; SameSite=Lax` cookies with CSRF origin checks, single-use 60-second session-bound WebSocket tickets (revoked selectively per `session_id` and terminated on expiry), and CSRF-protected `POST /api/v1/conversations/{convID}/export` archive exports excluding deleted and expired messages. Running with `ENV=production` enforces non-default `DATABASE_URL`, a dedicated `>=32`-character `OUTBOX_ENCRYPTION_KEY`, SMTP configuration, valid Google Drive credentials (mock fallback disabled), and non-localhost `ALLOWED_ORIGINS`.
- **Disappearing Messages:** Expired messages are filtered on queries, purged from PostgreSQL by the background expiration worker, and removed from live client UI and search indexes upon expiry.
- **Audit Notice:** No independent third-party security audit is claimed for VEZA.

---

## Reporting a Vulnerability

If you discover a security vulnerability, please report it privately so it can be investigated before public disclosure.

### Contact Channels
- **Email:** **`ujjwalsinghxdd@gmail.com`**
- **GitHub:** [Private Vulnerability Reporting](https://github.com/rythnx/Veza/security/advisories)

Please do not open public GitHub issues for undisclosed security vulnerabilities.

### Target Response Goals
- **Acknowledgment:** Within 48 hours where possible.
- **Assessment & Resolution:** Coordinated triage and disclosure timeline arranged with the reporter based on severity.
