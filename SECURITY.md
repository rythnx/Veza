# Security Policy

VEZA (`1.0.0`) focuses on client-side confidentiality for 1-on-1 text communication combined with explicit fail-closed server validation.

---

## Cryptographic Scope & Threat Boundaries

- **1-on-1 Text Chat (Client-Side E2EE):** Direct text messages are encrypted on-device with Protocol v3 (`X25519` 2-DH key agreement, `HKDF-SHA256`, `XChaCha20-Poly1305` AEAD bound to conversation, sender, and recipient AAD, plus `Ed25519` sender signatures). The backend validates encrypted payload structure and rejects plaintext message submissions.
- **Attachment & Voice Payloads (TLS + Server Authorization):** Attachment metadata envelopes are encrypted inside direct messages, whereas uploaded binary media files (`/api/v1/files`) are **not** client-side E2EE encrypted; they rely on HTTPS/TLS in transit, cookie session authentication, conversation-participant authorization checks, and Google Drive storage access controls.
- **Group E2EE Status:** Multi-recipient group key distribution is not yet implemented in `1.0.0`. The web client enforces fail-closed behavior and blocks group message sending rather than sending plaintext.
- **Forward Secrecy Scope:** Protocol v3 uses fresh per-message ephemeral sender keys with 2-DH key agreement (signed prekey + identity key) and does not implement a full Signal Double Ratchet or OTPK mixing in `v3` sender derivation. Compromise of long-term device identity and signed prekey secrets can expose historical `v3` ciphertexts.
- **Authentication & Production Guardrails:** Sessions use `HttpOnly; SameSite=Lax` cookies with CSRF origin checks and single-use 60-second WebSocket tickets. Running with `ENV=production` enforces non-default `DATABASE_URL`, a dedicated `>=32`-character `OUTBOX_ENCRYPTION_KEY`, SMTP configuration, valid Google Drive credentials (mock fallback disabled), and non-localhost `ALLOWED_ORIGINS`.
- **Audit Notice:** No independent third-party security audit is claimed for VEZA `1.0.0`.

---

## Reporting a Vulnerability

If you discover a security vulnerability, please report it privately so it can be investigated before public disclosure.

### Contact Channels
- **Email:** **`ujjwalsinghxdd@gmail.com`**
- **GitHub:** [Private Vulnerability Reporting](https://github.com/rythnx/Veza/security/advisories)

Please do not open public GitHub issues for undisclosed security vulnerabilities.

### Target Response Goals
- **Acknowledgment:** Within 48 hours where possible.
- **Assessment & Remediation:** Coordinated triage and disclosure timeline arranged with the reporter based on severity.
