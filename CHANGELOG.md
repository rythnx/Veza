# Changelog

All notable changes to VEZA will be documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project uses [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

---

## [1.0.0]

Initial public release baseline of **VEZA** (*"A quieter place to talk."*).

### Added
- **Client-Side 1-on-1 End-to-End Encrypted Messaging:**
  - Browser-side Protocol v3 encryption (`X25519` 2-DH key agreement, `HKDF-SHA256`, `XChaCha20-Poly1305` AEAD with AAD context binding, and `Ed25519` sender identity signatures).
  - Prekey bundle upload, signature verification, and Fail-Closed server enforcement prohibiting plaintext message submission.
  - Cryptographic Trust Center UI, 12-digit grouped TOFU safety fingerprints (`XXXX-XXXX-XXXX`), non-exportable WebCrypto IndexedDB wrapping keys, and JSON key backup export.
- **Decoupled Authentication & Zero-Knowledge Key Vault:**
  - Account registration, login, and password-reset flows with `Argon2id` password/OTP hashing and Gmail SMTP OTP delivery backed by an encrypted PostgreSQL email outbox worker.
  - `HttpOnly; SameSite=Lax` cookie session management, CSRF origin verification, reverse-proxy-aware rate limiting, and `AUTH_USER_REVOCATIONS` real-time session invalidation.
  - V3 Key Vault supporting independent password-wrapped and 256-bit Recovery-Key-wrapped vault encryption keys with monotonic version enforcement.
- **Messaging & Real-Time Features:**
  - Compound keyset cursor message-history pagination (`before` + `before_id`) with viewport anchor preservation and retry recovery.
  - Replies, editing, deleting (for self or everyone), forwarding, reactions, pinned messages, disappearing message timers, chat folders, archive, and blocking.
  - Concurrent Go WebSocket hub with single-use 60-second handshake tickets (`typing`, presence, delivery/read receipts, real-time events).
- **Group Administration, Discovery & Media Pipeline:**
  - Group conversation creation, role management (`owner`, `admin`, `member`), member management, and public community joining.
  - Opt-in Discover people/groups feed, discoverability preferences, hidden recommendations, and moderation reports.
  - Authenticated `/api/v1/files` upload/download pipeline for images, documents, view-once attachments, and voice notes backed by Google Drive API v3 (`Veza-Cloud/`) with transactional attachment reference locking and background cleanup workers.
- **Account Erasure & Operations Tooling:**
  - Verified account erasure pipeline (`DELETE /api/v1/account`) with durable background cleanup jobs.
  - Interactive CLI setup wizard (`./veza setup`, `--check`, `--repair`), service runner (`./veza.sh`), `Makefile`, and sequential PostgreSQL migrations (`001`–`013`, `015`–`018`).

### Known Security & Deployment Limitations
- Direct 1-on-1 Protocol v3 does not yet implement a Signal Double Ratchet or incorporate one-time prekeys in `v3` sender envelope derivation.
- Multi-recipient group E2EE key distribution is not yet implemented in `1.0.0`; the web client refuses to send messages in group conversations rather than falling back to plaintext.
- Binary attachments and voice audio (`/api/v1/files`) are protected by HTTPS/TLS in transit and authenticated server authorization, not client-side E2EE before Google Drive storage.
- Active WebSocket connections, handshake tickets, and rate limiters store state in single-process memory.
- No `LICENSE` file is currently included in the repository, and no external third-party security audit is claimed.
