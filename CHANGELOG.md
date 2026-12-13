# Changelog

All notable changes to VEZA will be documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project uses [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

---

## [1.0.0] - 2026-12-13

Initial public release of **VEZA** (*"A quieter place to talk."*).

### Added
- **Client-Side 1-on-1 End-to-End Encrypted Messaging:**
  - Browser-side Protocol v3 encryption (`X25519` 2-DH key agreement, `HKDF-SHA256`, `XChaCha20-Poly1305` AEAD with AAD context binding, and `Ed25519` sender identity signatures).
  - Prekey bundle upload (`POST /api/v1/crypto/prekeys`), read-only inspection (`GET /api/v1/crypto/prekeys/{userID}`), rate-limited block-checked claiming (`POST /api/v1/crypto/prekeys/{userID}/claim`), signature verification, and fail-closed server enforcement prohibiting plaintext message submission.
  - Cryptographic Trust Center UI, 12-digit grouped TOFU safety fingerprints (`XXXX-XXXX-XXXX`), non-exportable WebCrypto IndexedDB wrapping keys, and `ownerUserId`-bound passphrase key backup export.
- **Decoupled Authentication & Zero-Knowledge Key Vault:**
  - Account registration, login, and password-reset flows with `Argon2id` password/OTP hashing and Gmail SMTP OTP delivery backed by an encrypted PostgreSQL email outbox worker.
  - `HttpOnly; SameSite=Lax` cookie session management, CSRF origin verification, reverse-proxy-aware and account-based rate limiting, selective real-time session invalidation over PostgreSQL `LISTEN/NOTIFY` (`session_revocations`), and client re-authentication redirects.
  - V3 Key Vault supporting independent password-wrapped and 256-bit Recovery-Key-wrapped vault encryption keys with monotonic version enforcement.
- **Messaging, Search & Real-Time Features:**
  - Compound keyset cursor message-history pagination (`before` + `before_id`) with viewport anchor preservation and retry handling.
  - Replies, editing, deleting (for self or everyone, including edit-revision, pin, and reaction scrubbing), forwarding, reactions, pinned messages, disappearing message timers (`ExpirationWorker` and client/search lifecycle purge), chat folders, archive, and blocking.
  - Concurrent Go WebSocket hub with single-use 60-second session-bound handshake tickets, live session revalidation with expiry/revocation close (`4401`), and independent participant cache invalidation over `messaging_participant_invalidations` with fail-closed outage bypass.
  - CSRF-protected `POST /api/v1/conversations/{convID}/export` chat archive export excluding deleted and expired messages with streaming cumulative byte-limit guards.
- **Group Administration, Discovery & Media Pipeline:**
  - Group conversation creation, deterministic transactional row locking (`conversations` -> `conversation_participants` -> `messages` -> `files`), role management (`owner`, `admin`, `member`), member management, group avatar verification, and public community joining.
  - Opt-in Discover people/groups feed, discoverability preferences, hidden recommendations, and moderation reports.
  - Authenticated `/api/v1/files` upload/download pipeline for images, documents, single-use view-once media grants, and voice notes backed by Google Drive API v3 (`Veza-Cloud/`) with SHA-256 and byte-size download verification, atomic reference tracking, and background cleanup workers.
- **Account Erasure & Operations Tooling:**
  - Verified account erasure pipeline (`DELETE /api/v1/account`) with durable background cleanup jobs and non-PII deletion logs.
  - Interactive CLI setup wizard (`./veza setup`, `--check`, `--repair`) supporting Google Service Accounts and least-privilege `drive.file` OAuth with `Veza-Cloud` provisioning, advisory-locked PostgreSQL migrations (`001`–`013`, `015`–`020`), service runner (`./veza.sh`), `Makefile`, and `dev.sh`.

### Known Security & Deployment Limitations
- Direct 1-on-1 Protocol v3 does not yet implement a Signal Double Ratchet or incorporate one-time prekeys in `v3` sender envelope derivation.
- Multi-recipient group E2EE key distribution is not yet implemented in `1.0.0`; the web client refuses to send messages in group conversations rather than falling back to plaintext.
- Binary attachments and voice audio (`/api/v1/files`) are protected by HTTPS/TLS in transit and authenticated server authorization and integrity verification, not client-side E2EE before Google Drive storage.
- Active WebSocket connections, handshake tickets, and rate limiters store state in single-process memory.
- No `LICENSE` file is currently included in the repository, and no external third-party security audit is claimed.
