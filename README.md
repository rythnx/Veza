<div align="center">
  <img src="frontend/public/brand/veza-full.png" alt="VEZA Logo" width="360" />

  # VEZA 1.0.0
  ### *A quieter place to talk.*

  <p>
    <a href="https://github.com/rythnx/Veza"><img src="https://img.shields.io/badge/Repository-rythnx%2FVeza-181717?style=flat-square&logo=github" alt="Repository" /></a>
    <a href="https://github.com/rythnx/Veza/releases/tag/v1.0.0"><img src="https://img.shields.io/badge/Release-v1.0.0-C8B89A?style=flat-square" alt="VEZA v1.0.0" /></a>
    <img src="https://img.shields.io/badge/Go-1.26+-00ADD8?style=flat-square&logo=go&logoColor=white" alt="Go 1.26+" />
    <img src="https://img.shields.io/badge/React-18.3-61DAFB?style=flat-square&logo=react&logoColor=white" alt="React 18" />
    <img src="https://img.shields.io/badge/TypeScript-5.6-3178C6?style=flat-square&logo=typescript&logoColor=white" alt="TypeScript 5.6" />
    <img src="https://img.shields.io/badge/PostgreSQL-14+-4169E1?style=flat-square&logo=postgresql&logoColor=white" alt="PostgreSQL 14+" />
    <img src="https://img.shields.io/badge/Storage-Google_Drive-34A853?style=flat-square&logo=googledrive&logoColor=white" alt="Google Drive Storage" />
  </p>

  <p>
    <a href="#1-overview">Overview</a> ·
    <a href="#2-core-features">Features</a> ·
    <a href="#3-architecture--technology-stack">Architecture</a> ·
    <a href="#4-installation--local-development">Setup</a> ·
    <a href="#5-environment-variables">Configuration</a> ·
    <a href="#6-database-migrations">Migrations</a> ·
    <a href="#7-build--testing">Build &amp; Test</a> ·
    <a href="#8-security--current-limitations">Security &amp; Limitations</a>
  </p>
</div>

---

## 1. Overview

**VEZA** is a calm, self-hostable real-time messaging platform designed to reduce visual clutter, engagement feeds, and third-party tracking. It pairs a restrained dark-surface interface (`#100E0C`, `#DEC9B2`) with client-side 1-on-1 end-to-end encrypted text messaging, PostgreSQL persistence, real-time WebSockets, and user-controlled Google Drive object storage (`Veza-Cloud/`).

---

## 2. Core Features

- **Client-Side 1-on-1 End-to-End Encrypted Text Chat:** Direct text messages are encrypted in the browser using Protocol v3 (ephemeral X25519 2-DH key agreement, HKDF-SHA256, XChaCha20-Poly1305 AEAD, Ed25519 sender signatures, and conversation/sender/recipient Associated Authenticated Data binding). Plaintext message rejection is enforced server-side.
- **Cryptographic Trust Center & Key Vault:** 12-digit grouped TOFU safety fingerprints (`XXXX-XXXX-XXXX`), non-exportable IndexedDB wrapping key storage, JSON key backup export, and a decoupled V3 key vault pairing Argon2id password authentication with a user-held 256-bit Recovery Key.
- **Messaging Experience:** Replies, editing, deleting (self or everyone), forwarding, emoji reactions, pinned messages, disappearing message timers, folders, archiving, user blocking, and client-side search.
- **Authenticated Media & Voice Notes:** Image/document uploads, view-once media indicators, and voice notes with waveform playback served through authenticated `/api/v1/files` endpoints backed by Google Drive API v3 (`Veza-Cloud/`) with atomic reference tracking and background cleanup.
- **Real-Time WebSocket Hub:** Single-use 60-second WebSocket tickets for live message events, typing indicators, presence, read receipts, and session/erasure revocation notifications.
- **Groups & Discover Foundations:** Group creation, participant role management (`owner`, `admin`, `member`), public community directory, interest-based discovery preferences, and user reporting *(see [Section 8](#8-security--current-limitations) regarding group message encryption status)*.
- **Account Erasure Pipeline:** Authenticated password + confirmation account deletion (`DELETE /api/v1/account`) backed by an asynchronous erasure outbox and atomic file-reference cleanup.
- **Unified Setup & Service CLI:** Interactive setup wizard (`./veza setup`, `./veza setup --check`, `./veza setup --repair`) and service manager (`./veza.sh`).

### Interface Preview

| Desktop Chat Workspace | Cryptographic Trust Center |
|:---:|:---:|
| ![VEZA Desktop Chat](UI/screenshots/desktop/chat.png) | ![VEZA Trust Center](UI/screenshots/desktop/trust-center.png) |

| Group Administration | Discover & Communities |
|:---:|:---:|
| ![VEZA Group Chat](UI/screenshots/groups/group-chat.png) | ![VEZA Discover People](UI/screenshots/discover/discover-people.png) |

Additional desktop, mobile, and modal views are cataloged in [UI/README.md](UI/README.md) and [UI/inventory.md](UI/inventory.md).

---

## 3. Architecture & Technology Stack

```text
[React 18 + TypeScript + WebCrypto / @noble SPA]
        │
        ├── Cookie-Authenticated REST API (/api/v1) & Single-Use Ticket WSS (/api/v1/ws)
        ▼
[Go 1.26+ Chi Backend API Server] ────── PostgreSQL 14+ (Schema, Vaults, Sessions, Queues)
        │
        └── Google Drive API v3 (Authenticated Cloud Files under Veza-Cloud/; non-E2EE binary media)
```

| Layer | Technologies | Notes |
| :--- | :--- | :--- |
| **Frontend** | React `18.3`, TypeScript `5.6`, Vite `7`, Tailwind CSS | SPA served by Vite in dev or embedded `STATIC_DIR` (`frontend/dist`) |
| **Client Crypto** | `@noble/curves`, `@noble/ciphers`, WebCrypto API | Client-side X25519, Ed25519, XChaCha20-Poly1305, HKDF, IndexedDB key wrapping |
| **Backend** | Go `1.26+`, `go-chi/chi/v5`, `gorilla/websocket` | REST API, WebSocket hub, rate limiters, async email outbox & file cleanup workers |
| **Database** | PostgreSQL `14+` (`lib/pq`) | Keyset cursor pagination (`before` + `before_id`), sequential migrations (`001`–`013`, `015`–`020`) |
| **Storage** | Google Drive API v3 (`OAuth2` or Service Account) | Managed under `Veza-Cloud/`; development mode supports an explicit in-memory mock provider |
| **Auth & Email** | Argon2id (`golang.org/x/crypto`), Gmail SMTP | `HttpOnly` cookie sessions (`SameSite=Lax`), CSRF origin validation, OTP verification |

### Repository Layout

```text
Veza/
├── veza                    # Unified setup & runtime CLI entrypoint
├── veza.sh                 # Service manager (start, stop, restart, status, doctor, logs, test, build)
├── Makefile                # Developer make targets
├── dev.sh                  # Portable CLI wrapper mirroring Makefile targets
├── .env.example            # Root environment variable template (no secrets)
├── README.md               # Public project overview
├── SECURITY.md             # Security model and vulnerability disclosure policy
├── CHANGELOG.md            # Release changelog
├── backend/                # Go backend, setup wizard, internal packages, SQL migrations
│   ├── cmd/api/            # HTTP/WebSocket API entrypoint and integration tests
│   ├── cmd/veza_setup/     # Interactive setup wizard & connectivity checker
│   ├── cmd/dbcheck/        # Database connectivity check utility
│   ├── cmd/seed_browser_test/ # Non-production fixture seeder for browser acceptance tests
│   ├── internal/           # Domain packages (account, auth, config, crypto, db, discover, email, files, gdrive, messaging, middleware, users)
│   └── migrations/         # 19 sequential SQL migration files
├── frontend/               # React + TypeScript + Vite client & automated test suites
│   ├── src/                # UI components, services, cryptography, types, styles
│   └── tests/              # Unit, security, crypto, and Playwright browser acceptance tests
├── public/                 # Shared brand and login visual assets
└── UI/                     # Design system guide and desktop/mobile screen gallery
```

---

## 4. Installation & Local Development

### Prerequisites

- **Go:** `1.26+` (per `backend/go.mod`)
- **Node.js:** `22.x` LTS (or `18.18+` / `20.x`) and **npm** `9+`
- **PostgreSQL:** `14+`

### Option A: Guided Setup

```bash
git clone https://github.com/rythnx/Veza.git
cd Veza
cp .env.example .env
# Install frontend dependencies
cd frontend && npm ci && cd ..
# Interactive PostgreSQL, Google Drive OAuth2, and .env configuration
./veza setup
# Verify configuration without modifying files
./veza setup --check
# Start backend (:8080) and Vite frontend (:5173)
./veza start
```

### Option B: Manual Local Startup

```bash
# 1. Configure root .env and backend/.env from examples
cp .env.example .env
cp backend/.env.example backend/.env
cp frontend/.env.example frontend/.env

# 2. Install frontend dependencies and build
cd frontend && npm ci && npm run build && cd ..

# 3. Start backend API (runs SQL migrations automatically when AUTO_MIGRATE=true)
cd backend && go run ./cmd/api
```

In development, access either `http://localhost:5173` (Vite dev server) or `http://localhost:8080` (API server, also serving `STATIC_DIR` / `frontend/dist` when built).

---

## 5. Environment Variables

Configure runtime settings in `.env` / `backend/.env` and `frontend/.env` (never commit populated `.env` files or key JSON files):

### Backend & Server Variables (Names Only)

| Variable | Purpose | Production Requirement |
| :--- | :--- | :--- |
| `HOST` | API bind host (default `0.0.0.0`) | Optional |
| `PORT` | API listen port (default `8080`) | Optional |
| `ENV` | Runtime mode: `development` or `production` | **Required** (must be explicit) |
| `DATABASE_URL` | PostgreSQL connection URI | **Required** (non-default credentials in production) |
| `OUTBOX_ENCRYPTION_KEY` | Key encrypting queued email outbox OTP payloads | **Required** in production (`>= 32` chars, distinct from `DATABASE_URL` and `SESSION_SECRET`) |
| `SESSION_SECRET` | Optional fallback secret used by setup tooling / dev defaults | Do not reuse as `OUTBOX_ENCRYPTION_KEY` in production |
| `AUTO_MIGRATE` | Run pending SQL migrations at boot (`true` by default) | Set `false` if running migrations manually before boot |
| `STATIC_DIR` | Path to compiled `frontend/dist` for single-host serving | Optional |
| `ALLOWED_ORIGINS` | Comma-separated CORS / CSRF / WebSocket allowed origins | **Required** (wildcards and `localhost`/`127.0.0.1` rejected in production) |
| `TRUSTED_PROXIES` | Comma-separated proxy IPs or CIDRs for real client IP extraction | Configure for reverse-proxy deployments |
| `SMTP_HOST`, `SMTP_PORT`, `SMTP_USER`, `SMTP_PASSWORD`, `SMTP_FROM` | Transactional SMTP configuration for OTP emails | **Required** in production (dev mode logs OTPs to console if unset) |
| `OTP_EXPIRY_MINUTES`, `OTP_MAX_ATTEMPTS` | Registration and password-reset OTP TTL and max verification attempts | Optional (defaults: `10`, `5`) |
| `MAX_FILE_SIZE_MB` | Maximum attachment upload size in MB (default `100` in code) | Optional |
| `GDRIVE_ROOT_FOLDER_NAME` | Root folder name under storage (`Veza-Cloud` default) | Optional |
| `GDRIVE_ROOT_FOLDER_ID` | Google Drive folder ID for storage root | Set or auto-created during `./veza setup` |
| `GDRIVE_SERVICE_ACCOUNT_JSON`, `GDRIVE_SERVICE_ACCOUNT_FILE` | Option A: Google Drive service-account JSON string or file path | Either Option A or Option B **required** in production |
| `GDRIVE_SERVICE_ACCOUNT_SCOPE` | Optional OAuth scope override for service account assertions | Optional (set `https://www.googleapis.com/auth/drive.file` when SA owns its folder hierarchy) |
| `GDRIVE_CLIENT_ID`, `GDRIVE_CLIENT_SECRET`, `GDRIVE_REFRESH_TOKEN` | Option B: Google Drive OAuth2 credentials (`./veza setup` defaults new setups to `drive.file`) | Either Option A or Option B **required** in production |
| `GDRIVE_API_BASE_URL` | Google Drive API endpoint override (default `https://www.googleapis.com`) | Optional |
| `VEZA_SKIP_DOTENV` | Set `1` in test/container runs to ignore local `.env` files | Optional |

### Frontend Variables (Names Only)

- `VITE_USE_MOCK_SERVICES` (`false` for live backend, `true` for offline preview)
- `VITE_API_BASE_URL` (e.g., `http://localhost:8080/api/v1`)
- `VITE_WS_URL` (e.g., `ws://localhost:8080/api/v1/ws`)

---

## 6. Database Migrations

VEZA manages **19 sequential SQL migration files** under `backend/migrations/` (`001_initial_schema.sql` through `013_cleanup_foreign_key_integrity.sql` and `015_group_messaging_and_discovery.sql` through `020_performance_and_constraints.sql`; migration number `014` is unused in VEZA `1.0.0`).

- **Automatic mode (`AUTO_MIGRATE=true`, default):** On startup, `DB.RunMigrationsLocked` acquires a dedicated PostgreSQL session-scoped advisory lock (`pg_try_advisory_lock`) on the pinned migration connection, executes unapplied `*.sql` files transactionally, records SHA-256 checksums in `schema_migrations`, and verifies checksum integrity of already-applied files.
- **Manual mode (`AUTO_MIGRATE=false`):** Apply migrations before starting the API (note: `DB.RunMigrationsLocked` marks `/ready` and `/health` degraded if pending migrations exist when `AUTO_MIGRATE=false`, and startup still requires `schema_migrations` checksums when running via `AUTO_MIGRATE=true`):

```bash
export DATABASE_URL="postgres://veza:<password>@localhost:5432/veza?sslmode=disable"
for f in backend/migrations/[0-9][0-9][0-9]_*.sql; do psql "$DATABASE_URL" -v ON_ERROR_STOP=1 -f "$f"; done
```

---

## 7. Build & Testing

### Frontend

```bash
cd frontend
npm run lint        # ESLint static checks
npm test            # Node unit, crypto & security test suites
npm run build       # TypeScript compilation (tsc -b) + Vite production bundle
```

### Backend

```bash
cd backend
go vet ./...
go test -count=1 ./...          # Set DATABASE_URL to run PostgreSQL-backed integration tests
go build -o bin/api ./cmd/api
# Optional vulnerability check (requires golang.org/x/vuln/cmd/govulncheck)
govulncheck ./...
```

### Combined Shortcuts

```bash
make test
# or
./veza.sh test
./veza.sh build
```

---

## 8. Security & Current Limitations

VEZA separates **end-to-end encrypted direct text envelopes** from **server-mediated transport and storage**:

1. **Direct Message Cryptography (No Double Ratchet):** 1-on-1 text messages use Protocol v3 (fresh sender ephemeral X25519 key + 2-DH with the recipient's signed prekey and identity key, HKDF-SHA256, XChaCha20-Poly1305 AEAD with AAD binding, and Ed25519 sender signature). Protocol v3 does **not** currently run a full Signal Double Ratchet or incorporate one-time prekeys into v3 sender key derivation, so compromise of long-term device identity and signed prekey material could decrypt historical v3 envelopes.
2. **Group Messaging Encryption Status:** Group metadata, role administration, public discovery, and membership lifecycle endpoints exist in VEZA `1.0.0`, while multi-recipient group E2EE key distribution is **not yet implemented**. The web client intentionally blocks sending messages inside group conversations rather than falling back to plaintext or nil-UUID encryption.
3. **Attachments & Voice Notes Are Not Client-Side E2EE:** Attachment metadata envelopes (`file_id`, name, size, MIME type, voice duration/waveform) are encrypted inside direct message ciphertexts, while binary media files uploaded via `/api/v1/files` are encrypted in transit over HTTPS/TLS, guarded by active-message/avatar authorization checks (denying deleted or expired message attachments), and verified against stored SHA-256 checksums and byte sizes prior to committing HTTP download headers.
4. **Disappearing Messages & Backup Integrity:** Disappearing messages are filtered on server reads, purged on the backend by a background expiration worker, and scrubbed on active web clients upon expiration or deletion. Encrypted key backups bind `ownerUserId` and enforce signed-prekey private/public keypair and Ed25519 signature verification before persistence.
5. **Single-Node In-Memory Real-Time State:** WebSocket connections and tickets bind to authenticated `session_id` lifetimes with revocation (`session_revocations` and `messaging_participant_invalidations` over the shared PostgreSQL `LISTEN/NOTIFY` bus, plus 30s revalidation) and exact session-expiry disconnection; however, connection hubs, single-use ticket stores, and rate limiters remain in single-process memory.
6. **Account & Vault Recovery:** Decoupled recovery vaults depend on user-chosen credentials (password + 256-bit Recovery Key). Loss of both secrets renders stored encrypted vault material unrecoverable.
7. **Production Readiness & Audit Scope:** Always deploy behind HTTPS/TLS termination with `ENV=production`, a dedicated `>=32`-character `OUTBOX_ENCRYPTION_KEY`, real SMTP credentials, non-localhost `ALLOWED_ORIGINS`, and configured Google Drive storage (`mock` fallback is permanently blocked when `ENV=production`). **No independent third-party security audit has been published for VEZA.**

Please report security issues privately per [SECURITY.md](SECURITY.md).

---

## 9. License

No `LICENSE` file is currently included in this repository.
