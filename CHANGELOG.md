# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Security
- `rsa` updated from a release candidate to 0.10.0 (RUSTSEC-2023-0071), so the advisory is no longer suppressed in `.cargo/audit.toml`. `serde_json` updated to 1.0.157 (RUSTSEC-2026-0649, -0650, -0659). The server also reads only the `type` field of client-supplied metadata instead of parsing all of it into a generic JSON value.
- `sealbox-cli file get` without `--file` accepts only a plain stored file name. If the stored name contains a path, choose the destination with `--file`.
- New database files, their `-wal`/`-shm` files, backups and migration copies are created with mode `0600`. The mode of an existing database file is not changed; run `chmod 600` on it once.
- The CLI writes `config.toml`, which holds the bearer token, with mode `0600`, and creates the private key file with mode `0600` instead of tightening it afterwards. `config set` changes only the named value and no longer copies a token from `SEALBOX_TOKEN`, `SEALBOX_TOKEN_FILE` or `--token` into the file.
- Rows deleted from now on are overwritten in the database file (SQLite `secure_delete`). Copies can remain in the `-wal` file until its next checkpoint and in existing backups. Rows deleted by earlier versions stay in the file's free pages until you run SQLite's `VACUUM` once with the server stopped.
- The default log filter no longer includes request bodies' rejected values, and secret names are quoted in log lines.

### Fixed
- `key rotate` works for tenants with more than about 1,800 stored secret versions. The server used to refuse the request with `413`; it now accepts up to 16 MB, about 14,000 versions, on `PUT /v2/master-key`.
- Responses that carry ciphertext use far less server memory (about 3 MB instead of 18 MB for each 500 KB file).
- `sealbox-server restore` moves a leftover `-wal`/`-shm` file aside (to `<STORE_PATH>.pre-restore-<unix-time>.bak-wal`) when the main database file is missing. SQLite would otherwise replay it over the restored snapshot.
- The Docker image's health check uses `127.0.0.1`. `localhost` can resolve to `::1`, where the server does not listen, which marked healthy containers unhealthy.
- A `ttl` too large to represent is rejected with `400` instead of wrapping to a past expiry, which removed every version of the key. The CLI requires `--ttl` to be at least 1.
- `tenant create` and `tenant token create` check that `--token-file` does not exist before asking the server for a token.
- An interrupted pre-migration backup is no longer taken for a finished one on the next start.
- The CLI's unit tests no longer write to the developer's own `~/.config/sealbox/config.toml`.

## [0.3.0] - 2026-11-28

### Security
- Bundled SQLite updated through `rusqlite` 0.43 and `serde_rusqlite` 0.45 (`libsqlite3-sys` 0.40; RUSTSEC-2026-0459).
- Patch updates for `url` (RUSTSEC-2026-0592), `rustls-webpki` (RUSTSEC-2026-0382), `webpki-root-certs` (RUSTSEC-2026-0383), `quinn-proto` (RUSTSEC-2026-0523, -0524), `quinn-udp` (RUSTSEC-2026-0538), `crypto-bigint` (RUSTSEC-2026-0387), `ctutils` (RUSTSEC-2026-0385) and `rustix` (RUSTSEC-2026-0486), plus other compatible updates across the workspace.

### Added
- `sealbox-cli secret cleanup-expired`: calls `DELETE /v2/cleanup-expired` with a tenant token (no local RSA key files required) to delete expired secrets, credentials, and files for the calling tenant. Supports `table` (default), `json` (exact `{"deleted_count": N, "cleaned_at": T}` server shape with no extra stdout lines), and `yaml` outputs, with 10 s connect and 60 s request timeouts.

### Changed
- **Behavior change — expired newest version ends the whole key:** A secret, credential, or file key's expiry is now decided by its newest version (highest version number). When the newest version passes `expires_at`, the entire key is treated as gone instead of falling back to an older, superseded version: reads by key or by older version number return `404` and delete all versions of the key; secret listings and version history omit the key; writing a new value to an expired key before cleanup clears all expired versions first and restarts numbering at version `1`; deleting a single version of an already-expired key deletes all versions and returns `404` (while deleting an existing expired older version under a live newest version removes it and still returns `200`); and startup, tenant (`sealbox-cli secret cleanup-expired` / `DELETE /v2/cleanup-expired`), and all-tenant (`DELETE /v2/admin/cleanup-expired`) cleanups remove every version of expired keys (counting every removed row in `deleted_count`). An expired older version under a newer, unexpired version is still removed on its own. Because numbering restarts at `1` once a key is removed (expired or deleted), version numbers are not stable identifiers across a key's removal. Rationale: writing a value with a TTL replaces the key until it expires; afterwards the key should not exist, and silently reviving a superseded value is unsafe for credentials.
- **`secret export` / `secret import` expiry handling:** Exporting secrets now skips any listed key that expires or is removed before its newest version is read (with one warning per skipped key) instead of aborting the whole archive; in `--all-versions` mode, if only an older version expires after the newest version was read, export skips that version alone with a per-version warning and keeps the live key. Importing an archive (including `--all-versions` backups) now skips every archived version of a key whose newest archived version has expired, so superseded older versions are never revived on import. Expired older versions under an unexpired newest archived version are still skipped individually.
- **Master key rotation expiry handling and row binding:** Fetching secrets for rotation (`GET /v2/master-key/by-id/:id/secrets` and v1 equivalent) and committing rotation (`PUT /v2/master-key` and v1 equivalent) clean up expired keys first. Each rewrapped update now echoes `previous_encrypted_data_key_sha256` (the `sha256:` digest of the fetched row's `encrypted_data_key`) to bind the update to the exact row it was prepared from; rotation rejects the whole request on any mismatch or missing row (including rows that expired, were deleted, or were re-saved at a reused version number between fetch and rotate), leaving all stored rows intact so the operator can safely retry. `PUT /v1|v2/master-key` now requires `previous_encrypted_data_key_sha256` on every update (older CLIs omitting it receive `422`), so upgrade `sealbox-cli` together with the server before running `key rotate`.
- Personal-details checks now come from the shared project template: `scripts/check_personal_details.py` also checks commit identities, commit messages and every line in history; Git hooks in `.githooks/` run it before commits and pushes; the **Personal details** workflow runs it in CI. It replaces `sealbox-server/tests/no_personal_details.rs`. `docs/personal-details-cleanup.md` covers what to do when a detail was already pushed.

## [0.2.2] - 2026-10-15

### Changed
- Dependency updates: `dirs` 7.0, `tabled` 0.22, and minor and patch updates across the workspace.
- The Docker image builds with Rust 1.99.
- Dependabot no longer proposes `dtolnay/rust-toolchain` updates; that action's ref is the Rust version the MSRV job tests.

## [0.2.1] - 2026-10-15

### Security
- Update rustls to 0.23.46 (RUSTSEC-2026-0346, -0347, -0348, -0349).

### Changed
- The repository was recreated with a fresh history. Releases 0.1.5 and 0.2.0 and their tags were retired with the previous repository; their notes stay below.
- `CONTRIBUTING.md` lists the personal details that stay out of this public repository, and a test scans tracked files for real email addresses, phone numbers and home folder paths.

## [0.2.0] - 2026-09-26

### Breaking
- **The v1 API is disabled by default** (`LEGACY_V1_ENABLED=false`) and will be removed after 2026-11-25. Set `LEGACY_V1_ENABLED=true` to re-enable it temporarily; v1 responses then carry `Deprecation` and `Sunset` headers and the server logs a warning.
- **The root `AUTH_TOKEN` no longer reads or writes secrets.** It creates tenants and issues tokens; all data access uses tenant tokens on `/v2`. Pre-tenant data is in the `legacy` tenant: `sealbox-cli --token $AUTH_TOKEN tenant token create legacy --token-file ...`
- **The CLI defaults to `api_version = "v2"`.** Configs saved with `v1` print a deprecation warning; run `sealbox-cli config set server.api_version v2`.
- **The web UI uses `/v2` and requires a tenant token** to log in.
- `secret export` refuses to overwrite an existing file without `--force`.

### Added
- `key export` / `key import`: back up and restore the local key pair in a passphrase-encrypted bundle (Argon2id + AES-256-GCM)
- `secret export --all-versions` exports every retained version, not just the latest
- `secret export --passphrase` / `--passphrase-file` creates archives that can be imported without any RSA key
- `secret import` checks the archive's key fingerprint and reports both fingerprints when `--private-key` points at the wrong key; it fails early if the target server has no active key
- `sealbox-server backup` / `restore` and `sealbox-cli admin backup` (`GET /v2/admin/backup`) for integrity-checked whole-database snapshots
- `DELETE /v2/cleanup-expired` (tenant) and `DELETE /v2/admin/cleanup-expired` (all tenants, root token)
- `key status` reports the local public key fingerprint
- `sealbox-server --version`
- Web UI navigation links to the secrets and master keys pages

### Changed
- Archive envelope and payload format v2 (base64 values, key fingerprint). Version 1 archives still import.
- Web UI login verifies the token against a v2 route instead of only the unauthenticated readiness probe

### Fixed
- Binary files could not be exported (archives required UTF-8 values)
- Truncated ciphertext made `DataKey::decrypt` panic instead of returning an error
- Web UI login errors rendered one word per line
- `vite dev` crashed when the shell set `NODE_ENV=production`, and the first visit to the keys page forced a reload that signed the user out

### Security
- `PrivateMasterKey` redacts key material in `Debug` output

## [0.1.5] - 2026-09-16

### Added
- **Encrypted file storage** - Store small files (up to 500 KB) alongside passwords and tokens
  - Files are encrypted client-side with the same RSA + AES-GCM envelope encryption used for secrets
  - Stored in the existing `secrets` table, so key rotation, TTL cleanup, backups, and tenant isolation work unchanged
  - File name and optional content type are stored as plaintext metadata (`{"type":"file","filename":"...","content_type":"..."}`) for listing and search; contents stay encrypted
  - New CLI commands: `file set`, `file get`, `file list`, `file delete`
  - `file get` writes mode-`0600` output and refuses to overwrite without `--force`
  - Server rejects ciphertext above the 500 KB plaintext limit with HTTP 413 on `PUT /v1/secrets/:key` and `/v2/secrets/:key`
  - File version history is capped at the newest 3 versions
- **Web UI (sealbox-web)** - Complete React-based web interface for secret management
  - Modern authentication system with Bearer Token support
  - Responsive secret list with real-time TTL status indicators
  - Secret deletion with confirmation dialogs
  - Mobile-friendly responsive design built with TailwindCSS and shadcn/ui
  - Integration with TanStack Query for efficient data fetching and caching
  - **English-first interface** - All UI elements use clear English text
- **Kubernetes Health Checks** - Production-ready monitoring endpoints
  - `GET /healthz/live` - Liveness probe for service availability
  - `GET /healthz/ready` - Readiness probe with database connection testing
  - No authentication required for health endpoints
  - Proper HTTP status codes and JSON responses
- **Complete English Internationalization** - Full language standardization
  - All UI components, error messages, and user-facing text in English
  - All code comments and documentation in English  
  - English locale (enUS) for date formatting throughout the application
  - Prepared foundation for future multi-language i18n support
- **New API Endpoint**: `GET /v1/secrets` - List all secrets with metadata
- **CORS Support** - Cross-origin request handling for web development
- Comprehensive test suite with 77 tests covering cryptographic operations, database layer, and API handlers
- Complete CI/CD pipeline with GitHub Actions
- Multi-platform builds (Linux, macOS, Windows)
- Docker support with optimized multi-stage builds
- Security scanning with cargo-audit, CodeQL, and Trivy
- Code coverage reporting with codecov
- Automatic dependency updates with Dependabot
- Performance benchmarks and code quality checks

### Changed
- Enhanced API architecture to support web interface requirements
- Improved error handling throughout the codebase
- Enhanced logging and observability
- Refactored crypto module with better error types
- Upgraded tower-http dependency with CORS feature support

### Security
- Resolved 14 of 15 RUSTSEC advisories reported by `cargo audit`, including
  `aws-lc-sys`, `rustls`, `rustls-webpki`, `h2`, `bytes`, and `slab`
- Dependency audit suppressions are centralized in `.cargo/audit.toml`
- Added a scheduled dependency audit workflow that re-checks the default branch weekly
- Added comprehensive cryptographic testing
- Implemented security scanning in CI pipeline
- Added vulnerability scanning for Docker images
- Secrets scanning with TruffleHog
- Secure token-based authentication for web interface

## [0.1.0] - 2024-XX-XX

### Added
- Initial release of Sealbox
- End-to-end encryption with RSA + AES-GCM
- SQLite-based storage with secret versioning
- REST API for secret management
- Master key management and rotation
- CLI tool for key generation and registration
- Static token authentication
- TTL support for secrets
- Docker deployment support

### Features
- Envelope encryption architecture
- Multiple secret versions
- Master key rotation
- Simple REST API
- Single binary deployment
- Embedded SQLite storage
- CLI tools for management

[Unreleased]: https://github.com/enzimo/sealbox/compare/v0.3.0...HEAD
[0.3.0]: https://github.com/enzimo/sealbox/compare/v0.2.2...v0.3.0
[0.2.2]: https://github.com/enzimo/sealbox/compare/v0.2.1...v0.2.2
[0.2.1]: https://github.com/enzimo/sealbox/releases/tag/v0.2.1
[0.2.0]: #020---2026-09-26
[0.1.5]: #015---2026-09-16
[0.1.0]: https://github.com/realmorrisliu/sealbox
