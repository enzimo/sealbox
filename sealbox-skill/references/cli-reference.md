# Sealbox CLI reference

This covers behavior and intent for command usage. Prefer exact option names from `sealbox-cli --help` in the active version when ambiguity exists.

## Command tree

- `sealbox-cli config`
  - `show`
  - `set <key> <value>`
  - `init [--url ...] [--token ...] [--public-key ...] [--private-key ...] [--output ...]`
- `sealbox-cli key`
  - `generate`
  - `register`
  - `list`
  - `rotate`
  - `status`
- `sealbox-cli secret`
  - `set <key> [value] [--ttl <seconds>]`
  - `get <key> [--version <N>]`
  - `delete <key> [--version <N>]`
  - `list`
  - `history <key>`
  - `cleanup-expired`
  - `export <file>`
  - `import <file>`
- `sealbox-cli credential`
  - `set <key>`
  - `get <key>`
  - `list`
  - `history <key>`
  - `delete <key> [--version <N>]`
- `sealbox-cli file`
  - `set <key> --file <path> [--ttl <seconds>] [--content-type <type>]`
  - `get <key> [--file <path>] [--version <N>] [--force]`
  - `list [--name <substring>] [--query <substring>]`
  - `delete <key>`
- `sealbox-cli password`
  - `generate`
- `sealbox-cli tenant`
  - `create <name>`
  - `list`
  - `get <tenant_id>`
  - `suspend <tenant_id>`
  - `resume <tenant_id>`
  - `token create <tenant_id>`
  - `token list <tenant_id>`
  - `token revoke <tenant_id> <token_id>`

## Common patterns

- Secret values and password values can be provided in three ways:
  - CLI prompt (hidden input) when value is omitted and stdin is a TTY.
  - Stdin pipe (`printf 'value' | sealbox-cli secret set key`) for scripts.
  - Direct positional argument in interactive terminal for convenience.
- Output format for tabular/automation use:
  - default is human table.
  - use `--output json` or `--output yaml` in supported commands.
- `credential` operations include username as plaintext metadata.
- `file` operations store small files (up to 500 KB) as secrets: contents are encrypted client-side, while the file name and optional content type are stored as plaintext metadata for listing and search.
- `file set` refuses files larger than 500 KB locally; the server independently rejects oversized ciphertext with HTTP 413.
- `file get` writes the decrypted file with mode `0600` and refuses to overwrite an existing path unless `--force` is passed. Without `--file`, it writes to the stored file name in the current directory. If the stored name contains a path, it refuses and asks for `--file`.
- `file` version history is capped at the newest 3 versions (credentials are capped at 10; other secret types retain full history).
- `tenant` commands require root/admin token unless your deployment grants different policy.

## Configuration and environment integration

1. CLI config file (`~/.config/sealbox/config.toml`) stores URL, token, key paths, API version, output format.
2. Environment variables override config file values.
3. Explicit CLI flags override both env and config.

## Useful workflows

### Bring-up

1. `sealbox-cli config init --url <url> --token <token> --public-key ~/.config/sealbox/public.pem --private-key ~/.config/sealbox/private.pem`
2. `sealbox-cli key generate` (if keys are missing)
3. `sealbox-cli key register`
4. `sealbox-cli key status`

### Create and retrieve a secret

1. `sealbox-cli secret set api/client-id`
  - paste value when prompted.
2. `sealbox-cli secret get api/client-id`

### Expiring secret

1. `sealbox-cli secret set temp/token --ttl 3600`
2. A key's expiry is decided by its newest version (highest version number). A value written with a TTL replaces the key until it expires; once that newest version expires, the entire key is gone—reads by key or older version return `404` and delete all versions, and listings/history omit it instead of silently reviving a superseded older version (which is unsafe for credentials). An expired older version under a newer, unexpired version is still removed on its own.
3. Expired rows remain on disk until read, server startup, or manual cleanup (though listings and history omit expired keys immediately).
4. Run `sealbox-cli secret cleanup-expired` (or `SEALBOX_TOKEN_FILE=/path/to/tenant_token sealbox-cli secret cleanup-expired --output json` for scripts) to delete every version of expired secrets, credentials, and files (plus expired older versions under active keys) for the calling tenant without needing local key files. `deleted_count` reports every removed version row, and the root token is rejected with `401`.

### Bulk operations

- `sealbox-cli secret export backup.sealbox`
- `sealbox-cli secret import backup.sealbox`
- Import/export supports Sealbox archival formats used for migration and backup.
- On `secret import`, if a key's newest archived version has expired, every archived version of that key is skipped so older superseded versions are never revived. Under an unexpired newest archived version, individual expired older versions are still skipped.

### Tenant onboarding

1. Admin flow: `tenant create`, `tenant token create`, copy token from response once.
2. Client flow: set API version to v2 and configure tenant token in CLI:
   - `SEALBOX_API_VERSION=v2`
   - `SEALBOX_TOKEN=<tenant_token>`
3. Operate secrets and credentials against tenant endpoints.

## Behavioral guardrails

- Never run export/import against incorrect store versions unless migration is intended.
- Prefer `key status` checks before large write batches to avoid dead-key writes.
- For scripted use, prefer `--output json` and explicit API version selection.
- `secret set` values are sensitive; avoid shell history leaks.
- `secret delete` without `--version` removes all versions for the key.
