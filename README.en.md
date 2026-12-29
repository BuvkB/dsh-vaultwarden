# dsh-vaultwarden

English | [中文](README.md)

A **Vaultwarden / Bitwarden** integration for DeepSeek Harness. Browse and edit the vault from **Settings → Password vault**, and let models search, read and write entries on demand. Passwords, TOTP codes and card data are masked with stable placeholders by default, and plaintext in local session logs can be scrubbed. Works with self-hosted Vaultwarden and Bitwarden Cloud.

## Preview

| Password vault | Masking trail |
| --- | --- |
| ![Password vault panel](assets/panel-list.png) | ![Masking trail page](assets/panel-trail.png) |

## Highlights

- **Real-time sync & cache**: SignalR WebSocket updates, with automatic polling fallback and upgrade retries; an encrypted local cache plus revision probing speeds up cold starts.
- **Vault panel**: sections, search, paging, entry details, TOTP countdown, copy, create/edit, archive/trash/restore and folder moves; write actions follow the plugin's access tier. New or rotated login passwords can be generated and encrypted straight into the vault without entering the conversation or logs.
- **Masking & log scrubbing**: passwords, TOTP codes and card data come back as `*Masked: true` markers (e.g. `passwordMasked: true`) with the placeholder handles kept in `_handles` — the pristine key is never present, and any tool call that submits a placeholder is denied before dispatch with a `bitwarden_reveal` hint; values are fetchable per entry and field, and plaintext in session logs is periodically replaced with `[REDACTED:BW]`, with incremental and immediate sweeps.
- **Masking dashboard**: daily totals, top conversations/models and a drill-down masking ledger.
- **Passkeys**: read passkey metadata from entries; export a 0600 WebAuthn credential file under the plugin's access tier (v2 with `cdp` and `playwright` blocks for CDP clients and Playwright), with import, remove and temporary-file cleanup; login recipe in [docs/passkey-login.md](docs/passkey-login.md). **Login prefers a passkey whenever the entry has one** (`hasFido2: true`); the password is only the fallback.
- **Permissions & security**: read-only / ask / full-access tiers; when the DSH session is `workspace-write` or `read-only`, writes and passkey exports still go through host approval. The panel uses the host's authenticated `/api` RPC; the plugin serves no HTTP route of its own. Master password and API keys are write-only fields.
- **Settings page**: connection, sign-in, two-factor and plugin permissions in one place, for both self-hosted servers and Bitwarden Cloud.

## Install

```sh
# Latest stable tarball used by the marketplace
dsh plugin --profile web add https://github.com/BuvkB/dsh-vaultwarden/releases/latest/download/dsh-vaultwarden.tgz

# Or from npm
dsh plugin --profile web add dsh-vaultwarden@latest
```

Requires Node.js >= 22.

## Configuration

Open **Settings → Plugins → dsh-vaultwarden**:

| Field | Description |
| --- | --- |
| `serverUrl` / `email` | Vaultwarden URL and login email |
| `masterPassword` | Master password; write-only |
| `apiKeyClientId` / `apiKeyClientSecret` | Optional API-key login (bypasses two-factor prompts) |
| `accessMode` | `readonly` / `ask` / `auto` for model-driven writes |
| `maskEnabled` | Plugin masking master switch (on by default). Off returns plaintext, hides the masking trail page and stops log scrubbing; turn it off only when another local masking service already covers this path |
| `sweepMode` | Log-scrubbing switch (subject to `maskEnabled`) |

When the DSH session is `workspace-write` / `read-only` (`approval: ask`), writes and passkey exports still require host approval even if the plugin is set to `auto`. Password/TOTP reads, log scrubbing and passkey temporary-file cleanup do not require approval; the latter two are forced security cleanups.

`DSH_BITWARDEN_*` environment variables and profile composition are also supported. See [docs/ui-design.md](docs/ui-design.md) for every field.

## Tools

`bitwarden_find` · `bitwarden_get` · `bitwarden_reveal` · `bitwarden_status` · `bitwarden_sync` · `bitwarden_folders` · `bitwarden_create` · `bitwarden_update` · `bitwarden_delete` · `bitwarden_restore`

Passkeys: `bitwarden_passkey_list` · `bitwarden_passkey_export` · `bitwarden_passkey_cleanup` · `bitwarden_passkey_import` · `bitwarden_passkey_remove`; login recipe in [docs/passkey-login.md](docs/passkey-login.md).

`bitwarden_sweep` immediately scrubs Bitwarden plaintext from local session logs.

## Masking notes

- Plugin masking is on by default. If another local masking service already covers this path, turn it off under Settings → Plugins → dsh-vaultwarden. With it off the Masking trail page disappears and passwords etc. can reach the model context and session logs as plaintext — this is insecure.
- Masked fields carry a `Masked` suffix with value `true` (e.g. `passwordMasked: true`, `totp.codeMasked: true`); the placeholders live in `_handles` (shape `{{BW_PASSWORD_xxxxxxxx}}`, HMAC-derived and irreversible). Fetch plaintext with `bitwarden_reveal(id, field)`, or pass a handle from `_handles` as its `placeholder`.
- Any tool call whose arguments contain a placeholder or a scrub marker is denied before dispatch by the global `tools/pre-execute` guard; the error names the `bitwarden_reveal` call to make, so a placeholder can never reach a login form as a silent wrong password.
- The dashboard and ledger details live in [docs/ui-design.md](docs/ui-design.md).
- `[REDACTED:BW]` means plaintext was written to disk and later scrubbed; it has no salt for reverse lookup.

## Development

```sh
bash scripts/build.sh        # full gate
node test/client-card.test.mjs
node test/trail.test.mjs
```

## Links

- [GitHub Releases](https://github.com/BuvkB/dsh-vaultwarden/releases)
- [npm](https://www.npmjs.com/package/dsh-vaultwarden)
- [Issues](https://github.com/BuvkB/dsh-vaultwarden/issues)

## License

MIT. Third-party notices: [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md).
