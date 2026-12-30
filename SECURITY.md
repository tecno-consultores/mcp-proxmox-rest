<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# 🔒 Security Policy — `@sinfallas/mcp-proxmox-rest`

> 🌐 **Language:** **English (Canonical)** · [🇪🇸 Leer en Español](SECURITY.es.md)

## Supported Versions

| Version | Supported |
| :--- | :--- |
| `v3.x` (Current GA) | ✅ Active support |
| `v2.x` | ⚠️ Security fixes only — upgrade to `v3.0.0` (see Migration Guide in `README.md` / `CHANGELOG.md`) |
| `v1.x` | ❌ End of life — upgrade to `v3.0.0` |

## Zero-Trust Security Architecture (QA-11X / DISA STIG V6R5 / OWASP ASVS 5.0)

- **Zero SSH & Zero Cleartext Secrets (`SEC-10`, `PVE-ZERO-SSH-01`):** Communicates strictly over native HTTPS REST APIs (PVE `:8006`, PBS `:8007`, experimental RO PDM `:8443`, and opt-in Semaphore REST API). Fleet inventory (`chmod 0600`, atomic `O_RDONLY | O_NOFOLLOW` + `fstatSync`) stores only environment variable names (`token_secret_env`), never cleartext secrets. SSH keys remain strictly inside Semaphore Vault (`OPS-ZERO-CLEARTEXT-SECRETS-01`).
- **Read-Only by Default & Triple-Lock Safe Mode v2 (`PVE-READONLY-DEFAULT-01`):**
  - `22` read-only/export tools work out of the box (`PROXMOX_ALLOW_WRITES=false`, default `proxmox:read,proxmox:audit`); the 23rd non-mutation tool (`proxmox_plan_remediation`) requires `proxmox:mutate` scope (`REQ-107`).
  - All `6` mutation tools require ALL THREE locks across both stdio and HTTP: `PROXMOX_ALLOW_WRITES=true`, target `allow_writes: true`, and mandatory principal RBAC scope (`proxmox:mutate` or `proxmox:semaphore`).
  - On stdio, a synthetic principal enforces `PROXMOX_STDIO_SCOPES` (default `proxmox:read,proxmox:audit`). On HTTP, granted scopes are always intersected with `ROLE_MAX_SCOPES[role]` (`viewer` <= `read`, `secops` <= `read+audit`, `operator` <= `read+audit+mutate`, `admin` <= all).
  - `proxmox_plan_remediation` (requiring `proxmox:mutate` scope) stores signed HMAC-SHA256 plans (covering `method`, `endpoint`, `bodySha256`, `guest`, optional `verify_*`, and `nonce`) server-side inside a bounded single-use `PlanStore` v3 (`<= 256` entries, `TTL <= 300s`, bound to `domain` + `principalId`, invalidated after 3 failed approval attempts). Neither `approvalCode` nor `signatureHex` is ever returned to the LLM.
  - Under `code-only` (default; **the only mode allowed on Stateless Streamable HTTP in `v3.0.0`**), an independent 26-char 128-bit Base32 code is emitted exclusively to server `stderr`. Under `elicitation-required` (**stdio-only**), real MCP SDK `elicitInput` human approval is required (`APPROVAL_UNAVAILABLE` if unsupported). Both `auto` and `elicitation-required` are rejected on HTTP with `EXIT_CONFIG`.
  - Protected tags (`prod`, `protected`, `quorum`, `pinned`) block mutations by default (including `manage_snapshot create`, `rollback`, `prune`, `configure_existing_vm`, and live migrations). Pre-mutation snapshots are preserved and reported; `UPID_TIMEOUT`/`UPID_POLL_ERROR` return `applied: 'unknown'` without destructive auto-rollback.
- **Transport, Pinning, Private CA & SSRF Boundary (`SEC-09`):** HTTPS-only (`TLS >= 1.2`) with native CN/SAN hostname verification, optional corporate private CA (`tls_ca_file` / `SEMAPHORE_TLS_CA_FILE`), or 64-hex SHA-256 TOFU pinning (`maxCachedSessions: 0`), DNS IP pinning without TOCTOU, streaming body byte caps (`readStreamBounded`), IPv4 + canonical 128-bit IPv6 CIDR/DNS SSRF allowlists (blocking private, loopback, link-local, site-local `fec0::/10`, 6to4, Teredo, NAT64, TEST-NET-1/2/3), opt-in NVD v2.0 (`PROXMOX_NVD_ENABLED=false` default, restricted to `/rest/json/cves/2.0`), and strict air-gap mode (`PROXMOX_OFFLINE=true`).
- **Streamable HTTP, Origin, OIDC JWKS & Audit Sink (`SEC-08`):** Fail-closed Host/Origin/CIDR/trusted-proxy allowlists (direct loopback `GET /healthz` exempt only without `X-Forwarded-For`/`Forwarded` and with loopback `Host`), pre-validated startup auth (`>= 32`-char bearer, `0600` RBAC YAML, local `ES256`/`RS256` PEM `>= 2048`-bit with `sub` priority & strict `typ` allowlist, or DNS-pinned HTTPS OIDC JWKS with `use`/`alg` validation, stampede deduplication, per-`kid` negative cooldown, 256 KiB streaming cap, 30s failure cooldown, and 15m `stale-if-error`), OWASP OSHP headers, bounded LRU sliding-window rate limiter, authenticated `/metrics` (`proxmox:audit`), real Slowloris timeouts, and drained async `O_APPEND | O_NOFOLLOW` `0600` NDJSON audit logging.
- **Recursive Redaction (`SEC-06`):** `41` sensitive key substrings + exact key `token` + `13` string regex patterns (plus linear PEM private-key scanner) strip `PVEAPIToken`, `PBSAPIToken`, `PDMAPIToken`, `PVEAuthCookie`, `PBSAuthCookie`, `PDMAuthCookie`, `CSRFPreventionToken`, Bearer/Basic auth, bare JWTs (`eyJ...`), URL credentials/`token=`/`ticket=` parameters, quoted secret KV pairs, PEM private keys, and secret values from all tool outputs, error envelopes, task logs, and SARIF 2.1.0 exports.
- **Export & Baseline Integrity (`fileGuard`):** `readSecureFileUtf8Sync` enforces `0600`, current UID ownership, `O_NOFOLLOW`, `dev`/`ino` TOCTOU verification, and `10 MiB` cap. `proxmox_export_compliance_sarif` computes CIS reports server-side, confines writes segment-by-segment without symlinks inside `PROXMOX_EXPORT_DIR` (default `$XDG_STATE_HOME/mcp-proxmox-rest/exports`), and writes atomically (`O_CREAT | O_EXCL | O_NOFOLLOW` mode `0600`). `proxmox_diff_config` requires `PROXMOX_BASELINE_DIR` confinement and fails closed on missing/tampered `.sha256` sidecars or asymmetric Ed25519 params.
- **Secret & Key Rotation Guidance:**
  - Rotate `PROXMOX_PLAN_SIGNING_SECRET` on process restart (server-side `PlanStore` is ephemeral and plans expire within `<= 300s`).
  - Rotate `PROXMOX_HTTP_TOKEN` or `PROXMOX_RBAC_TOKENS_FILE` via zero-downtime rolling container restart; prefer OIDC JWKS (`PROXMOX_OIDC_JWKS_URL`) for automatic key rotation by `kid` (`<= 3600s` cache TTL).
  - Keep `.env`, inventory YAML, RBAC YAML, and PEM keys `chmod 0600` non-symlink; never pass secrets on CLI argv.
- **Rule Zero:** All tests, linters, security scans, and releases execute inside non-root ephemeral Docker containers (`QA-GIT-GATE-01`, [ADR-0006](docs/adr/0006-local-docker-publishing-only.md)).

## Reporting a Vulnerability

Please report security vulnerabilities privately to **Tecno Consultores (`@tecno-consultores` / `soporte@tecnoconsultores.net`)** before opening public issues.
