<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# 🔒 Security Policy — `@sinfallas/mcp-proxmox-rest`

> 🌐 **Language:** **English (Canonical)** · [🇪🇸 Leer en Español](SECURITY.es.md)

## Supported Versions

| Version | Supported |
| :--- | :--- |
| `v2.x` (Current GA) | ✅ Active support |
| `v1.x` | ❌ End of life — upgrade to `v2.0.0` (Safe Mode v2 + stdio triple-lock) |

## Zero-Trust Security Architecture (QA-11X / DISA STIG V6R5 / OWASP ASVS 5.0)

- **Zero SSH & Zero Cleartext Secrets (`SEC-10`, `PVE-ZERO-SSH-01`):** Communicates strictly over native HTTPS REST APIs (PVE `:8006`, PBS `:8007`, experimental RO PDM `:8443`, and opt-in Semaphore REST API). Fleet inventory (`chmod 0600`, atomic `O_RDONLY | O_NOFOLLOW` + `fstatSync`) stores only environment variable names (`token_secret_env`), never cleartext secrets. SSH keys remain strictly inside Semaphore Vault (`OPS-ZERO-CLEARTEXT-SECRETS-01`).
- **Read-Only by Default & Triple-Lock Safe Mode v2 (`PVE-READONLY-DEFAULT-01`):**
  - All `23` RO/plan/export tools work read-only by default (`PROXMOX_ALLOW_WRITES=false`).
  - All `5` mutation tools require ALL THREE locks across both stdio and HTTP: `PROXMOX_ALLOW_WRITES=true`, target `allow_writes: true`, and mandatory principal RBAC scope (`proxmox:mutate` or `proxmox:semaphore`).
  - On stdio, a synthetic principal enforces `PROXMOX_STDIO_SCOPES` (default `proxmox:read,proxmox:audit`). On HTTP, granted scopes are always intersected with `ROLE_MAX_SCOPES[role]` (`viewer` <= `read`, `secops` <= `read+audit`, `operator` <= `read+audit+mutate`, `admin` <= all).
  - `proxmox_plan_remediation` stores signed HMAC-SHA256 plans (covering `method`, `endpoint`, `bodySha256`, `guest`, and `nonce`) server-side inside a bounded single-use `PlanStore` (`<= 256` entries, `TTL <= 300s`). Neither `approvalCode` nor `signatureHex` is ever returned to the LLM.
  - Under `code-only` (default), an independent 128-bit Base32 code is emitted exclusively to server `stderr`. Under `elicitation-required`, real MCP SDK `elicitInput` human approval is required (`APPROVAL_UNAVAILABLE` if unsupported). `auto` is rejected on HTTP.
  - Protected tags (`prod`, `protected`, `quorum`, `pinned`) block mutations by default (including `manage_snapshot create`, `rollback`, `prune`, and live migrations). Pre-mutation snapshots are preserved and reported; `UPID_TIMEOUT` returns `applied: 'unknown'` without destructive auto-rollback.
- **Transport, Pinning & SSRF Boundary (`SEC-09`):** HTTPS-only (`TLS >= 1.2`) with optional 64-hex SHA-256 TOFU pinning (`maxCachedSessions: 0` preventing TLS 1.3 session-resumption bypass), streaming body byte caps (`readStreamBounded`), IPv4 + canonical 128-bit IPv6 CIDR/DNS SSRF allowlists (blocking private, loopback, link-local, 6to4, Teredo, NAT64, TEST-NET-1/2/3), opt-in NVD (`PROXMOX_NVD_ENABLED=false` default), and strict air-gap mode (`PROXMOX_OFFLINE=true`).
- **Streamable HTTP, OIDC JWKS & Audit Sink (`SEC-08`):** Fail-closed Host/CIDR/trusted-proxy allowlists, pre-validated startup auth (`>= 32`-char bearer, `0600` RBAC YAML, local `ES256`/`RS256` PEM `>= 2048`-bit, or DNS-pinned HTTPS OIDC JWKS with 256 KiB streaming cap, 30s failure cooldown, and 15m `stale-if-error`), OWASP OSHP headers (HTTPS-only HSTS), bounded sliding-window rate limiter (`/healthz` exempt), authenticated `/metrics` (`proxmox:audit`), real Slowloris `headersTimeout`/`keepAliveTimeout`, and async persistent `O_APPEND | O_NOFOLLOW` `0600` NDJSON audit logging.
- **Recursive Redaction (`SEC-06`):** `41` sensitive key substrings + exact key `token` + `11` string regex patterns strip `PVEAPIToken`, `PBSAPIToken`, `PDMAPIToken`, `PVEAuthCookie`, `CSRFPreventionToken`, Bearer/Basic auth, bare JWTs (`eyJ...`), URL `token=`/`ticket=` parameters, PEM private keys, and secret values from all tool outputs, error envelopes, task logs, and SARIF 2.1.0 exports.
- **Export & Baseline Integrity:** `proxmox_export_compliance_sarif` computes CIS reports server-side, confines writes via `realpath` within `PROXMOX_EXPORT_DIR`, and creates files atomically with `O_CREAT | O_EXCL | O_NOFOLLOW` mode `0600`. `proxmox_diff_config` fails closed whenever the `.sha256` sidecar is missing or tampered.
- **Secret & Key Rotation Guidance:**
  - Rotate `PROXMOX_PLAN_SIGNING_SECRET` on process restart (server-side `PlanStore` is ephemeral and plans expire within `<= 300s`).
  - Rotate `PROXMOX_HTTP_TOKEN` or `PROXMOX_RBAC_TOKENS_FILE` via zero-downtime rolling container restart; prefer OIDC JWKS (`PROXMOX_OIDC_JWKS_URL`) for automatic key rotation by `kid` (`<= 3600s` cache TTL).
  - Keep `.env`, inventory YAML, RBAC YAML, and PEM keys `chmod 0600` non-symlink; never pass secrets on CLI argv.
- **Rule Zero:** All tests, linters, security scans, and releases execute inside non-root ephemeral Docker containers (`QA-GIT-GATE-01`, [ADR-0006](docs/adr/0006-local-docker-publishing-only.md)).

## Reporting a Vulnerability

Please report security vulnerabilities privately to **Tecno Consultores (`@tecno-consultores` / `soporte@tecnoconsultores.net`)** before opening public issues.
