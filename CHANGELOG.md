<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# Changelog

> 🌐 **Language:** **English (Canonical)** · [🇪🇸 Leer en Español](CHANGELOG.es.md)

All notable changes to **`@sinfallas/mcp-proxmox-rest`** are documented in this file (Keep a Changelog / SemVer).

## [Unreleased]

## [2.3.2] - 2026-12-27

### Security
- **Unpinned TLS Hostname Verification (`CWE-297`, `REQ-098`):** Removed custom no-op `checkServerIdentity` override when `tls_fingerprint_sha256` is unset in `src/proxmox/restClient.ts`, restoring Node.js native CN/SAN hostname validation for unpinned HTTPS targets (verified against a real mismatched-SAN HTTPS server).
- **Guardrail Bypass Closures (`REQ-099`, `REQ-100`):**
  - Blocked 4x percent-encoding denylist bypasses by rejecting residual `%` characters after iterative decoding in `src/proxmox/readonlyGuard.ts` and `src/proxmox/safeMode.ts` (validating endpoints at plan creation time too).
  - Blocked trailing-slash bypass on `/nodes/{node}/status/?$`, expanded `FORBIDDEN_MUTATION_SEGMENTS` (`/qemu/{vmid}/monitor`, `/execute`, `/services/*/{stop|restart}`, `/certificates/custom`, `/cluster/config/(join|nodes)`, `/agent/file-read`, PBS `/config/access/(ldap|ad|tfa)`), and authenticated optional `verifyEndpoint`/`verifyField`/`verifyExpected` inside the HMAC plan signature while rejecting unsigned apply-time `verify_endpoint` redirects.
  - Fixed `X-Forwarded-For` resolution in `src/mcp/httpTransport.ts` to traverse right-to-left skipping `trustedProxies` (case-insensitively stripping `::ffff:`), blocking leftmost header spoofing against `PROXMOX_HTTP_ALLOWED_CIDRS`, rate limits, and audit logs.
  - Wired `assertNoSecretCliFlags()` into `src/cli.ts` `dispatchDirectCommand` so `doctor --live` and `export-compliance` fail closed (`EXIT_GUARDRAIL = 6`) on cleartext secret CLI flags.
- **Redactor & IaC Export Hardening (`REQ-104`):** Extended `src/security/redactor.ts` to redact quoted JSON/KV secret values, URL userinfo credentials, `PBSAuthCookie`/`PDMAuthCookie`, expanded query parameters, and truncated PEM private keys (linear O(N) scanner without quadratic backtracking); moved `redactString` before `.slice(0, 200)` in `restClient.ts` and `semaphore/client.ts`; fixed shared non-circular DAG references falsely labeled `"[CIRCULAR]"`; enforced strict token validation in `src/services/remediationExport.ts` blocking YAML/HCL injection.

### Fixed
- **Safe Mode v2 Firewall Config-Only Rollback & Resilient Failure Handling (`REQ-101`):** Guest `/firewall/` mutations now always capture config/rules (`snapshot_mode: "config_only_firewall"`) without invoking VM/LXC disk snapshots (which never cover `/etc/pve/firewall/<vmid>.fw`), fail closed on `moveto`/unsupported firewall actions, strip stale `digest` on cluster/node config rollback, avoid issuing `delete` on failed pre-snapshot `GET`, catch rollback exceptions inside `performRollback` returning redacted receipts, and treat transient UPID status polling failures (`UPID_POLL_ERROR`) as indeterminate (`applied: 'unknown'`, `rolledBack: false`).
- **Fail-Closed LXC `unprivileged`, Existing-VM Protected Tags & QEMU `template=1` (`REQ-102`):** Classified LXC containers/templates as unprivileged strictly when `unprivileged === 1 || '1'` (`undefined` = privileged per `PVE::LXC::Config`) across `guestProvisioner.ts`, `liveCisCollector.ts`, and `liveCollector.ts`; enforced protected-tag checks on `proxmox_provision_guest` with `configure_existing_vm: true`; enforced `template === 1 || '1'` on QEMU clone preflight.
- **Semaphore Dual `dry_run`, Anti-Replay & Freshness (`REQ-103`):** Sent both `params: { dry_run }` and top-level `dry_run` in `src/semaphore/client.ts` (verifying both in receipts for Semaphore v2.9/v2.10+ parity), prevented concurrent `dryRunTaskId` TOCTOU replay via in-flight reservation, made `isTaskTooOld` fail closed on empty/invalid timestamps, and validated positive safe-integer `dryRunTaskId`.
- **Operational Scripts & Docker/Env Hygiene (`REQ-105`):** Fixed post-connect `socket.getPeerCertificate()` TLS pinning, PBS/PDM `:` token separator, and `/cluster/notifications/targets` in `scripts/capturar-fixtures-worker.mjs`; replaced `trap ... RETURN` with a script-level `EXIT` trap in `scripts/publicar-mcp.sh` so `/tmp` secret dirs never leak on `set -e`/signals (and updated `ADR-0006`); fixed dead `SERIAL_KEYS` PII/token-name redaction and `fileURLToPath` in `scripts/sanear-capturas.mjs`; added `config/`, `test/`, `docs/`, `scripts/` to `.dockerignore`, `env_file: !override []` to `docker-compose.e2e.yml`, and commented out the placeholder `PROXMOX_HTTP_TOKEN` in `.env.example`.

## [2.3.1] - 2026-12-26

### Fixed
- **Safe Mode v2 Firewall Rules Fallback & Proactive `/feature?feature=snapshot` Check on Non-Snapshot Storage (`REQ-095..REQ-097`):**
  - Expanded Safe Mode v2 snapshot-unsupported fallback in `src/proxmox/liveSafeMode.ts` and `src/proxmox/firewallRuleRollback.ts` to cover `POST /api2/json/nodes/{node}/{qemu|lxc}/{vmid}/firewall/rules` and `PUT /api2/json/nodes/{node}/{qemu|lxc}/{vmid}/firewall/rules/{pos}` (excluding `moveto`, which stays fail-closed), alongside `PUT .../config` and `PUT .../firewall/options`, emitting `snapshot_fallback: "config_only_storage_unsupported"` in `SafeModeExecutionReceipt.warnings`.
  - Added proactive `GET /api2/json/nodes/{node}/{qemu|lxc}/{vmid}/feature?feature=snapshot` (`VM.Audit`) detection for eligible endpoints so guests on `ext4`/`dir`/`.raw` or thick-LVM storage skip `POST .../snapshot` directly (preventing failed `vzsnapshot`/`qmsnap` entries in Proxmox Task Log) while retaining reactive `SNAPSHOT_UNSUPPORTED_RE` fallback as defense-in-depth and strict `FAIL_CLOSED` on HTTP `401`/`403`, `PERMISSION_DENIED`, `UPID_TIMEOUT`, protected tags (`prod`/`protected`/`quorum`/`pinned`), `assertMatchesSignedPlan`, and non-eligible endpoints.
  - Added deterministic rollback for `POST .../firewall/rules` (capturing pre-mutation rules array, validating exact inserted index/fields/surrounding ruleset before issuing `DELETE .../firewall/rules/{pos}` with optional `?digest=<sha1>`, and aborting safely without `DELETE` on any mismatch or concurrent edit), deterministic rollback for `PUT .../firewall/rules/{pos}` (excluding volatile `pos`/`digest`/`ipversion` so stale digests are never replayed), and JSON array support in `verifyActionPostFix`.

## [2.3.0] - 2026-12-25

### Added
- **Curated LXC Template Cloning & Optional Provisioning Parameters (`REQ-092..REQ-093`, [ADR-0009](docs/adr/0009-curated-guest-provisioning-over-rest-api.md) Amendment):**
  - `proxmox_provision_guest` now accepts mutually exclusive `ostemplate` or `template_vmid` for `kind: "lxc"` over `POST /api2/json/nodes/{node}/lxc/{template_vmid}/clone` (`full: 1`, `allowtoken: true`). Preflight enforces `template === 1` and blocks privileged templates (`unprivileged === 0`) unless `approve_privileged_lxc: true`.
  - When `require_docker_features: true` and the LXC template already declares both `nesting=1` and `keyctl=1`, `manual_next_step` is omitted and `start: true` runs directly without ever sending `features`. `ssh_public_keys` is optional exclusively on LXC clone and rejected fail-closed (`INVALID_CONFIG`) if supplied. Grow-only `PUT /resize` on `rootfs` runs strictly when `disk_gb` is explicitly provided (inheriting template `rootfs` size when omitted).
  - Added optional `swap_mb` and `nameserver` (LXC-only, rejected fail-closed on QEMU) plus `onboot` and `description` (LXC and QEMU), all bound into HMAC-SHA256 `bodySha256`, and documented the `network.firewall` default (`true` -> `firewall=1`) in the Zod input schema.
- **Additive Read-Only Discovery Summaries & Query Allowlist (`REQ-094`):**
  - Enriched `proxmox_get_cluster_health` with compact `nodes[]` (`cpuCores`, `ramAvailGb`), `proxmox_inspect_storage_and_ceph` with `storages[]` (`totalGb`, `usedGb`, `availGb`, `content`), and `proxmox_inspect_network_and_firewall` / `proxmox_run_360_diagnostics` with parallel-collected `bridges[]`.
  - Added `'content'`, `'timeframe'`, `'cf'`, and `'target'` to `READONLY_ALLOWED_QUERY_KEYS` and clarified the mandatory `/api2/json/` prefix in `proxmox_query_readonly` schema/catalog while preserving fail-closed path enforcement.

### Fixed
- **Node RAM Headroom Calculation (`REQ-089`):** Updated `checkNodeHeadroom` in `proxmox_provision_guest` to use `memory.available` -> `Math.max(0, total - used)` -> `memory.free`, eliminating false RAM rejections caused by Linux reclaimable page cache.
- **Safe Mode v2 Resilience on Snapshot-Unsupported `dir`/`raw` Storage (`REQ-090`):** When `PUT .../nodes/{node}/{qemu|lxc}/{vmid}/(config|firewall/options)` hits Proxmox `snapshot feature is not available` / unsupported snapshot errors after authoritative protected-tag validation, `liveSafeMode` now degrades reactively to a mutated-key-only config backup (`cfg_*`), emits `snapshot_fallback: "config_only_storage_unsupported"` in receipt warnings, and rolls back cleanly via `executeConfigRollback` without resending root-only `features`/`unprivileged` fields (keeping `FAIL_CLOSED` on `POST`, disk ops, HTTP `401`/`403`, and `UPID_TIMEOUT`).
- **Safe Mode v2 `plan_id` Hydration (`REQ-091`):** Persisted frozen server-side `plannedBody` in `PlanStore` so `proxmox_apply_planned_change` hydrates omitted `endpoint`, `method`, and `body` directly from the signed plan while preserving `verify_*` options and strict anti-tampering validation.
- **CI Stryker Mutation Testing Timeout ([ADR-0008](docs/adr/0008-stryker-scope-and-compose-e2e.md)):** Scoped `stryker.config.json` to the 14 critical security, SSRF, redaction, Safe Mode v2 (`PlanStore`, `safeMode`, `readonlyGuard`), circuit-breaker, and output-envelope modules, enabled `pool: 'threads'` (`singleThread: true`, `isolate: false`) in `vitest.stryker.config.ts`, isolated Slowloris/keep-alive socket timeout assertions, added `STRYKER_CONCURRENCY` support in `scripts/qa.sh`, and added SHA-40 pinned `actions/cache@v5.1.0` + dynamic `nproc` CPU/concurrency alignment in `.github/workflows/qa-11x-pr.yml`.

## [2.2.0] - 2026-12-24

### Added
- **Curated Safe Mode v2 Guest Provisioning (`REQ-083..REQ-088`, [ADR-0009](docs/adr/0009-curated-guest-provisioning-over-rest-api.md)):** Added `proxmox_provision_guest` (`MAX_MCP_TOOLS: 28 -> 29`, profile `full`, scope `proxmox:mutate`, strict Zod `.strict()` schema, default `dry_run: true`, triple-lock + server-side `PlanStore` HMAC-SHA256 approval via `code-only` or MCP `elicitInput`, fail-closed `PERMISSION_DENIED` on `pbs`/`pdm`).
  - Pre-flight capacity, active storage, bridge/VLAN, `cluster/nextid` / collision check, and official template inspection with `aplinfo` appliance reporting & opt-in signed template download.
  - Official Ubuntu LXC creation over `PVEAPIToken` (`unprivileged: 1` default, OpenSSH key validation rejecting private keys, `RSA < 2048`, and shell metacharacters, rejecting cleartext `password`/`cipassword` per `SEC-06`). When `require_docker_features: true`, strictly omits `features`, forces `start: 0`, and emits structured `manual_next_step` (`Nesting + keyctl`).
  - Official Cloud-Init QEMU VM clone/config (`ciuser`, strictly URL-encoded `sshkeys`, `ipconfig0`, grow-only `resize`, `start: true`), post-provision `status/current` + redacted `config` verification, `/api2/json/cluster/backup` PBS coverage report (`pbs_backup_coverage`), and non-destructive `UPID_TIMEOUT` handling (`applied: 'unknown'`).

## [2.1.0] - 2026-12-23

### Added
- **SSRF-Guarded npm Update Check in `doctor --live` (`REQ-081..REQ-082`):** Added `assertAllowedNpmRegistryUrl` (`https://registry.npmjs.org/@sinfallas/mcp-proxmox-rest/latest`, HTTPS `:443`, DNS public-IP check, `<= 64 KiB` streaming cap, `<= 5000ms` timeout, `maxRedirects <= 1`) and `update_check` reporting (`up_to_date | update_available | error | skipped_offline`) in `doctor --live` (also works when no inventory is configured, respects `--offline` and `PROXMOX_OFFLINE=true` with zero egress, and degrades cleanly without altering Proxmox reachability exit codes). Also emits `version` in `doctor` reports.

## [2.0.0] - 2026-12-23

### BREAKING
- **Safe Mode v2 (`REQ-057..REQ-059`, [ADR-0007](docs/adr/0007-safe-mode-v2-plan-store-and-elicitation.md)):**
  - `proxmox_plan_remediation` stores signed plans server-side in a bounded single-use `PlanStore` (`<= 256` entries, `TTL <= 300s`) and returns `plan_id` only (no longer exposes `approvalCode` or `signatureHex` to the LLM).
  - `proxmox_apply_planned_change` accepts `plan_id` only (removed caller-supplied `signed_plan` and self-approvable `explicit_approved`).
  - Under `PROXMOX_APPROVAL_MODE=code-only` (default), an independent 128-bit Base32 code is emitted exclusively to server `stderr`. Under `elicitation-required`, real MCP SDK `elicitInput` confirmation is invoked (`APPROVAL_UNAVAILABLE` if client does not support elicitation). `auto` is rejected on Streamable HTTP (`EXIT_CONFIG`).
- **Stdio Triple-Lock RBAC (`REQ-060`):** Stdio now constructs a synthetic `ScopedPrincipal` from `PROXMOX_STDIO_SCOPES` (default `proxmox:read,proxmox:audit`). `assertTripleLockWriteGate` unconditionally requires a `principal` across all transports.
- **Server-Side SARIF & Mandatory `.sha256` Sidecar (`REQ-063`):** Removed client-supplied `cis_report` from `proxmox_export_compliance_sarif` (CIS is computed server-side and writes are confined inside `PROXMOX_EXPORT_DIR`). `proxmox_diff_config` now fails closed when the `.sha256` sidecar is missing.
- **Opt-In NVD CVE Enrichment (`REQ-055`):** Live NIST NVD v2.0 queries are now disabled by default (`PROXMOX_NVD_ENABLED=false`) to guarantee zero unsolicited Internet egress.
- **Strict Per-Tool Zod Schemas & `snake_case` Semaphore Inputs (`REQ-062`, `REQ-067`):** All 28 tools enforce strict per-tool Zod input schemas; `proxmox_semaphore_run_template` uses `template_id` and `dry_run_task_id`.
- **Removed Orphan/Unused Exports (`REQ-079`):** Removed `src/mcp/roHandlers.ts` (`createWave2BRoHandlers`) and unused `EXIT_RUNTIME`; use `createLiveRoHandlers` / `createFullRuntimeHandlers`.

### Added
- **Real-World PVE/PBS Capture & Strict Replay Pipeline (`REQ-069..REQ-070`, [ADR-0004](docs/adr/0004-live-collectors-and-capture-parity.md)):** Added non-root Docker RO capture script (`scripts/capturar-fixtures-proxmox.sh` + `scripts/capturar-fixtures-worker.mjs`), deterministic fail-closed sanitizer (`scripts/sanear-capturas.mjs`), 46 centralized endpoints (`src/proxmox/collectorEndpoints.ts`) verified against PVE/PBS `apidoc.js` (`tests/contract/apidocPaths.unit.ts`), and 43 sanitized captures replayed with strict exact-match `404` on miss (`tests/fixtures/replayFetch.ts`).
- **Real Docker Compose E2E & TCP Chaos Proxy (`REQ-073..REQ-076`, [ADR-0008](docs/adr/0008-stryker-scope-and-compose-e2e.md)):** Added `./scripts/qa.sh e2e` (`docker-compose.e2e.yml`, TLS 1.3 replay upstream, `docker inspect` hardening check, `tests/e2e/e2e-probe.mjs` via real MCP SDK `StreamableHTTPClientTransport`, 16 live `test/api_test.feature` BDD assertions via `test/run-bdd-feature.mjs`, negative missing-inventory check), real TCP fault-injection chaos suite (`tests/chaos/faultProxy.int.test.ts`), real MCP prompt-injection E2E (`tests/e2e/promptInjection.e2e.test.ts` + `test/promptfoo-mcp-provider.mjs`), and automated documentation drift test (`tests/docsDrift.unit.ts`).
- **Expanded Governance & Architecture (`REQ-077..REQ-079`):** Added ADRs `0003..0008`, `docs/specs/README.md`, `CONTRIBUTING.md`, expanded FINOS CALM (`12/11/3` modeling PDM, OIDC IdP, Prometheus scraper, and NDJSON audit sink), `src/util/coerce.ts`, thin `Makefile` delegating exclusively to `./scripts/qa.sh`, ESLint/Prettier coverage for `.mjs` scripts/tests, and split `qa` / `e2e` / `mutation` Docker-only jobs in `.github/workflows/qa-11x-pr.yml`.

### Fixed
- **Core Functional Fixes (`REQ-049..REQ-056`):** Honored normalized inventory `port` (`8006`/`8007`/`8443`/custom) and rejected duplicate target IDs/conflicting ports; symlink-safe `isDirectEntrypoint` (`fs.realpathSync`) + bare non-TTY stdio + `server.json` `packageArguments` + CLI flags (`--stdio`, invalid `--port`, `init-inventory --force`, `print-config`, async exit-code mapping); UPID node extraction + `WARNINGS: n` success + exponential backoff + configurable `PROXMOX_TASK_TIMEOUT_MS` + zero rollback on `UPID_TIMEOUT` (`applied: 'unknown'`); 4xx non-tripping circuit breaker + single-probe `HALF_OPEN` + `CIRCUIT_OPEN` -> `FAIL_CLOSED`; incremental `readStreamBounded` response byte limits; `normalizePagination(NaN)` safety.
- **Real Proxmox API Parity (`REQ-071..REQ-072`):** Aligned collectors & CIS checks with real PVE 8.3 & PBS 3.2 payloads (`access/users?full=1`, per-LXC/QEMU `/config`, `/nodes/{n}/certificates/info`, PBS `gc-status`/`crypt-mode`/`admin/verify`/`admin/prune`, `/cluster/backup-info/not-backed-up`, `/cluster/config/nodes`, `policy_in=DROP`, full firewall range/macro/`::/0`/`out` parser, `NOT_APPLICABLE` cross-product scoring, namespace-aware newest backups); Debian epoch CVE comparison, `qemu-server` vs `pve-qemu-kvm` separation, removed non-PBS `CVE-2024-50602`; removed `cpu` from `VOLATILE_KEYS`; IPv6 bracket stripping in Ansible inventory export.
- **Real-World Socket, TLS 1.3 & Container Bugs Caught by Wave C:** Passed `headersTimeout`/`requestTimeout`/`keepAliveTimeout`/`connectionsCheckingInterval` directly into `http.createServer(opts, fn)` (Node 20+ Slowloris fix); added `maxCachedSessions: 0` in `ProxmoxRestClient` pinned TLS `buildConnector` (TLS 1.3 session-resumption `getPeerCertificate()` fix); parameterized `user: '${PROXMOX_UID:-10001}:${PROXMOX_GID:-10001}'` in `docker-compose.yml` for non-root `0600` bind-mount compatibility.

### Security
- **RBAC, OIDC, SSRF, Audit & Publisher Hardening (`REQ-061..REQ-068`, `REQ-079`):** Enforced `ROLE_MAX_SCOPES` intersection across JWT/YAML tokens; DNS-pinned `undici` connector, `readStreamBounded`, JWT pre-validation, 30s failure cooldown, and 15m `stale-if-error` in `OidcJwksVerifier`; IPv6 CIDR/6to4/Teredo/NAT64/TEST-NET-2/3 SSRF blocking; expanded redactor (`41` key substrings + exact `token` + `11` regexes); async persistent `O_APPEND|O_NOFOLLOW` NDJSON audit sink + `mcp_proxmox_audit_errors_total`; startup auth/CIDR/PEM/YAML validation, bounded rate limiter (`/healthz` exempt), `PROXMOX_HTTP_TRUSTED_PROXIES`, `PROXMOX_HTTP_PUBLIC_ORIGIN`, `proxmox:audit` on `/metrics`, HTTPS-only HSTS, and `closeAllConnections()`; hardened `scripts/publicar-mcp.sh` (removed `source .env` and CLI/env token exposure).

### Migration
- See the **`v1.x -> v2.0.0` Migration Guide** in `README.md`.

## [1.2.1] - 2026-12-22

### Security & Hardening (Ola 0 + Ola 1)
- **Acyclic Architecture (`ARQ-02`):** Extracted `src/security/policy.ts`, `src/security/pagination.ts`, `src/security/ipv6Canonical.ts`, `src/security/httpSecurity.ts`, and `src/runtime/securityState.ts`; split `src/services/docsGrounding.ts` into `docsCatalog.ts`, `docsSchemaParser.ts`, and `docsGrounding.ts`; verified `verify_topological_health.py --metrics` `EXIT=0` (`0` cycles, `0` boundary violations).
- **Safe Mode & Authoritative Policy (`SEG-02`, `SEG-03`, `SEG-04`):** Bound `method`, `endpoint`, `bodySha256`, and single-use atomic `nonce` into signed Safe Mode HMAC plans (`>= 32`-char secret, constant-time `approvalCode`, truthful `rolledBack` boolean), enforced authoritative PVE `/config` tag/blast-radius lookups, and added 3x percent-decoding + `NFKC` delimiter blocking to `readonlyGuard.ts`.
- **TLS 1.3 Pinning, OIDC JWKS, JWT, HTTP & FileGuard (`SEG-05..SEG-09`):** Fixed real `undici` TLS certificate SHA-256 pinning via `buildConnector` (`src/proxmox/restClient.ts`, verified by zero-mock real TLS 1.3 integration test), added singleton persistent `OidcJwksVerifier` with 30s anti-flood cooldown/256 KiB cap/DNS SSRF check, enforced RSA `>= 2048` / EC `prime256v1` / `crit` rejection / numeric `nbf`, migrated `fileGuard.ts` to atomic `O_RDONLY | O_NOFOLLOW` + `fstatSync`, added canonical 128-bit IPv6 SSRF + IPv6 CIDR matching, added HTTP rate-limiting (`429`), `Content-Type` (`415`), Slowloris timeouts, graceful `413` handling, `0600` NDJSON audit sink, Semaphore `dryRunTaskId` `GET` verification, and real `/healthz` container healthchecks.
- **Full-Pyramid Verification & LLM/MCP Security (`SEG-18`):** Added `tests/bats/scripts.bats` (`7/7` covering `6/6` `scripts/*.sh` + `0600` `.env` gate), `test/dast-audit.mjs`, `test/api_test.feature`, `test/load-test.mjs`, `tests/integration/realHttpsTlsAndOidc.int.test.ts`, Mode 1 `$0` Tool-Poisoning gate across all `28/28` descriptors, and `ai-evals/promptfooconfig.yaml` (`run_llm_red_team(mode="offline")` `5/5` OWASP LLM checks). Verified `93/93` tests (`>= 95%` per-file, `99.7%` lines / `97.9%` branches), `80.54%` Stryker MSI, `0` ESLint warnings, `0` STIG/OWASP findings, and FINOS CALM `8/7/3` valid.

## [1.2.0] - 2026-12-21

### Added
- **Official Proxmox Documentation & REST API Schema Grounding (`REQ-033..REQ-037`):**
  - Added zero-`eval` bracket-balanced `apiSchema` extractor (`src/services/docsGrounding.ts`, `83.63%` Stryker MSI) indexing official PVE (`pve.proxmox.com/pve-docs/api-viewer/apidoc.js`) and PBS (`pbs.proxmox.com/docs/api-viewer/apidoc.js`) REST API schemas with `24h` positive TTL, `5m` negative cooldown, in-flight request coalescing, canonical deep-links, curated offline index, and linear HTML chapter reader.
  - Added hardened external docs fetch guard (`src/security/externalFetch.ts`, `79.62%` / `80.49%` cov MSI) enforcing HTTPS `:443`, strict `pve.proxmox.com`/`pbs.proxmox.com` prefix allowlist, gzip negotiation, DNS public-IP validation (IPv4 + IPv6 + hex-mapped IPv4), 3x-decoded/`NFKC` traversal rejection, bounded streaming caps (`<= 8 MiB` `apidoc.js`, `<= 2 MiB` HTML), safe redirects, and `PROXMOX_OFFLINE=true` fail-closed blocking.
  - Expanded MCP tool surface (`26 -> 28` tools: `23` RO/plan/export + `5` opt-in mutations) adding `proxmox_search_docs` and `proxmox_get_doc_topic` (`RO_OPEN_WORLD`, `proxmox:read`, all `5` profiles) plus `ProxmoxRestClient.getText()` for air-gapped local PVE node `:8006/pve-docs/api-viewer/apidoc.js` grounding (`source: 'local_node'`).
  - Added `docs_reachable` (`true`/`false`/`skipped_offline`) reachability probe to `mcp-proxmox-rest doctor --live` and updated bundled `assets/SKILL.md`.
- **QA-11X Enterprise Full-Pyramid & Security Closure (`REQ-038..REQ-041`):**
  - Added OWASP OSHP security headers (`SEC-08`: `Strict-Transport-Security`, `Content-Security-Policy`, `X-Content-Type-Options: nosniff`, `Referrer-Policy`, `X-Frame-Options`) on every Streamable HTTP response and authenticated Prometheus `0.0.4` RED `GET /metrics` telemetry in `src/mcp/httpTransport.ts` (`81.48%` MSI, dropping STIG/OWASP findings to `0`).
  - Added executable offline non-root Graphify AST refresher (`scripts/actualizar-grafos-graphify.sh`, `100755`) and declarative architectural boundaries (`.agents/boundaries.json`).
  - Added L12 chaos engineering Compose profile (`docker-compose.chaos.yml`, `make qa-chaos`, `./scripts/qa.sh chaos`), L13 trimodal fixtures (`tests/fixtures/trimodalFixtures.ts`: `virgin`, `nominal`, `degraded`), adversarial security suite (`tests/adversarialSecurity.unit.ts`), and production-only (`--prod`, zero `devDependencies`) `.tgz` tarball smoke verification in `Makefile` & `scripts/qa.sh`.
  - Updated `package.json`, `src/version.ts`, `server.json` (`28 tools`), and `architecture/mcp-proxmox-rest.calm.json` (`8/7/3` with `proxmox-docs-portal`) to `1.2.0`.
- **QA-11X Enterprise Certification (`v1.2.0`):** `41/41` EARS requirements `PASS`, `84/84` tests across `21` suites (`99.89%` lines / `97.87%` branches / `99.65%` functions), **`81.14%` Stryker MSI**, `0` ESLint warnings (`CC <= 5`), `0` STIG/OWASP findings, `0` Trivy HIGH/CRITICAL findings, and FINOS CALM `8/7/3` verified.

### Changed
- Replaced stale `ghcr.io/tecno-consultores/mcp-proxmox-rest:1.0.0` reference in `docker-compose.yml` with local-build `mcp-proxmox-rest:local` matching the 100% local Rule-Zero Docker policy.
- Updated `SECURITY.md` and `SECURITY.es.md` to reflect `v1.1.x (GA)`, read-only PDM (`:8443`), `pinned` protected tag, `34` redaction patterns, and OIDC JWKS discovery.

## [1.1.0] - 2026-12-20

### Added
- **Default Live Safe Mode Callbacks (`REQ-027`):** Added `src/proxmox/liveSafeMode.ts` and `ProxmoxRestClient.putJson`, wired by default in `src/runtime/bootstrap.ts` via `safeModeCallbacksFactory` so `proxmox_apply_planned_change` executes live pre-mutation VM/LXC snapshots (or config backups), `POST`/`PUT` mutations with UPID polling, `GET` post-fix verification, and automatic snapshot/config rollback while blocking denylisted endpoints and read-only `pdm` targets fail-closed.
- **Full 30-Directive Live CIS Audit & Deep PVE/PBS Telemetry (`REQ-028`):** Added `src/proxmox/liveCisCollector.ts` evaluating all `30` canonical PVE + PBS CIS directives live (with HTTP `403` mapped to exact `FAIL_CLOSED` directive keys), deepened `src/proxmox/liveCollector.ts` to gather physical disks/SMART, Ceph health, VM/LXC snapshots, PBS backup snapshots, automatic cross-target PVE↔PBS inventory correlation, and multi-component CVE versions (`pve-manager`, `qemu`, `ceph`) from `/nodes/{node}/apt/versions`.
- **Multi-Tenant OIDC JWKS Remote Discovery (`REQ-029`):** Added `src/security/oidcJwks.ts`, `verifyJwtWithKey` / `extractJwtHeaderKid` in `src/security/jwtVerifier.ts`, and `authenticateHttpRequestAsync` in `src/security/rbac.ts` + `src/mcp/httpTransport.ts` supporting remote `ES256`/`RS256` JWK verification by `kid` with bounded cache TTL (`<= 3600s`), SSRF/HTTPS enforcement, strict `PROXMOX_OFFLINE=true` fail-closed blocking, and RFC 9728 `authorization_servers` advertisement.
- **Read-Only Proxmox Datacenter Manager (PDM) & Curated Semaphore Playbooks (`REQ-030`):** Added `kind: 'pdm'` support in `src/config/inventory.ts` (default port `8443`, strictly read-only fail-closed on `allow_writes: true`), `PDMAPIToken` auth scheme in `src/proxmox/restClient.ts`, RO PDM remote discovery in `src/proxmox/liveCollector.ts`, and 4 domain-mapped curated Semaphore playbooks (`CURATED_SEMAPHORE_PLAYBOOKS`) in `src/services/remediationExport.ts`.
- **Production CLI Upgrades (`REQ-031`):** Upgraded `doctor` (validates `0600` inventory, missing secret env vars, and `--live` HTTPS target probes), `export-compliance` (live inventory CIS audit with `--offline-baseline` fallback), `install-skill` (copies full bundled `assets/SKILL.md`), and `completion` (executable `bash`, `zsh`, and `fish` scripts).
- **Official MCP Registry, 100% Local Docker Publish & Parity Fixtures (`REQ-032`):** Added `server.json` (`io.github.tecno-consultores/mcp-proxmox-rest` `v1.1.0`), 100% local Rule-Zero Docker publisher `scripts/publicar-mcp.sh` (`pnpm publish` + Official MCP Registry `mcp-publisher v1.8.16` SHA-256 verified, removing `.github/workflows/release.yml` so all deployments remain strictly local with zero GitHub Actions or GitLab CI deployment pipelines), sanitized PVE 8.3 / PBS 3.2 parity fixtures (`tests/fixtures/proxmoxFleetFixtures.ts`), and restored `+x` (`100755`) permissions across all `scripts/*.sh`.
- **QA-11X Enterprise Certification (`v1.1.0`):** `32/32` EARS requirements `PASS`, `63/63` tests across `17` suites (`99.93%` lines / `97.94%`+ branches / `99.77%` functions), **`80.63%` Stryker MSI** across `37` mutated files, `0` ESLint warnings (`CC <= 5`), `0` Trivy HIGH/CRITICAL findings, and CALM `v1.1.0` verified.

## [1.0.0] - 2026-12-19

### Added
- **Milestone 1 (Graduated):** Initialized QA-11X v3.23 **Enterprise** governance baseline, FINOS CALM trust-boundary model ([architecture/mcp-proxmox-rest.calm.json](architecture/mcp-proxmox-rest.calm.json)), ADRs ([0001](docs/adr/0001-record-architecture-decisions.md), [0002](docs/adr/0002-rest-only-core-and-optin-semaphore-connector.md)), bilingual v1.0.0 architecture blueprint, approved EARS specs ([v010-foundation-security-and-clients.spec.md](docs/specs/features/v010-foundation-security-and-clients.spec.md)), and Rule Zero non-root Docker QA scaffold (`package.json`, `pnpm-lock.yaml`, `docker-compose.qa.yml`, `Makefile`, `lefthook.yml`, `.github/workflows/qa-11x-pr.yml`, and offline Trivy/cleanup scripts).
- **Wave 1 Foundation (`REQ-001..005`, `REQ-008`, `REQ-010`):**
  - Recursive secret redactor (`src/security/redactor.ts`, `34` key patterns + PVE/PBS/Bearer/PEM/cookie patterns).
  - POSIX `0600` & symlink escape file guard (`src/security/fileGuard.ts`, fail-closed exit code `6`).
  - HTTPS-only, IPv4 CIDR/host SSRF allowlist, 64-hex SHA-256 TLS TOFU pinning, and `PROXMOX_OFFLINE` guard (`src/security/ssrfGuard.ts`).
  - Split-credential `0600` YAML/JSON fleet inventory parser (`src/config/inventory.ts`) blocking cleartext secret fields.
  - 3-phase per-target circuit breaker (`src/proxmox/circuitBreaker.ts`, `CLOSED -> OPEN -> HALF_OPEN`).
  - Zero-SSH PVE/PBS/Semaphore HTTPS REST client (`src/proxmox/restClient.ts`) using `undici` TLS `>= 1.2` pinned dispatcher.
  - CLI entrypoint (`src/cli.ts`) enforcing `QA-CLI-TTY-01` anti-hang (`<= 5s`) and rejecting cleartext secret flags.
- **Wave 2A MCP Surface, RBAC/JWT & Streamable HTTP (`REQ-006`, `REQ-007`, `REQ-009`):**
  - Zero-`make` Rule Zero Docker orchestrator (`scripts/qa.sh`) wired into `.github/workflows/qa-11x-pr.yml`.
  - Canonical `26`-tool registry (`21` RO/plan/export + `5` opt-in fail-closed mutations), `5` scoped toolset profiles (`PROXMOX_TOOLSET_PROFILE`), and runtime Zod `outputSchema` dual `content` + `structuredContent` validator (`src/mcp/toolCatalog.ts`, `src/mcp/outputEnvelope.ts`, `src/server.ts`).
  - Local `ES256`/`RS256` PEM JWT verifier (`<= 30s` clock skew), `0600` scoped RBAC token YAML, and `>= 32`-char static bearer auth (`src/security/jwtVerifier.ts`, `src/security/rbac.ts`).
  - Stateless Streamable HTTP server (`POST /mcp`, `/healthz`, RFC 9728 `/.well-known/oauth-protected-resource`, fail-closed Host/CIDR allowlist).
- **Milestone 2 (Graduated — Wave 2B Read-Only Diagnostics, CIS, CVE, Drift, Blast Radius & VMware Audit, `REQ-011..REQ-016`):**
  - 5-barrier denylisted read-only API guard & pagination clamp `<= 100` (`src/proxmox/readonlyGuard.ts`).
  - Multi-cluster 360 fleet & PBS backup/snapshot/firewall/workload correlation engine (`src/services/diagnostics.ts`).
  - Canonical `30`-directive PVE + PBS CIS/hardening evaluator with strict `FAIL_CLOSED` on HTTP `403` (`src/services/cisAudit.ts`).
  - Offline PVE/PBS/QEMU/Ceph CVE matcher + opt-in NIST NVD v2.0 feed blocked under `PROXMOX_OFFLINE=true` (`src/services/cveMatcher.ts`).
  - Volatile-stripped config canonicalizer, `0600` golden capture, SHA-256 & detached Ed25519 signature drift detector (`src/services/configDiff.ts`).
  - Deterministic N+1/quorum/Ceph blast-radius classifier (`LOW..DESTRUCTIVE`) and VMware→Proxmox pre/post migration readiness auditor (`src/services/blastRadius.ts`, `src/services/vmwareMigration.ts`, `src/mcp/roHandlers.ts`).
- **Milestones 3 & 4 (Graduated — Wave 3 Safe Mode, Semaphore REST, SARIF 2.1.0, 9 CLI Subcommands & `v1.0.0` Certification, `REQ-017..REQ-020`):**
  - Triple-lock fail-closed Safe Mode remediation engine (`src/proxmox/safeMode.ts`, `src/mcp/wave3Handlers.ts`) with HMAC-SHA256 `<= 300s` signed plans, `auto|elicitation-required|code-only` approval modes, protected-tag locks (`prod`/`protected`/`quorum`/`pinned`), OpenTofu `bpg/proxmox` HCL drift warnings, pre-mutation snapshots, post-fix verification, and automatic rollback.
  - Dynamic Ansible inventory, curated playbook, and OpenTofu `bpg/proxmox` HCL export (`src/services/remediationExport.ts`).
  - Opt-in HTTPS REST connector to `ansible-semaphore-compose` (`src/semaphore/client.ts`) enforcing `SEMAPHORE_ALLOWED_TEMPLATE_IDS` and mandatory `--check` `dry_run_task_id` receipts before live `apply`.
  - Local `0600` **SARIF 2.1.0** (`SEC-06` redacted, `ops-11x`/`qa-11x-hub` compatible) + Ops/HostGrid Federation Bundle v1 with `.sha256` sidecars (`src/services/complianceExport.ts`).
  - Complete `9`-subcommand CLI (`serve`, `doctor`, `init-inventory`, `install-skill`, `mcp-config`/`print-config`, `export-compliance`, `completion`, `upgrade`, `uninstall`), bundled `<20KB` `assets/SKILL.md`, and multi-stage non-root UID `10001` `Dockerfile` (`src/cli/commands.ts`, `src/cli.ts`, `Dockerfile`).
- **Live Runtime GA Wiring (`SPEC-V101-LIVE-RUNTIME`, `REQ-021..REQ-026`):**
  - Authenticated `POST`/`PUT`/`DELETE` JSON support on `ProxmoxRestClient` plus bounded UPID task poller with redacted log tails (`src/proxmox/restClient.ts`, `src/proxmox/upidPoller.ts`).
  - Live Proxmox VE 8/9 and PBS 3/4 HTTPS REST collector with per-target `TargetClientPool` circuit breakers, HTTP `403` -> `FAIL_CLOSED` CIS detection, and task log retrieval (`src/proxmox/liveCollector.ts`).
  - Unified `26/26` MCP tool wiring with zero `NOT_CONFIGURED` stubs (`src/mcp/liveRoHandlers.ts`, `src/mcp/liveMutationHandlers.ts`, `src/runtime/bootstrap.ts`), live `serve --stdio` (`StdioServerTransport`) & `serve --http` (`createStreamableHttpServer` fail-closed without auth) in `src/cli.ts`, single leaf `src/version.ts`, hardened non-root `docker-compose.yml` + `.env.example`, and tag-triggered `.github/workflows/release.yml` (GHCR + npm provenance).
  - Full `v1.0.0` GA QA-11X Enterprise certification in offline Docker: `26/26` EARS requirements `PASS`, `54/54` tests across `15` suites (`99.95%` lines / `98.42%` branches / `100%` functions), **`81.26%` Stryker MSI** (`2862` killed / `43` timeout across `34` mutated files), `0` ESLint warnings (`CC <= 5`), `0` Trivy HIGH/CRITICAL findings, and CALM `7/6/3` verified.

[Unreleased]: https://github.com/tecno-consultores/mcp-proxmox-rest/compare/v2.3.2...HEAD
[2.3.2]: https://github.com/tecno-consultores/mcp-proxmox-rest/compare/v2.3.1...v2.3.2
[2.3.1]: https://github.com/tecno-consultores/mcp-proxmox-rest/compare/v2.3.0...v2.3.1
[2.3.0]: https://github.com/tecno-consultores/mcp-proxmox-rest/compare/v2.2.0...v2.3.0
[2.2.0]: https://github.com/tecno-consultores/mcp-proxmox-rest/compare/v2.1.0...v2.2.0
[2.1.0]: https://github.com/tecno-consultores/mcp-proxmox-rest/compare/v2.0.0...v2.1.0
[2.0.0]: https://github.com/tecno-consultores/mcp-proxmox-rest/compare/v1.2.1...v2.0.0
[1.2.1]: https://github.com/tecno-consultores/mcp-proxmox-rest/compare/v1.2.0...v1.2.1
[1.2.0]: https://github.com/tecno-consultores/mcp-proxmox-rest/compare/v1.1.0...v1.2.0
[1.1.0]: https://github.com/tecno-consultores/mcp-proxmox-rest/compare/v1.0.0...v1.1.0
[1.0.0]: https://github.com/tecno-consultores/mcp-proxmox-rest/releases/tag/v1.0.0
