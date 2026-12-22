<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# Changelog

> 🌐 **Language:** **English (Canonical)** · [🇪🇸 Leer en Español](CHANGELOG.es.md)

All notable changes to **`@sinfallas/mcp-proxmox-rest`** are documented in this file (Keep a Changelog / SemVer).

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
- **Official MCP Registry, 100% Local Docker Publish & Parity Fixtures (`REQ-032`):** Added `server.json` (`io.github.tecno-consultores/mcp-proxmox-rest` `v1.1.0`), 100% local Rule-Zero Docker publisher `scripts/publicar-mcp.sh` (`pnpm publish` + Official MCP Registry `mcp-publisher v1.8.16` SHA-256 verified, removing `.github/workflows/release.yml` so all deployments remain strictly local with zero GitHub Actions or GitLab CI pipelines), sanitized PVE 8.3 / PBS 3.2 parity fixtures (`tests/fixtures/proxmoxFleetFixtures.ts`), and restored `+x` (`100755`) permissions across all `scripts/*.sh`.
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
