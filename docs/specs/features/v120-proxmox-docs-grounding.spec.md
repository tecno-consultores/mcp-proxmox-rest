<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# Feature Spec: v1.2.0 Proxmox Official Documentation Grounding & QA-11X Enterprise Closure

- **Spec-ID:** SPEC-V120-PROXMOX-DOCS-AND-QA11X
- **Status:** APPROVED
- **Lifecycle:** IMPLEMENTED (`v1.2.0`)
- **Origin:** FORWARD
- **Scope:** `src/security/externalFetch.ts`, `src/security/errors.ts`, `src/services/docsGrounding.ts`, `src/proxmox/restClient.ts`, `src/mcp/toolCatalog.ts`, `src/mcp/liveRoHandlers.ts`, `src/mcp/httpTransport.ts`, `src/server.ts`, `src/runtime/bootstrap.ts`, `src/cli/commands.ts`, `src/index.ts`, `src/version.ts`, `server.json`, `assets/SKILL.md`, `architecture/mcp-proxmox-rest.calm.json`, `scripts/actualizar-grafos-graphify.sh`, `scripts/qa.sh`, `Makefile`, `docker-compose.chaos.yml`, `.agents/boundaries.json`, `tests/`
- **Updated:** 2026-12-21
- **Approved-By:** User (`"1 y 2 aprobados"`, `2026-12-21`)
- **Delta-Target:** Supersedes the `26`-tool cap in `REQ-006` (`v020-mcp-transport-rbac-and-profiles.spec.md`) with a `28`-tool cap (`23` RO/plan/export + `5` opt-in fail-closed mutations).

## 1. Requirements (EARS)

- **REQ-033** `[MUST]` (`Ubiquitous`): THE SYSTEM SHALL parse official Proxmox API viewer JavaScript bundles (`const apiSchema = [...]` for PVE and `var apiSchema = [...]` for PBS) without executing JavaScript (`zero eval`, `zero new Function`, `zero vm`), using a linear bracket-balanced JSON extractor that handles string literals and escape sequences before `JSON.parse()`, indexing every endpoint (`product`, `path`, `methods`, `description`, `parameters`, `returns`, `permissions`, `allowtoken`, canonical `deepLinkUrl`) inside an in-memory cache with `86400000ms` (`24h`) positive TTL, `300000ms` (`5m`) negative failure cooldown, in-flight request coalescing, and a curated `offline_fallback` index of canonical PVE/PBS endpoints and Admin Guide chapters.
- **REQ-034** `[MUST]` (`Unwanted`): WHEN fetching public Proxmox documentation, THE SYSTEM SHALL enforce strict anti-SSRF validation in `src/security/externalFetch.ts` allowing only `https://` on port `443` for hosts `pve.proxmox.com` (paths strictly under `/pve-docs/`) and `pbs.proxmox.com` (paths strictly under `/docs/`), sending `Accept-Encoding: gzip`, validating DNS resolution to block non-public/private/loopback/link-local/reserved IPs, enforcing bounded streaming byte limits (`<= 8388608` bytes uncompressed for `apidoc.js` and `<= 2097152` bytes for HTML chapters), timeout `<= 10000ms`, and `maxRedirects <= 1` with target re-validation and sensitive header stripping; IF the URL contains raw IPs, userinfo credentials, control characters, backslashes, `NFKC`/3x-percent-decoded path traversal (`.` or `..`), exceeds size limits, resolves to a non-public IP, or `PROXMOX_OFFLINE=true` is active THEN THE SYSTEM SHALL reject the external fetch fail-closed with `ProxmoxSecurityError` (`SSRF_BLOCKED`, `RESPONSE_TOO_LARGE`, or `OFFLINE_BLOCKED`).
- **REQ-035** `[MUST]` (`Event-driven`): WHEN an authorized client invokes `proxmox_search_docs` or `proxmox_get_doc_topic` (expanding `MAX_MCP_TOOLS` from `26` to `28`: `23` RO/plan/export + `5` mutations, both annotated `RO_OPEN_WORLD`, scope `proxmox:read`, enabled across all `5` profiles), THE SYSTEM SHALL return dual `content` + `structuredContent` validated by `ToolOutputEnvelopeSchema`:
  - `proxmox_search_docs`: accepts non-empty `query`, optional `product` (`all` | `pve` | `pbs`), `kind` (`all` | `api` | `guide`), `method` (`GET` | `POST` | `PUT` | `DELETE`), `target_id`, and `max_results` clamped to `1..10` (default `5`), returning ranked matches with `source` (`live` | `cache` | `local_node` | `offline_fallback`).
  - `proxmox_get_doc_topic`: resolves API schema topics (`pve:/path`, `pbs:/path`, `/path`, or `.../api-viewer/index.html#<path>`) into structured endpoint contracts (methods, parameters, types, returns, permissions, deep-link URL), OR fetches official HTML guide chapters under `/pve-docs/` or `/docs/`, extracting readable plain text (stripping `<head>`, `<script>`, `<style>`, tags, and decoding HTML entities) clamped to `max_characters` in `256..32000` (default `8000`).
- **REQ-036** `[SHOULD]` (`Optional`): WHERE a PVE target exists in `FleetInventory` and either `target_id` is supplied to docs tools or `PROXMOX_OFFLINE=true` is enabled, THE SYSTEM SHALL support fetching `/pve-docs/api-viewer/apidoc.js` from that authorized PVE node over `TargetClientPool` (`getText`, respecting TLS pinning and target CIDR allowlists) as `source: 'local_node'` for exact cluster-version API grounding without public Internet egress, degrading gracefully to `offline_fallback` on timeout or non-`200` HTTP responses.
- **REQ-037** `[SHOULD]` (`Event-driven`): WHEN `mcp-proxmox-rest doctor --live` executes, THE SYSTEM SHALL include `docs_reachable` (`boolean | 'skipped_offline'`) via a bounded `<= 5000ms` reachability probe (returning `'skipped_offline'` when `PROXMOX_OFFLINE=true` or `--offline` is passed), and `assets/SKILL.md` SHALL document both documentation grounding tools and the updated `28`-tool surface.
- **REQ-038** `[MUST]` (`Ubiquitous`): THE SYSTEM SHALL emit OWASP OSHP security headers (`Strict-Transport-Security`, `Content-Security-Policy`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `X-Frame-Options: DENY`) on every Streamable HTTP response (`SEC-08`), and SHALL expose authenticated Prometheus RED telemetry (`GET /metrics`, content-type `text/plain; version=0.0.4; charset=utf-8`, tracking `mcp_proxmox_http_requests_total`, `mcp_proxmox_http_errors_total`, `mcp_proxmox_http_request_duration_ms_sum`, and `mcp_proxmox_http_request_duration_ms_count`) guarded by Host/CIDR allowlist and Bearer/JWT authentication (`L12`).
- **REQ-039** `[MUST]` (`Ubiquitous`): THE SYSTEM SHALL provide an executable Rule-Zero non-root Graphify AST refresh script (`scripts/actualizar-grafos-graphify.sh`, mode `100755`) and declarative architectural layer boundaries (`.agents/boundaries.json`) validated by `inspect_project_config` and `certify_11x_gate`.
- **REQ-040** `[MUST]` (`Ubiquitous`): THE SYSTEM SHALL provide an ephemeral chaos engineering Compose profile (`docker-compose.chaos.yml` + `make qa-chaos` / `./scripts/qa.sh chaos`), explicit trimodal fleet fixtures (`virgin`, `nominal`, `degraded`) in `tests/fixtures/trimodalFixtures.ts`, a dedicated adversarial security unit suite (`tests/adversarialSecurity.unit.ts`), and a production-only (`--prod`, zero `devDependencies`) `.tgz` tarball isolation smoke check inside `Makefile` (`qa-pack`) and `scripts/qa.sh` (`pack`).
- **REQ-041** `[MUST]` (`Ubiquitous`): THE SYSTEM SHALL maintain exact `1.2.0` version parity across `package.json`, `src/version.ts`, `server.json` (`28` tools), and `architecture/mcp-proxmox-rest.calm.json` (adding the `proxmox-docs-portal` trust-boundary node/relationship with valid FINOS CALM checks).

## 2. Out of Scope (Anti-YAGNI)

- Proxmox Datacenter Manager (`pdm.proxmox.com/docs/api-viewer/apidoc.js`, ~14.7 MB uncompressed) live schema ingestion (deferred to a future spec to keep memory and latency bounded).
- Parsing the monolithic `4.28 MB` `pve-admin-guide.html`, PDF, or EPUB manuals.
- Persisting downloaded documentation caches on disk (strictly ephemeral in-memory cache).
- Direct SSH, embedded `ansible-core`, external databases, or Web UI layers remain permanently excluded.

## 3. Contracts & Behavioral Invariants

- **Architectural Parity with `@sinfallas/mcp-mikrotik-rest`:** Mirrors `DocsIndexCache` (`24h` TTL, `5m` negative cooldown, `runInFlight` coalescing), `safeExternalFetch` (DNS public-IP verification, bounded streaming reader, redirect re-validation), `extractReadableDocText` (linear non-ReDoS HTML stripping), and dual `search_docs` + `get_doc_topic` ergonomics, adapted to Proxmox `apidoc.js` + static HTML chapters.
- **Complexity & Coverage Invariants:** Every new/modified `src/**/*.ts` file maintains ESLint `CC <= 5`, cognitive complexity `<= 5`, `max-params <= 4`, `max-depth <= 3`, `>= 95%` per-file line/branch/statement/function coverage, and Stryker `MSI >= 80%` inside Rule-Zero ephemeral Docker (`./scripts/qa.sh`).
- **Security & Isolation:** Read-only tools only (`isMutation: false`), `proxmox:read` scope, zero `eval`/dynamic code execution, strict fail-closed SSRF and `PROXMOX_OFFLINE=true`, zero CRITICAL/HIGH/MEDIUM STIG/OWASP findings (`SEC-08` remediated).

## 4. Conformance Matrix

| REQ-ID | Priority | Status | Implementation | Verification Test | Notes |
| :--- | :---: | :---: | :--- | :--- | :--- |
| REQ-033 | MUST | PASS | `src/services/docsGrounding.ts:L1`, `src/services/docsSchemaParser.ts:L1` | `tests/docsGrounding.unit.ts:L74` | Zero-eval linear bracket-balanced `apiSchema` extractor, 24h TTL / 5m cooldown / in-flight coalescing & curated offline index |
| REQ-034 | MUST | PASS | `src/security/externalFetch.ts:L495` | `tests/adversarialSecurity.unit.ts:L12` | Strict HTTPS `:443` `pve.proxmox.com`/`pbs.proxmox.com` SSRF/DNS/IPv6/traversal/redirect/size/offline guard (`79.62%` / `80.49%` cov MSI) |
| REQ-035 | MUST | PASS | `src/mcp/toolCatalog.ts:L12` | `tests/docsGrounding.unit.ts:L253` | Expanded `MAX_MCP_TOOLS` to `28` (`23` RO + `5` mutations): `proxmox_search_docs` & `proxmox_get_doc_topic` across all `5` profiles |
| REQ-036 | SHOULD | PASS | `src/proxmox/restClient.ts:L175` | `tests/docsGrounding.unit.ts:L368` | Local PVE node `/pve-docs/api-viewer/apidoc.js` air-gap grounding (`source: 'local_node'`) over pinned TLS/CIDR `TargetClientPool` |
| REQ-037 | SHOULD | PASS | `src/cli/commands.ts:L281` | `tests/docsGrounding.unit.ts:L509` | `doctor --live` `docs_reachable` (`true`/`false`/`skipped_offline`) & `assets/SKILL.md` updated for `28` tools |
| REQ-038 | MUST | PASS | `src/mcp/httpTransport.ts:L28` | `tests/trimodalAndChaos.unit.ts:L43` | OWASP OSHP headers on every HTTP response (`0` STIG/OWASP findings) & authenticated Prometheus `0.0.4` RED `GET /metrics` (`81.48%` MSI) |
| REQ-039 | MUST | PASS | `scripts/actualizar-grafos-graphify.sh:L1` | `tests/trimodalAndChaos.unit.ts:L119` | Executable `100755` offline non-root Graphify AST refresher & `.agents/boundaries.json` layer rules |
| REQ-040 | MUST | PASS | `docker-compose.chaos.yml:L1` | `tests/trimodalAndChaos.unit.ts:L135` | L12 Chaos profile (`make qa-chaos`), L13 trimodal fixtures (`virgin`/`nominal`/`degraded`), adversarial suite & `--prod` `.tgz` smoke |
| REQ-041 | MUST | PASS | `src/version.ts:L4` | `tests/docsGrounding.unit.ts:L584` | `1.2.0` parity across `package.json`, `src/version.ts`, `server.json` (`28` tools) & FINOS CALM `8/7/3` (`proxmox-docs-portal`) |
