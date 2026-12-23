<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# Feature Spec: v1.1.0 Production Runtime — Live Safe Mode, Full 30-CIS & Deep Collector, OIDC JWKS, PDM RO, Curated Playbooks, Live CLI & MCP Registry

- **Spec-ID:** SPEC-V110-PRODUCTION-RUNTIME
- **Status:** APPROVED
- **Lifecycle:** IMPLEMENTED (`v1.1.0`)
- **Origin:** FORWARD
- **Scope:** `src/config/inventory.ts`, `src/proxmox/restClient.ts`, `src/proxmox/liveCollector.ts`, `src/proxmox/liveCisCollector.ts`, `src/proxmox/liveSafeMode.ts`, `src/security/jwtVerifier.ts`, `src/security/oidcJwks.ts`, `src/security/rbac.ts`, `src/mcp/httpTransport.ts`, `src/mcp/liveRoHandlers.ts`, `src/mcp/wave3Handlers.ts`, `src/services/remediationExport.ts`, `src/runtime/bootstrap.ts`, `src/cli/commands.ts`, `src/cli.ts`, `src/version.ts`, `src/index.ts`, `server.json`, `scripts/publicar-mcp.sh`, `architecture/mcp-proxmox-rest.calm.json`, `tests/`
- **Updated:** 2026-12-20
- **Approved-By:** User (`"procede con todos los bloques y sube a la version v1.1.0"`, `2026-12-20`)

## 1. Requirements (EARS)

- **REQ-027** `[MUST]` (`Event-driven`): WHEN `proxmox_apply_planned_change` executes through `createFullRuntimeHandlers` without custom `safeModeCallbacks`, THE SYSTEM SHALL wire default live Safe Mode callbacks (`createLiveSafeModeCallbacks` in `src/proxmox/liveSafeMode.ts`) against `TargetClientPool` and `pollUpidTask` to capture a pre-mutation VM/LXC snapshot (or config backup receipt), apply the authorized REST mutation (`POST`/`PUT`), verify post-fix state via `GET`, and automatically trigger snapshot rollback IF post-fix verification fails; IF the target is `kind: 'pdm'` or lacks a valid mutation endpoint THEN THE SYSTEM SHALL fail closed with `ProxmoxSecurityError` (`PERMISSION_DENIED` or `INVALID_CONFIG`) and zero remote mutations.
- **REQ-028** `[MUST]` (`Event-driven`): WHEN `collectLiveFleetSnapshot`, `collectLiveCisInput`, or `collectLiveComponents` executes against live PVE or PBS targets, THE SYSTEM SHALL collect deep telemetry (physical disks/SMART via `/nodes/{node}/disks/list`, Ceph health via `/nodes/{node}/ceph/status`, ZFS pools via `/nodes/{node}/disks/zfs`, VM/LXC snapshots, PBS backups & cross-target PVE↔PBS inventory correlation), evaluate all `30` canonical CIS directives (`PVE-SEC-01..15`, `PVE-HA-01..05`, `PVE-STOR-01..05`, `PBS-BAK-01..05`) marking any HTTP `403` endpoint `FAIL_CLOSED`, and extract multi-component CVE versions (`pve-manager`, `qemu-server`, `ceph`, `proxmox-backup-server`) from `/nodes/{node}/apt/versions` with fallback to `/version`.
- **REQ-029** `[MUST]` (`State-driven`): WHILE HTTP Streamable transport is configured with `PROXMOX_OIDC_JWKS_URL`, `PROXMOX_JWT_ISSUER`, and `PROXMOX_JWT_AUDIENCE`, THE SYSTEM SHALL resolve remote JWK keys over HTTPS guarded by `validateTargetUrl` (SSRF allowlist + TLS) with bounded in-memory cache TTL (`<= 3600s`), verify `ES256`/`RS256` JWT signatures by `kid` (`<= 30s` clock skew), and advertise `authorization_servers` in RFC 9728 `/.well-known/oauth-protected-resource`; IF `PROXMOX_OFFLINE=true`, the URL is non-HTTPS, or the JWKS key/signature is invalid THEN THE SYSTEM SHALL fail closed with HTTP `401` / `ProxmoxSecurityError` (`SSRF_BLOCKED` or `OFFLINE_BLOCKED`).
- **REQ-030** `[SHOULD]` (`Optional`): WHERE a fleet inventory target declares `kind: 'pdm'` (Proxmox Datacenter Manager, default HTTPS port `8443`, `PDMAPIToken` auth header), THE SYSTEM SHALL support read-only cluster/remote discovery (`/api2/json/remotes`, `/api2/json/resources/status`) and permanently fail closed on any mutation attempt; additionally, `generateRemediationBundle` SHALL expose curated Semaphore remediation playbooks mapped by CIS finding IDs (`PVE-SEC-*`, `PVE-HA-*`, `PVE-STOR-*`, `PBS-BAK-*`).
- **REQ-031** `[MUST]` (`Event-driven`): WHEN CLI subcommands `doctor`, `export-compliance`, `install-skill`, or `completion` run, THE SYSTEM SHALL: (a) inspect Node version, `PROXMOX_INVENTORY_FILE` (`0600`), token secret env presence, and optional `--live` HTTPS probe in `doctor`; (b) run live inventory CIS audit in `export-compliance` (with `--offline-baseline` fallback) writing `0600` SARIF 2.1.0 + Federation Bundle v1 + `.sha256`; (c) copy the complete bundled `assets/SKILL.md` in `install-skill`; and (d) emit executable `bash`, `zsh`, and `fish` completion scripts in `completion`.
- **REQ-032** `[MUST]` (`Ubiquitous`): THE SYSTEM SHALL maintain exact `1.1.0` version parity across `package.json`, `src/version.ts`, Official MCP Registry `server.json` (`io.github.tecno-consultores/mcp-proxmox-rest`), and `architecture/mcp-proxmox-rest.calm.json`, provide 100% local Rule-Zero Docker publishing (`scripts/publicar-mcp.sh` for npmjs via `pnpm publish` and Official MCP Registry via `mcp-publisher`, with zero GitHub Actions or GitLab CI deployment workflows), keep all `scripts/*.sh` executable (`100755`), and verify sanitized PVE 8/9 + PBS 3/4 mock-parity fixtures (`QA-MOCK-PARITY-01`).

## 2. Out of Scope (Anti-YAGNI)

- Direct SSH/Telnet/WinRM connections, embedded `ansible-core`, external databases, Web UI, OpenTofu `.tfstate` mutations, and Proxmox Datacenter Manager (PDM) write/mutation orchestration remain permanently excluded.
- Maximum MCP tool surface remains strictly capped at `<= 26` tools (`21` RO/plan/export + `5` opt-in fail-closed mutations).

## 3. Conformance Matrix

| REQ-ID | Priority | Status | Implementation | Verification Test | Notes |
| :--- | :---: | :---: | :--- | :--- | :--- |
| REQ-027 | MUST | PASS | `src/proxmox/liveSafeMode.ts:L225` | `tests/v110Features.test.ts:L178` | Default live Safe Mode callbacks (`83.63%` MSI) wired in `bootstrap.ts` (`putJson`/UPID/rollback, PDM & denylist fail-closed) |
| REQ-028 | MUST | PASS | `src/proxmox/liveCisCollector.ts:L309` | `tests/v110Features.test.ts:L371` | Full 30-CIS live PVE+PBS collector (`82.56%` MSI), deep disks/Ceph/snapshots/PBS correlation (`81.12%` MSI) & APT multi-component CVEs |
| REQ-029 | MUST | PASS | `src/security/oidcJwks.ts:L92` | `tests/v110Features.test.ts:L494` | Multi-tenant OIDC JWKS remote discovery (`83.18%` MSI), `RS256`/`ES256`, bounded TTL cache, SSRF & `PROXMOX_OFFLINE` fail-closed |
| REQ-030 | SHOULD | PASS | `src/services/remediationExport.ts:L22` | `tests/v110Features.test.ts:L753` | Read-only PDM (`kind: 'pdm'`, port `8443`, `PDMAPIToken`, write-blocked) & 4 curated Semaphore playbooks (`96.92%` MSI) |
| REQ-031 | MUST | PASS | `src/cli/commands.ts:L229` | `tests/v110Features.test.ts:L828` | Production CLI (`81.15%` MSI): `doctor --live`, `export-compliance` live CIS, `install-skill` bundled `SKILL.md`, executable shell completions |
| REQ-032 | MUST | PASS | `server.json:L6` | `tests/v110Features.test.ts:L962` | `1.1.0` manifest parity (`package.json`, `server.json`, `src/version.ts`, CALM), 100% local Docker publisher `scripts/publicar-mcp.sh` (zero CI deploy workflows), sanitized PVE 8.3/PBS 3.2 fixtures |
