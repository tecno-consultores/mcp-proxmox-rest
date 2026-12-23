<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# Feature Spec: `doctor --live` SSRF-Guarded npm Update Check (`v2.1.0`)

- **Spec-ID:** SPEC-V210-DOCTOR-UPDATE-CHECK
- **Status:** APPROVED
- **Lifecycle:** IMPLEMENTED (`Unreleased` / targeting `v2.1.0`)
- **Origin:** FORWARD
- **Scope:** `src/security/externalFetch.ts`, `src/cli/commands.ts`, `src/index.ts`, `tests/doctorUpdateCheck.unit.ts`
- **Updated:** 2026-12-23
- **Approved-From:** User request (`2026-12-23`: *"Si, vamos a hacer la implementación que me comentaste en doctor live, puedes proceder, recuerda hacer las pruebas correspondientes"*)

## 1. Requirements (EARS)

- **REQ-081** `[MUST]` (`Event-Driven`): WHEN the operator invokes `doctor --live` without offline mode (`--offline` or `PROXMOX_OFFLINE=true`) and inventory validation is not in `ERROR` state, THE SYSTEM SHALL query `https://registry.npmjs.org/@sinfallas/mcp-proxmox-rest/latest` through `safeExternalFetch` guarded by `assertAllowedNpmRegistryUrl` (HTTPS `:443`, strict host `registry.npmjs.org`, strict path `/@sinfallas/mcp-proxmox-rest/latest`, no query/fragment/userinfo/traversal, public DNS resolution, `<= 64 KiB` streaming byte cap, `<= 5000ms` timeout, `maxRedirects <= 1` validated against `assertAllowedNpmRegistryUrl`), compare the returned strict `major.minor.patch` version numerically against `PACKAGE_VERSION`, and emit an `update_check` object (`status`: `'up_to_date' | 'update_available'`, `current_version`, `latest_version`, `update_available`, and `upgrade_command` when newer) alongside `version` in the JSON doctor report, including when `inventory_status` is `NOT_CONFIGURED`.
- **REQ-082** `[MUST]` (`Unwanted`): IF `PROXMOX_OFFLINE=true` or `--offline` is set THEN `doctor --live` SHALL skip the npm registry request with zero network/DNS calls and report `update_check.status: 'skipped_offline'`; IF the registry URL fails SSRF/HTTPS/DNS/redirect validation, exceeds `64 KiB`, times out, returns a non-200 HTTP status, or returns malformed JSON or non-SemVer version metadata THEN THE SYSTEM SHALL degrade gracefully to `update_check.status: 'error'` with a redacted error summary (`<= 200` chars) without modifying the Proxmox target reachability evaluation or CLI exit code.

## 2. Conformance Matrix

| REQ-ID | Priority | Status | Implementation | Verification Test | Notes |
| :--- | :---: | :---: | :--- | :--- | :--- |
| REQ-081 | MUST | PASS | `src/security/externalFetch.ts`, `src/cli/commands.ts`, `src/index.ts` | `tests/doctorUpdateCheck.unit.ts` | Exact npm allowlist (`registry.npmjs.org`, HTTPS `:443`, `<= 64 KiB`, `<= 5s`), strict numeric SemVer comparison, works with and without inventory |
| REQ-082 | MUST | PASS | `src/security/externalFetch.ts`, `src/cli/commands.ts` | `tests/doctorUpdateCheck.unit.ts` | Zero-egress `--offline`/`PROXMOX_OFFLINE=true`, SSRF/redirect/non-public-DNS/size-cap/non-200/malformed-payload fail-soft with redacted errors and preserved CLI exit code |
