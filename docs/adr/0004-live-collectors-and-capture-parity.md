<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# 0004. Real-World PVE/PBS Live Collectors, Sanitized Capture Parity & Strict Replay

- **Date:** 2026-12-23
- **Status:** Accepted

## Context
During the v1.2.1 repository audit, multiple collector and parser paths diverged from real Proxmox VE 8.x and PBS 3.x REST schemas (for example, `access/users` omitting `?full=1`, synthetic top-level `smart`/`certificates` fields, simplified firewall port checks, Debian epoch misordering in CVE comparison, and permissive wildcard HTTP mocks masking endpoint regressions).

## Decision
1. **Centralized Endpoint Registry & `apidoc.js` Contract Test:** Centralize all 47 collector endpoints (`31` PVE + `16` PBS) in `src/proxmox/collectorEndpoints.ts` and enforce via `tests/contract/apidocPaths.unit.ts` that every single endpoint exists in the official PVE/PBS `apidoc.js` schema.
2. **Read-Only Capture & Deterministic Sanitizer Pipeline:** Provide `scripts/capturar-fixtures-proxmox.sh` (non-root Docker, GET-only allowlist, `0600` token file) and `scripts/sanear-capturas.mjs` (deterministic IP/FQDN/MAC/UUID/email/serial anonymization that fails closed if any sensitive pattern survives).
3. **Strict Exact-Match Replay (`404` on Miss):** Store sanitized PVE 8.3 and PBS 3.2 captures under `tests/fixtures/captures/` and replay them through `tests/fixtures/replayFetch.ts` using exact path+query matching (returning HTTP `404` for uncaptured endpoints) and deterministic timestamp rebasing.
4. **Cross-Product CIS Scoring (`NOT_APPLICABLE`):** Score PVE-only directives against PVE targets and PBS-only directives (`PBS-BAK-02..05`) against PBS targets as `NOT_APPLICABLE` instead of penalizing healthy clusters with false failures, while keeping HTTP `403` and `CIRCUIT_OPEN` strictly `FAIL_CLOSED`.

## Consequences
- **Positive:** Eliminates mock-vs-production drift and allows operators to refresh real-cluster captures safely without leaking infrastructure details into Git.
- **Trade-off:** Adding any new collector endpoint requires registering it in `collectorEndpoints.ts`, capturing or adding a schema-compliant replay fixture, and passing the `apidoc.js` contract test.
