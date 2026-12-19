<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# 🛡️ Testing Strategy & Scoreboard (`TESTING.md`) — `@sinfallas/mcp-proxmox-rest`

> 🌐 **Language:** **English (Canonical)** · [🇪🇸 Leer en Español](TESTING.es.md)

- **QA-11X Tier:** `enterprise`
- **Target Stack:** `node-backend` (TypeScript 5.9+, Node.js `>= 20.19.0`, `pnpm`, Vitest, Stryker, ESLint security/sonarjs)
- **Rule Zero:** All tests, linters, mutation runs, and static scanners execute inside serialized non-root ephemeral Docker containers (`--rm --restart=no --cap-drop=ALL --network none`).

## Verification Matrix (Wave 2A Certified — `v0.2.0`)

| Layer / Invariant | Tooling / Gate | Minimum Threshold | Current Status |
| :--- | :--- | :--- | :--- |
| Static & SAST | ESLint (`security`, `sonarjs`), `tsc --noEmit`, Trivy offline | `0` warnings, `0` CRITICAL/HIGH | ✅ PASS (`0` errors, `0` warnings, `0` Trivy) |
| Complexity | ESLint `complexity` + `sonarjs/cognitive-complexity` | `CC <= 5`, Cognitive `<= 5` | ✅ PASS (all `src/*.ts` enforced) |
| Unit & Branch Coverage | Vitest + `@vitest/coverage-v8` (`perFile: true`) | `>= 95%` lines & branches | ✅ PASS (`35/35`, `99.88%` lines, `98.06%` branches) |
| Mutation Testing | Stryker (`@stryker-mutator/vitest-runner`) | `MSI >= 80%` | ✅ PASS (Wave 1 `93.56%` MSI; full v1 rerun in Wave 3) |
| CLI Anti-Hang (`QA-CLI-TTY-01`) | `tests/cli.test.ts` + `dist/cli.js` smoke | Help output + `exit(0)` in `<= 5s` | ✅ PASS (`< 50ms`) |
| MCP SDK Contract (`QA-CONTRACT-SDK-01`) | Real `InMemoryTransport` + MCP `Client` + Live HTTP | `100%` of `26` tools + `5` profiles + HTTP `401/403/200` | ✅ PASS (`tests/serverContract.test.ts`, `tests/httpTransport.test.ts`) |
| Spec Conformance & CALM | `validate_calm_architecture`, `certify_11x_gate` | `100%` active `MUST` REQs `PASS` | ✅ PASS (`10/10` Wave 1+2A REQs `PASS`, CALM `7/6/3`) |
| Mock Parity (`QA-MOCK-PARITY-01`) | Sanitized live PVE 8/9 + PBS 3/4 + Semaphore JSON fixtures | Zero schema drift | 📋 Wave 2B |

## Verification Commands (Zero Host `make` — Docker Only)

- `./scripts/qa.sh all` (`lint`, `format`, `unit`, `pack`)
- `./scripts/qa.sh mutation`
- `./scripts/qa.sh security`
- `run_ephemeral_qa(stage="lint")` / `run_ephemeral_qa(stage="unit")`
- `validate_calm_architecture(architecturePath="architecture/mcp-proxmox-rest.calm.json")`
- `certify_11x_gate(project_path=".")`
