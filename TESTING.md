<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# 🛡️ Testing Strategy & Scoreboard (`TESTING.md`) — `@sinfallas/mcp-proxmox-rest`

> 🌐 **Language:** **English (Canonical)** · [🇪🇸 Leer en Español](TESTING.es.md)

- **QA-11X Tier:** `enterprise`
- **Target Stack:** `node-backend` (TypeScript 5.9+, Node.js `>= 20.19.0`, `pnpm`, Vitest, Stryker, ESLint security/sonarjs)
- **Rule Zero:** All tests, linters, mutation runs, and static scanners execute inside serialized non-root ephemeral Docker containers (`--rm --restart=no --cap-drop=ALL --network none`).

## Verification Matrix (Wave 1 Certified — `v0.1.0`)

| Layer / Invariant | Tooling / Gate | Minimum Threshold | Current Status |
| :--- | :--- | :--- | :--- |
| Static & SAST | ESLint (`security`, `sonarjs`), `tsc --noEmit`, Trivy offline | `0` warnings, `0` CRITICAL/HIGH | ✅ PASS (`0` errors, `0` warnings, `0` Trivy) |
| Complexity | ESLint `complexity` + `sonarjs/cognitive-complexity` | `CC <= 5`, Cognitive `<= 5` | ✅ PASS (all `src/*.ts` enforced) |
| Unit & Branch Coverage | Vitest + `@vitest/coverage-v8` (`perFile: true`) | `>= 95%` lines & branches | ✅ PASS (`26/26`, `100%` lines, `99.06%` branches) |
| Mutation Testing | Stryker (`@stryker-mutator/vitest-runner`) | `MSI >= 80%` | ✅ PASS (`93.56%` MSI, `485` killed / `9` timeout) |
| CLI Anti-Hang (`QA-CLI-TTY-01`) | `tests/cli.test.ts` + `dist/cli.js` smoke | Help output + `exit(0)` in `<= 5s` | ✅ PASS (`< 50ms`) |
| Spec Conformance & CALM | `validate_calm_architecture`, `certify_11x_gate` | `100%` active `MUST` REQs `PASS` | ✅ PASS (`7/7` Wave 1 REQs `PASS`, CALM `7/6/3`) |
| MCP SDK Contract (`QA-CONTRACT-SDK-01`) | Real `InMemoryTransport` + MCP `Client` | `100%` of `26` tools + `5` profiles | 📋 Wave 2 |
| Mock Parity (`QA-MOCK-PARITY-01`) | Sanitized live PVE 8/9 + PBS 3/4 + Semaphore JSON fixtures | Zero schema drift | 📋 Wave 2 |

## Verification Commands

- `run_ephemeral_qa(stage="lint")`
- `run_ephemeral_qa(stage="unit")`
- `make qa-mutation` (or `docker compose -f docker-compose.qa.yml run --rm -T qa-runner pnpm run test:mutation`)
- `bash ./scripts/verificar-secretos.sh && bash ./scripts/auditar-infra.sh --offline`
- `validate_calm_architecture(architecturePath="architecture/mcp-proxmox-rest.calm.json")`
- `certify_11x_gate(project_path=".")`
