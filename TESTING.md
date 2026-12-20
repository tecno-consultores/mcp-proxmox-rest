<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# 🛡️ Testing Strategy & Scoreboard (`TESTING.md`) — `@sinfallas/mcp-proxmox-rest`

> 🌐 **Language:** **English (Canonical)** · [🇪🇸 Leer en Español](TESTING.es.md)

- **QA-11X Tier:** `enterprise`
- **Target Stack:** `node-backend` (TypeScript 5.9+, Node.js `>= 20.19.0`, `pnpm`, Vitest, Stryker, ESLint security/sonarjs)
- **Rule Zero:** All tests, linters, mutation runs, and static scanners execute inside serialized non-root ephemeral Docker containers (`--rm --restart=no --cap-drop=ALL --network none`).

## Verification Matrix (Release `v1.1.0` GA Certified)

| Layer / Invariant | Tooling / Gate | Minimum Threshold | Current Status |
| :--- | :--- | :--- | :--- |
| Static & SAST | ESLint (`security`, `sonarjs`), `tsc --noEmit`, Trivy offline | `0` warnings, `0` CRITICAL/HIGH | ✅ PASS (`0` errors, `0` warnings, `0` Trivy) |
| Complexity | ESLint `complexity` + `sonarjs/cognitive-complexity` | `CC <= 5`, Cognitive `<= 5` | ✅ PASS (all `38` `src/*.ts` enforced) |
| Unit & Branch Coverage | Vitest + `@vitest/coverage-v8` (`perFile: true`) | `>= 95%` lines & branches | ✅ PASS (`63/63` across `17` suites, `99.93%` lines, `97.94%`+ branches, `99.77%` funcs) |
| Mutation Testing | Stryker (`@stryker-mutator/vitest-runner`) | `MSI >= 80%` | ✅ PASS (`80.63%` MSI across all `37` mutated files; `liveSafeMode` `83.63%`, `liveCisCollector` `82.56%`, `oidcJwks` `83.18%`) |
| CLI Anti-Hang (`QA-CLI-TTY-01`) | `tests/cli.test.ts` + `tests/v110Features.test.ts` + `dist/cli.js` smoke | Help output + `exit(0)` in `<= 5s` | ✅ PASS (`< 50ms`, `doctor --live`, live `export-compliance`, full `SKILL.md`) |
| MCP SDK Contract (`QA-CONTRACT-SDK-01`) | Real `InMemoryTransport` + `Client` + Live `serve --http` (PEM & OIDC JWKS) | `26/26` wired tools + `5` profiles + HTTP `401/403/200` | ✅ PASS (`tests/serverContract.test.ts`, `tests/httpTransport.test.ts`, `tests/liveRuntime.test.ts`, `tests/v110Features.test.ts`) |
| Spec Conformance & CALM | `validate_calm_architecture`, `certify_11x_gate` | `100%` active `MUST` REQs `PASS` | ✅ PASS (`32/32` `v1.1.0` REQs `PASS`, CALM `7/6/3` `v1.1.0`) |
| Mock Parity (`QA-MOCK-PARITY-01`) | Sanitized PVE 8.3 + PBS 3.2 + PDM + UPID + Semaphore REST fixtures | Zero schema drift | ✅ PASS (`tests/fixtures/proxmoxFleetFixtures.ts`, `tests/v110Features.test.ts`, `tests/liveCollector.test.ts`) |

## Verification Commands (Zero Host `make` — Docker Only)

- `./scripts/qa.sh all` (`lint`, `format`, `unit`, `pack`)
- `./scripts/qa.sh mutation`
- `./scripts/qa.sh security`
- `./scripts/publicar-mcp.sh --dry-run --registry`
- `validate_calm_architecture(architecturePath="architecture/mcp-proxmox-rest.calm.json")`
- `certify_11x_gate(project_path=".")`
