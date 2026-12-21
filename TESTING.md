<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# 🛡️ Testing Strategy & Scoreboard (`TESTING.md`) — `@sinfallas/mcp-proxmox-rest`

> 🌐 **Language:** **English (Canonical)** · [🇪🇸 Leer en Español](TESTING.es.md)

- **QA-11X Tier:** `enterprise`
- **Target Stack:** `node-backend` (TypeScript 5.9+, Node.js `>= 20.19.0`, `pnpm`, Vitest, Stryker, ESLint security/sonarjs)
- **Rule Zero:** All tests, linters, mutation runs, and static scanners execute inside serialized non-root ephemeral Docker containers (`--rm --restart=no --cap-drop=ALL --network none`).

## Verification Matrix (Release `v1.2.0` GA Certified)

| Layer / Invariant | Tooling / Gate | Minimum Threshold | Current Status |
| :--- | :--- | :--- | :--- |
| L01 Static & SAST | ESLint (`security`, `sonarjs`), `tsc --noEmit`, Trivy offline, STIG/OWASP | `0` warnings, `0` CRITICAL/HIGH/MEDIUM | ✅ PASS (`0` ESLint, `0` Trivy, `0` STIG/OWASP incl. `SEC-08` OSHP) |
| L02 Complexity & Types | `tsc --noEmit` (`strict: true`), ESLint `CC <= 5` & cognitive `<= 5` | `CC <= 5`, Cognitive `<= 5` | ✅ PASS (all `40` `src/*.ts` enforced) |
| L03 Unit & Branch Coverage | Vitest + `@vitest/coverage-v8` (`perFile: true`, `*.test.ts` + `*.unit.ts`) | `>= 95%` lines & branches | ✅ PASS (`84/84` across `21` suites, `99.89%` lines, `97.87%` branches, `99.65%` funcs) |
| L05 MCP SDK Contract (`QA-CONTRACT-SDK-01`) | Real `InMemoryTransport` + `Client` + Live `serve --http` (PEM & OIDC JWKS) | `28/28` wired tools + `5` profiles + HTTP `401/403/200` | ✅ PASS (`tests/serverContract.test.ts`, `tests/httpTransport.test.ts`, `tests/liveRuntime.test.ts`, `tests/docsGrounding.unit.ts`) |
| L08 Mutation Testing | Stryker (`@stryker-mutator/vitest-runner`) | `MSI >= 80%` | ✅ PASS (`81.14%` MSI across `39` mutated files; `docsGrounding` `83.63%`, `httpTransport` `81.48%`, `externalFetch` `79.62%`/`80.49%` cov) |
| L12 Chaos & RED Telemetry | `docker-compose.chaos.yml` (`make qa-chaos`), Prometheus `GET /metrics` | RED metrics + fault/breaker resilience | ✅ PASS (`tests/trimodalAndChaos.unit.ts`, `/metrics` `0.0.4` + 503 storm breaker recovery) |
| L13 Trimodal, Adversarial & `--prod` Smoke | `tests/fixtures/trimodalFixtures.ts`, `tests/adversarialSecurity.unit.ts`, `make qa-pack` | Virgin/Nominal/Degraded + zero `devDependencies` leak | ✅ PASS (`tests/trimodalAndChaos.unit.ts`, `tests/adversarialSecurity.unit.ts`, isolated `--prod` `.tgz` smoke) |
| CLI Anti-Hang (`QA-CLI-TTY-01`) | `tests/cli.test.ts` + `tests/v110Features.test.ts` + `dist/cli.js` smoke | Help output + `exit(0)` in `<= 5s` | ✅ PASS (`< 50ms`, `doctor --live` + `docs_reachable`, live `export-compliance`, `SKILL.md`) |
| AST Graph, Spec & CALM | `./scripts/actualizar-grafos-graphify.sh`, `.agents/boundaries.json`, `validate_calm_architecture`, `certify_11x_gate` | `100%` active `MUST` REQs `PASS` | ✅ PASS (`41/41` `v1.2.0` REQs `PASS`, CALM `8/7/3` `v1.2.0`, Graphify AST synced) |

## Verification Commands (Zero Host `make` — Docker Only)

- `./scripts/qa.sh all` (`lint`, `format`, `unit`, `chaos`, `pack`)
- `./scripts/qa.sh mutation`
- `./scripts/qa.sh security`
- `./scripts/actualizar-grafos-graphify.sh`
- `./scripts/publicar-mcp.sh --dry-run --registry`
- `validate_calm_architecture(architecturePath="architecture/mcp-proxmox-rest.calm.json")`
- `certify_11x_gate(project_path=".")`
