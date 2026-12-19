<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# 🛡️ Testing Strategy & Scoreboard (`TESTING.md`) — `@sinfallas/mcp-proxmox-rest`

> 🌐 **Language:** **English (Canonical)** · [🇪🇸 Leer en Español](TESTING.es.md)

- **QA-11X Tier:** `enterprise`
- **Target Stack:** `node-backend` (TypeScript 5.9+, Node.js `>= 20.19.0`, `pnpm`, Vitest, Stryker, ESLint security/sonarjs)
- **Rule Zero:** All tests, linters, mutation runs, and static scanners execute inside serialized non-root ephemeral Docker containers (`--rm --restart=no --cap-drop=ALL --network none`).

## Verification Matrix (Target v1.0.0)

| Layer / Invariant | Tooling / Gate | Minimum Threshold | Current Status |
| :--- | :--- | :--- | :--- |
| Static & SAST | ESLint (`security`, `sonarjs`), `tsc --noEmit`, `audit_security_stig_owasp` | `0` warnings, `0` CRITICAL/HIGH | 📋 Spec Phase |
| Complexity | `sonarjs` / `gocyclo` equivalent | `CC <= 5`, Cognitive `<= 15` | 📋 Spec Phase |
| Unit & Branch Coverage | Vitest + `@vitest/coverage-v8` | `>= 95%` lines & branches | 📋 Spec Phase |
| Mutation Testing | Stryker (`@stryker-mutator/vitest-runner`) | `MSI >= 80%` | 📋 Spec Phase |
| MCP SDK Contract (`QA-CONTRACT-SDK-01`) | Real `InMemoryTransport` + MCP `Client` | `100%` of `26` tools + `5` profiles | 📋 Spec Phase |
| CLI Anti-Hang (`QA-CLI-TTY-01`) | Bare TTY spawn test | Help output + `exit(0)` in `<= 5s` | 📋 Spec Phase |
| Mock Parity (`QA-MOCK-PARITY-01`) | Sanitized live PVE 8/9 + PBS 3/4 + Semaphore JSON fixtures | Zero schema drift | 📋 Spec Phase |
| Spec Conformance & Architecture | `verify_spec_conformance.py`, `validate_calm_architecture`, `certify_11x_gate` | `100%` `MUST` REQs `PASS` before code release | ✅ CALM Validated (`DRAFT` Spec) |

## Verification Commands (Post-Scaffold)

- `run_ephemeral_qa(stage="lint")`
- `run_ephemeral_qa(stage="unit")`
- `run_ephemeral_qa(stage="mutation")`
- `validate_calm_architecture(architecturePath="architecture/mcp-proxmox-rest.calm.json")`
- `certify_11x_gate(project_path=".")`
