<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# 0001. Record Architecture Decisions and QA-11X Enterprise Governance

- **Date:** 2026-12-19
- **Status:** Accepted

## Context
`@sinfallas/mcp-proxmox-rest` (`tecno-consultores/mcp-proxmox-rest`) is the Proxmox VE + Proxmox Backup Server sibling of `@sinfallas/mcp-mikrotik-rest` within the Tecno Consultores `*-11x` ecosystem (`qa-11x`, `ops-11x`, `HostGrid`, `ansible-semaphore-compose`). Because this server interacts with live virtualization and backup infrastructure, it requires strict traceability, reproducible non-root verification, and zero-drift specification control from Day 1.

## Decision
1. Adopt **QA-11X v3.23** at **`enterprise`** tier (`stacks: ["node-backend"]`, `requireFeatureSpecs: true`, `specsDir: "docs/specs/features"`).
2. Implement the runtime in **TypeScript 5.9+ on Node.js `>= 20.19.0`** (`pnpm`, strict `tsc`, ESLint security/sonarjs, Vitest `>= 95%` coverage, Stryker `MSI >= 80%`) to preserve full architectural parity with `@sinfallas/mcp-mikrotik-rest`.
3. Maintain **English canonical** human documentation (`README.md`, `CHANGELOG.md`, `ROADMAP.md`, `TESTING.md`, `SECURITY.md`, architecture blueprint) with Spanish mirrors (`*.es.md`) for primary human guides, while keeping EARS feature specs (`docs/specs/features/*.spec.md`) in single-language English per `qa-11x-spec-driven`.
4. Record every significant design decision as an immutable ADR under `docs/adr/` and maintain a FINOS CALM trust-boundary model at `architecture/mcp-proxmox-rest.calm.json`.

## Consequences
- Every functional wave requires an approved EARS `REQ-NNN` feature specification before writing production code.
- All quality gates execute in serialized non-root ephemeral Docker containers (`Rule Zero`), and local commits follow `QA-GIT-GATE-01`.
