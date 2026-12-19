<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# 🗺️ Living Roadmap — `@sinfallas/mcp-proxmox-rest`

> 🌐 **Language:** **English (Canonical)** · [🇪🇸 Leer en Español](ROADMAP.es.md)
>
> **Pattern A Policy (Living Roadmap):** track only active and planned milestones here. Once a milestone reaches `100%`, summarize user-facing changes under `## [Unreleased]` in [`CHANGELOG.md`](CHANGELOG.md) and remove it from this file (`verify_roadmap_consistency.py --graduate <N> --apply`).

| Milestone | Scope | Priority | Status | Progress |
| :--- | :--- | :--- | :--- | :--- |
| **Milestone 1** | QA-11X Enterprise Baseline, Architecture & EARS v1 Spec | High | 🚧 In Progress | `75%` |
| **Milestone 2** | Core Runtime, Security Layer, PVE/PBS Clients & 21 RO Tools | High | ⏳ Planned | `0%` |
| **Milestone 3** | Safe Mode Mutations (`5`), Semaphore REST Connector & SARIF Export | High | ⏳ Planned | `0%` |
| **Milestone 4** | CLI Lifecycle (`9` Subcommands), Skill Bundle & QA-11X v1.0.0 Certification | High | ⏳ Planned | `0%` |

## 🚧 Milestone 1: QA-11X Enterprise Baseline, Architecture & EARS v1 Spec
- [x] Configure `enterprise` tier in `.qa-11x.json`, `AGENTS.md` Thin-Repo connector, and `.gitignore` hygiene.
- [x] Author FINOS CALM trust-boundary model (`architecture/mcp-proxmox-rest.calm.json`) and ADRs (`0001`, `0002`).
- [x] Author bilingual architecture blueprint (`docs/architecture/mcp-proxmox-rest-architecture.{md,es.md}`) and `DRAFT` EARS v1 spec (`docs/specs/features/v100-mcp-proxmox-rest-core.spec.md`).
- [ ] Obtain human approval to promote `SPEC-MCP-PROXMOX-REST-V1` from `DRAFT` to `APPROVED` and bootstrap Rule Zero Docker QA (`package.json`, `docker-compose.qa.yml`, `Makefile`, `lefthook.yml`).

## ⏳ Milestone 2: Core Runtime, Security Layer, PVE/PBS Clients & 21 RO Tools
- [ ] Implement TypeScript ESM scaffold (`pnpm`), split-credential `0600` inventory, SSRF/CIDR guard, TLS TOFU pinning, recursive redactor (`>= 28` rules), and per-target circuit breakers (`REQ-001..005`, `REQ-010`).
- [ ] Implement Stateless Streamable HTTP + RBAC/JWT (`ES256`/`RS256`) + 5 scoped toolset profiles + Zod `outputValidator` (`REQ-006..009`).
- [ ] Implement all 21 RO/plan/export tools: multi-cluster 360 diagnostics, Ceph/ZFS/SMART, PBS audit, 30-directive CIS benchmark, NVD/offline CVE matcher, Ed25519 drift, blast-radius, VMware migration audit, and remediation bundle exporter (`REQ-011..016`).

## ⏳ Milestone 3: Safe Mode Mutations (`5`), Semaphore REST Connector & SARIF Export
- [ ] Implement triple-lock fail-closed Safe Mode mutation engine (`proxmox_apply_planned_change`, `proxmox_manage_snapshot`, `proxmox_trigger_backup_or_verify`, `proxmox_live_migrate_workload`) with protected-tag locks, IaC drift guard, pre-change snapshots, and rollback (`REQ-017`, `REQ-018`).
- [ ] Implement opt-in HTTPS REST connector to `ansible-semaphore-compose` (`proxmox_semaphore_list_templates`, `proxmox_semaphore_run_template`) with template allowlist and mandatory `--check` dry-run (`REQ-019`).
- [ ] Implement local `0600` SARIF 2.1.0 + Ops/HostGrid Federation Bundle v1 export with `.sha256` sidecar (`REQ-020`).

## ⏳ Milestone 4: CLI Lifecycle (`9` Subcommands), Skill Bundle & QA-11X v1.0.0 Certification
- [ ] Implement all 9 CLI subcommands (`serve`, `doctor`, `init-inventory`, `install-skill`, `mcp-config`, `export-compliance`, `completion`, `upgrade`, `uninstall`) with `QA-CLI-TTY-01` anti-hang protection and `assets/SKILL.md`.
- [ ] Pass full Rule Zero Docker QA (`>= 95%` coverage, `CC <= 5`, `MSI >= 80%`, `QA-CONTRACT-SDK-01`, `QA-MOCK-PARITY-01`, `verify_spec_conformance.py`, `certify_11x_gate`).
