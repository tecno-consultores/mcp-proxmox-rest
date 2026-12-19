<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# 🗺️ Living Roadmap — `@sinfallas/mcp-proxmox-rest`

> 🌐 **Language:** **English (Canonical)** · [🇪🇸 Leer en Español](ROADMAP.es.md)
>
> **Pattern A Policy (Living Roadmap):** track only active and planned milestones here. Completed Milestones 1 and 2 have graduated into [`CHANGELOG.md`](CHANGELOG.md).

| Milestone | Scope | Priority | Status | Progress |
| :--- | :--- | :--- | :--- | :--- |
| **Milestone 3** | Safe Mode Mutations (`5`), Semaphore REST Connector & SARIF Export | High | ⏳ Planned | `0%` |
| **Milestone 4** | CLI Lifecycle (`9` Subcommands), Skill Bundle & QA-11X v1.0.0 Certification | High | ⏳ Planned | `0%` |

## ⏳ Milestone 3: Safe Mode Mutations (`5`), Semaphore REST Connector & SARIF Export
- [ ] Implement triple-lock fail-closed Safe Mode mutation engine (`proxmox_apply_planned_change`, `proxmox_manage_snapshot`, `proxmox_trigger_backup_or_verify`, `proxmox_live_migrate_workload`) with protected-tag locks, IaC drift guard, pre-change snapshots, and rollback (`REQ-017`, `REQ-018`).
- [ ] Implement opt-in HTTPS REST connector to `ansible-semaphore-compose` (`proxmox_semaphore_list_templates`, `proxmox_semaphore_run_template`) with template allowlist and mandatory `--check` dry-run (`REQ-019`).
- [ ] Implement local `0600` SARIF 2.1.0 + Ops/HostGrid Federation Bundle v1 export with `.sha256` sidecar (`REQ-020`).

## ⏳ Milestone 4: CLI Lifecycle (`9` Subcommands), Skill Bundle & QA-11X v1.0.0 Certification
- [ ] Implement all 9 CLI subcommands (`serve`, `doctor`, `init-inventory`, `install-skill`, `mcp-config`, `export-compliance`, `completion`, `upgrade`, `uninstall`) with `QA-CLI-TTY-01` anti-hang protection and `assets/SKILL.md`.
- [ ] Pass full Rule Zero Docker QA (`>= 95%` coverage, `CC <= 5`, `MSI >= 80%`, `QA-CONTRACT-SDK-01`, `QA-MOCK-PARITY-01`, `verify_spec_conformance.py`, `certify_11x_gate`).
