<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# 🗺️ Roadmap Vivo — `@sinfallas/mcp-proxmox-rest`

> 🌐 **Idioma:** [🇺🇸 English (Canónico)](ROADMAP.md) · **Español (Espejo)**
>
> **Política Patrón A (Roadmap Vivo):** registra únicamente hitos activos y planificados. Los Milestones 1 y 2 completados se graduaron en [`CHANGELOG.es.md`](CHANGELOG.es.md).

| Hito | Alcance | Prioridad | Estado | Progreso |
| :--- | :--- | :--- | :--- | :--- |
| **Milestone 3** | Mutaciones Safe Mode (`5`), Conector REST Semaphore y Exportación SARIF | Alta | ⏳ Planificado | `0%` |
| **Milestone 4** | Ciclo de Vida CLI (`9` Subcomandos), Skill y Certificación QA-11X v1.0.0 | Alta | ⏳ Planificado | `0%` |

## ⏳ Milestone 3: Mutaciones Safe Mode (`5`), Conector REST Semaphore y Exportación SARIF
- [ ] Implementar motor de mutación *fail-closed* con triple bloqueo Safe Mode (`proxmox_apply_planned_change`, `proxmox_manage_snapshot`, `proxmox_trigger_backup_or_verify`, `proxmox_live_migrate_workload`) con bloqueo por tags, aviso IaC, snapshots previos y rollback (`REQ-017`, `REQ-018`).
- [ ] Implementar conector REST HTTPS opt-in hacia `ansible-semaphore-compose` (`proxmox_semaphore_list_templates`, `proxmox_semaphore_run_template`) con *allowlist* y `--check` obligatorio (`REQ-019`).
- [ ] Implementar exportación local `0600` SARIF 2.1.0 + Bundle de Federación Ops/HostGrid v1 con `.sha256` (`REQ-020`).

## ⏳ Milestone 4: Ciclo de Vida CLI (`9` Subcomandos), Skill y Certificación QA-11X v1.0.0
- [ ] Implementar los 9 subcomandos CLI (`serve`, `doctor`, `init-inventory`, `install-skill`, `mcp-config`, `export-compliance`, `completion`, `upgrade`, `uninstall`) con protección `QA-CLI-TTY-01` y `assets/SKILL.md`.
- [ ] Superar certificación completa Rule Zero Docker QA (`>= 95%` cobertura, `CC <= 5`, `MSI >= 80%`, `QA-CONTRACT-SDK-01`, `QA-MOCK-PARITY-01`, `verify_spec_conformance.py`, `certify_11x_gate`).
