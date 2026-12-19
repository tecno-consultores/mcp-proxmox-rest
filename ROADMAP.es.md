<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# 🗺️ Roadmap Vivo — `@sinfallas/mcp-proxmox-rest`

> 🌐 **Idioma:** [🇺🇸 English (Canónico)](ROADMAP.md) · **Español (Espejo)**
>
> **Política Patrón A (Roadmap Vivo):** registra únicamente hitos activos y planificados. El Milestone 1 completado se graduó en [`CHANGELOG.es.md`](CHANGELOG.es.md).

| Hito | Alcance | Prioridad | Estado | Progreso |
| :--- | :--- | :--- | :--- | :--- |
| **Milestone 2** | Runtime Core, Capa de Seguridad, Clientes PVE/PBS y 21 Tools RO | Alta | 🚧 En Progreso | `33%` |
| **Milestone 3** | Mutaciones Safe Mode (`5`), Conector REST Semaphore y Exportación SARIF | Alta | ⏳ Planificado | `0%` |
| **Milestone 4** | Ciclo de Vida CLI (`9` Subcomandos), Skill y Certificación QA-11X v1.0.0 | Alta | ⏳ Planificado | `0%` |

## 🚧 Milestone 2: Runtime Core, Capa de Seguridad, Clientes PVE/PBS y 21 Tools RO
- [x] Oleada 1 (`v0.1.0`): base TypeScript ESM (`pnpm`), Docker QA Rule Zero, inventario `0600` con secretos por variable de entorno, guardia symlink/permisos, SSRF/CIDR + TLS TOFU pinning, redactor recursivo de `34` patrones, circuit breaker por destino, cliente HTTPS REST PVE/PBS y anti-bloqueo CLI TTY (`REQ-001..005`, `REQ-008`, `REQ-010`).
- [ ] Oleada 2A: Streamable HTTP stateless + RBAC/JWT (`ES256`/`RS256`) + 5 perfiles + validador Zod (`REQ-006..007`, `REQ-009`).
- [ ] Oleada 2B: Implementar las 21 tools RO/plan/export — diagnóstico 360 multi-clúster, Ceph/ZFS/SMART, PBS, benchmark CIS de 30 directivas, CVEs NVD/offline, drift Ed25519, blast-radius, auditoría VMware→PVE y exportador de bundles (`REQ-011..016`).

## ⏳ Milestone 3: Mutaciones Safe Mode (`5`), Conector REST Semaphore y Exportación SARIF
- [ ] Implementar motor de mutación *fail-closed* con triple bloqueo Safe Mode (`proxmox_apply_planned_change`, `proxmox_manage_snapshot`, `proxmox_trigger_backup_or_verify`, `proxmox_live_migrate_workload`) con bloqueo por tags, aviso IaC, snapshots previos y rollback (`REQ-017`, `REQ-018`).
- [ ] Implementar conector REST HTTPS opt-in hacia `ansible-semaphore-compose` (`proxmox_semaphore_list_templates`, `proxmox_semaphore_run_template`) con *allowlist* y `--check` obligatorio (`REQ-019`).
- [ ] Implementar exportación local `0600` SARIF 2.1.0 + Bundle de Federación Ops/HostGrid v1 con `.sha256` (`REQ-020`).

## ⏳ Milestone 4: Ciclo de Vida CLI (`9` Subcomandos), Skill y Certificación QA-11X v1.0.0
- [ ] Implementar los 9 subcomandos CLI (`serve`, `doctor`, `init-inventory`, `install-skill`, `mcp-config`, `export-compliance`, `completion`, `upgrade`, `uninstall`) con protección `QA-CLI-TTY-01` y `assets/SKILL.md`.
- [ ] Superar certificación completa Rule Zero Docker QA (`>= 95%` cobertura, `CC <= 5`, `MSI >= 80%`, `QA-CONTRACT-SDK-01`, `QA-MOCK-PARITY-01`, `verify_spec_conformance.py`, `certify_11x_gate`).
