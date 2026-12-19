<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# `@sinfallas/mcp-proxmox-rest`

> 🌐 **Idioma:** [🇺🇸 English (Canónico)](README.md) · **Español (Espejo)**

Servidor Model Context Protocol (MCP) standalone *zero-trust* y gestor CLI de ciclo de vida para flotas **Proxmox VE 8.x/9.x** y **Proxmox Backup Server (PBS) 3.x/4.x** sobre sus APIs HTTPS REST nativas (`/api2/json`) — **cero SSH**, **cero bases de datos externas**, **cero Ansible embebido**.

Gemelo arquitectónico de [`@sinfallas/mcp-mikrotik-rest`](https://github.com/tecno-consultores/mcp-mikrotik-rest), diseñado para interoperar sin solapamientos con [`qa-11x`](https://github.com/tecno-consultores/qa-11x), [`ops-11x`](https://github.com/tecno-consultores/ops-11x), [`HostGrid`](https://github.com/tecno-consultores/HostGrid) y [`ansible-semaphore-compose`](https://github.com/tecno-consultores/ansible-semaphore-compose).

---

## Estado (`v0.1.0` — Oleada 1 Base Certificada)

La Oleada 1 (`SPEC-V010-FOUNDATION`: `REQ-001..005`, `REQ-008`, `REQ-010`) está implementada y certificada bajo QA-11X Enterprise (`26/26` pruebas unitarias, `100%` cobertura de líneas / `99.06%` ramas, `93.56%` Stryker MSI, `0` warnings ESLint, `0` hallazgos Trivy HIGH/CRITICAL).

- **Blueprint Arquitectónico:** [docs/architecture/mcp-proxmox-rest-architecture.es.md](docs/architecture/mcp-proxmox-rest-architecture.es.md) ([EN](docs/architecture/mcp-proxmox-rest-architecture.md))
- **Spec Aprobada Oleada 1:** [docs/specs/features/v010-foundation-security-and-clients.spec.md](docs/specs/features/v010-foundation-security-and-clients.spec.md) (`7/7` `PASS`)
- **Índice Maestro v1.0.0:** [docs/specs/features/v100-mcp-proxmox-rest-core.spec.md](docs/specs/features/v100-mcp-proxmox-rest-core.spec.md) (`SUPERSEDED` por oleadas `v010`/`v020`/`v030`)
- **Modelo FINOS CALM:** [architecture/mcp-proxmox-rest.calm.json](architecture/mcp-proxmox-rest.calm.json)
- **ADRs:** [ADR-0001](docs/adr/0001-record-architecture-decisions.md) · [ADR-0002](docs/adr/0002-rest-only-core-and-optin-semaphore-connector.md)
- **Roadmap Vivo:** [ROADMAP.es.md](ROADMAP.es.md) ([EN](ROADMAP.md))
- **Política de Seguridad:** [SECURITY.es.md](SECURITY.es.md) ([EN](SECURITY.md))
- **Estrategia de Pruebas:** [TESTING.es.md](TESTING.es.md) ([EN](TESTING.md))
- **Changelog:** [CHANGELOG.es.md](CHANGELOG.es.md) ([EN](CHANGELOG.md))

---

## Capacidades Planificadas para `v1.0.0`

- **26 Tools SRE orientadas a intención (`21` RO/plan/export + `5` mutaciones *opt-in fail-closed*)** organizadas en **5 perfiles** (`full`, `sre-ro`, `secops-audit`, `pbs-backup`, `vmware-migration`).
- **Diagnóstico de Flota Multi-Clúster:** quorum Corosync, salud Ceph/ZFS/SMART, discos huérfanos, snapshots vencidos, margen HA N+1 y cobertura real RPO/verify en PBS.
- **Benchmark CIS/Hardening PVE + PBS (30 directivas) e Inteligencia CVE NVD:** *fail-closed* en HTTP `403`, soporte *air-gap* (`PROXMOX_OFFLINE=true`) y detección de *drift* firmada con Ed25519.
- **Auditoría de Migración VMware → Proxmox:** validación pre/post migración (VirtIO/SCSI/EFI, VLAN/SDN, storage, guest-agent, primer backup PBS).
- **Safe Mode con Triple Bloqueo:** protección por tags (`prod`/`protected`/`quorum`), avisos de *drift* IaC/OpenTofu con snippets HCL `bpg/proxmox`, snapshot previo, verificación post-fix y recibo de rollback.
- **Conector REST Opcional a Semaphore:** dispara templates curados en *allowlist* en `ansible-semaphore-compose` por HTTPS REST (`--check` primero) sin llaves SSH dentro del MCP.
- **Exportación de Cumplimiento:** **SARIF 2.1.0** local `0600` (compatible con `ops-11x`/`qa-11x-hub`) + Bundle de Federación Ops/HostGrid v1 con `.sha256`.

## Licencia

MIT — Copyright (C) 2026 Tecno Consultores. Ver [LICENSE](LICENSE).
