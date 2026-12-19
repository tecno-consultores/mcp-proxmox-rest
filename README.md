<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# `@sinfallas/mcp-proxmox-rest`

> 🌐 **Language:** **English (Canonical)** · [🇪🇸 Leer en Español](README.es.md)

Zero-trust standalone Model Context Protocol (MCP) server and CLI lifecycle manager for **Proxmox VE 8.x/9.x** and **Proxmox Backup Server (PBS) 3.x/4.x** fleets over native HTTPS REST APIs (`/api2/json`) — **zero SSH**, **zero external databases**, **zero embedded Ansible**.

Architectural sibling of [`@sinfallas/mcp-mikrotik-rest`](https://github.com/tecno-consultores/mcp-mikrotik-rest), designed to interoperate cleanly with [`qa-11x`](https://github.com/tecno-consultores/qa-11x), [`ops-11x`](https://github.com/tecno-consultores/ops-11x), [`HostGrid`](https://github.com/tecno-consultores/HostGrid), and [`ansible-semaphore-compose`](https://github.com/tecno-consultores/ansible-semaphore-compose).

---

## Status (`v0.1.0` — Wave 1 Foundation Certified)

Wave 1 (`SPEC-V010-FOUNDATION`: `REQ-001..005`, `REQ-008`, `REQ-010`) is implemented and certified under QA-11X Enterprise (`26/26` unit tests, `100%` line / `99.06%` branch coverage, `93.56%` Stryker MSI, `0` ESLint warnings, `0` Trivy HIGH/CRITICAL findings).

- **Architecture Blueprint:** [docs/architecture/mcp-proxmox-rest-architecture.md](docs/architecture/mcp-proxmox-rest-architecture.md) ([ES](docs/architecture/mcp-proxmox-rest-architecture.es.md))
- **Active Approved Wave 1 Spec:** [docs/specs/features/v010-foundation-security-and-clients.spec.md](docs/specs/features/v010-foundation-security-and-clients.spec.md) (`7/7` `PASS`)
- **Master v1.0.0 Spec Index:** [docs/specs/features/v100-mcp-proxmox-rest-core.spec.md](docs/specs/features/v100-mcp-proxmox-rest-core.spec.md) (`SUPERSEDED` by Wave specs `v010`/`v020`/`v030`)
- **FINOS CALM Trust-Boundary Model:** [architecture/mcp-proxmox-rest.calm.json](architecture/mcp-proxmox-rest.calm.json)
- **Architecture Decision Records:** [ADR-0001](docs/adr/0001-record-architecture-decisions.md) · [ADR-0002](docs/adr/0002-rest-only-core-and-optin-semaphore-connector.md)
- **Living Roadmap:** [ROADMAP.md](ROADMAP.md) ([ES](ROADMAP.es.md))
- **Security Policy:** [SECURITY.md](SECURITY.md) ([ES](SECURITY.es.md))
- **Testing Strategy:** [TESTING.md](TESTING.md) ([ES](TESTING.es.md))
- **Changelog:** [CHANGELOG.md](CHANGELOG.md) ([ES](CHANGELOG.es.md))

---

## Planned v1.0.0 Highlights

- **26 Intention-Oriented SRE Tools (`21` RO/plan/export + `5` opt-in fail-closed mutations)** across **5 scoped toolset profiles** (`full`, `sre-ro`, `secops-audit`, `pbs-backup`, `vmware-migration`).
- **Multi-Cluster Fleet Diagnostics:** Corosync quorum, Ceph/ZFS/SMART storage health, orphan disks, stale snapshots, N+1 HA failover headroom, and PBS RPO/verify coverage.
- **30-Directive PVE + PBS CIS/Hardening Audit & NVD CVE Intelligence:** Fail-closed on HTTP `403`, offline air-gap support (`PROXMOX_OFFLINE=true`), and Ed25519-signed configuration drift detection.
- **VMware → Proxmox Migration Readiness:** Pre/post migration verification (VirtIO/SCSI/EFI, VLAN/SDN, storage, guest-agent, initial PBS backup).
- **Triple-Lock Fail-Closed Safe Mode:** Protected-tag blocks (`prod`/`protected`/`quorum`), IaC/OpenTofu drift warnings with `bpg/proxmox` HCL export, pre-mutation snapshots, post-fix verification, and rollback receipts.
- **Opt-In Semaphore REST Connector:** Dispatch allowlisted curated templates on `ansible-semaphore-compose` over HTTPS REST (`--check` dry-run first) with zero SSH keys inside the MCP runtime.
- **Compliance Exports:** Local `0600` **SARIF 2.1.0** (`ops-11x`/`qa-11x-hub` compatible) + Ops/HostGrid Federation Bundle v1 with `.sha256` digest.

## License

MIT — Copyright (C) 2026 Tecno Consultores. See [LICENSE](LICENSE).
