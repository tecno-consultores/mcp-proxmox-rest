<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# `@sinfallas/mcp-proxmox-rest`

> 🌐 **Language:** **English (Canonical)** · [🇪🇸 Leer en Español](README.es.md)

Zero-trust standalone Model Context Protocol (MCP) server and CLI lifecycle manager for **Proxmox VE 8.x/9.x** and **Proxmox Backup Server (PBS) 3.x/4.x** fleets over native HTTPS REST APIs (`/api2/json`) — **zero SSH**, **zero external databases**, **zero embedded Ansible**.

Architectural sibling of [`@sinfallas/mcp-mikrotik-rest`](https://github.com/tecno-consultores/mcp-mikrotik-rest), designed to interoperate cleanly with [`qa-11x`](https://github.com/tecno-consultores/qa-11x), [`ops-11x`](https://github.com/tecno-consultores/ops-11x), [`HostGrid`](https://github.com/tecno-consultores/HostGrid), and [`ansible-semaphore-compose`](https://github.com/tecno-consultores/ansible-semaphore-compose).

---

## Status (`v1.2.0` GA — QA-11X Enterprise Certified)

All `41` EARS requirements (`REQ-001..REQ-041`) and all **`28/28` live MCP tools** are implemented, wired to live PVE/PBS/PDM HTTPS REST collectors, official PVE/PBS `apidoc.js` + Admin Guide documentation grounding (with local-node air-gap support), default live Safe Mode callbacks, multi-tenant OIDC JWKS HTTP auth with OWASP OSHP headers & Prometheus RED `/metrics`, production CLI subcommands, and Official MCP Registry `server.json`, certified under QA-11X Enterprise (`84/84` tests across `21` suites, `99.89%` line / `97.87%` branch / `99.65%` function coverage, `81.14%` Stryker MSI, `0` ESLint warnings with `CC <= 5`, `0` STIG/OWASP findings, `0` Trivy HIGH/CRITICAL findings, and FINOS CALM `8/7/3` verified).

- **Live Technical Documentation (`docs-11x`):** [docs-11x.tecnoconsultores.net/proxmox-mcp/](https://docs-11x.tecnoconsultores.net/proxmox-mcp/) ([ES](https://docs-11x.tecnoconsultores.net/es/proxmox-mcp/))
- **Architecture Blueprint:** [docs/architecture/mcp-proxmox-rest-architecture.md](docs/architecture/mcp-proxmox-rest-architecture.md) ([ES](docs/architecture/mcp-proxmox-rest-architecture.es.md))
- **Approved Feature Specs (`41/41` `PASS`):**
  - [v010-foundation-security-and-clients.spec.md](docs/specs/features/v010-foundation-security-and-clients.spec.md) (`REQ-001..005`, `REQ-008`, `REQ-010`)
  - [v020-mcp-transport-rbac-and-profiles.spec.md](docs/specs/features/v020-mcp-transport-rbac-and-profiles.spec.md) (`REQ-006`, `REQ-007`, `REQ-009`)
  - [v025-ro-diagnostics-cis-cve-drift-migration.spec.md](docs/specs/features/v025-ro-diagnostics-cis-cve-drift-migration.spec.md) (`REQ-011..REQ-016`)
  - [v030-safemode-semaphore-sarif-and-cli.spec.md](docs/specs/features/v030-safemode-semaphore-sarif-and-cli.spec.md) (`REQ-017..REQ-020`)
  - [v101-live-runtime-collector-and-release.spec.md](docs/specs/features/v101-live-runtime-collector-and-release.spec.md) (`REQ-021..REQ-026`)
  - [v110-live-runtime-cli-oidc-pdm-and-registry.spec.md](docs/specs/features/v110-live-runtime-cli-oidc-pdm-and-registry.spec.md) (`REQ-027..REQ-032`)
  - [v120-proxmox-docs-grounding.spec.md](docs/specs/features/v120-proxmox-docs-grounding.spec.md) (`REQ-033..REQ-041`)
- **Production Deployment & MCP Registry (100% Local Docker):** [server.json](server.json) · [docker-compose.yml](docker-compose.yml) · [.env.example](.env.example) · [Dockerfile](Dockerfile) · [Local Docker Publisher](scripts/publicar-mcp.sh)
- **Master v1.0.0 Spec Index:** [docs/specs/features/v100-mcp-proxmox-rest-core.spec.md](docs/specs/features/v100-mcp-proxmox-rest-core.spec.md) (`SUPERSEDED` by Wave specs `v010`/`v020`/`v025`/`v030`)
- **FINOS CALM Trust-Boundary Model:** [architecture/mcp-proxmox-rest.calm.json](architecture/mcp-proxmox-rest.calm.json)
- **Architecture Decision Records:** [ADR-0001](docs/adr/0001-record-architecture-decisions.md) · [ADR-0002](docs/adr/0002-rest-only-core-and-optin-semaphore-connector.md)
- **Living Roadmap:** [ROADMAP.md](ROADMAP.md) ([ES](ROADMAP.es.md))
- **Security Policy:** [SECURITY.md](SECURITY.md) ([ES](SECURITY.es.md))
- **Testing Strategy:** [TESTING.md](TESTING.md) ([ES](TESTING.es.md))
- **Changelog:** [CHANGELOG.md](CHANGELOG.md) ([ES](CHANGELOG.es.md))

---

## v1.2.0 Capabilities

- **28 Intention-Oriented SRE Tools (`23` RO/plan/export + `5` opt-in fail-closed mutations)** across **5 scoped toolset profiles** (`full`, `sre-ro`, `secops-audit`, `pbs-backup`, `vmware-migration`).
- **Official Proxmox API & Admin Guide Grounding:** Zero-`eval` parser for PVE/PBS `apidoc.js` schemas (`486`/`255` paths), `24h` in-memory cache with in-flight coalescing, local PVE node `:8006/pve-docs/api-viewer/apidoc.js` air-gap fallback, and anti-SSRF HTML chapter extraction (`proxmox_search_docs`, `proxmox_get_doc_topic`).
- **Multi-Cluster Fleet Diagnostics:** Corosync quorum, Ceph/ZFS/SMART storage health, orphan disks, stale snapshots, N+1 HA failover headroom, and PBS RPO/verify coverage.
- **30-Directive PVE + PBS CIS/Hardening Audit & NVD CVE Intelligence:** Fail-closed on HTTP `403`, offline air-gap support (`PROXMOX_OFFLINE=true`), and Ed25519-signed configuration drift detection.
- **VMware → Proxmox Migration Readiness:** Pre/post migration verification (VirtIO/SCSI/EFI, VLAN/SDN, storage, guest-agent, initial PBS backup).
- **Triple-Lock Fail-Closed Safe Mode:** Protected-tag blocks (`prod`/`protected`/`quorum`), IaC/OpenTofu drift warnings with `bpg/proxmox` HCL export, pre-mutation snapshots, post-fix verification, and rollback receipts.
- **Opt-In Semaphore REST Connector:** Dispatch allowlisted curated templates on `ansible-semaphore-compose` over HTTPS REST (`--check` dry-run first) with zero SSH keys inside the MCP runtime.
- **Compliance Exports:** Local `0600` **SARIF 2.1.0** (`ops-11x`/`qa-11x-hub` compatible) + Ops/HostGrid Federation Bundle v1 with `.sha256` digest.

## License

MIT — Copyright (C) 2026 Tecno Consultores. See [LICENSE](LICENSE).
