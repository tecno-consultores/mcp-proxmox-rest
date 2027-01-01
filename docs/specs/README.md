<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# EARS Feature Specifications Index (`docs/specs/`)

This directory holds the Spec-Driven Development (SDD/EARS) feature specifications for **`@sinfallas/mcp-proxmox-rest`**.

## Specification Lifecycle

| Header | Meaning |
| :--- | :--- |
| `Status: DRAFT` | Initial specification drafted for review; not yet authorized for implementation. |
| `Status: APPROVED` | Approved by the operator (`Lifecycle: IMPLEMENTED` once all `MUST` REQs pass QA-11X Enterprise certification). |
| `Status: SUPERSEDED` | Replaced by a newer specification or ADR (retained for historical traceability). |

## Specifications Catalog

| Spec-ID | File | Release | Status | Requirements |
| :--- | :--- | :---: | :---: | :--- |
| `SPEC-MCP-PROXMOX-REST-V1` | [v100-mcp-proxmox-rest-core.spec.md](features/v100-mcp-proxmox-rest-core.spec.md) | `v1.0.0` | `SUPERSEDED` | Master index superseded by Wave specs `v010`..`v030` |
| `SPEC-V010-FOUNDATION` | [v010-foundation-security-and-clients.spec.md](features/v010-foundation-security-and-clients.spec.md) | `v0.1.0` | `IMPLEMENTED` | `REQ-001..005`, `REQ-008`, `REQ-010` |
| `SPEC-V020-MCP-TRANSPORT-RBAC` | [v020-mcp-transport-rbac-and-profiles.spec.md](features/v020-mcp-transport-rbac-and-profiles.spec.md) | `v0.2.0` | `IMPLEMENTED` | `REQ-006` (superseded by `REQ-035`), `REQ-007`, `REQ-009` |
| `SPEC-V025-DIAGNOSTICS-AUDIT` | [v025-ro-diagnostics-cis-cve-drift-migration.spec.md](features/v025-ro-diagnostics-cis-cve-drift-migration.spec.md) | `v0.2.5` | `IMPLEMENTED` | `REQ-011..REQ-016` |
| `SPEC-V030-SAFEMODE-SEMAPHORE-SARIF-CLI` | [v030-safemode-semaphore-sarif-and-cli.spec.md](features/v030-safemode-semaphore-sarif-and-cli.spec.md) | `v1.0.0` | `IMPLEMENTED` | `REQ-017..REQ-020` |
| `SPEC-V101-LIVE-RUNTIME` | [v101-live-runtime-collector-and-release.spec.md](features/v101-live-runtime-collector-and-release.spec.md) | `v1.0.0` | `IMPLEMENTED` | `REQ-021..REQ-026` (`REQ-025` CI deploy superseded by [ADR-0006](../adr/0006-local-docker-publishing-only.md) / `REQ-032`) |
| `SPEC-V110-PRODUCTION-RUNTIME` | [v110-live-runtime-cli-oidc-pdm-and-registry.spec.md](features/v110-live-runtime-cli-oidc-pdm-and-registry.spec.md) | `v1.1.0` | `IMPLEMENTED` | `REQ-027..REQ-032` |
| `SPEC-V120-PROXMOX-DOCS-AND-QA11X` | [v120-proxmox-docs-grounding.spec.md](features/v120-proxmox-docs-grounding.spec.md) | `v1.2.0` | `IMPLEMENTED` | `REQ-033..REQ-041` |
| `SPEC-V121-OLA0-HARDENING` | [v121-ola0-hardening-and-full-pyramid.spec.md](features/v121-ola0-hardening-and-full-pyramid.spec.md) | `v1.2.1` | `IMPLEMENTED` | `REQ-042..REQ-048` |
| `SPEC-V200-PARITY-SAFEMODE-V2` | [v200-real-world-parity-and-safe-mode-v2.spec.md](features/v200-real-world-parity-and-safe-mode-v2.spec.md) | `v2.0.0` | `IMPLEMENTED` | `REQ-049..REQ-080` |
| `SPEC-V210-DOCTOR-UPDATE-CHECK` | [v210-doctor-update-check.spec.md](features/v210-doctor-update-check.spec.md) | `v2.1.0` | `IMPLEMENTED` | `REQ-081..REQ-082` |
| `SPEC-V220-CURATED-GUEST-PROVISIONING` | [v220-curated-guest-provisioning.spec.md](features/v220-curated-guest-provisioning.spec.md) | `v2.2.0` | `IMPLEMENTED` | `REQ-083..REQ-088` |
| `SPEC-V230-REAL-WORLD-HARDENING-AND-LXC-CLONE` | [v230-real-world-hardening-and-lxc-clone.spec.md](features/v230-real-world-hardening-and-lxc-clone.spec.md) | `v2.3.0` | `IMPLEMENTED` | `REQ-089..REQ-094` |
| `SPEC-V231-SAFEMODE-FIREWALL-RULES-FALLBACK` | [v231-safe-mode-firewall-rules-fallback.spec.md](features/v231-safe-mode-firewall-rules-fallback.spec.md) | `v2.3.1` | `IMPLEMENTED` | `REQ-095..REQ-097` |
| `SPEC-V232-P0-SECURITY-AND-SAFEMODE-HARDENING` | [v232-p0-security-and-safemode-hardening.spec.md](features/v232-p0-security-and-safemode-hardening.spec.md) | `v2.3.2` | `IMPLEMENTED` | `REQ-098..REQ-105` |
| `SPEC-V300-FAIL-CLOSED-HARDENING-AND-REAL-WORLD-PYRAMID` | [v300-fail-closed-hardening-and-real-world-pyramid.spec.md](features/v300-fail-closed-hardening-and-real-world-pyramid.spec.md) | `v3.0.0` | `IMPLEMENTED` | `REQ-106..REQ-123` |
| `SPEC-V310-PDM-GA-FEDERATION` | [v310-pdm-ga-federation.spec.md](features/v310-pdm-ga-federation.spec.md) | `v3.1.0` | `IMPLEMENTED` | `REQ-124..REQ-126` |
| `SPEC-V320-GUEST-BLUEPRINTS-AND-PREDELETE-TOMBSTONES` | [v320-guest-blueprints-and-predelete-tombstones.spec.md](features/v320-guest-blueprints-and-predelete-tombstones.spec.md) | `v3.2.0` | `IMPLEMENTED` | `REQ-127..REQ-135` |
