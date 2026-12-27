<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# 🗺️ Living Roadmap — `@sinfallas/mcp-proxmox-rest`

> 🌐 **Language:** **English (Canonical)** · [🇪🇸 Leer en Español](ROADMAP.es.md)
>
> **Pattern A Policy (Living Roadmap):** track only active and planned milestones here. All `v1.0.0`, `v1.1.0`, `v1.2.0`, `v1.2.1`, `v2.0.0`, `v2.1.0`, `v2.2.0`, `v2.3.0`, `v2.3.1`, and **`v2.3.2`** milestones (**Waves 1–5 + `doctor --live` update check + curated Safe Mode v2 LXC/QEMU provisioning, LXC template cloning, firewall config-only rollback & P0 security hardening**, `REQ-001..REQ-105`) have completed QA-11X Enterprise certification and graduated into [`CHANGELOG.md`](CHANGELOG.md).

## Active & Planned Milestones (`v3.0.0`)

- **`v3.0.0` — Strict Fail-Closed Breaking Hardening, Domain Redesign & Real-World Testing Pyramid:** Planned next major release covering stateless HTTP `code-only` enforcement (`Origin` validation, `EXIT_CONFIG`), `PlanStore` v3 (`proxmox:mutate` scope, `principalId` binding, 128-bit approval codes, 3-attempt lockout), mandatory `target_id` on Semaphore `apply`, `PROXMOX_BASELINE_DIR` + wired Ed25519 verification, strict fail-closed env parsing, corporate private CA (`tls_ca_file`), `node:24-slim` pinned Dockerfile runtime + Node 20/22 CI matrix, NVD v2.0 + `dpkg` comparator, clean PDM RO routing, segmented fail-loud multi-node collectors, and expanded 4-layer real-world test pyramid & sharded Stryker (~28 critical modules). Requires approved EARS feature specification under [`docs/specs/features/`](docs/specs/features/) prior to implementation.
