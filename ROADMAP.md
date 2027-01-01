<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# 🗺️ Living Roadmap — `@sinfallas/mcp-proxmox-rest`

> 🌐 **Language:** **English (Canonical)** · [🇪🇸 Leer en Español](ROADMAP.es.md)
>
> **Pattern A Policy (Living Roadmap):** track only active and planned milestones here. All `v1.0.0`, `v1.1.0`, `v1.2.0`, `v1.2.1`, `v2.0.0`, `v2.1.0`, `v2.2.0`, `v2.3.0`, `v2.3.1`, `v2.3.2`, `v3.0.0`, `v3.0.1`, `v3.0.2`, and **`v3.1.0`** milestones (**Waves 1–5 + `doctor --live` update check + curated Safe Mode v2 LXC/QEMU provisioning + P0 security hardening + v3.0.0 strict fail-closed breaking hardening + v3.0.1/v3.0.2 convergence hardening + v3.1.0 on-demand guest blueprints, provisioning manifests & pre-delete tombstones**, `REQ-001..REQ-132`) have completed QA-11X Enterprise certification and graduated into [`CHANGELOG.md`](CHANGELOG.md).

## Active & Planned Milestones (`v3.x`)

- **`v3.2.0` — Proxmox Datacenter Manager (PDM) GA Promotion & Multi-Cluster Federation Telemetry:** Promote `kind: "pdm"` from experimental read-only once upstream Proxmox Datacenter Manager reaches stable GA API schemas, adding live remote health aggregation and cross-cluster workload correlation while keeping mutations strictly fail-closed.
- **`v3.x` — Phase 2 Manifest Replay & Continuous Ground-Truth Lab Parity:** Evaluate opt-in `from_manifest_path` + overrides replay inside `proxmox_provision_guest` and keep real-schema captures (`pve`, `pbs`, `pdm`) and `apidoc.js` contracts synchronized against Proxmox VE 9.x / PBS 4.x minor releases.
