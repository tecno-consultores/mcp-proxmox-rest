<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# 🗺️ Hoja de Ruta Viva — `@sinfallas/mcp-proxmox-rest`

> 🌐 **Idioma:** [🇬🇧 Read in English](ROADMAP.md) · **Español**
>
> **Política Patrón A (Hoja de Ruta Viva):** registra únicamente hitos activos y planificados. Todos los hitos `v1.0.0`, `v1.1.0`, `v1.2.0`, `v1.2.1`, `v2.0.0`, `v2.1.0`, `v2.2.0`, `v2.3.0`, `v2.3.1`, `v2.3.2`, `v3.0.0`, `v3.0.1`, `v3.0.2` y **`v3.1.0`** (**Olas 1–5 + `doctor --live` + aprovisionamiento curado LXC/QEMU + endurecimiento BREAKING v3.0.0 + convergencia v3.0.1/v3.0.2 + blueprints de guests, manifiestos de aprovisionamiento y tombstones `pre_delete` v3.1.0**, `REQ-001..REQ-132`) completaron su certificación QA-11X Enterprise y se graduaron en [`CHANGELOG.es.md`](CHANGELOG.es.md).

## Hitos Activos y Planificados (`v3.x`)

- **`v3.2.0` — Promoción GA de Proxmox Datacenter Manager (PDM) y Telemetría Federada Multi-Clúster:** Promover `kind: "pdm"` desde solo lectura experimental cuando Proxmox Datacenter Manager alcance estabilidad GA en su API, sumando agregación de salud de remotos y correlación multi-clúster manteniendo mutaciones fail-closed.
- **`v3.x` — Replay Fase 2 y Paridad Continua con Laboratorio Ground-Truth:** Evaluar consumo `from_manifest_path` + overrides en `proxmox_provision_guest` y mantener capturas reales (`pve`, `pbs`, `pdm`) y contratos `apidoc.js` sincronizados con Proxmox VE 9.x y PBS 4.x.
