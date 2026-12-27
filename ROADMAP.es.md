<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# 🗺️ Hoja de Ruta Viva — `@sinfallas/mcp-proxmox-rest`

> 🌐 **Idioma:** [🇬🇧 Read in English](ROADMAP.md) · **Español**
>
> **Política Patrón A (Hoja de Ruta Viva):** registra únicamente hitos activos y planificados. Todos los hitos `v1.0.0`, `v1.1.0`, `v1.2.0`, `v1.2.1`, `v2.0.0`, `v2.1.0`, `v2.2.0`, `v2.3.0`, `v2.3.1` y **`v2.3.2`** (**Olas 1–5 + verificación de actualización en `doctor --live` + aprovisionamiento curado LXC/QEMU, clonado de plantillas LXC, rollback config-only de firewall y endurecimiento P0 de seguridad**, `REQ-001..REQ-105`) completaron su certificación QA-11X Enterprise y se graduaron en [`CHANGELOG.es.md`](CHANGELOG.es.md).

## Hitos Activos y Planificados (`v3.0.0`)

- **`v3.0.0` — Endurecimiento BREAKING Fail-Closed, Rediseño de Dominio y Pirámide de Pruebas de Mundo Real:** Próximo lanzamiento mayor planificado cubriendo HTTP stateless `code-only` (validación `Origin`, `EXIT_CONFIG`), `PlanStore` v3 (`proxmox:mutate`, vinculación `principalId`, códigos de 128 bits, bloqueo tras 3 intentos), `target_id` obligatorio en Semaphore `apply`, `PROXMOX_BASELINE_DIR` + verificación Ed25519 conectada, parseo estricto de variables de entorno, CA corporativa privada (`tls_ca_file`), runtime `node:24-slim` fijado por digest + matriz CI Node 20/22, NVD v2.0 + comparador `dpkg`, soporte RO limpio para PDM, colectores segmentados fail-loud multi-nodo y pirámide de pruebas reales de 4 capas + Stryker en shards (~28 módulos críticos). Requiere especificación EARS aprobada en [`docs/specs/features/`](docs/specs/features/) antes de implementarse.
