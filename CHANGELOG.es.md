<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# Registro de Cambios (Changelog)

> 🌐 **Idioma:** [🇺🇸 English (Canónico)](CHANGELOG.md) · **Español (Espejo)**

Todos los cambios relevantes de **`@sinfallas/mcp-proxmox-rest`** se documentan en este archivo (Keep a Changelog / SemVer).

## [Unreleased]

### Agregado
- Inicializada la base de gobernanza QA-11X v3.23 en tier **Enterprise** (`.qa-11x.json`, `AGENTS.md`, `.gitignore`, `.github/CODEOWNERS`, documentación bilingüe `README`, `ROADMAP`, `TESTING`, `SECURITY` y `CHANGELOG`).
- Creado modelo FINOS CALM validado ([architecture/mcp-proxmox-rest.calm.json](architecture/mcp-proxmox-rest.calm.json)) y ADRs ([0001](docs/adr/0001-record-architecture-decisions.md), [0002](docs/adr/0002-rest-only-core-and-optin-semaphore-connector.md)).
- Redactado blueprint arquitectónico bilingüe v1.0.0 ([docs/architecture/mcp-proxmox-rest-architecture.es.md](docs/architecture/mcp-proxmox-rest-architecture.es.md)) cubriendo 26 tools SRE compactas (`21` RO/plan/export + `5` mutaciones Safe Mode *opt-in fail-closed*), 5 perfiles y conector REST opcional a Semaphore.
- Redactada especificación funcional EARS v1.0.0 ([docs/specs/features/v100-mcp-proxmox-rest-core.spec.md](docs/specs/features/v100-mcp-proxmox-rest-core.spec.md), `SPEC-MCP-PROXMOX-REST-V1`, `REQ-001..REQ-020`, `Status: DRAFT` pendiente de aprobación humana).
