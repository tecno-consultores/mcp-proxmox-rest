<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# 🔒 Política de Seguridad — `@sinfallas/mcp-proxmox-rest`

> 🌐 **Idioma:** [🇺🇸 English (Canónico)](SECURITY.md) · **Español (Espejo)**

## Versiones Soportadas

| Versión | Soporte |
| :--- | :--- |
| `v1.1.x` (GA) | ✅ Soporte activo |

## Arquitectura de Seguridad Zero-Trust (QA-11X / DISA STIG V6R5 / OWASP ASVS 5.0)

- **Cero SSH y Cero Secretos en Texto Plano (`SEC-10`, `PVE-ZERO-SSH-01`):** v1 opera exclusivamente por APIs HTTPS REST (PVE `:8006`, PBS `:8007`, PDM solo lectura `:8443` y API REST opt-in de Semaphore). El inventario (`chmod 0600`) guarda únicamente nombres de variables de entorno (`token_secret_env`), nunca tokens en texto plano. Las llaves SSH viven exclusivamente en Semaphore Vault (`OPS-ZERO-CLEARTEXT-SECRETS-01`).
- **Solo Lectura por Defecto y Safe Mode con Triple Bloqueo (`PVE-READONLY-DEFAULT-01`):** Las 5 tools mutantes permanecen cerradas salvo que `PROXMOX_ALLOW_WRITES=true`, `allow_writes: true` por destino y el scope RBAC correspondiente coincidan. Los tags protegidos (`prod`, `protected`, `quorum`, `pinned`) bloquean mutaciones por defecto y los destinos `pdm` son estrictamente solo lectura *fail-closed*.
- **Frontera de Transporte y Anti-SSRF (`SEC-09`):** Solo HTTPS (`TLS >= 1.2`) con TOFU SHA-256 pinning opcional, lista blanca DNS/CIDR anti-SSRF y modo *air-gap* (`PROXMOX_OFFLINE=true`).
- **Redacción Recursiva (`SEC-06`):** `34` patrones de claves sensibles + reglas regex eliminan `PVEAPIToken`, `PBSAPIToken`, `PVEAuthCookie`, `CSRFPreventionToken`, tokens Bearer, bloques PEM y claves secretas de toda salida, log o exportación SARIF 2.1.0.
- **Autenticación Streamable HTTP:** Listas blancas *fail-closed* de Host/proxy, RBAC `0600`, validación local de JWT PEM (`ES256`/`RS256`) y descubrimiento remoto HTTPS OIDC JWKS (`PROXMOX_OIDC_JWKS_URL`, bloqueado bajo `PROXMOX_OFFLINE=true`).
- **Rule Zero:** Todas las pruebas, linters y auditorías corren en contenedores Docker efímeros non-root (`QA-GIT-GATE-01`).

## Reporte de Vulnerabilidades

Por favor reporta vulnerabilidades de seguridad de forma privada a **Tecno Consultores (`@tecno-consultores` / `soporte@tecnoconsultores.net`)** antes de abrir issues públicos.
