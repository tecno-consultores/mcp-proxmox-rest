// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

export {
  EXIT_CONFIG,
  EXIT_GUARDRAIL,
  EXIT_RUNTIME,
  EXIT_SUCCESS,
  EXIT_TRANSPORT,
  ProxmoxSecurityError,
  type SecurityErrorCode,
} from './security/errors.js';
export {
  REDACTED_MARKER,
  REDACTION_KEY_SUBSTRINGS,
  hasControlCharacters,
  isSensitiveKey,
  redactString,
  redactUnknown,
} from './security/redactor.js';
export { readSecureFileUtf8Sync, type SecureFileReadOptions } from './security/fileGuard.js';
export {
  isIpv4InCidr,
  normalizeTlsFingerprint,
  validateTargetUrl,
  verifyTlsFingerprint,
  type TargetUrlPolicy,
} from './security/ssrfGuard.js';
export {
  loadFleetInventoryFile,
  parseFleetInventoryContent,
  resolveTargetSecret,
  type FleetInventory,
  type FleetTarget,
  type ProxmoxTargetKind,
} from './config/inventory.js';
export {
  TargetCircuitBreaker,
  type CircuitBreakerOptions,
  type CircuitSnapshot,
  type CircuitState,
} from './proxmox/circuitBreaker.js';
export {
  ProxmoxRestClient,
  buildAuthHeader,
  createPinnedTlsDispatcher,
  type ProxmoxRestClientOptions,
  type RestAuthScheme,
  type RestFetchFn,
  type RestFetchResponse,
} from './proxmox/restClient.js';
export { CLI_VERSION, formatHelpText, runCli, type CliRuntimeIo } from './cli.js';
