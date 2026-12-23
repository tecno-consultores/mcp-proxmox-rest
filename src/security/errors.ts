// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

export const EXIT_SUCCESS = 0;
export const EXIT_RUNTIME = 1;
export const EXIT_CONFIG = 2;
export const EXIT_TRANSPORT = 4;
export const EXIT_GUARDRAIL = 6;

export type SecurityErrorCode =
  | 'PERMISSION_DENIED'
  | 'SYMLINK_FORBIDDEN'
  | 'CLEARTEXT_SECRET_FORBIDDEN'
  | 'HTTPS_REQUIRED'
  | 'SSRF_BLOCKED'
  | 'RESPONSE_TOO_LARGE'
  | 'OFFLINE_BLOCKED'
  | 'TLS_PIN_MISMATCH'
  | 'INVALID_CONFIG'
  | 'CIRCUIT_OPEN'
  | 'UPID_TIMEOUT'
  | 'APPROVAL_UNAVAILABLE'
  | 'TRANSPORT_ERROR';

export class ProxmoxSecurityError extends Error {
  public readonly code: SecurityErrorCode;
  public readonly exitCode: number;

  public constructor(code: SecurityErrorCode, message: string, exitCode = EXIT_GUARDRAIL) {
    super(message);
    this.name = 'ProxmoxSecurityError';
    this.code = code;
    this.exitCode = exitCode;
  }
}
