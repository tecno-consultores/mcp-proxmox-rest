// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

export const REDACTED_MARKER = '[REDACTED]';

export const REDACTION_KEY_SUBSTRINGS: readonly string[] = Object.freeze([
  'pveapitoken',
  'pbsapitoken',
  'pdmapitoken',
  'pveauthcookie',
  'csrfpreventiontoken',
  'authorization',
  'bearer',
  'password',
  'passwd',
  'secret',
  'apikey',
  'api_key',
  'apitoken',
  'api_token',
  'accesstoken',
  'access_token',
  'refreshtoken',
  'refresh_token',
  'idtoken',
  'id_token',
  'privatekey',
  'private_key',
  'token_secret',
  'tokensecret',
  'cookie',
  'set-cookie',
  'x-api-key',
  'x-auth-token',
  'semaphore_token',
  'semaphoretoken',
  'clientsecret',
  'client_secret',
  'passphrase',
  'sessionid',
  'session_id',
  'signingkey',
  'encryptionkey',
  'authheader',
  'ticket',
  'totp',
  'jwt',
]);

const EXACT_SENSITIVE_KEYS: ReadonlySet<string> = new Set(['token']);

const STRING_SECRET_PATTERNS: readonly RegExp[] = Object.freeze([
  /PVEAPIToken=[^\s"',;]+/gi,
  /PBSAPIToken=[^\s"',;]+/gi,
  /PDMAPIToken=[^\s"',;]+/gi,
  /PVEAuthCookie=[^\s"',;]+/gi,
  /CSRFPreventionToken[:=]\s*[^\s"',;]+/gi,
  /\bBearer\s+[a-z0-9._~+/=-]+/gi,
  /\bBasic\s+[a-z0-9+/=]{8,}/gi,
  /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g,
  /([?&](?:token|ticket)=)[^&\s"',;]+/gi,
  /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g,
  /\b(?:password|passwd|secret|token_secret|api_key)\s*[:=]\s*[^\s"',;]+/gi,
]);

export function hasControlCharacters(value: string): boolean {
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i);
    if (code < 0x20 || code === 0x7f) {
      return true;
    }
  }
  return false;
}

export function isSensitiveKey(key: string): boolean {
  const normalized = key.toLowerCase();
  if (normalized.endsWith('_env')) {
    return false;
  }
  if (EXACT_SENSITIVE_KEYS.has(normalized)) {
    return true;
  }
  return REDACTION_KEY_SUBSTRINGS.some((token) => normalized.includes(token));
}

export function redactString(input: string): string {
  let output = input;
  for (const pattern of STRING_SECRET_PATTERNS) {
    output = output.replace(pattern, (match, group1?: string) =>
      typeof group1 === 'string' && match.startsWith(group1)
        ? `${group1}${REDACTED_MARKER}`
        : REDACTED_MARKER
    );
  }
  return output;
}

function redactObject(record: Record<string, unknown>, seen: WeakSet<object>): unknown {
  if (seen.has(record)) {
    return '[CIRCULAR]';
  }
  seen.add(record);
  const result: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(record)) {
    result[key] = isSensitiveKey(key) ? REDACTED_MARKER : redactValue(value, seen);
  }
  return result;
}

function redactArray(items: readonly unknown[], seen: WeakSet<object>): unknown {
  if (seen.has(items)) {
    return '[CIRCULAR]';
  }
  seen.add(items);
  return items.map((item) => redactValue(item, seen));
}

function redactSpecialObject(value: object, seen: WeakSet<object>): unknown {
  if (Buffer.isBuffer(value)) {
    return redactString(value.toString('utf8'));
  }
  if (value instanceof Error) {
    return { name: value.name, message: redactString(value.message) };
  }
  if (Array.isArray(value)) {
    return redactArray(value, seen);
  }
  return redactObject(value as Record<string, unknown>, seen);
}

function redactValue(value: unknown, seen: WeakSet<object>): unknown {
  if (typeof value === 'string') {
    return redactString(value);
  }
  if (value === null || typeof value !== 'object') {
    return value;
  }
  return redactSpecialObject(value, seen);
}

export function redactUnknown(value: unknown): unknown {
  return redactValue(value, new WeakSet<object>());
}
