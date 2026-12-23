// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

export function asRecord(value: unknown): Record<string, unknown> {
  return value !== null && typeof value === 'object' ? (value as Record<string, unknown>) : {};
}

export function unwrapDataArray(payload: unknown): readonly Record<string, unknown>[] {
  const data = asRecord(payload).data;
  return Array.isArray(data) ? data.map(asRecord) : [];
}

export function unwrapDataObject(payload: unknown): Record<string, unknown> {
  return asRecord(asRecord(payload).data);
}

export function toNumber(value: unknown, fallback = 0): number {
  return typeof value === 'number' && Number.isFinite(value) ? value : fallback;
}

export function toStringValue(value: unknown, fallback = ''): string {
  return typeof value === 'string' ? value : fallback;
}
