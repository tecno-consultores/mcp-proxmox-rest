// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import { EXIT_CONFIG, ProxmoxSecurityError } from '../security/errors.js';
import {
  apiDeepLink,
  type ProxmoxApiMethodDoc,
  type ProxmoxDocEntry,
  type ProxmoxDocProduct,
} from './docsCatalog.js';

function findSchemaArrayStart(rawJs: string): number {
  const markerIdx = rawJs.indexOf('apiSchema');
  if (markerIdx === -1) {
    return -1;
  }
  const eqIdx = rawJs.indexOf('=', markerIdx + 9);
  if (eqIdx === -1) {
    return -1;
  }
  return rawJs.indexOf('[', eqIdx + 1);
}

interface ScanState {
  depth: number;
  inString: boolean;
  escaped: boolean;
}

function advanceStringChar(ch: string, state: ScanState): void {
  if (state.escaped) {
    state.escaped = false;
    return;
  }
  if (ch === '\\') {
    state.escaped = true;
    return;
  }
  if (ch === '"') {
    state.inString = false;
  }
}

function advanceBracketChar(ch: string, state: ScanState): void {
  if (ch === '"') {
    state.inString = true;
  } else if (ch === '[') {
    state.depth += 1;
  } else if (ch === ']') {
    state.depth -= 1;
  }
}

function advanceScanChar(ch: string, state: ScanState): boolean {
  if (state.inString) {
    advanceStringChar(ch, state);
    return false;
  }
  advanceBracketChar(ch, state);
  return state.depth === 0;
}

function findMatchingArrayEnd(rawJs: string, startIdx: number): number {
  const state: ScanState = { depth: 0, inString: false, escaped: false };
  for (let i = startIdx; i < rawJs.length; i += 1) {
    if (advanceScanChar(rawJs[i] ?? '', state)) {
      return i;
    }
  }
  return -1;
}

function locateSchemaBounds(rawJs: string): readonly [number, number] {
  const startIdx = findSchemaArrayStart(rawJs);
  const endIdx = startIdx >= 0 ? findMatchingArrayEnd(rawJs, startIdx) : -1;
  if (startIdx < 0 || endIdx < 0) {
    throw new ProxmoxSecurityError(
      'INVALID_CONFIG',
      'Could not locate balanced apiSchema JSON array in apidoc.js.',
      EXIT_CONFIG
    );
  }
  return [startIdx, endIdx];
}

export function extractApiSchemaJson(rawJs: string): unknown[] {
  const [startIdx, endIdx] = locateSchemaBounds(rawJs);
  try {
    return JSON.parse(rawJs.slice(startIdx, endIdx + 1)) as unknown[];
  } catch {
    throw new ProxmoxSecurityError(
      'INVALID_CONFIG',
      'Malformed JSON payload inside Proxmox apiSchema.',
      EXIT_CONFIG
    );
  }
}

function asRecord(value: unknown): Record<string, unknown> | null {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : null;
}

function toStringField(record: Record<string, unknown>, key: string): string {
  const val = record[key];
  return typeof val === 'string' ? val.trim() : '';
}

function pickMethodExtras(raw: Record<string, unknown>): Partial<ProxmoxApiMethodDoc> {
  return {
    ...(raw.permissions !== undefined ? { permissions: raw.permissions } : {}),
    ...(raw.parameters !== undefined ? { parameters: raw.parameters } : {}),
    ...(raw.returns !== undefined ? { returns: raw.returns } : {}),
  };
}

function parseMethodDoc(verb: string, raw: Record<string, unknown>): ProxmoxApiMethodDoc {
  return {
    method: verb.toUpperCase(),
    name: toStringField(raw, 'name') || verb.toLowerCase(),
    description: toStringField(raw, 'description'),
    ...(raw.allowtoken !== undefined ? { allowtoken: Boolean(raw.allowtoken) } : {}),
    ...pickMethodExtras(raw),
  };
}

function extractMethodDetails(
  info: Record<string, unknown>
): Readonly<Record<string, ProxmoxApiMethodDoc>> {
  const details: Record<string, ProxmoxApiMethodDoc> = {};
  for (const [verb, meta] of Object.entries(info)) {
    const rec = asRecord(meta);
    if (rec !== null) {
      const upper = verb.toUpperCase();
      details[upper] = parseMethodDoc(upper, rec);
    }
  }
  return details;
}

function buildApiSummary(
  apiPath: string,
  methods: readonly string[],
  details: Readonly<Record<string, ProxmoxApiMethodDoc>>
): string {
  const firstDesc = methods.map((m) => details[m]?.description ?? '').find((d) => d.length > 0);
  return firstDesc ?? `${methods.join('/')} ${apiPath}`;
}

function toApiEntryFromNode(
  node: Record<string, unknown>,
  product: ProxmoxDocProduct
): ProxmoxDocEntry | null {
  const apiPath = toStringField(node, 'path');
  const info = asRecord(node.info);
  if (apiPath === '' || info === null) {
    return null;
  }
  const details = extractMethodDetails(info);
  const methods = Object.keys(details);
  if (methods.length === 0) {
    return null;
  }
  return {
    product,
    kind: 'api',
    id: `${product}:${apiPath}`,
    title: apiPath,
    path: apiPath,
    url: apiDeepLink(product, apiPath),
    summary: buildApiSummary(apiPath, methods, details),
    methods,
    methodDetails: details,
  };
}

const MAX_SCHEMA_DEPTH = 32;

function visitSchemaNode(
  rawNode: unknown,
  product: ProxmoxDocProduct,
  acc: ProxmoxDocEntry[],
  depth: number
): void {
  if (depth > MAX_SCHEMA_DEPTH) {
    return;
  }
  const rec = asRecord(rawNode);
  if (rec === null) {
    return;
  }
  const entry = toApiEntryFromNode(rec, product);
  if (entry !== null) {
    acc.push(entry);
  }
  if (Array.isArray(rec.children)) {
    walkSchemaNodes(rec.children, product, acc, depth + 1);
  }
}

function walkSchemaNodes(
  nodes: readonly unknown[],
  product: ProxmoxDocProduct,
  acc: ProxmoxDocEntry[],
  depth = 0
): void {
  if (depth > MAX_SCHEMA_DEPTH) {
    return;
  }
  for (const rawNode of nodes) {
    visitSchemaNode(rawNode, product, acc, depth);
  }
}

export function parseProxmoxApiDocJs(rawJs: string, product: ProxmoxDocProduct): ProxmoxDocEntry[] {
  const roots = extractApiSchemaJson(rawJs);
  const entries: ProxmoxDocEntry[] = [];
  walkSchemaNodes(roots, product, entries, 0);
  return entries;
}

function isTagNameBoundary(ch: string | undefined): boolean {
  return ch === undefined || ch === '>' || ch === '/' || /\s/.test(ch);
}

function findOpeningTagStart(lower: string, openToken: string, fromIdx: number): number {
  let cursor = fromIdx;
  while (cursor < lower.length) {
    const idx = lower.indexOf(openToken, cursor);
    if (idx === -1) {
      return -1;
    }
    if (isTagNameBoundary(lower[idx + openToken.length])) {
      return idx;
    }
    cursor = idx + openToken.length;
  }
  return -1;
}

function stripPairedHtmlBlock(text: string, tagName: string): string {
  const openToken = `<${tagName}`;
  const closeToken = `</${tagName}>`;
  const lower = text.toLowerCase();
  const parts: string[] = [];
  let cursor = 0;
  while (cursor < text.length) {
    const start = findOpeningTagStart(lower, openToken, cursor);
    if (start === -1) {
      parts.push(text.slice(cursor));
      break;
    }
    parts.push(text.slice(cursor, start));
    const end = lower.indexOf(closeToken, start + openToken.length);
    if (end === -1) {
      break;
    }
    parts.push(' ');
    cursor = end + closeToken.length;
  }
  return parts.join('');
}

function stripAllHtmlTags(html: string): string {
  const parts: string[] = [];
  let inTag = false;
  for (const ch of html) {
    if (ch === '<') {
      inTag = true;
      parts.push(' ');
    } else if (ch === '>') {
      inTag = false;
    } else if (!inTag) {
      parts.push(ch);
    }
  }
  return parts.join('');
}

function decodeBasicHtmlEntities(text: string): string {
  return text
    .replaceAll('&nbsp;', ' ')
    .replaceAll('&lt;', '<')
    .replaceAll('&gt;', '>')
    .replaceAll('&quot;', '"')
    .replaceAll('&#39;', "'")
    .replaceAll('&amp;', '&');
}

function looksLikeHtmlDocument(raw: string): boolean {
  const head = raw.trimStart().slice(0, 64).toLowerCase();
  return (
    head.startsWith('<!doctype html') ||
    head.startsWith('<html') ||
    findOpeningTagStart(head, '<head', 0) !== -1
  );
}

export function extractReadableDocText(rawBody: string): string {
  if (!looksLikeHtmlDocument(rawBody)) {
    return rawBody;
  }
  let cleaned = stripPairedHtmlBlock(rawBody, 'head');
  cleaned = stripPairedHtmlBlock(cleaned, 'script');
  cleaned = stripPairedHtmlBlock(cleaned, 'style');
  cleaned = cleaned.replaceAll('</p>', '\n').replaceAll('</div>', '\n').replaceAll('</li>', '\n');
  const decoded = decodeBasicHtmlEntities(stripAllHtmlTags(cleaned));
  return decoded
    .split(/\r?\n/)
    .map((line) => line.replace(/[ \t]+/g, ' ').trim())
    .filter((line) => line.length > 0)
    .join('\n');
}
