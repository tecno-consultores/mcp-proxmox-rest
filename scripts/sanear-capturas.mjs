// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores
// Offline deterministic sanitizer for raw Proxmox VE / PBS / PDM API captures (REQ-069).
// Anonymizes IPs, hostnames, MACs, serials, WWNs, fingerprints, emails, userids, UPIDs & comments,
// and fails closed if any sensitive pattern remains after sanitization.

import * as crypto from 'node:crypto';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { fileURLToPath } from 'node:url';

const IPV4_RE =
  /\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b/g;
const IPV6_RE =
  /(?<![:\w])(?:(?:[0-9a-fA-F]{1,4}:){4,7}[0-9a-fA-F]{1,4}|(?:[0-9a-fA-F]{1,4}:){1,6}:(?:[0-9a-fA-F]{1,4}:){0,5}[0-9a-fA-F]{1,4}|::(?:[0-9a-fA-F]{1,4}:){0,6}[0-9a-fA-F]{1,4}|(?:[0-9a-fA-F]{1,4}:){1,7}:)(?![:\w])/g;
const MAC_RE = /\b(?:[0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}\b/g;
const EMAIL_RE = /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g;
const UPID_RE =
  /\bUPID:([^:\s]+):([0-9A-Fa-f]{8}):([0-9A-Fa-f]{8}):([0-9A-Fa-f]{8}):([^:\s]*):([^:\s]*):([^:\s]*):([^:\s]*)/g;
const FINGERPRINT_RE = /\b(?:[0-9A-Fa-f]{2}:){15,31}[0-9A-Fa-f]{2}\b/g;
const SECRET_LEAK_PATTERNS = [
  /PVEAPIToken=/i,
  /PBSAPIToken=/i,
  /PDMAPIToken=/i,
  /-----BEGIN [A-Z0-9 ]+-----/,
  /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/,
];

function createMappingContext() {
  return {
    ipv4: new Map(),
    ipv6: new Map(),
    mac: new Map(),
    node: new Map(),
    host: new Map(),
    store: new Map(),
    user: new Map(),
    email: new Map(),
    serial: new Map(),
  };
}

function stableIndex(map, key, prefix) {
  const existing = map.get(key);
  if (existing !== undefined) {
    return existing;
  }
  const idx = map.size + 1;
  const val = typeof prefix === 'function' ? prefix(idx) : `${prefix}${idx}`;
  map.set(key, val);
  return val;
}

function mapIpv4(ctx, ip) {
  if (ip === '127.0.0.1' || ip === '0.0.0.0') {
    return ip;
  }
  return stableIndex(
    ctx.ipv4,
    ip,
    (i) => `10.200.${Math.floor((i - 1) / 250)}.${((i - 1) % 250) + 1}`
  );
}

function mapIpv6(ctx, ip) {
  const lower = ip.toLowerCase();
  if (lower === '::1' || lower === '::') {
    return lower;
  }
  if (/^(?:[0-9a-f]{2}:){5}[0-9a-f]{2}$/.test(lower)) {
    return ip;
  }
  return stableIndex(ctx.ipv6, lower, (i) => `fd00:db8::${i.toString(16)}`);
}

function mapMac(ctx, mac) {
  return stableIndex(ctx.mac, mac.toUpperCase(), (i) => {
    const hex = i.toString(16).padStart(6, '0').toUpperCase();
    return `02:11:00:${hex.slice(0, 2)}:${hex.slice(2, 4)}:${hex.slice(4, 6)}`;
  });
}

function mapEmail(ctx, email) {
  return stableIndex(ctx.email, email.toLowerCase(), (i) => `operator${i}@example.invalid`);
}

function mapNode(ctx, node) {
  if (node === 'localhost') {
    return 'localhost';
  }
  return stableIndex(ctx.node, node, (i) => `pve-node-${i}`);
}

function mapHost(ctx, host) {
  if (host === 'localhost' || host.endsWith('.example.invalid')) {
    return host;
  }
  return stableIndex(ctx.host, host.toLowerCase(), (i) => `host-${i}.example.invalid`);
}

function mapStore(ctx, store) {
  const trimmed = store.trim();
  if (trimmed === '') {
    return '';
  }
  return stableIndex(ctx.store, trimmed, (i) => (i === 1 ? 'pbs-main' : `pbs-store-${i}`));
}

function mapUserId(ctx, userid) {
  const baseUser = userid.split('!')[0] ?? userid;
  if (!baseUser.includes('@')) {
    return baseUser;
  }
  const [name, realm] = baseUser.split('@');
  if (name === 'root') {
    return `root@${realm ?? 'pam'}`;
  }
  const alias = stableIndex(ctx.user, baseUser.toLowerCase(), (i) => `user${i}`);
  return `${alias}@${realm ?? 'pve'}`;
}

function deterministicFingerprint(raw) {
  const digest = crypto.createHash('sha256').update(raw).digest('hex').toUpperCase();
  return digest.match(/.{2}/g).join(':');
}

function sanitizeString(ctx, raw) {
  let out = raw;
  out = out.replace(UPID_RE, (_m, node, pid, pstart, stime, type, id, user, _tail) => {
    const safeNode = mapNode(ctx, node);
    const safeUser = user ? mapUserId(ctx, user) : '';
    return `UPID:${safeNode}:${pid}:${pstart}:${stime}:${type}:${id}:${safeUser}:`;
  });
  out = out.replace(FINGERPRINT_RE, (m) => deterministicFingerprint(m));
  out = out.replace(MAC_RE, (m) => mapMac(ctx, m));
  out = out.replace(EMAIL_RE, (m) => mapEmail(ctx, m));
  out = out.replace(IPV4_RE, (m) => mapIpv4(ctx, m));
  out = out.replace(IPV6_RE, (m) => mapIpv6(ctx, m));
  return out;
}

function sanitizeValue(ctx, value, keyName = '') {
  if (value === null || value === undefined) {
    return value;
  }
  if (typeof value === 'string') {
    const lowerKey = keyName.toLowerCase();
    if (lowerKey === 'node') {
      return mapNode(ctx, value);
    }
    if (lowerKey === 'hostname' || lowerKey === 'host' || lowerKey === 'fqdn') {
      return value.trim() === '' ? '' : mapHost(ctx, value.trim());
    }
    if (lowerKey === 'store' || lowerKey === 'datastore') {
      return mapStore(ctx, value);
    }
    if (lowerKey === 'userid' || lowerKey === 'ugid' || lowerKey === 'user') {
      return value.includes('@') ? mapUserId(ctx, value) : sanitizeString(ctx, value);
    }
    if (lowerKey === 'pem') {
      return 'REDACTED_CERT_PEM';
    }
    if (lowerKey === 'serial' || lowerKey === 'wwn') {
      return stableIndex(ctx.serial, value, (i) => `SYNTH-${lowerKey.toUpperCase()}-${i}`);
    }
    if (lowerKey === 'comment' || lowerKey === 'description' || lowerKey === 'notes') {
      return value.trim() === '' ? '' : 'sanitized-note';
    }
    if (lowerKey === 'firstname' || lowerKey === 'lastname') {
      return value.trim() === ''
        ? ''
        : stableIndex(ctx.serial, `${lowerKey}:${value}`, (i) => `Synth${i}`);
    }
    if (lowerKey === 'subject' || lowerKey === 'issuer') {
      return 'CN=pve-lab.example.invalid';
    }
    if (lowerKey === 'san') {
      return 'DNS:pve-node-1.example.invalid';
    }
    return sanitizeString(ctx, value);
  }
  if (Array.isArray(value)) {
    if (keyName.toLowerCase() === 'san') {
      return value.map((item, idx) =>
        typeof item === 'string'
          ? `DNS:pve-node-${idx + 1}.example.invalid`
          : sanitizeValue(ctx, item)
      );
    }
    return value.map((item) => sanitizeValue(ctx, item, keyName));
  }
  if (typeof value === 'object') {
    const out = {};
    const isPbsDatastoreListEntry =
      typeof value.name === 'string' &&
      value.type === undefined &&
      (typeof value.path === 'string' ||
        typeof value.store === 'string' ||
        typeof value.comment === 'string');
    for (const [k, v] of Object.entries(value)) {
      if (k === 'name' && (value.type === 'node' || value.type === 'cluster')) {
        out[k] = value.type === 'cluster' ? 'pve-lab-cluster' : mapNode(ctx, String(v));
      } else if (k === 'name' && isPbsDatastoreListEntry) {
        out[k] = mapStore(ctx, String(v));
      } else if (k === 'path' && isPbsDatastoreListEntry && typeof v === 'string') {
        const mapped = mapStore(ctx, String(value.name));
        out[k] = `/mnt/datastore/${mapped}`;
      } else {
        out[k] = sanitizeValue(ctx, v, k);
      }
    }
    return out;
  }
  return value;
}

function isPrivateOrSyntheticIpv4(ip) {
  if (ip === '127.0.0.1' || ip === '0.0.0.0') {
    return true;
  }
  const parts = ip.split('.').map(Number);
  const [a, b] = parts;
  return a === 10 && b === 200;
}

function isSyntheticIpv6(ip) {
  const lower = ip.toLowerCase();
  return lower === '::1' || lower === '::' || lower.startsWith('fd00:db8::');
}

export function assertNoSensitiveLeaks(serialized, label) {
  for (const pattern of SECRET_LEAK_PATTERNS) {
    if (pattern.test(serialized)) {
      throw new Error(
        `Sanitization fail-closed: sensitive pattern ${pattern} remained in ${label}.`
      );
    }
  }
  for (const match of serialized.matchAll(EMAIL_RE)) {
    if (!match[0].endsWith('@example.invalid')) {
      throw new Error(`Sanitization fail-closed: non-synthetic email remained in ${label}.`);
    }
  }
  for (const match of serialized.matchAll(IPV4_RE)) {
    if (!isPrivateOrSyntheticIpv4(match[0])) {
      throw new Error(
        `Sanitization fail-closed: non-synthetic IPv4 '${match[0]}' remained in ${label}.`
      );
    }
  }
  for (const match of serialized.matchAll(IPV6_RE)) {
    if (/^(?:[0-9a-f]{2}:){5}[0-9a-f]{2}$/i.test(match[0])) {
      continue;
    }
    if (!isSyntheticIpv6(match[0])) {
      throw new Error(
        `Sanitization fail-closed: non-synthetic IPv6 '${match[0]}' remained in ${label}.`
      );
    }
  }
}

function sanitizeCapturePath(ctx, rawApiPath) {
  let out = rawApiPath;
  for (const [origNode, safeNode] of ctx.node.entries()) {
    out = out.replaceAll(`/nodes/${encodeURIComponent(origNode)}/`, `/nodes/${safeNode}/`);
    out = out.replaceAll(`/nodes/${origNode}/`, `/nodes/${safeNode}/`);
  }
  for (const [origStore, safeStore] of ctx.store.entries()) {
    out = out.replaceAll(
      `/admin/datastore/${encodeURIComponent(origStore)}/`,
      `/admin/datastore/${safeStore}/`
    );
    out = out.replaceAll(`/admin/datastore/${origStore}/`, `/admin/datastore/${safeStore}/`);
  }
  return out;
}

export function sanitizeDirectory(rawRoot, outRoot) {
  const ctx = createMappingContext();
  const kinds = fs
    .readdirSync(rawRoot, { withFileTypes: true })
    .filter((d) => d.isDirectory())
    .map((d) => d.name)
    .sort();

  const stats = { kinds: [], filesSanitized: 0 };
  for (const kind of kinds) {
    const srcDir = path.join(rawRoot, kind);
    const dstDir = path.join(outRoot, kind);
    fs.mkdirSync(dstDir, { recursive: true });

    const files = fs
      .readdirSync(srcDir)
      .filter((f) => f.endsWith('.json') && f !== '_capture_meta.json')
      .sort();

    // First pass: discover node names from nodes.json or cluster/status so URL paths rewrite deterministically
    for (const file of files) {
      const entry = JSON.parse(fs.readFileSync(path.join(srcDir, file), 'utf8'));
      sanitizeValue(ctx, entry.body);
    }

    const index = {};
    for (const file of files) {
      const entry = JSON.parse(fs.readFileSync(path.join(srcDir, file), 'utf8'));
      const sanitizedEntry = {
        path: sanitizeCapturePath(ctx, entry.path),
        status: entry.status,
        ...(entry.body !== undefined ? { body: sanitizeValue(ctx, entry.body) } : {}),
        ...(entry.error !== undefined ? { error: sanitizeString(ctx, String(entry.error)) } : {}),
      };
      const serialized = `${JSON.stringify(sanitizedEntry, null, 2)}\n`;
      assertNoSensitiveLeaks(serialized, `${kind}/${file}`);
      const outName = `${sanitizedEntry.path
        .replace(/^\/+/, '')
        .replaceAll('?', '__q__')
        .replaceAll('&', '__and__')
        .replaceAll('=', '__eq__')
        .replaceAll('/', '__')}.json`;
      fs.writeFileSync(path.join(dstDir, outName), serialized, { mode: 0o644 });
      index[sanitizedEntry.path] = outName;
      stats.filesSanitized += 1;
    }

    const apidocSrc = path.join(srcDir, 'apidoc.js');
    if (fs.existsSync(apidocSrc)) {
      const apidocRaw = fs.readFileSync(apidocSrc, 'utf8');
      assertNoSensitiveLeaks(apidocRaw, `${kind}/apidoc.js`);
      fs.writeFileSync(path.join(dstDir, 'apidoc.js'), apidocRaw, { mode: 0o644 });
    }

    fs.writeFileSync(path.join(dstDir, 'index.json'), `${JSON.stringify(index, null, 2)}\n`, {
      mode: 0o644,
    });
    stats.kinds.push(kind);
  }
  return stats;
}

function isDirect() {
  const entry = process.argv[1];
  if (!entry) return false;
  try {
    return (
      path.resolve(fs.realpathSync(entry)) ===
      path.resolve(fs.realpathSync(fileURLToPath(import.meta.url)))
    );
  } catch {
    return false;
  }
}

if (isDirect()) {
  const [rawDir, outDir] = process.argv.slice(2);
  if (!rawDir || !outDir) {
    console.error('Usage: node scripts/sanear-capturas.mjs <raw-dir> <out-dir>');
    process.exit(1);
  }
  const result = sanitizeDirectory(rawDir, outDir);
  console.log(JSON.stringify(result, null, 2));
}
