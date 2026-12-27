// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores
// Read-only GET-only Proxmox VE / PBS / PDM fixture capture worker (runs inside non-root Docker).

import * as crypto from 'node:crypto';
import * as fs from 'node:fs';
import * as https from 'node:https';
import * as path from 'node:path';
import * as tls from 'node:tls';

const ALLOWED_KINDS = new Set(['pve', 'pbs', 'pdm']);
const AUTH_PREFIX = Object.freeze({
  pve: 'PVEAPIToken=',
  pbs: 'PBSAPIToken=',
  pdm: 'PDMAPIToken=',
});
const MAX_GUEST_CONFIGS = 5;
const MAX_SNAPSHOT_PROBES = 5;
const MAX_DATASTORES = 5;
const REQUEST_TIMEOUT_MS = 15_000;

function normalizeFingerprint(raw) {
  return raw
    .trim()
    .toUpperCase()
    .replaceAll(/[^0-9A-F]/g, '');
}

function readTokenFile(tokenPath, kind) {
  const raw = fs.readFileSync(tokenPath, 'utf8').trim();
  const sep = kind === 'pve' ? '=' : ':';
  if (!raw.includes(sep)) {
    throw new Error(
      `Token file for '${kind}' must contain a single line formatted as "<token_id>${sep}<token_secret>".`
    );
  }
  return raw;
}

function createPinnedHttpsAgent(expectedFingerprint) {
  const agent = new https.Agent({ keepAlive: false, maxCachedSessions: 0 });
  agent.createConnection = (options) => {
    const socket = tls.connect({
      ...options,
      minVersion: 'TLSv1.2',
      rejectUnauthorized: false,
      maxCachedSessions: 0,
    });
    // Registered BEFORE https.request attaches its listener, so mismatch destroys socket
    // before any HTTP request line or Authorization header bytes are written.
    socket.once('secureConnect', () => {
      const peer =
        typeof socket.getPeerCertificate === 'function' ? socket.getPeerCertificate() : {};
      const actual = normalizeFingerprint(peer?.fingerprint256 ?? '');
      if (actual === '' || actual !== expectedFingerprint) {
        socket.destroy(new Error('TLS certificate SHA-256 fingerprint mismatch.'));
      }
    });
    return socket;
  };
  return agent;
}

function getRaw(baseUrl, relPath, authHeader, tlsConfig) {
  const targetUrl = new URL(relPath, baseUrl);
  return new Promise((resolve, reject) => {
    let settled = false;
    const failOnce = (err) => {
      if (!settled) {
        settled = true;
        reject(err);
      }
    };
    const reqOptions = {
      method: 'GET',
      headers: {
        ...(authHeader ? { Authorization: authHeader } : {}),
        Accept: 'application/json, text/javascript, */*;q=0.1',
        'User-Agent': 'mcp-proxmox-rest-capture/2.3.2',
      },
      timeout: REQUEST_TIMEOUT_MS,
      minVersion: 'TLSv1.2',
      rejectUnauthorized: tlsConfig.rejectUnauthorized,
      agent: tlsConfig.expectedFingerprint
        ? createPinnedHttpsAgent(tlsConfig.expectedFingerprint)
        : false,
    };
    const req = https.request(targetUrl, reqOptions, (res) => {
      const chunks = [];
      res.on('data', (chunk) => chunks.push(chunk));
      res.on('end', () => {
        if (!settled) {
          settled = true;
          const body = Buffer.concat(chunks).toString('utf8');
          resolve({ status: res.statusCode ?? 0, body });
        }
      });
    });
    req.on('timeout', () => {
      const err = new Error(`Timeout after ${REQUEST_TIMEOUT_MS}ms`);
      req.destroy(err);
      failOnce(err);
    });
    req.on('error', failOnce);
    req.end();
  });
}

function parseJsonSafe(text) {
  try {
    return JSON.parse(text);
  } catch {
    return null;
  }
}

function toRecordPath(apiPath) {
  return apiPath
    .replace(/^\/+/, '')
    .replaceAll('?', '__q__')
    .replaceAll('&', '__and__')
    .replaceAll('=', '__eq__')
    .replaceAll('/', '__');
}

async function captureEndpoint(state, apiPath, includeAuth = true) {
  const key = apiPath;
  if (state.captured.has(key)) {
    return state.captured.get(key);
  }
  try {
    const res = await getRaw(
      state.baseUrl,
      apiPath,
      includeAuth ? state.authHeader : '',
      state.tlsConfig
    );
    const parsed = parseJsonSafe(res.body);
    const entry = {
      path: apiPath,
      status: res.status,
      ...(parsed !== null ? { body: parsed } : { rawText: res.body.slice(0, 512) }),
    };
    state.captured.set(key, entry);
    const filename = `${toRecordPath(apiPath)}.json`;
    fs.writeFileSync(path.join(state.outDir, filename), `${JSON.stringify(entry, null, 2)}\n`, {
      mode: 0o600,
    });
    return entry;
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    if (/fingerprint mismatch/i.test(message)) {
      throw err;
    }
    const entry = {
      path: apiPath,
      status: 0,
      error: message,
    };
    state.captured.set(key, entry);
    return entry;
  }
}

async function captureApidoc(state, relPath) {
  try {
    const res = await getRaw(state.baseUrl, relPath, '', state.tlsConfig);
    if (res.status >= 200 && res.status < 300 && res.body.length > 0) {
      fs.writeFileSync(path.join(state.outDir, 'apidoc.js'), res.body, { mode: 0o600 });
      return { path: relPath, status: res.status, bytes: Buffer.byteLength(res.body) };
    }
    return { path: relPath, status: res.status, bytes: 0 };
  } catch (err) {
    return { path: relPath, status: 0, error: err instanceof Error ? err.message : String(err) };
  }
}

function extractArray(entry) {
  const data = entry?.body?.data;
  return Array.isArray(data) ? data : [];
}

async function capturePve(state) {
  const staticPaths = [
    '/api2/json/version',
    '/api2/json/cluster/status',
    '/api2/json/cluster/config/nodes',
    '/api2/json/cluster/options',
    '/api2/json/cluster/resources',
    '/api2/json/cluster/firewall/options',
    '/api2/json/cluster/firewall/rules',
    '/api2/json/cluster/ha/status/current',
    '/api2/json/cluster/notifications/targets',
    '/api2/json/cluster/tasks',
    '/api2/json/cluster/backup-info/not-backed-up',
    '/api2/json/access/users?full=1',
    '/api2/json/access/tfa',
    '/api2/json/access/acl',
    '/api2/json/nodes',
  ];
  for (const ep of staticPaths) {
    await captureEndpoint(state, ep);
  }

  const nodes = extractArray(state.captured.get('/api2/json/nodes'))
    .map((n) => (typeof n?.node === 'string' ? n.node : ''))
    .filter(Boolean);

  for (const node of nodes.slice(0, 5)) {
    const enc = encodeURIComponent(node);
    for (const suffix of [
      'certificates/info',
      'apt/update',
      'apt/versions',
      'network',
      'ceph/status',
      'disks/zfs',
      'disks/list',
      'tasks',
    ]) {
      await captureEndpoint(state, `/api2/json/nodes/${enc}/${suffix}`);
    }
  }

  const resources = extractArray(state.captured.get('/api2/json/cluster/resources'));
  const guests = resources.filter(
    (r) =>
      (r?.type === 'qemu' || r?.type === 'lxc') &&
      typeof r?.node === 'string' &&
      typeof r?.vmid === 'number'
  );
  for (const guest of guests.slice(0, MAX_GUEST_CONFIGS)) {
    const enc = encodeURIComponent(guest.node);
    await captureEndpoint(state, `/api2/json/nodes/${enc}/${guest.type}/${guest.vmid}/config`);
    await captureEndpoint(
      state,
      `/api2/json/nodes/${enc}/${guest.type}/${guest.vmid}/firewall/options`
    );
  }
  for (const guest of guests.slice(0, MAX_SNAPSHOT_PROBES)) {
    const enc = encodeURIComponent(guest.node);
    await captureEndpoint(state, `/api2/json/nodes/${enc}/${guest.type}/${guest.vmid}/snapshot`);
  }

  return captureApidoc(state, '/pve-docs/api-viewer/apidoc.js');
}

async function capturePbs(state) {
  const staticPaths = [
    '/api2/json/version',
    '/api2/json/admin/datastore',
    '/api2/json/status/datastore-usage',
    '/api2/json/config/verify',
    '/api2/json/config/prune',
    '/api2/json/config/sync',
    '/api2/json/admin/verify',
    '/api2/json/admin/prune',
    '/api2/json/nodes/localhost/tasks',
    '/api2/json/nodes/localhost/certificates/info',
  ];
  for (const ep of staticPaths) {
    await captureEndpoint(state, ep);
  }

  const datastores = extractArray(state.captured.get('/api2/json/admin/datastore'))
    .map((d) =>
      typeof d?.name === 'string' ? d.name : typeof d?.store === 'string' ? d.store : ''
    )
    .filter(Boolean);

  for (const ds of datastores.slice(0, MAX_DATASTORES)) {
    const enc = encodeURIComponent(ds);
    await captureEndpoint(state, `/api2/json/admin/datastore/${enc}/status`);
    await captureEndpoint(state, `/api2/json/admin/datastore/${enc}/gc`);
    await captureEndpoint(state, `/api2/json/admin/datastore/${enc}/snapshots`);
  }

  return captureApidoc(state, '/docs/api-viewer/apidoc.js');
}

async function capturePdm(state) {
  for (const ep of ['/api2/json/version', '/api2/json/remotes', '/api2/json/resources/status']) {
    await captureEndpoint(state, ep);
  }
  return { path: 'none', status: 0, bytes: 0 };
}

async function main() {
  const kind = process.env.CAPTURE_KIND ?? '';
  const baseUrl = process.env.CAPTURE_BASE_URL ?? '';
  const fingerprint = process.env.CAPTURE_FINGERPRINT ?? '';
  const insecureLab = process.env.CAPTURE_INSECURE_LAB === 'true';
  const tokenFile = process.env.CAPTURE_TOKEN_FILE || '/run/proxmox-token';
  const outDir = process.env.CAPTURE_OUT_DIR || '/out';

  if (!ALLOWED_KINDS.has(kind)) {
    throw new Error(`Unsupported CAPTURE_KIND '${kind}'.`);
  }
  const token = readTokenFile(tokenFile, kind);
  const expectedFingerprint = fingerprint ? normalizeFingerprint(fingerprint) : '';
  const state = {
    kind,
    baseUrl,
    authHeader: `${AUTH_PREFIX[kind]}${token}`,
    outDir,
    captured: new Map(),
    tlsConfig: {
      expectedFingerprint,
      rejectUnauthorized: expectedFingerprint ? false : !insecureLab,
    },
  };

  let apidocResult;
  if (kind === 'pve') {
    apidocResult = await capturePve(state);
  } else if (kind === 'pbs') {
    apidocResult = await capturePbs(state);
  } else {
    apidocResult = await capturePdm(state);
  }

  const summary = {
    kind,
    capturedAt: new Date().toISOString(),
    endpointCount: state.captured.size,
    okCount: [...state.captured.values()].filter((e) => e.status >= 200 && e.status < 300).length,
    apidoc: apidocResult,
    manifestSha256: crypto
      .createHash('sha256')
      .update([...state.captured.keys()].sort().join('\n'))
      .digest('hex'),
  };
  fs.writeFileSync(
    path.join(outDir, '_capture_meta.json'),
    `${JSON.stringify(summary, null, 2)}\n`,
    {
      mode: 0o600,
    }
  );
  console.log(JSON.stringify(summary, null, 2));
}

main().catch((err) => {
  console.error(`ERROR: ${err instanceof Error ? err.message : String(err)}`);
  process.exit(1);
});
