#!/usr/bin/env node
// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores
// Real standalone TLS HTTPS Proxmox VE capture replay server for Docker Compose E2E (REQ-073).

import * as fs from 'node:fs';
import * as https from 'node:https';
import * as path from 'node:path';

const CAPTURE_DIR = process.env.REPLAY_CAPTURE_DIR ?? '/app/tests/fixtures/captures/pve';
const KEY_PATH = process.env.REPLAY_TLS_KEY ?? '/certs/key.pem';
const CERT_PATH = process.env.REPLAY_TLS_CERT ?? '/certs/cert.pem';
const PORT = Number.parseInt(process.env.REPLAY_PORT ?? '8006', 10);
const BASE_EPOCH_SEC = 1_766_000_000;

const EPOCH_KEYS = new Set([
  'notafter',
  'notbefore',
  'expire',
  'snaptime',
  'backup-time',
  'last-run-endtime',
  'starttime',
  'endtime',
]);

function rebaseTimestamps(val, deltaSec) {
  if (val === null || val === undefined || deltaSec === 0) return val;
  if (Array.isArray(val)) return val.map((item) => rebaseTimestamps(item, deltaSec));
  if (typeof val === 'object') {
    const out = {};
    for (const [k, v] of Object.entries(val)) {
      out[k] =
        EPOCH_KEYS.has(k) && typeof v === 'number' && v > 1_000_000_000
          ? v + deltaSec
          : rebaseTimestamps(v, deltaSec);
    }
    return out;
  }
  return val;
}

function loadEntries(dir) {
  const index = JSON.parse(fs.readFileSync(path.join(dir, 'index.json'), 'utf8'));
  const map = new Map();
  for (const [reqPath, filename] of Object.entries(index)) {
    const entry = JSON.parse(fs.readFileSync(path.join(dir, filename), 'utf8'));
    map.set(reqPath, entry);
  }
  return map;
}

const entries = loadEntries(CAPTURE_DIR);
const key = fs.readFileSync(KEY_PATH, 'utf8');
const cert = fs.readFileSync(CERT_PATH, 'utf8');

const server = https.createServer({ key, cert, minVersion: 'TLSv1.3' }, (req, res) => {
  const parsed = new URL(req.url ?? '/', 'https://127.0.0.1');
  if (parsed.pathname === '/healthz') {
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end(JSON.stringify({ status: 'ok', entries: entries.size }));
    return;
  }
  const exactKey = `${parsed.pathname}${parsed.search}`;
  const found = entries.get(exactKey);
  if (found === undefined) {
    res.writeHead(404, { 'content-type': 'application/json' });
    res.end(JSON.stringify({ data: null, errors: { path: `Uncaptured endpoint: ${exactKey}` } }));
    return;
  }
  const deltaSec = Math.floor(Date.now() / 1000) - BASE_EPOCH_SEC;
  const payload = rebaseTimestamps(found.body ?? { data: null }, deltaSec);
  res.writeHead(found.status, { 'content-type': 'application/json' });
  res.end(JSON.stringify(payload));
});

server.listen(PORT, '0.0.0.0', () => {
  process.stderr.write(
    `[e2e-replay] TLS 1.3 replay listening on :${PORT} (${entries.size} routes)\n`
  );
});

process.on('SIGTERM', () => server.close(() => process.exit(0)));
process.on('SIGINT', () => server.close(() => process.exit(0)));
