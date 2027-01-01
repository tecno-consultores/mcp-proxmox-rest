#!/usr/bin/env node
// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores
// Multi-protocol TLS 1.3 replay server (PVE :8006, PBS :8007, PDM :8443, Semaphore :3000) with real auth & Safe Mode mutation state (REQ-073, REQ-121).

import * as fs from 'node:fs';
import * as https from 'node:https';
import * as path from 'node:path';

const CAPTURES_ROOT = process.env.REPLAY_CAPTURES_ROOT ?? '/captures';
const KEY_PATH = process.env.REPLAY_TLS_KEY ?? '/certs/key.pem';
const CERT_PATH = process.env.REPLAY_TLS_CERT ?? '/certs/cert.pem';
const PVE_PORT = Number.parseInt(process.env.REPLAY_PORT ?? '8006', 10);
const PBS_PORT = Number.parseInt(process.env.REPLAY_PBS_PORT ?? '8007', 10);
const PDM_PORT = Number.parseInt(process.env.REPLAY_PDM_PORT ?? '8443', 10);
const SEM_PORT = Number.parseInt(process.env.REPLAY_SEMAPHORE_PORT ?? '3000', 10);
const EXPECTED_PVE_AUTH = process.env.REPLAY_EXPECTED_PVE_AUTH ?? '';
const EXPECTED_PBS_AUTH = process.env.REPLAY_EXPECTED_PBS_AUTH ?? '';
const EXPECTED_PDM_AUTH = process.env.REPLAY_EXPECTED_PDM_AUTH ?? '';
const EXPECTED_SEM_AUTH = process.env.REPLAY_EXPECTED_SEM_AUTH ?? '';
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

function readBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      const text = Buffer.concat(chunks).toString('utf8');
      if (text.trim() === '') return resolve({});
      try {
        resolve(JSON.parse(text));
      } catch {
        resolve({});
      }
    });
    req.on('error', reject);
  });
}

function sendJson(res, status, payload) {
  res.writeHead(status, { 'content-type': 'application/json' });
  res.end(JSON.stringify(payload));
}

function checkAuth(req, expectedAuth, prefix) {
  const actual =
    typeof req.headers.authorization === 'string' ? req.headers.authorization.trim() : '';
  if (expectedAuth !== '') {
    return actual === expectedAuth;
  }
  return actual.startsWith(prefix);
}

const pveEntries = loadEntries(path.join(CAPTURES_ROOT, 'pve'));
const pbsEntries = loadEntries(path.join(CAPTURES_ROOT, 'pbs'));
const pdmEntries = loadEntries(path.join(CAPTURES_ROOT, 'pdm'));
const pveApiDocText = fs.readFileSync(path.join(CAPTURES_ROOT, 'pve', 'apidoc.js'), 'utf8');
const pbsApiDocText = fs.readFileSync(path.join(CAPTURES_ROOT, 'pbs', 'apidoc.js'), 'utf8');
const key = fs.readFileSync(KEY_PATH, 'utf8');
const cert = fs.readFileSync(CERT_PATH, 'utf8');
const tlsOpts = { key, cert, minVersion: 'TLSv1.3' };

// Mutable live state for E2E Safe Mode & provisioning tests
const pveState = {
  clusterFwEnable: 1,
  lxc201Rules: [
    {
      pos: 0,
      type: 'in',
      action: 'ACCEPT',
      proto: 'tcp',
      dport: '80',
      enable: 1,
      digest: '1111111111111111111111111111111111111111',
    },
  ],
  provisionedLxcs: new Map(),
  nextVmid: 250,
  taskCounter: 1,
};

function makeUpid(node, action, vmid) {
  const seq = String(pveState.taskCounter++).padStart(8, '0');
  return `UPID:${node}:00001000:${seq}:694AF700:${action}:${vmid}:ops@pve!rw:`;
}

async function handlePveMutation(req, res, parsed) {
  const body = await readBody(req);
  const p = parsed.pathname;

  if (req.method === 'PUT' && p === '/api2/json/cluster/firewall/options') {
    pveState.clusterFwEnable = Number(body.enable ?? 1);
    return sendJson(res, 200, { data: null });
  }
  if (req.method === 'POST' && p === '/api2/json/nodes/pve-node-1/lxc/201/firewall/rules') {
    const inserted = {
      pos: 0,
      ...body,
      digest: '2222222222222222222222222222222222222222',
    };
    pveState.lxc201Rules = [
      inserted,
      ...pveState.lxc201Rules.map((r, i) => ({ ...r, pos: i + 1 })),
    ];
    return sendJson(res, 200, { data: null });
  }
  if (
    req.method === 'DELETE' &&
    p.startsWith('/api2/json/nodes/pve-node-1/lxc/201/firewall/rules/')
  ) {
    const idx = Number.parseInt(p.split('/').pop() ?? '-1', 10);
    if (idx >= 0 && idx < pveState.lxc201Rules.length) {
      pveState.lxc201Rules.splice(idx, 1);
      pveState.lxc201Rules = pveState.lxc201Rules.map((r, i) => ({ ...r, pos: i }));
    }
    return sendJson(res, 200, { data: null });
  }
  if (req.method === 'POST' && p === '/api2/json/nodes/pve-node-1/lxc') {
    const vmid = Number(body.vmid ?? pveState.nextVmid++);
    pveState.provisionedLxcs.set(vmid, {
      vmid,
      hostname: String(body.hostname ?? `ct-${vmid}`),
      unprivileged: Number(body.unprivileged ?? 1),
      net0: String(body.net0 ?? 'name=eth0,bridge=vmbr0,ip=dhcp,firewall=1'),
      status: Number(body.start ?? 0) === 1 ? 'running' : 'stopped',
    });
    return sendJson(res, 200, { data: makeUpid('pve-node-1', 'vzcreate', vmid) });
  }
  if (
    req.method === 'POST' &&
    /^\/api2\/json\/nodes\/pve-node-1\/lxc\/\d+\/status\/start$/.test(p)
  ) {
    const vmid = Number(p.split('/')[5]);
    const rec = pveState.provisionedLxcs.get(vmid);
    if (rec) rec.status = 'running';
    return sendJson(res, 200, { data: makeUpid('pve-node-1', 'vzstart', vmid) });
  }
  if (req.method === 'POST' && /^\/api2\/json\/nodes\/pve-node-1\/lxc\/\d+\/snapshot$/.test(p)) {
    const vmid = Number(p.split('/')[5]);
    return sendJson(res, 200, { data: makeUpid('pve-node-1', 'vzsnapshot', vmid) });
  }
  return sendJson(res, 404, {
    data: null,
    errors: { path: `Unhandled mutation ${req.method} ${p}` },
  });
}

function handlePveDynamicGet(parsed, res) {
  const p = parsed.pathname;
  if (p === '/api2/json/cluster/firewall/options') {
    sendJson(res, 200, { data: { enable: pveState.clusterFwEnable, policy_in: 'DROP' } });
    return true;
  }
  if (p === '/api2/json/nodes/pve-node-1/lxc/201/feature') {
    sendJson(res, 200, { data: { hasFeature: 0 } });
    return true;
  }
  if (p === '/api2/json/nodes/pve-node-1/lxc/201/firewall/rules') {
    sendJson(res, 200, { data: pveState.lxc201Rules });
    return true;
  }
  if (p === '/api2/json/cluster/nextid') {
    sendJson(res, 200, { data: String(pveState.nextVmid) });
    return true;
  }
  if (p === '/api2/json/nodes/pve-node-1/status') {
    sendJson(res, 200, {
      data: {
        cpuinfo: { cpus: 16 },
        memory: { total: 68_719_476_736, free: 51_539_607_552, used: 17_179_869_184 },
      },
    });
    return true;
  }
  if (p === '/api2/json/nodes/pve-node-1/storage') {
    sendJson(res, 200, {
      data: [
        { storage: 'local', active: 1, avail: 100_000_000_000, content: 'vztmpl,iso,backup' },
        { storage: 'local-lvm', active: 1, avail: 500_000_000_000, content: 'images,rootdir' },
      ],
    });
    return true;
  }
  if (p === '/api2/json/nodes/pve-node-1/storage/local/content') {
    const contentFilter = parsed.searchParams.get('content');
    if (contentFilter === 'backup') {
      const nowSec = Math.floor(Date.now() / 1000) - 3600;
      sendJson(res, 200, {
        data: [
          {
            volid: 'local:backup/vzdump-lxc-201-2027_01_01-03_00_00.tar.zst',
            ctime: nowSec,
            size: 134_217_728,
            protected: 1,
          },
        ],
      });
      return true;
    }
    sendJson(res, 200, {
      data: [{ volid: 'local:vztmpl/ubuntu-26.04-standard_26.04-1_amd64.tar.zst' }],
    });
    return true;
  }
  if (p === '/api2/json/cluster/ha/resources') {
    sendJson(res, 200, { data: [{ sid: 'ct:201', group: 'ha-core', state: 'started' }] });
    return true;
  }
  if (p === '/api2/json/cluster/replication') {
    sendJson(res, 200, { data: [] });
    return true;
  }
  if (p === '/api2/json/pools') {
    sendJson(res, 200, { data: [{ poolid: 'apps', members: [{ vmid: 201 }] }] });
    return true;
  }
  if (
    p === '/api2/json/nodes/pve-node-1/lxc/201/pending' ||
    p === '/api2/json/nodes/pve-node-1/lxc/201/firewall/aliases' ||
    p === '/api2/json/nodes/pve-node-1/lxc/201/firewall/ipset'
  ) {
    sendJson(res, 200, { data: [] });
    return true;
  }
  if (p === '/api2/json/cluster/backup') {
    sendJson(res, 200, { data: [{ id: 'nightly-pbs', enabled: 1, all: 1, storage: 'pbs-main' }] });
    return true;
  }
  if (/^\/api2\/json\/nodes\/pve-node-1\/tasks\/[^/]+\/status$/.test(p)) {
    sendJson(res, 200, { data: { status: 'stopped', exitstatus: 'OK' } });
    return true;
  }
  if (/^\/api2\/json\/nodes\/pve-node-1\/tasks\/[^/]+\/log$/.test(p)) {
    sendJson(res, 200, { data: [{ n: 1, t: 'TASK OK' }] });
    return true;
  }
  const lxcCfgMatch =
    /^\/api2\/json\/nodes\/pve-node-1\/lxc\/(\d+)\/(config|status\/current)$/.exec(p);
  if (lxcCfgMatch) {
    const rec = pveState.provisionedLxcs.get(Number(lxcCfgMatch[1]));
    if (rec) {
      sendJson(res, 200, { data: rec });
      return true;
    }
  }
  if (p === '/pve-docs/api-viewer/apidoc.js') {
    res.writeHead(200, { 'content-type': 'application/javascript; charset=utf-8' });
    res.end(pveApiDocText);
    return true;
  }
  if (p === '/api2/json/nodes/pve-node-1/tasks') {
    sendJson(res, 200, {
      data: [{ upid: 'UPID:pve-node-1:0001:0001:694AF600:vzdump:101:root@pam:', status: 'OK' }],
    });
    return true;
  }
  return false;
}

function createStaticReplayHandler(entries, expectedAuth, authPrefix, extraGet, extraMut) {
  return async (req, res) => {
    const parsed = new URL(req.url ?? '/', 'https://127.0.0.1');
    if (parsed.pathname === '/healthz') {
      return sendJson(res, 200, { status: 'ok', entries: entries.size });
    }
    if (!checkAuth(req, expectedAuth, authPrefix)) {
      return sendJson(res, 401, { data: null, errors: { auth: 'Unauthorized replay token' } });
    }
    if (req.method !== 'GET' && extraMut) {
      return extraMut(req, res, parsed);
    }
    if (req.method === 'GET' && extraGet && extraGet(parsed, res)) {
      return;
    }
    const exactKey = `${parsed.pathname}${parsed.search}`;
    const found = entries.get(exactKey) ?? entries.get(parsed.pathname);
    if (found === undefined) {
      return sendJson(res, 404, {
        data: null,
        errors: { path: `Uncaptured endpoint: ${exactKey}` },
      });
    }
    const deltaSec = Math.floor(Date.now() / 1000) - BASE_EPOCH_SEC;
    return sendJson(res, found.status, rebaseTimestamps(found.body ?? { data: null }, deltaSec));
  };
}

// Semaphore REST replay state
const semTasks = new Map();
let semNextTaskId = 100;

async function handleSemaphore(req, res) {
  const parsed = new URL(req.url ?? '/', 'https://127.0.0.1');
  if (parsed.pathname === '/healthz') {
    return sendJson(res, 200, { status: 'ok', service: 'semaphore-replay' });
  }
  if (!checkAuth(req, EXPECTED_SEM_AUTH, 'Bearer ')) {
    return sendJson(res, 401, { error: 'Unauthorized Semaphore token' });
  }
  if (req.method === 'GET' && parsed.pathname === '/api/project/1/templates') {
    return sendJson(res, 200, [
      {
        id: 10,
        name: 'harden-pve-ssh',
        playbook: 'harden-ssh.yml',
        description: 'CIS SSH hardening',
      },
    ]);
  }
  if (req.method === 'POST' && parsed.pathname === '/api/project/1/tasks') {
    const body = await readBody(req);
    const id = semNextTaskId++;
    const rec = {
      id,
      template_id: Number(body.template_id ?? 0),
      status: 'success',
      dry_run: Boolean(body.dry_run),
      params: { dry_run: Boolean(body.dry_run) },
      end: new Date().toISOString(),
    };
    semTasks.set(id, rec);
    return sendJson(res, 201, rec);
  }
  const taskMatch = /^\/api\/project\/1\/tasks\/(\d+)$/.exec(parsed.pathname);
  if (req.method === 'GET' && taskMatch) {
    const rec = semTasks.get(Number(taskMatch[1]));
    return rec ? sendJson(res, 200, rec) : sendJson(res, 404, { error: 'Task not found' });
  }
  return sendJson(res, 404, { error: `Unknown Semaphore route ${req.method} ${parsed.pathname}` });
}

function handlePbsDynamicGet(parsed, res) {
  if (parsed.pathname === '/docs/api-viewer/apidoc.js') {
    res.writeHead(200, { 'content-type': 'application/javascript; charset=utf-8' });
    res.end(pbsApiDocText);
    return true;
  }
  return false;
}

const servers = [
  {
    name: 'pve',
    port: PVE_PORT,
    server: https.createServer(
      tlsOpts,
      createStaticReplayHandler(
        pveEntries,
        EXPECTED_PVE_AUTH,
        'PVEAPIToken=',
        handlePveDynamicGet,
        handlePveMutation
      )
    ),
  },
  {
    name: 'pbs',
    port: PBS_PORT,
    server: https.createServer(
      tlsOpts,
      createStaticReplayHandler(pbsEntries, EXPECTED_PBS_AUTH, 'PBSAPIToken=', handlePbsDynamicGet)
    ),
  },
  {
    name: 'pdm',
    port: PDM_PORT,
    server: https.createServer(
      tlsOpts,
      createStaticReplayHandler(pdmEntries, EXPECTED_PDM_AUTH, 'PDMAPIToken=')
    ),
  },
  {
    name: 'semaphore',
    port: SEM_PORT,
    server: https.createServer(tlsOpts, handleSemaphore),
  },
];

for (const item of servers) {
  item.server.listen(item.port, '0.0.0.0', () => {
    process.stderr.write(`[e2e-replay] TLS 1.3 ${item.name} listening on :${item.port}\n`);
  });
}

function shutdown() {
  for (const item of servers) {
    item.server.close();
  }
  process.exit(0);
}
process.on('SIGTERM', shutdown);
process.on('SIGINT', shutdown);
