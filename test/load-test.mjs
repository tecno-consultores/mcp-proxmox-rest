// SPDX-License-Identifier: MIT
// k6 smoke & latency threshold probe for @sinfallas/mcp-proxmox-rest Streamable HTTP.
import http from 'k6/http';
import { check } from 'k6';

export const options = {
  vus: 5,
  duration: '10s',
  thresholds: {
    http_req_failed: ['rate<0.01'],
    http_req_duration: ['p(95)<200'],
  },
};

const BASE_URL = __ENV.BASE_URL || 'http://127.0.0.1:8787';

export default function () {
  const res = http.get(`${BASE_URL}/healthz`);
  check(res, {
    'status is 200': (r) => r.status === 200,
    'has OSHP header': (r) => r.headers['X-Content-Type-Options'] === 'nosniff',
  });
}
