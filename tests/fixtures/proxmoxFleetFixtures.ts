// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores
// Sanitized Proxmox VE 8.3 / PBS 3.2 REST API parity fixtures backed strictly by replayFetch (REQ-070).

import type { RestFetchFn } from '../../src/proxmox/restClient.js';
import { createPbsReplayFetch, createPveReplayFetch } from './replayFetch.js';

export function createSanitizedPve83Fetch(nowMs: number): RestFetchFn {
  return createPveReplayFetch(nowMs);
}

export function createSanitizedPbs32Fetch(nowMs: number): RestFetchFn {
  return createPbsReplayFetch(nowMs);
}
