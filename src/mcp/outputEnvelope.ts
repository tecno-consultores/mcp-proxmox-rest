// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import { z } from 'zod';
import { redactUnknown } from '../security/redactor.js';

export const ToolStatusSchema = z.enum(['OK', 'WRITES_DISABLED', 'NOT_CONFIGURED', 'ERROR']);
export type ToolStatus = z.infer<typeof ToolStatusSchema>;

export const ToolOutputEnvelopeSchema = z.object({
  ok: z.boolean(),
  tool: z.string().min(1),
  status: ToolStatusSchema,
  summary: z.string().min(1),
  data: z.record(z.string(), z.unknown()),
  warnings: z.array(z.string()),
});

export type ToolOutputEnvelope = z.infer<typeof ToolOutputEnvelopeSchema>;

export interface McpDualToolResult {
  readonly [key: string]: unknown;
  readonly isError?: boolean;
  readonly content: Array<{ readonly type: 'text'; readonly text: string }>;
  readonly structuredContent: ToolOutputEnvelope;
}

export function buildValidatedToolResult(envelope: ToolOutputEnvelope): McpDualToolResult {
  const redacted = redactUnknown(envelope);
  const validated = ToolOutputEnvelopeSchema.parse(redacted);
  return {
    ...(validated.ok ? {} : { isError: true }),
    content: [{ type: 'text', text: JSON.stringify(validated) }],
    structuredContent: validated,
  };
}
