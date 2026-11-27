import { z } from 'zod';
import { FINDING_STATUSES, MODULE_IDS } from '../constants.js';

const idParams = z.object({
  id: z.string().uuid(),
});

export const noInputSchema = z.object({
  body: z.object({}).strict(),
  params: z.object({}).strict(),
  query: z.object({}).strict(),
});

export const listScansSchema = z.object({
  body: z.object({}).strict(),
  params: z.object({}).strict(),
  query: z
    .object({
      limit: z.coerce.number().int().min(1).max(100).default(20),
      offset: z.coerce.number().int().min(0).max(100000).default(0),
    })
    .strict(),
});

export const scanIdSchema = z.object({
  body: z.object({}).strict(),
  params: idParams,
  query: z.object({}).strict(),
});

export const listFindingsSchema = z.object({
  body: z.object({}).strict(),
  params: z.object({}).strict(),
  query: z
    .object({
      scanId: z.string().uuid().optional(),
      module: z.enum(MODULE_IDS).optional(),
      severity: z.enum(['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFORMATIONAL']).optional(),
      status: z.enum(FINDING_STATUSES).optional(),
      q: z.string().trim().max(200).optional(),
      limit: z.coerce.number().int().min(1).max(200).default(50),
      offset: z.coerce.number().int().min(0).max(100000).default(0),
    })
    .strict(),
});

export const findingIdSchema = z.object({
  body: z.object({}).strict(),
  params: idParams,
  query: z.object({}).strict(),
});

export const updateStatusSchema = z.object({
  body: z
    .object({
      status: z.enum(FINDING_STATUSES),
    })
    .strict(),
  params: idParams,
  query: z.object({}).strict(),
});

export const compareHistorySchema = z.object({
  body: z.object({}).strict(),
  params: z.object({}).strict(),
  query: z
    .object({
      left: z.string().uuid(),
      right: z.string().uuid(),
    })
    .strict(),
});
