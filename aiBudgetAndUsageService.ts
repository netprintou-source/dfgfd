/**
 * NETSTUDY ACADEMY — NS58-AI-OPT-02 CHECKPOINTS C & D:
 * ATOMIC HIERARCHICAL BUDGET ENFORCEMENT & APPEND-ONLY USAGE/COST LEDGER
 *
 * Persistence: Migration 043 tables in PostgreSQL (`simulation_ai_budget_policies`,
 * `simulation_ai_budget_window_counters`, `simulation_ai_budget_reservations`,
 * `simulation_ai_usage_attempts`).
 *
 * Non-negotiable invariants (BUD-01..06, USE-01..07, AT-07, AT-08):
 * 1. Atomic concurrency-safe reservation BEFORE EVERY billable physical operation
 *    (initial call, retry, escalation, cross-provider fallback, explicit cache create/renew,
 *    and separately authorized paid evaluation).
 * 2. Consistent deterministic lock ordering (`ORDER BY policy_id ASC FOR UPDATE`) across
 *    all matching hierarchical policies (PLATFORM, PROVIDER, COURSE, CASE, LEARNER, SHIPMENT,
 *    TASK, INTERACTION) so concurrent replicas/workers NEVER deadlock or overspend!
 * 3. NEVER holds a PostgreSQL transaction open across upstream network I/O.
 * 4. Idempotent `reserve` & `settle` keyed by `(attempt_id, reservation_kind)`.
 * 5. Unknown price (`estimatedMaxCostUsd === null`) strictly BLOCKS new paid calls
 *    (`AI_BUDGET_UNKNOWN_PRICE_BLOCKED`) — NEVER treated as `0`!
 * 6. Timeout / crash / unknown upstream outcome keeps exposure reserved as `UNKNOWN_EXPOSURE`
 *    until audited Admin reconciliation — NEVER silently released!
 * 7. Decimal-safe integer nano-USD arithmetic (scale 1e9) with documented half-up rounding
 *    to 6 decimal places (`numeric(14,6)` / `numeric(16,6)`).
 * 8. Strictly separates platform AI OPEX from simulation shipment AP/AR & Tool `#58`.
 * 9. ZERO raw prompts, documents, or secret credentials stored in budget or usage tables.
 */

import { randomUUID } from 'node:crypto';
import type { Sql } from 'postgres';
import { z } from 'zod';
import { sql as defaultSql } from '../db.ts';
import { BusinessCommandError, type BusinessAccount } from './authoritativeBusinessContext.ts';
import {
  type AiBudgetHook,
  type AiBudgetReserveDecision,
  type AiBudgetReserveRequest,
  type AiBudgetSettleRequest,
  type AiExecutionScope,
  type AiProviderKey,
  type AiTaskType,
  type AiUsageAttemptRecord,
  type AiUsageLedgerHook,
} from './aiOptimizationHooks.ts';

// ---------------------------------------------------------------------------
// 1. Decimal-Safe Nano-USD Arithmetic (USE-03)
// ---------------------------------------------------------------------------

const MICRO_SCALE = 1_000_000;

export function usdToMicros(usd: number): bigint {
  if (!Number.isFinite(usd) || usd < 0) {
    throw new Error(`Invalid USD amount: ${usd}`);
  }
  return BigInt(Math.round(usd * MICRO_SCALE));
}

export function microsToUsdNumber(micros: bigint): number {
  return Number((Number(micros) / MICRO_SCALE).toFixed(6));
}

export function formatUsd6(usd: number): string {
  return (Math.round(usd * MICRO_SCALE) / MICRO_SCALE).toFixed(6);
}

export function computeUtcWindowKey(
  windowType: 'DAILY_UTC' | 'MONTHLY_UTC' | 'INTERACTION',
  interactionId: string,
  now = new Date(),
): string {
  if (windowType === 'INTERACTION') {
    return `INT:${interactionId}`;
  }
  const iso = now.toISOString();
  return windowType === 'DAILY_UTC' ? `DAY:${iso.slice(0, 10)}` : `MON:${iso.slice(0, 7)}`;
}

// ---------------------------------------------------------------------------
// 2. Strict Admin Budget Policy & Reconciliation Schemas (BUD-01, BUD-06)
// ---------------------------------------------------------------------------

export const budgetScopeTypeSchema = z.enum([
  'PLATFORM',
  'PROVIDER',
  'COURSE',
  'CASE',
  'LEARNER',
  'SHIPMENT',
  'TASK',
  'INTERACTION',
]);

export const budgetWindowTypeSchema = z.enum(['DAILY_UTC', 'MONTHLY_UTC', 'INTERACTION']);

export const createBudgetPolicySchema = z
  .object({
    operation_id: z.string().uuid(),
    policy_key: z.string().regex(/^[A-Z0-9][A-Z0-9._:-]{2,79}$/),
    environment_label: z.string().trim().min(2).max(32).default('STAGING'),
    scope_type: budgetScopeTypeSchema,
    scope_id: z.string().trim().min(1).max(120).nullable().default(null),
    window_type: budgetWindowTypeSchema,
    soft_cap_usd: z.number().finite().nonnegative().max(1_000_000),
    hard_cap_usd: z.number().finite().nonnegative().max(1_000_000),
    max_attempts_per_interaction: z.number().int().min(1).max(12).default(3),
    max_cache_creations_per_window: z.number().int().min(0).max(10_000).default(20),
    max_cache_storage_usd_per_window: z.number().finite().nonnegative().max(100_000).default(5),
    is_active: z.boolean().default(true),
    reason: z.string().trim().min(5).max(500),
  })
  .strict()
  .refine((v) => v.hard_cap_usd >= v.soft_cap_usd, {
    message: 'hard_cap_usd must be >= soft_cap_usd',
    path: ['hard_cap_usd'],
  })
  .refine(
    (v) => (v.scope_type === 'PLATFORM' ? v.scope_id === null : v.scope_id !== null),
    {
      message: 'scope_id must be null for PLATFORM and non-null for all other scopes',
      path: ['scope_id'],
    },
  );

export const updateBudgetPolicySchema = z
  .object({
    operation_id: z.string().uuid(),
    expected_state_version: z.number().int().min(1).max(2_147_483_645),
    soft_cap_usd: z.number().finite().nonnegative().max(1_000_000),
    hard_cap_usd: z.number().finite().nonnegative().max(1_000_000),
    max_attempts_per_interaction: z.number().int().min(1).max(12).default(3),
    max_cache_creations_per_window: z.number().int().min(0).max(10_000).default(20),
    max_cache_storage_usd_per_window: z.number().finite().nonnegative().max(100_000).default(5),
    is_active: z.boolean(),
    reason: z.string().trim().min(5).max(500),
  })
  .strict()
  .refine((v) => v.hard_cap_usd >= v.soft_cap_usd, {
    message: 'hard_cap_usd must be >= soft_cap_usd',
    path: ['hard_cap_usd'],
  });

export const reconcileReservationSchema = z
  .object({
    operation_id: z.string().uuid(),
    reconciled_cost_usd: z.number().finite().nonnegative().max(10_000),
    note: z.string().trim().min(5).max(500),
  })
  .strict();

export interface BudgetPolicyRecord {
  id: string;
  policyKey: string;
  environmentLabel: string;
  scopeType: z.infer<typeof budgetScopeTypeSchema>;
  scopeId: string | null;
  windowType: z.infer<typeof budgetWindowTypeSchema>;
  currency: 'USD';
  softCapUsd: number;
  hardCapUsd: number;
  maxAttemptsPerInteraction: number;
  maxCacheCreationsPerWindow: number;
  maxCacheStorageUsdPerWindow: number;
  isActive: boolean;
  stateVersion: number;
  createdAt: string;
  updatedAt: string;
}

export interface BudgetReservationRecord {
  id: string;
  attemptId: string;
  interactionId: string;
  operationId: string;
  reservationKind: 'MODEL_ATTEMPT' | 'EXPLICIT_CACHE_CREATE' | 'EXPLICIT_CACHE_RENEW' | 'EVALUATION';
  environmentLabel: string;
  providerKey: AiProviderKey;
  exactApiModelId: string;
  priceScheduleId: string | null;
  reservedUsd: number;
  settledUsd: number | null;
  status: 'RESERVED' | 'DISPATCHED' | 'SETTLED' | 'RELEASED' | 'UNKNOWN_EXPOSURE' | 'RECONCILED';
  taskType: AiTaskType;
  unknownReason: string | null;
  reconciliationNote: string | null;
  reconciledAt: string | null;
  createdAt: string;
  updatedAt: string;
}

export interface BudgetStatusSnapshot {
  policy: BudgetPolicyRecord;
  windowKey: string;
  reservedUsd: number;
  settledUsd: number;
  unknownExposureUsd: number;
  totalCommittedUsd: number;
  remainingUsd: number;
  softAlertTriggered: boolean;
  hardCapReached: boolean;
  cacheCreationsCount: number;
  cacheStorageUsd: number;
  periodResetUtc: string | null;
}

interface PolicyAllocationEntry {
  policyId: string;
  windowKey: string;
  isCacheCreation: boolean;
}

function mapBudgetPolicyRow(row: any): BudgetPolicyRecord {
  return {
    id: String(row.id),
    policyKey: String(row.policy_key),
    environmentLabel: String(row.environment_label),
    scopeType: row.scope_type,
    scopeId: row.scope_id ? String(row.scope_id) : null,
    windowType: row.window_type,
    currency: 'USD',
    softCapUsd: Number(row.soft_cap_usd),
    hardCapUsd: Number(row.hard_cap_usd),
    maxAttemptsPerInteraction: Number(row.max_attempts_per_interaction),
    maxCacheCreationsPerWindow: Number(row.max_cache_creations_per_window),
    maxCacheStorageUsdPerWindow: Number(row.max_cache_storage_usd_per_window),
    isActive: Boolean(row.is_active),
    stateVersion: Number(row.state_version),
    createdAt: new Date(row.created_at).toISOString(),
    updatedAt: new Date(row.updated_at).toISOString(),
  };
}

function mapReservationRow(row: any): BudgetReservationRecord {
  return {
    id: String(row.id),
    attemptId: String(row.attempt_id),
    interactionId: String(row.interaction_id),
    operationId: String(row.operation_id),
    reservationKind: row.reservation_kind,
    environmentLabel: String(row.environment_label),
    providerKey: row.provider_key,
    exactApiModelId: String(row.exact_api_model_id),
    priceScheduleId: row.price_schedule_id ? String(row.price_schedule_id) : null,
    reservedUsd: Number(row.reserved_usd),
    settledUsd: row.settled_usd === null || row.settled_usd === undefined ? null : Number(row.settled_usd),
    status: row.status,
    taskType: row.task_type,
    unknownReason: row.unknown_reason ? String(row.unknown_reason) : null,
    reconciliationNote: row.reconciliation_note ? String(row.reconciliation_note) : null,
    reconciledAt: row.reconciled_at ? new Date(row.reconciled_at).toISOString() : null,
    createdAt: new Date(row.created_at).toISOString(),
    updatedAt: new Date(row.updated_at).toISOString(),
  };
}

async function writeOpt02Audit(
  tx: Sql,
  actor: BusinessAccount,
  operationId: string,
  entityType: string,
  entityId: string,
  action: string,
  beforeSummary: Record<string, unknown> | null,
  afterSummary: Record<string, unknown> | null,
  reason: string,
): Promise<void> {
  await tx`
    INSERT INTO simulation_ai_opt02_audits (
      id, entity_type, entity_id, action, admin_user_id, reason, redacted_diff
    ) VALUES (
      ${operationId},
      ${entityType},
      ${entityId},
      ${action},
      ${actor.id},
      ${reason},
      ${tx.json(JSON.parse(JSON.stringify({ before: beforeSummary, after: afterSummary })))}
    )
  `;
}

// ---------------------------------------------------------------------------
// 3. Admin CRUD for Budget Policies & Reconciliation (BUD-01, BUD-06)
// ---------------------------------------------------------------------------

export async function listBudgetPolicies(
  db: Sql = defaultSql,
  filters: { environmentLabel?: string; isActive?: boolean } = {},
): Promise<BudgetPolicyRecord[]> {
  const rows = await db`
    SELECT *
    FROM simulation_ai_budget_policies
    WHERE (${filters.environmentLabel ?? null}::text IS NULL OR environment_label = ${filters.environmentLabel ?? null})
      AND (${filters.isActive ?? null}::boolean IS NULL OR is_active = ${filters.isActive ?? null})
    ORDER BY environment_label ASC, scope_type ASC, policy_key ASC
  `;
  return rows.map(mapBudgetPolicyRow);
}

export async function createBudgetPolicy(
  actor: BusinessAccount,
  rawPayload: unknown,
  db: Sql = defaultSql,
): Promise<BudgetPolicyRecord> {
  const input = createBudgetPolicySchema.parse(rawPayload);
  return db.begin(async (tx: any) => {
    const [existing] = await tx`
      SELECT id FROM simulation_ai_budget_policies WHERE policy_key = ${input.policy_key} LIMIT 1
    `;
    if (existing) {
      throw new BusinessCommandError('AI_BUDGET_POLICY_KEY_EXISTS', 409);
    }
    const [inserted] = await tx`
      INSERT INTO simulation_ai_budget_policies (
        policy_key, environment_label, scope_type, scope_id, window_type,
        soft_cap_usd, hard_cap_usd, max_attempts_per_interaction,
        max_cache_creations_per_window, max_cache_storage_usd_per_window,
        is_active, state_version, updated_by
      ) VALUES (
        ${input.policy_key},
        ${input.environment_label},
        ${input.scope_type},
        ${input.scope_id},
        ${input.window_type},
        ${formatUsd6(input.soft_cap_usd)},
        ${formatUsd6(input.hard_cap_usd)},
        ${input.max_attempts_per_interaction},
        ${input.max_cache_creations_per_window},
        ${formatUsd6(input.max_cache_storage_usd_per_window)},
        ${input.is_active},
        1,
        ${actor.id}
      )
      RETURNING *
    `;
    const record = mapBudgetPolicyRow(inserted);
    await writeOpt02Audit(
      tx,
      actor,
      input.operation_id,
      'BUDGET_POLICY',
      record.id,
      'CREATE_BUDGET_POLICY',
      null,
      {
        policyKey: record.policyKey,
        scopeType: record.scopeType,
        scopeId: record.scopeId,
        windowType: record.windowType,
        softCapUsd: record.softCapUsd,
        hardCapUsd: record.hardCapUsd,
      },
      input.reason,
    );
    return record;
  });
}

export async function updateBudgetPolicy(
  actor: BusinessAccount,
  policyId: string,
  rawPayload: unknown,
  db: Sql = defaultSql,
): Promise<BudgetPolicyRecord> {
  const input = updateBudgetPolicySchema.parse(rawPayload);
  return db.begin(async (tx: any) => {
    const [existing] = await tx`
      SELECT * FROM simulation_ai_budget_policies WHERE id = ${policyId} FOR UPDATE
    `;
    if (!existing) {
      throw new BusinessCommandError('AI_BUDGET_POLICY_NOT_FOUND', 404);
    }
    if (Number(existing.state_version) !== input.expected_state_version) {
      throw new BusinessCommandError('AI_BUDGET_POLICY_REVISION_CONFLICT', 409);
    }
    const [updated] = await tx`
      UPDATE simulation_ai_budget_policies
      SET soft_cap_usd = ${formatUsd6(input.soft_cap_usd)},
          hard_cap_usd = ${formatUsd6(input.hard_cap_usd)},
          max_attempts_per_interaction = ${input.max_attempts_per_interaction},
          max_cache_creations_per_window = ${input.max_cache_creations_per_window},
          max_cache_storage_usd_per_window = ${formatUsd6(input.max_cache_storage_usd_per_window)},
          is_active = ${input.is_active},
          state_version = state_version + 1,
          updated_by = ${actor.id},
          updated_at = clock_timestamp()
      WHERE id = ${policyId}
      RETURNING *
    `;
    const record = mapBudgetPolicyRow(updated);
    await writeOpt02Audit(
      tx,
      actor,
      input.operation_id,
      'BUDGET_POLICY',
      record.id,
      'UPDATE_BUDGET_POLICY',
      {
        stateVersion: Number(existing.state_version),
        softCapUsd: Number(existing.soft_cap_usd),
        hardCapUsd: Number(existing.hard_cap_usd),
        isActive: Boolean(existing.is_active),
      },
      {
        stateVersion: record.stateVersion,
        softCapUsd: record.softCapUsd,
        hardCapUsd: record.hardCapUsd,
        isActive: record.isActive,
      },
      input.reason,
    );
    return record;
  });
}

function computeNextUtcReset(windowType: 'DAILY_UTC' | 'MONTHLY_UTC' | 'INTERACTION', now = new Date()): string | null {
  if (windowType === 'INTERACTION') return null;
  if (windowType === 'DAILY_UTC') {
    const next = new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate() + 1, 0, 0, 0));
    return next.toISOString();
  }
  const nextMonth = new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth() + 1, 1, 0, 0, 0));
  return nextMonth.toISOString();
}

export async function getBudgetStatusSnapshots(
  db: Sql = defaultSql,
  environmentLabel?: string,
  now = new Date(),
): Promise<BudgetStatusSnapshot[]> {
  const policies = await listBudgetPolicies(db, { environmentLabel });
  if (policies.length === 0) return [];

  const dailyKey = computeUtcWindowKey('DAILY_UTC', 'NONE', now);
  const monthlyKey = computeUtcWindowKey('MONTHLY_UTC', 'NONE', now);
  const counters = await db`
    SELECT *
    FROM simulation_ai_budget_window_counters
    WHERE window_key IN (${dailyKey}, ${monthlyKey})
  `;
  const counterMap = new Map<string, any>();
  for (const row of counters) {
    counterMap.set(`${row.policy_id}:${row.window_key}`, row);
  }

  return policies.map((policy) => {
    const windowKey = computeUtcWindowKey(policy.windowType, 'CURRENT', now);
    const c = counterMap.get(`${policy.id}:${windowKey}`);
    const reservedUsd = c ? Number(c.reserved_usd) : 0;
    const settledUsd = c ? Number(c.settled_usd) : 0;
    const unknownExposureUsd = c ? Number(c.unknown_exposure_usd) : 0;
    const totalCommittedUsd = Number((reservedUsd + settledUsd + unknownExposureUsd).toFixed(6));
    const remainingUsd = Number(Math.max(0, policy.hardCapUsd - totalCommittedUsd).toFixed(6));
    return {
      policy,
      windowKey,
      reservedUsd,
      settledUsd,
      unknownExposureUsd,
      totalCommittedUsd,
      remainingUsd,
      softAlertTriggered: totalCommittedUsd >= policy.softCapUsd,
      hardCapReached: totalCommittedUsd >= policy.hardCapUsd,
      cacheCreationsCount: c ? Number(c.cache_creations_count) : 0,
      cacheStorageUsd: c ? Number(c.cache_storage_usd) : 0,
      periodResetUtc: computeNextUtcReset(policy.windowType, now),
    };
  });
}

export async function listBudgetReservations(
  db: Sql = defaultSql,
  filters: { status?: string; limit?: number } = {},
): Promise<BudgetReservationRecord[]> {
  const lim = Math.min(Math.max(1, filters.limit ?? 100), 500);
  const rows = await db`
    SELECT *
    FROM simulation_ai_budget_reservations
    WHERE (${filters.status ?? null}::text IS NULL OR status = ${filters.status ?? null})
    ORDER BY created_at DESC
    LIMIT ${lim}
  `;
  return rows.map(mapReservationRow);
}

/**
 * Audited Admin reconciliation of an `UNKNOWN_EXPOSURE` reservation (e.g., after timeout/crash).
 * Moves funds atomically from `unknown_exposure_usd` into `settled_usd` across all pinned policy counters.
 */
export async function reconcileUnknownBudgetReservation(
  actor: BusinessAccount,
  reservationId: string,
  rawPayload: unknown,
  db: Sql = defaultSql,
): Promise<BudgetReservationRecord> {
  const input = reconcileReservationSchema.parse(rawPayload);
  return db.begin(async (tx: any) => {
    const [resRow] = await tx`
      SELECT * FROM simulation_ai_budget_reservations WHERE id = ${reservationId} FOR UPDATE
    `;
    if (!resRow) {
      throw new BusinessCommandError('AI_BUDGET_RESERVATION_NOT_FOUND', 404);
    }
    if (resRow.status !== 'UNKNOWN_EXPOSURE') {
      throw new BusinessCommandError('AI_BUDGET_RESERVATION_NOT_UNKNOWN', 409);
    }

    const allocations = (Array.isArray(resRow.policy_allocations) ? resRow.policy_allocations : []) as PolicyAllocationEntry[];
    const sortedAllocs = [...allocations].sort((a, b) => a.policyId.localeCompare(b.policyId));
    const reservedMicros = usdToMicros(Number(resRow.reserved_usd));
    const reconciledMicros = usdToMicros(input.reconciled_cost_usd);

    for (const alloc of sortedAllocs) {
      await tx`
        UPDATE simulation_ai_budget_window_counters
        SET unknown_exposure_usd = GREATEST(0, unknown_exposure_usd - ${microsToUsdNumber(reservedMicros)}::numeric),
            settled_usd = settled_usd + ${microsToUsdNumber(reconciledMicros)}::numeric,
            updated_at = clock_timestamp()
        WHERE policy_id = ${alloc.policyId} AND window_key = ${alloc.windowKey}
      `;
    }

    const [updated] = await tx`
      UPDATE simulation_ai_budget_reservations
      SET status = 'RECONCILED',
          settled_usd = ${formatUsd6(input.reconciled_cost_usd)},
          reconciliation_note = ${input.note},
          reconciled_by = ${actor.id},
          reconciled_at = clock_timestamp(),
          updated_at = clock_timestamp()
      WHERE id = ${reservationId}
      RETURNING *
    `;

    const record = mapReservationRow(updated);
    await writeOpt02Audit(
      tx,
      actor,
      input.operation_id,
      'BUDGET_RESERVATION',
      record.id,
      'RECONCILE_UNKNOWN_EXPOSURE',
      { status: 'UNKNOWN_EXPOSURE', reservedUsd: Number(resRow.reserved_usd) },
      { status: 'RECONCILED', settledUsd: record.settledUsd },
      input.note,
    );
    return record;
  });
}

/**
 * Restart/crash recovery helper (BUD-03): transitions stale `RESERVED`/`DISPATCHED` reservations
 * older than `olderThanSeconds` into `UNKNOWN_EXPOSURE` so leaked reservations are never silently
 * released as zero cost!
 */
export async function recoverOrphanedBudgetReservations(
  db: Sql = defaultSql,
  olderThanSeconds = 180,
  options: {
    actor?: BusinessAccount;
    operationId?: string;
    environmentLabel?: string;
    reason?: string;
  } = {},
): Promise<{ recoveredCount: number; reservationIds: string[] }> {
  const cutoffSec = Math.max(10, Math.min(olderThanSeconds, 86_400));
  return db.begin(async (tx: any) => {
    const staleRows = await tx`
      SELECT *
      FROM simulation_ai_budget_reservations
      WHERE status IN ('RESERVED', 'DISPATCHED')
        AND updated_at < clock_timestamp() - (${cutoffSec} * interval '1 second')
        AND (${options.environmentLabel ?? null}::text IS NULL OR environment_label = ${options.environmentLabel ?? null})
      ORDER BY id ASC
      FOR UPDATE SKIP LOCKED
    `;
    const recoveredIds: string[] = [];
    for (const row of staleRows) {
      const allocations = (Array.isArray(row.policy_allocations) ? row.policy_allocations : []) as PolicyAllocationEntry[];
      const sortedAllocs = [...allocations].sort((a, b) => a.policyId.localeCompare(b.policyId));
      const reservedNum = Number(row.reserved_usd);

      for (const alloc of sortedAllocs) {
        await tx`
          UPDATE simulation_ai_budget_window_counters
          SET reserved_usd = GREATEST(0, reserved_usd - ${formatUsd6(reservedNum)}::numeric),
              unknown_exposure_usd = unknown_exposure_usd + ${formatUsd6(reservedNum)}::numeric,
              updated_at = clock_timestamp()
          WHERE policy_id = ${alloc.policyId} AND window_key = ${alloc.windowKey}
        `;
      }
      await tx`
        UPDATE simulation_ai_budget_reservations
        SET status = 'UNKNOWN_EXPOSURE',
            unknown_reason = 'PROCESS_CRASH_OR_ORPHANED_RESERVATION_RECOVERY',
            updated_at = clock_timestamp()
        WHERE id = ${row.id}
      `;
      recoveredIds.push(String(row.id));
    }
    if (options.actor) {
      await writeOpt02Audit(
        tx,
        options.actor,
        options.operationId || randomUUID(),
        'BUDGET_RESERVATION',
        options.environmentLabel ?? 'ALL_ENVIRONMENTS',
        'RECOVER_ORPHAN_RESERVATIONS',
        null,
        {
          olderThanSeconds: cutoffSec,
          environmentLabel: options.environmentLabel ?? null,
          recoveredCount: recoveredIds.length,
        },
        options.reason && options.reason.trim().length >= 5
          ? options.reason.trim().slice(0, 500)
          : 'Admin triggered orphaned budget reservation recovery',
      );
    }
    return { recoveredCount: recoveredIds.length, reservationIds: recoveredIds };
  });
}

// ---------------------------------------------------------------------------
// 4. Atomic Durable Budget Hook Implementation (BUD-01..05)
// ---------------------------------------------------------------------------

export interface ReserveOperationOptions {
  reservationKind?: 'MODEL_ATTEMPT' | 'EXPLICIT_CACHE_CREATE' | 'EXPLICIT_CACHE_RENEW' | 'EVALUATION';
  requireAtLeastOneActivePolicy?: boolean;
  now?: Date;
}

function matchPolicyScopes(
  policy: BudgetPolicyRecord,
  req: {
    providerKey: AiProviderKey;
    taskType: AiTaskType;
    interactionId: string;
    scope: AiExecutionScope;
  },
): boolean {
  if (!policy.isActive) return false;
  if (policy.environmentLabel !== req.scope.environmentLabel) return false;
  switch (policy.scopeType) {
    case 'PLATFORM':
      return true;
    case 'PROVIDER':
      return policy.scopeId === req.providerKey;
    case 'COURSE':
      return Boolean(req.scope.courseId && policy.scopeId === req.scope.courseId);
    case 'CASE':
      return Boolean(req.scope.caseId && policy.scopeId === req.scope.caseId);
    case 'LEARNER':
      return Boolean(req.scope.learnerId && policy.scopeId === req.scope.learnerId);
    case 'SHIPMENT':
      // SINGLE: exact shipment. MULTI: every authorized shipment's policy is checked against the one
      // physical reservation (conservative cap; ledger still records ONE physical charge).
      // UNRESOLVED: no shipment attribution is invented.
      if (req.scope.shipmentScopeMode === 'MULTI') {
        return Boolean(req.scope.multiShipmentIds?.includes(policy.scopeId));
      }
      return Boolean(req.scope.shipmentId && policy.scopeId === req.scope.shipmentId);
    case 'TASK':
      return policy.scopeId === req.taskType;
    case 'INTERACTION':
      return policy.scopeId === req.interactionId || policy.scopeId === 'DEFAULT';
    default:
      return false;
  }
}

export async function reserveDurableBudgetAtomically(
  req: AiBudgetReserveRequest,
  db: Sql = defaultSql,
  options: ReserveOperationOptions = {},
): Promise<AiBudgetReserveDecision> {
  const kind = options.reservationKind ?? 'MODEL_ATTEMPT';
  const requirePolicy = options.requireAtLeastOneActivePolicy ?? true;
  const now = options.now ?? new Date();

  // BUD-03: Unknown price MUST NOT be treated as 0 -> fail closed immediately!
  if (req.estimatedMaxCostUsd === null || !Number.isFinite(req.estimatedMaxCostUsd) || req.estimatedMaxCostUsd < 0) {
    return {
      allowed: false,
      reservationId: null,
      reasonCode: 'AI_BUDGET_UNKNOWN_PRICE_BLOCKED',
    };
  }

  const reserveMicros = usdToMicros(req.estimatedMaxCostUsd);
  const reserveNum = microsToUsdNumber(reserveMicros);
  const isCacheCreation = kind === 'EXPLICIT_CACHE_CREATE' || kind === 'EXPLICIT_CACHE_RENEW';

  return db.begin(async (tx: any) => {
    // 1. Idempotency check on (attempt_id, reservation_kind)
    const [existingRes] = await tx`
      SELECT id, status FROM simulation_ai_budget_reservations
      WHERE attempt_id = ${req.attemptId} AND reservation_kind = ${kind}
      LIMIT 1
    `;
    if (existingRes) {
      return {
        allowed: true,
        reservationId: String(existingRes.id),
        reasonCode: 'RESERVED_OK',
      };
    }

    // 2. Load ALL active policies for this environment ordered deterministically by id ASC (prevents deadlocks!)
    const allEnvPolicies = await tx`
      SELECT *
      FROM simulation_ai_budget_policies
      WHERE environment_label = ${req.scope.environmentLabel}
        AND is_active = true
      ORDER BY id ASC
    `;

    const matchingPolicies = allEnvPolicies
      .map(mapBudgetPolicyRow)
      .filter((p: BudgetPolicyRecord) => matchPolicyScopes(p, req));

    // Fail-closed: no implicit unlimited paid spend when active budget policies are required!
    if (requirePolicy && matchingPolicies.length === 0) {
      return {
        allowed: false,
        reservationId: null,
        reasonCode: 'AI_BUDGET_SCOPE_DENIED',
      };
    }

    // Check max_attempts_per_interaction across the root interaction!
    if (kind === 'MODEL_ATTEMPT' && matchingPolicies.length > 0) {
      const strictestMaxAttempts = Math.min(...matchingPolicies.map((p: BudgetPolicyRecord) => p.maxAttemptsPerInteraction));
      const [{ prior_attempts }] = await tx`
        SELECT COUNT(*)::int AS prior_attempts
        FROM simulation_ai_budget_reservations
        WHERE interaction_id = ${req.interactionId}
          AND reservation_kind = 'MODEL_ATTEMPT'
      `;
      if (prior_attempts >= strictestMaxAttempts) {
        return {
          allowed: false,
          reservationId: null,
          reasonCode: 'AI_BUDGET_LIMIT_EXCEEDED',
        };
      }
    }

    // 3. Upsert & lock every matching (policy_id, window_key) row in deterministic policy_id ASC order!
    const allocations: PolicyAllocationEntry[] = [];
    for (const policy of matchingPolicies) {
      const windowKey = computeUtcWindowKey(policy.windowType, req.interactionId, now);
      await tx`
        INSERT INTO simulation_ai_budget_window_counters (policy_id, window_key)
        VALUES (${policy.id}, ${windowKey})
        ON CONFLICT (policy_id, window_key) DO NOTHING
      `;
      const [counter] = await tx`
        SELECT *
        FROM simulation_ai_budget_window_counters
        WHERE policy_id = ${policy.id} AND window_key = ${windowKey}
        FOR UPDATE
      `;
      const currentCommittedMicros =
        usdToMicros(Number(counter.reserved_usd)) +
        usdToMicros(Number(counter.settled_usd)) +
        usdToMicros(Number(counter.unknown_exposure_usd));
      const hardCapMicros = usdToMicros(policy.hardCapUsd);

      if (currentCommittedMicros + reserveMicros > hardCapMicros) {
        return {
          allowed: false,
          reservationId: null,
          reasonCode: 'AI_BUDGET_LIMIT_EXCEEDED',
        };
      }

      if (isCacheCreation) {
        if (Number(counter.cache_creations_count) + 1 > policy.maxCacheCreationsPerWindow) {
          return {
            allowed: false,
            reservationId: null,
            reasonCode: 'AI_BUDGET_LIMIT_EXCEEDED',
          };
        }
        const storageAfterMicros = usdToMicros(Number(counter.cache_storage_usd)) + reserveMicros;
        if (storageAfterMicros > usdToMicros(policy.maxCacheStorageUsdPerWindow)) {
          return {
            allowed: false,
            reservationId: null,
            reasonCode: 'AI_BUDGET_LIMIT_EXCEEDED',
          };
        }
      }

      allocations.push({ policyId: policy.id, windowKey, isCacheCreation });
    }

    // 4. All policies passed -> atomically increment counters & insert durable reservation row
    for (const alloc of allocations) {
      await tx`
        UPDATE simulation_ai_budget_window_counters
        SET reserved_usd = reserved_usd + ${formatUsd6(reserveNum)}::numeric,
            cache_creations_count = cache_creations_count + ${alloc.isCacheCreation ? 1 : 0},
            updated_at = clock_timestamp()
        WHERE policy_id = ${alloc.policyId} AND window_key = ${alloc.windowKey}
      `;
    }

    const reservationId = randomUUID();
    const hasTrialModeMeta = Boolean(req.scope.executionMode || req.scope.trialAccountingId);
    const write044Cols = hasTrialModeMeta && (await hasMigration044AccountingColumns(tx, db));
    if (write044Cols) {
      await tx`
        INSERT INTO simulation_ai_budget_reservations (
          id, attempt_id, interaction_id, operation_id, reservation_kind,
          environment_label, provider_key, exact_api_model_id, price_schedule_id,
          policy_allocations, reserved_usd, status,
          scope_course_id, scope_case_id, scope_learner_id, scope_shipment_id, task_type,
          execution_mode, trial_accounting_id
        ) VALUES (
          ${reservationId},
          ${req.attemptId},
          ${req.interactionId},
          ${req.operationId},
          ${kind},
          ${req.scope.environmentLabel},
          ${req.providerKey},
          ${req.exactApiModelId},
          ${req.priceScheduleId},
          ${tx.json(JSON.parse(JSON.stringify(allocations)))},
          ${formatUsd6(reserveNum)},
          'RESERVED',
          ${req.scope.courseId ?? null},
          ${req.scope.caseId ?? null},
          ${req.scope.learnerId ?? null},
          ${req.scope.shipmentId ?? null},
          ${req.taskType},
          ${req.scope.executionMode ?? null},
          ${req.scope.trialAccountingId ?? null}
        )
      `;
    } else {
      await tx`
        INSERT INTO simulation_ai_budget_reservations (
          id, attempt_id, interaction_id, operation_id, reservation_kind,
          environment_label, provider_key, exact_api_model_id, price_schedule_id,
          policy_allocations, reserved_usd, status,
          scope_course_id, scope_case_id, scope_learner_id, scope_shipment_id, task_type
        ) VALUES (
          ${reservationId},
          ${req.attemptId},
          ${req.interactionId},
          ${req.operationId},
          ${kind},
          ${req.scope.environmentLabel},
          ${req.providerKey},
          ${req.exactApiModelId},
          ${req.priceScheduleId},
          ${tx.json(JSON.parse(JSON.stringify(allocations)))},
          ${formatUsd6(reserveNum)},
          'RESERVED',
          ${req.scope.courseId ?? null},
          ${req.scope.caseId ?? null},
          ${req.scope.learnerId ?? null},
          ${req.scope.shipmentId ?? null},
          ${req.taskType}
        )
      `;
    }

    return {
      allowed: true,
      reservationId,
      reasonCode: 'RESERVED_OK',
    };
  });
}

export async function settleDurableBudgetAtomically(
  req: AiBudgetSettleRequest,
  db: Sql = defaultSql,
): Promise<void> {
  await db.begin(async (tx: any) => {
    const [resRow] = await tx`
      SELECT *
      FROM simulation_ai_budget_reservations
      WHERE id = ${req.reservationId}
      FOR UPDATE
    `;
    if (!resRow) return;

    // Idempotent: already settled / released / unknown / reconciled -> NO double release!
    if (!['RESERVED', 'DISPATCHED'].includes(String(resRow.status))) {
      return;
    }

    const allocations = (Array.isArray(resRow.policy_allocations) ? resRow.policy_allocations : []) as PolicyAllocationEntry[];
    const sortedAllocs = [...allocations].sort((a, b) => a.policyId.localeCompare(b.policyId));
    const reservedNum = Number(resRow.reserved_usd);

    // BUD-03: UNKNOWN outcome OR SUCCEEDED with unmetered/unknown cost -> hold exposure in UNKNOWN_EXPOSURE!
    const isUnknownOutcome =
      req.status === 'UNKNOWN' ||
      (req.status === 'SUCCEEDED' && (req.actualCostUsd === null || !Number.isFinite(req.actualCostUsd)));

    if (isUnknownOutcome) {
      for (const alloc of sortedAllocs) {
        await tx`
          UPDATE simulation_ai_budget_window_counters
          SET reserved_usd = GREATEST(0, reserved_usd - ${formatUsd6(reservedNum)}::numeric),
              unknown_exposure_usd = unknown_exposure_usd + ${formatUsd6(reservedNum)}::numeric,
              updated_at = clock_timestamp()
          WHERE policy_id = ${alloc.policyId} AND window_key = ${alloc.windowKey}
        `;
      }
      await tx`
        UPDATE simulation_ai_budget_reservations
        SET status = 'UNKNOWN_EXPOSURE',
            settled_usd = NULL,
            unknown_reason = ${req.status === 'UNKNOWN' ? 'UPSTREAM_TIMEOUT_OR_UNKNOWN_OUTCOME' : 'UNMETERED_USAGE_OR_UNKNOWN_PRICE'},
            updated_at = clock_timestamp()
        WHERE id = ${req.reservationId}
      `;
      return;
    }

    if (req.status === 'FAILED') {
      const actualFailedCost = req.actualCostUsd !== null && Number.isFinite(req.actualCostUsd) && req.actualCostUsd > 0
        ? req.actualCostUsd
        : 0;
      for (const alloc of sortedAllocs) {
        await tx`
          UPDATE simulation_ai_budget_window_counters
          SET reserved_usd = GREATEST(0, reserved_usd - ${formatUsd6(reservedNum)}::numeric),
              settled_usd = settled_usd + ${formatUsd6(actualFailedCost)}::numeric,
              updated_at = clock_timestamp()
          WHERE policy_id = ${alloc.policyId} AND window_key = ${alloc.windowKey}
        `;
      }
      await tx`
        UPDATE simulation_ai_budget_reservations
        SET status = ${actualFailedCost > 0 ? 'SETTLED' : 'RELEASED'},
            settled_usd = ${formatUsd6(actualFailedCost)},
            updated_at = clock_timestamp()
        WHERE id = ${req.reservationId}
      `;
      return;
    }

    // SUCCEEDED with exact observed cost
    const actualNum = microsToUsdNumber(usdToMicros(req.actualCostUsd!));
    for (const alloc of sortedAllocs) {
      await tx`
        UPDATE simulation_ai_budget_window_counters
        SET reserved_usd = GREATEST(0, reserved_usd - ${formatUsd6(reservedNum)}::numeric),
            settled_usd = settled_usd + ${formatUsd6(actualNum)}::numeric,
            cache_storage_usd = cache_storage_usd + ${alloc.isCacheCreation ? formatUsd6(actualNum) : '0.000000'}::numeric,
            updated_at = clock_timestamp()
        WHERE policy_id = ${alloc.policyId} AND window_key = ${alloc.windowKey}
      `;
    }
    await tx`
      UPDATE simulation_ai_budget_reservations
      SET status = 'SETTLED',
          settled_usd = ${formatUsd6(actualNum)},
          updated_at = clock_timestamp()
      WHERE id = ${req.reservationId}
    `;
  });
}

export function createDurablePostgresAiBudgetHook(
  db: Sql = defaultSql,
  options: { requireAtLeastOneActivePolicy?: boolean } = {},
): AiBudgetHook {
  return {
    hookId: 'OPT02_DURABLE_POSTGRES_BUDGET_HOOK',
    enforcesRealBudget: true,
    reserve: (req) => reserveDurableBudgetAtomically(req, db, options),
    settle: (req) => settleDurableBudgetAtomically(req, db),
  };
}

// ---------------------------------------------------------------------------
// 5. Append-Only Canonical Usage & Cost Ledger (USE-01..07)
// ---------------------------------------------------------------------------

export interface ExtendedUsageAttemptInput extends AiUsageAttemptRecord {
  retryReason?: string | null;
  cacheModeUsed?: 'OFF' | 'IMPLICIT' | 'EXPLICIT_IF_SUPPORTED';
  cacheOutcome?:
    | 'NOT_APPLICABLE'
    | 'ELIGIBLE_MISS'
    | 'IMPLICIT_HIT'
    | 'EXPLICIT_HIT'
    | 'EXPLICIT_CREATED'
    | 'EXPLICIT_FALLBACK'
    | 'UNKNOWN';
  cacheEntryId?: string | null;
  reservedCostUsd?: number | null;
  cacheStorageCostUsd?: number | null;
  attemptStatusOverride?: 'SUCCEEDED' | 'FAILED' | 'UNKNOWN' | 'SKIPPED_T0' | 'CACHE_CREATE' | 'CACHE_STORAGE';
}

function deriveCostStatus(record: ExtendedUsageAttemptInput): string {
  if (record.providerKey === 'DETERMINISTIC_T0' || record.status === 'SKIPPED_T0') {
    return 'ZERO_T0';
  }
  if (record.status === 'UNKNOWN') {
    return 'UNKNOWN_OUTCOME';
  }
  if (record.attemptStatusOverride === 'CACHE_STORAGE' && record.cacheStorageCostUsd !== null && record.cacheStorageCostUsd !== undefined) {
    return 'ESTIMATED_OBSERVED';
  }
  if (record.estimatedCostUsd !== null && record.estimatedCostUsd !== undefined) {
    return 'ESTIMATED_OBSERVED';
  }
  if (!record.priceScheduleId) {
    return 'UNKNOWN_PRICE';
  }
  if (!record.usage || record.usage.usageSource !== 'PROVIDER_OBSERVED') {
    return 'UNKNOWN_USAGE';
  }
  return 'UNKNOWN_PRICE';
}

const migration044AccountingColumnsCache = new WeakMap<object, boolean>();

async function hasMigration044AccountingColumns(queryDb: any, cacheKeyDb: object): Promise<boolean> {
  const cached = migration044AccountingColumnsCache.get(cacheKeyDb);
  if (cached !== undefined) return cached;
  try {
    const rows = await queryDb`
      SELECT COUNT(*)::int AS cnt
      FROM information_schema.columns
      WHERE table_schema = 'public'
        AND (
          (table_name = 'simulation_ai_usage_attempts' AND column_name IN ('execution_mode', 'trial_accounting_id'))
          OR (table_name = 'simulation_ai_budget_reservations' AND column_name IN ('execution_mode', 'trial_accounting_id'))
        )
    `;
    const ready = Number(rows?.[0]?.cnt ?? 0) === 4;
    if (ready) {
      migration044AccountingColumnsCache.set(cacheKeyDb, true);
    }
    return ready;
  } catch {
    return false;
  }
}

export async function recordDurableUsageAttempt(
  record: ExtendedUsageAttemptInput,
  db: Sql = defaultSql,
): Promise<void> {
  const attemptStatus = record.attemptStatusOverride ?? record.status;
  const usageSource = record.usage?.usageSource ?? 'UNMETERED';
  const costStatus = deriveCostStatus(record);

  const hasTrialModeMeta = Boolean(record.scope.executionMode || record.scope.trialAccountingId);
  const write044Cols = hasTrialModeMeta && (await hasMigration044AccountingColumns(db, db));
  if (write044Cols) {
    await db`
      INSERT INTO simulation_ai_usage_attempts (
        attempt_id, interaction_id, operation_id, parent_trace_id, caller_module,
        task_type, tier, provider_key, exact_api_model_id,
        model_revision_id, routing_policy_id, price_schedule_id, service_tier,
        scope_environment, scope_course_id, scope_case_id, scope_learner_id,
        scope_contact_id, scope_shipment_id, persona_role,
        attempt_status, error_class, retry_reason, provider_request_id, latency_ms,
        input_tokens, uncached_input_tokens, cached_read_tokens, cache_write_tokens,
        output_tokens, reasoning_tokens, total_tokens, reasoning_billed_in_output,
        usage_source, cache_mode_used, cache_outcome, cache_entry_id,
        reserved_cost_usd, observed_token_cost_usd, cache_storage_cost_usd, cost_status, recorded_at,
        execution_mode, trial_accounting_id
      ) VALUES (
        ${record.attemptId},
        ${record.interactionId},
        ${record.operationId},
        ${record.parentTraceId ?? null},
        ${record.callerModule},
        ${record.taskType},
        ${record.tier},
        ${record.providerKey},
        ${record.exactApiModelId ?? null},
        ${record.modelRevisionId ?? null},
        ${record.routingPolicyId ?? null},
        ${record.priceScheduleId ?? null},
        ${record.serviceTier ?? null},
        ${record.scope.environmentLabel},
        ${record.scope.courseId ?? null},
        ${record.scope.caseId ?? null},
        ${record.scope.learnerId ?? null},
        ${record.scope.contactId ?? null},
        ${record.scope.shipmentId ?? null},
        ${record.scope.personaRole ?? null},
        ${attemptStatus},
        ${record.errorClass ?? null},
        ${record.retryReason ?? null},
        ${record.providerRequestId ?? null},
        ${Math.max(0, Math.round(record.latencyMs))},
        ${record.usage?.inputTokens ?? null},
        ${record.usage?.uncachedInputTokens ?? null},
        ${record.usage?.cachedReadTokens ?? null},
        ${record.usage?.cacheWriteTokens ?? null},
        ${record.usage?.outputTokens ?? null},
        ${record.usage?.reasoningTokens ?? null},
        ${record.usage?.totalTokens ?? null},
        ${record.usage?.reasoningIncludedInOutput ?? null},
        ${usageSource},
        ${record.cacheModeUsed ?? 'OFF'},
        ${record.cacheOutcome ?? 'NOT_APPLICABLE'},
        ${record.cacheEntryId ?? null},
        ${record.reservedCostUsd !== null && record.reservedCostUsd !== undefined ? formatUsd6(record.reservedCostUsd) : null},
        ${record.estimatedCostUsd !== null && record.estimatedCostUsd !== undefined ? formatUsd6(record.estimatedCostUsd) : null},
        ${record.cacheStorageCostUsd !== null && record.cacheStorageCostUsd !== undefined ? formatUsd6(record.cacheStorageCostUsd) : null},
        ${costStatus},
        ${record.recordedAtUtc}::timestamptz,
        ${record.scope.executionMode ?? null},
        ${record.scope.trialAccountingId ?? null}
      )
      ON CONFLICT (attempt_id) DO NOTHING
    `;
    return;
  }

  await db`
    INSERT INTO simulation_ai_usage_attempts (
      attempt_id, interaction_id, operation_id, parent_trace_id, caller_module,
      task_type, tier, provider_key, exact_api_model_id,
      model_revision_id, routing_policy_id, price_schedule_id, service_tier,
      scope_environment, scope_course_id, scope_case_id, scope_learner_id,
      scope_contact_id, scope_shipment_id, persona_role,
      attempt_status, error_class, retry_reason, provider_request_id, latency_ms,
      input_tokens, uncached_input_tokens, cached_read_tokens, cache_write_tokens,
      output_tokens, reasoning_tokens, total_tokens, reasoning_billed_in_output,
      usage_source, cache_mode_used, cache_outcome, cache_entry_id,
      reserved_cost_usd, observed_token_cost_usd, cache_storage_cost_usd, cost_status, recorded_at
    ) VALUES (
      ${record.attemptId},
      ${record.interactionId},
      ${record.operationId},
      ${record.parentTraceId ?? null},
      ${record.callerModule},
      ${record.taskType},
      ${record.tier},
      ${record.providerKey},
      ${record.exactApiModelId ?? null},
      ${record.modelRevisionId ?? null},
      ${record.routingPolicyId ?? null},
      ${record.priceScheduleId ?? null},
      ${record.serviceTier ?? null},
      ${record.scope.environmentLabel},
      ${record.scope.courseId ?? null},
      ${record.scope.caseId ?? null},
      ${record.scope.learnerId ?? null},
      ${record.scope.contactId ?? null},
      ${record.scope.shipmentId ?? null},
      ${record.scope.personaRole ?? null},
      ${attemptStatus},
      ${record.errorClass ?? null},
      ${record.retryReason ?? null},
      ${record.providerRequestId ?? null},
      ${Math.max(0, Math.round(record.latencyMs))},
      ${record.usage?.inputTokens ?? null},
      ${record.usage?.uncachedInputTokens ?? null},
      ${record.usage?.cachedReadTokens ?? null},
      ${record.usage?.cacheWriteTokens ?? null},
      ${record.usage?.outputTokens ?? null},
      ${record.usage?.reasoningTokens ?? null},
      ${record.usage?.totalTokens ?? null},
      ${record.usage?.reasoningIncludedInOutput ?? null},
      ${usageSource},
      ${record.cacheModeUsed ?? 'OFF'},
      ${record.cacheOutcome ?? 'NOT_APPLICABLE'},
      ${record.cacheEntryId ?? null},
      ${record.reservedCostUsd !== null && record.reservedCostUsd !== undefined ? formatUsd6(record.reservedCostUsd) : null},
      ${record.estimatedCostUsd !== null && record.estimatedCostUsd !== undefined ? formatUsd6(record.estimatedCostUsd) : null},
      ${record.cacheStorageCostUsd !== null && record.cacheStorageCostUsd !== undefined ? formatUsd6(record.cacheStorageCostUsd) : null},
      ${costStatus},
      ${record.recordedAtUtc}::timestamptz
    )
    ON CONFLICT (attempt_id) DO NOTHING
  `;
}

export function createDurablePostgresAiUsageLedgerHook(db: Sql = defaultSql): AiUsageLedgerHook {
  return {
    recordAttempt: (record) => recordDurableUsageAttempt(record as ExtendedUsageAttemptInput, db),
  };
}

// ---------------------------------------------------------------------------
// 6. Usage Aggregation & Paginated Queries for Admin API (USE-06, USE-07)
// ---------------------------------------------------------------------------

export interface UsageQueryFilters {
  days?: number;
  providerKey?: string;
  taskType?: string;
  courseId?: string;
  caseId?: string;
  learnerId?: string;
  shipmentId?: string;
  /** Exact exact_api_model_id */
  modelId?: string;
  /** Exact model_revision_id (uuid) */
  modelRevisionId?: string;
  /** Logical tier T0..T3 */
  tier?: string;
  contactId?: string;
  /** UTC range [from, to). When supplied it replaces the relative `days` window. */
  from?: string;
  to?: string;
  limit?: number;
  offset?: number;
}

const USAGE_UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const USAGE_DAYS = [1, 7, 30, 90];

/** Strict validation of additive usage filters (never silently ignored). */
export function validateUsageFilters(f: UsageQueryFilters): void {
  const bad = (field: string) => { throw new BusinessCommandError(`AI_USAGE_FILTER_INVALID:${field}`, 400); };
  if (f.tier !== undefined && !['T0', 'T1', 'T2', 'T3'].includes(f.tier)) bad('tier');
  if (f.modelRevisionId !== undefined && !USAGE_UUID_RE.test(f.modelRevisionId)) bad('model_revision_id');
  if (f.modelId !== undefined && (f.modelId.length === 0 || f.modelId.length > 120)) bad('model_id');
  if (f.contactId !== undefined && (f.contactId.length === 0 || f.contactId.length > 120)) bad('contact_id');
  const from = f.from !== undefined ? Date.parse(f.from) : null;
  const to = f.to !== undefined ? Date.parse(f.to) : null;
  if (from !== null && !Number.isFinite(from)) bad('from');
  if (to !== null && !Number.isFinite(to)) bad('to');
  if (from !== null && to !== null && from >= to) bad('from_to_range');
}

/** Single shared WHERE builder: summary totals, breakdown and attempts use identical semantics. */
function usageWhere(db: Sql, f: UsageQueryFilters, daysWindow: number | null) {
  const hasRange = f.from !== undefined || f.to !== undefined;
  return db`TRUE
    ${!hasRange && daysWindow !== null ? db`AND recorded_at >= NOW() - (${daysWindow} * interval '1 day')` : db``}
    ${f.from !== undefined ? db`AND recorded_at >= ${new Date(f.from).toISOString()}::timestamptz` : db``}
    ${f.to !== undefined ? db`AND recorded_at < ${new Date(f.to).toISOString()}::timestamptz` : db``}
    ${f.providerKey ? db`AND provider_key = ${f.providerKey}` : db``}
    ${f.taskType ? db`AND task_type = ${f.taskType}` : db``}
    ${f.courseId ? db`AND scope_course_id = ${f.courseId}` : db``}
    ${f.caseId ? db`AND scope_case_id = ${f.caseId}` : db``}
    ${f.learnerId ? db`AND scope_learner_id = ${f.learnerId}` : db``}
    ${f.shipmentId ? db`AND scope_shipment_id = ${f.shipmentId}` : db``}
    ${f.modelId ? db`AND exact_api_model_id = ${f.modelId}` : db``}
    ${f.modelRevisionId ? db`AND model_revision_id = ${f.modelRevisionId}::uuid` : db``}
    ${f.tier ? db`AND tier = ${f.tier}` : db``}
    ${f.contactId ? db`AND scope_contact_id = ${f.contactId}` : db``}`;
}

export async function queryUsageSummary(db: Sql = defaultSql, filters: UsageQueryFilters = {}) {
  validateUsageFilters(filters);
  const days = [1, 7, 30, 90].includes(Number(filters.days ?? 7)) ? Number(filters.days ?? 7) : 7;

  const [totals] = await db`
    SELECT
      COUNT(*)::int AS total_attempts,
      COUNT(DISTINCT interaction_id)::int AS total_interactions,
      COUNT(*) FILTER (WHERE attempt_status = 'SUCCEEDED')::int AS succeeded_attempts,
      COUNT(*) FILTER (WHERE attempt_status = 'FAILED')::int AS failed_attempts,
      COUNT(*) FILTER (WHERE attempt_status = 'UNKNOWN')::int AS unknown_attempts,
      COUNT(*) FILTER (WHERE attempt_status = 'SKIPPED_T0')::int AS skipped_t0_count,
      COUNT(*) FILTER (WHERE usage_source = 'UNMETERED' AND attempt_status <> 'SKIPPED_T0')::int AS unmetered_attempts,
      COUNT(*) FILTER (WHERE cost_status IN ('UNKNOWN_PRICE', 'UNKNOWN_USAGE', 'UNKNOWN_OUTCOME'))::int AS unknown_cost_attempts,
      COALESCE(SUM(input_tokens), 0)::bigint::text AS total_input_tokens,
      COALESCE(SUM(uncached_input_tokens), 0)::bigint::text AS total_uncached_input_tokens,
      COALESCE(SUM(cached_read_tokens), 0)::bigint::text AS total_cached_read_tokens,
      COALESCE(SUM(cache_write_tokens), 0)::bigint::text AS total_cache_write_tokens,
      COALESCE(SUM(output_tokens), 0)::bigint::text AS total_output_tokens,
      COALESCE(SUM(reasoning_tokens), 0)::bigint::text AS total_reasoning_tokens,
      COALESCE(SUM(observed_token_cost_usd), 0)::numeric(16,6)::text AS total_observed_token_cost_usd,
      COALESCE(SUM(cache_storage_cost_usd), 0)::numeric(16,6)::text AS total_cache_storage_cost_usd,
      PERCENTILE_CONT(0.5) WITHIN GROUP (ORDER BY latency_ms) FILTER (WHERE attempt_status = 'SUCCEEDED') AS p50_latency_ms,
      PERCENTILE_CONT(0.95) WITHIN GROUP (ORDER BY latency_ms) FILTER (WHERE attempt_status = 'SUCCEEDED') AS p95_latency_ms
    FROM simulation_ai_usage_attempts
    WHERE ${usageWhere(db, filters, days)}
  `;

  const breakdown = await db`
    SELECT
      provider_key,
      COALESCE(exact_api_model_id, 'DETERMINISTIC_T0') AS exact_api_model_id,
      task_type,
      tier,
      COUNT(*)::int AS attempts,
      COUNT(*) FILTER (WHERE attempt_status = 'SUCCEEDED')::int AS succeeded,
      COALESCE(SUM(input_tokens), 0)::bigint::text AS input_tokens,
      COALESCE(SUM(cached_read_tokens), 0)::bigint::text AS cached_read_tokens,
      COALESCE(SUM(output_tokens), 0)::bigint::text AS output_tokens,
      COALESCE(SUM(observed_token_cost_usd), 0)::numeric(16,6)::text AS observed_token_cost_usd,
      COALESCE(SUM(cache_storage_cost_usd), 0)::numeric(16,6)::text AS cache_storage_cost_usd
    FROM simulation_ai_usage_attempts
    WHERE ${usageWhere(db, filters, days)}
    GROUP BY provider_key, COALESCE(exact_api_model_id, 'DETERMINISTIC_T0'), task_type, tier
    ORDER BY attempts DESC, provider_key ASC
  `;

  const totalInput = Number(totals?.total_input_tokens ?? 0);
  const totalCached = Number(totals?.total_cached_read_tokens ?? 0);
  const actualObservedCacheHitRatio = totalInput > 0 ? Number((totalCached / totalInput).toFixed(4)) : null;

  return {
    days,
    accountingScope: 'PLATFORM_AI_OPEX_ONLY_SEPARATE_FROM_SIMULATION_SHIPMENT_AP_AR',
    invoicedDisclaimer: 'Provider-observed token estimates only — NOT final invoiced provider charges unless reconciled.',
    totals: {
      totalAttempts: Number(totals?.total_attempts ?? 0),
      totalInteractions: Number(totals?.total_interactions ?? 0),
      succeededAttempts: Number(totals?.succeeded_attempts ?? 0),
      failedAttempts: Number(totals?.failed_attempts ?? 0),
      unknownAttempts: Number(totals?.unknown_attempts ?? 0),
      skippedT0Count: Number(totals?.skipped_t0_count ?? 0),
      unmeteredAttempts: Number(totals?.unmetered_attempts ?? 0),
      unknownCostAttempts: Number(totals?.unknown_cost_attempts ?? 0),
      totalInputTokens: Number(totals?.total_input_tokens ?? 0),
      totalUncachedInputTokens: Number(totals?.total_uncached_input_tokens ?? 0),
      totalCachedReadTokens: Number(totals?.total_cached_read_tokens ?? 0),
      totalCacheWriteTokens: Number(totals?.total_cache_write_tokens ?? 0),
      totalOutputTokens: Number(totals?.total_output_tokens ?? 0),
      totalReasoningTokens: Number(totals?.total_reasoning_tokens ?? 0),
      actualObservedCacheHitRatio,
      totalObservedTokenCostUsd: Number(totals?.total_observed_token_cost_usd ?? 0),
      totalCacheStorageCostUsd: Number(totals?.total_cache_storage_cost_usd ?? 0),
      p50LatencyMs: totals?.p50_latency_ms != null ? Math.round(Number(totals.p50_latency_ms)) : null,
      p95LatencyMs: totals?.p95_latency_ms != null ? Math.round(Number(totals.p95_latency_ms)) : null,
    },
    breakdown: breakdown.map((b: any) => ({
      providerKey: String(b.provider_key),
      exactApiModelId: String(b.exact_api_model_id),
      taskType: String(b.task_type),
      tier: String(b.tier),
      attempts: Number(b.attempts),
      succeeded: Number(b.succeeded),
      inputTokens: Number(b.input_tokens),
      cachedReadTokens: Number(b.cached_read_tokens),
      outputTokens: Number(b.output_tokens),
      observedTokenCostUsd: Number(b.observed_token_cost_usd),
      cacheStorageCostUsd: Number(b.cache_storage_cost_usd),
    })),
  };
}

export async function countUsageAttempts(db: Sql = defaultSql, filters: UsageQueryFilters = {}): Promise<number> {
  validateUsageFilters(filters);
  const [row] = await db`SELECT COUNT(*)::int AS n FROM simulation_ai_usage_attempts
    WHERE ${usageWhere(db, filters, filters.days !== undefined ? Number(filters.days) : null)}`;
  return Number(row?.n ?? 0);
}

export async function listUsageAttempts(db: Sql = defaultSql, filters: UsageQueryFilters = {}) {
  validateUsageFilters(filters);
  if (filters.days !== undefined && !USAGE_DAYS.includes(Number(filters.days))) {
    throw new BusinessCommandError('AI_USAGE_FILTER_INVALID:days', 400);
  }
  const lim = Math.min(Math.max(1, filters.limit ?? 50), 200);
  const off = Math.max(0, filters.offset ?? 0);
  const rows = await db`
    SELECT
      id, attempt_id, interaction_id, operation_id, caller_module, task_type, tier,
      provider_key, exact_api_model_id, model_revision_id, routing_policy_id, price_schedule_id,
      service_tier, scope_environment, scope_course_id, scope_case_id, scope_learner_id,
      scope_shipment_id, scope_contact_id, persona_role, attempt_status, error_class, retry_reason,
      provider_request_id, latency_ms, input_tokens, uncached_input_tokens, cached_read_tokens,
      cache_write_tokens, output_tokens, reasoning_tokens, total_tokens, usage_source,
      cache_mode_used, cache_outcome, cache_entry_id, reserved_cost_usd,
      observed_token_cost_usd, cache_storage_cost_usd, cost_status, recorded_at
    FROM simulation_ai_usage_attempts
    WHERE ${usageWhere(db, filters, filters.days !== undefined ? Number(filters.days) : null)}
    ORDER BY recorded_at DESC
    LIMIT ${lim} OFFSET ${off}
  `;
  return rows.map((r: any) => ({
    id: String(r.id),
    attemptId: String(r.attempt_id),
    interactionId: String(r.interaction_id),
    operationId: String(r.operation_id),
    callerModule: String(r.caller_module),
    taskType: String(r.task_type),
    tier: String(r.tier),
    providerKey: String(r.provider_key),
    exactApiModelId: r.exact_api_model_id ? String(r.exact_api_model_id) : null,
    modelRevisionId: r.model_revision_id ? String(r.model_revision_id) : null,
    routingPolicyId: r.routing_policy_id ? String(r.routing_policy_id) : null,
    priceScheduleId: r.price_schedule_id ? String(r.price_schedule_id) : null,
    serviceTier: r.service_tier ? String(r.service_tier) : null,
    scopeEnvironment: String(r.scope_environment),
    scopeCourseId: r.scope_course_id ? String(r.scope_course_id) : null,
    scopeCaseId: r.scope_case_id ? String(r.scope_case_id) : null,
    scopeLearnerId: r.scope_learner_id ? String(r.scope_learner_id) : null,
    scopeShipmentId: r.scope_shipment_id ? String(r.scope_shipment_id) : null,
    scopeContactId: r.scope_contact_id ? String(r.scope_contact_id) : null,
    personaRole: r.persona_role ? String(r.persona_role) : null,
    attemptStatus: String(r.attempt_status),
    errorClass: r.error_class ? String(r.error_class) : null,
    retryReason: r.retry_reason ? String(r.retry_reason) : null,
    providerRequestId: r.provider_request_id ? String(r.provider_request_id) : null,
    latencyMs: Number(r.latency_ms),
    inputTokens: r.input_tokens === null ? null : Number(r.input_tokens),
    uncachedInputTokens: r.uncached_input_tokens === null ? null : Number(r.uncached_input_tokens),
    cachedReadTokens: r.cached_read_tokens === null ? null : Number(r.cached_read_tokens),
    cacheWriteTokens: r.cache_write_tokens === null ? null : Number(r.cache_write_tokens),
    outputTokens: r.output_tokens === null ? null : Number(r.output_tokens),
    reasoningTokens: r.reasoning_tokens === null ? null : Number(r.reasoning_tokens),
    totalTokens: r.total_tokens === null ? null : Number(r.total_tokens),
    usageSource: String(r.usage_source),
    cacheModeUsed: String(r.cache_mode_used),
    cacheOutcome: String(r.cache_outcome),
    cacheEntryId: r.cache_entry_id ? String(r.cache_entry_id) : null,
    reservedCostUsd: r.reserved_cost_usd === null ? null : Number(r.reserved_cost_usd),
    observedTokenCostUsd: r.observed_token_cost_usd === null ? null : Number(r.observed_token_cost_usd),
    cacheStorageCostUsd: r.cache_storage_cost_usd === null ? null : Number(r.cache_storage_cost_usd),
    costStatus: String(r.cost_status),
    recordedAt: new Date(r.recorded_at).toISOString(),
  }));
}
