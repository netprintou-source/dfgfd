/**
 * NETSTUDY ACADEMY — NS58-AI-OPT-02 CHECKPOINT B:
 * SCOPED PROVIDER CONTEXT CACHE MANAGER (OFF / IMPLICIT / EXPLICIT_IF_SUPPORTED)
 *
 * Persistence: Migration 043 (`simulation_ai_cache_policies`, `simulation_ai_context_cache_entries`).
 *
 * Non-negotiable invariants (CAC-01..09, AT-06):
 * 1. Capability-aware real provider caching:
 *    - `OFF`: zero caching, full C01..C05 sent directly.
 *    - `IMPLICIT`: deterministic C01..C04 prefix before C05 suffix; OpenAI gets safe opaque
 *      SHA-256 `prompt_cache_key` (plus `prompt_cache_options.ttl` ONLY if `supportsPromptCacheOptions`).
 *      NEVER fabricates an explicit cache ID for OpenAI or Gemini 4!
 *    - `EXPLICIT_IF_SUPPORTED`: Gemini 3 / 2.5 ONLY (`caches.create` -> `cachedContents/...`).
 * 2. Strict multi-dimensional cache key hash (`computeScopedCacheKeyHash`):
 *    provider + exactApiModelId + modelRevisionId + serviceTier + dataRegion + retentionClass +
 *    environment + courseId + caseId + personaRole + contactId + learnerId (if private) +
 *    shipmentId (if private) + visibilityScope + b13RevisionFingerprint + l1RevisionFingerprint +
 *    a05AclFingerprint + toolSchemaVersion + compiledPrefixHash.
 *    Guarantees ZERO cross-provider, cross-model, cross-course/case/persona/learner/shipment reuse!
 * 3. Lazy economic gate (`evaluateExplicitCacheEconomics`): creates explicit cache ONLY if
 *    prefix tokens >= minPrefixTokens, expected hits >= minExpectedHits, active entries < quota,
 *    and net avoided input cost strictly exceeds write + storage cost by >= minNetSavingsRatio!
 * 4. Atomic single-flight DB lease across concurrent replicas (UNIQUE `cache_key_hash`, short lease,
 *    ZERO DB transaction held during `caches.create` network call!).
 * 5. Reserves budget BEFORE every explicit cache creation via `reserveDurableBudgetAtomically`.
 * 6. Immediate invalidation on B13 pin change, L1/Case revision change, A05 revocation, disclosure/ACL
 *    change, model/tool schema change, or Admin manual invalidation — NEVER waits for TTL expiry!
 * 7. Tracks real wall-clock TTL & storage cost separately from simulation `virtualNow`.
 *    Counts shared storage ONCE at resource owner scope.
 * 8. Server-only `provider_cache_name` is NEVER returned raw in Admin APIs (redacted hash only).
 */

import { createHash, randomUUID } from 'node:crypto';
import type { Sql } from 'postgres';
import { z } from 'zod';
import { sql as defaultSql } from '../db.ts';
import { BusinessCommandError, type BusinessAccount } from './authoritativeBusinessContext.ts';
import type {
  AiBudgetHook,
  AiExecutionScope,
  AiProviderKey,
  AiTaskType,
  EffectivePriceScheduleSnapshot,
} from './aiOptimizationHooks.ts';
import {
  formatUsd6,
  recordDurableUsageAttempt,
  reserveDurableBudgetAtomically,
  settleDurableBudgetAtomically,
} from './aiBudgetAndUsageService.ts';
import type { CompiledScopedContext } from './aiContextCompiler.ts';
import type { ModelRegistryRecord } from './aiOptimizationRegistry.ts';
import {
  createGeminiExplicitCache,
  deleteGeminiExplicitCache,
  type ProviderAdapterTransports,
} from './aiProviderAdapter.ts';

// ---------------------------------------------------------------------------
// 1. Cache Policy Schema & Economic Evaluator (CAC-01, CAC-05)
// ---------------------------------------------------------------------------

export const upsertCachePolicySchema = z
  .object({
    operation_id: z.string().uuid(),
    expected_state_version: z.number().int().min(0).max(2_147_483_645),
    environment_label: z.string().trim().min(2).max(32).default('STAGING'),
    implicit_cache_enabled: z.boolean().default(true),
    explicit_cache_enabled: z.boolean().default(false),
    min_prefix_tokens: z.number().int().min(1024).max(200_000).default(4096),
    default_ttl_minutes: z.number().int().min(15).max(120).default(45),
    min_expected_hits: z.number().int().min(2).max(100).default(3),
    min_net_savings_ratio: z.number().finite().min(0).max(0.95).default(0.15),
    max_active_entries: z.number().int().min(0).max(1000).default(50),
    reason: z.string().trim().min(5).max(500),
  })
  .strict();

export const invalidateCacheRequestSchema = z
  .object({
    operation_id: z.string().uuid(),
    environment_label: z.string().trim().min(2).max(32).optional(),
    course_id: z.string().trim().min(1).max(120).optional(),
    case_id: z.string().trim().min(1).max(120).optional(),
    persona_role: z.string().trim().min(1).max(48).optional(),
    provider_key: z.enum(['GEMINI', 'OPENAI']).optional(),
    exact_api_model_id: z.string().trim().min(1).max(120).optional(),
    entry_id: z.string().uuid().optional(),
    reason: z.string().trim().min(5).max(160),
  })
  .strict();

export interface CachePolicyRecord {
  environmentLabel: string;
  implicitCacheEnabled: boolean;
  explicitCacheEnabled: boolean;
  minPrefixTokens: number;
  defaultTtlMinutes: number;
  minExpectedHits: number;
  minNetSavingsRatio: number;
  maxActiveEntries: number;
  stateVersion: number;
  updatedAt: string;
}

export interface RedactedCacheEntryDto {
  id: string;
  cacheKeyHash: string;
  providerKey: AiProviderKey;
  exactApiModelId: string;
  modelRevisionId: string;
  serviceTier: string;
  dataRegion: string;
  retentionClass: string;
  environmentLabel: string;
  cacheMode: 'IMPLICIT' | 'EXPLICIT_IF_SUPPORTED';
  /** Redacted server-only boolean/fingerprint — NEVER exposes raw provider_cache_name URL/ID! */
  hasProviderCacheHandle: boolean;
  scopeCourseId: string | null;
  scopeCaseId: string | null;
  scopePersonaRole: string | null;
  scopeContactId: string | null;
  scopeLearnerId: string | null;
  scopeShipmentId: string | null;
  visibilityScope: string;
  compiledPrefixHash: string;
  estimatedPrefixTokens: number;
  status: 'CREATING' | 'ACTIVE' | 'INVALIDATED' | 'EXPIRED' | 'FAILED_DELETE';
  createdAtReal: string;
  expiresAtReal: string;
  lastHitAtReal: string | null;
  hitCount: number;
  storageCostAccruedUsd: number;
  invalidationReason: string | null;
  invalidatedAt: string | null;
  deleteFailureNote: string | null;
  stateVersion: number;
}

export interface CacheEconomicsEvaluation {
  eligible: boolean;
  reasonCode:
    | 'ELIGIBLE_POSITIVE_NET_SAVINGS'
    | 'EXPLICIT_CACHE_DISABLED'
    | 'MODEL_DOES_NOT_SUPPORT_EXPLICIT'
    | 'BELOW_MIN_PREFIX_TOKENS'
    | 'UNKNOWN_PRICING_FOR_CACHE_ECONOMICS'
    | 'NEGATIVE_OR_INSUFFICIENT_NET_SAVINGS'
    | 'QUOTA_EXCEEDED';
  estimatedStorageCostUsd: number | null;
  estimatedWriteCostUsd: number | null;
  estimatedAvoidedInputUsd: number | null;
  estimatedNetSavingsUsd: number | null;
  estimatedSavingsRatio: number | null;
}

export function evaluateExplicitCacheEconomics(params: {
  policy: CachePolicyRecord;
  model: ModelRegistryRecord;
  price: EffectivePriceScheduleSnapshot | null;
  estimatedPrefixTokens: number;
  expectedHits: number;
  currentActiveEntriesCount: number;
}): CacheEconomicsEvaluation {
  const { policy, model, price, estimatedPrefixTokens, expectedHits, currentActiveEntriesCount } = params;
  if (!policy.explicitCacheEnabled) {
    return { eligible: false, reasonCode: 'EXPLICIT_CACHE_DISABLED', estimatedStorageCostUsd: null, estimatedWriteCostUsd: null, estimatedAvoidedInputUsd: null, estimatedNetSavingsUsd: null, estimatedSavingsRatio: null };
  }
  if (model.providerKey !== 'GEMINI' || model.capabilities.cacheModeSupported !== 'EXPLICIT_IF_SUPPORTED') {
    return { eligible: false, reasonCode: 'MODEL_DOES_NOT_SUPPORT_EXPLICIT', estimatedStorageCostUsd: null, estimatedWriteCostUsd: null, estimatedAvoidedInputUsd: null, estimatedNetSavingsUsd: null, estimatedSavingsRatio: null };
  }
  if (estimatedPrefixTokens < policy.minPrefixTokens) {
    return { eligible: false, reasonCode: 'BELOW_MIN_PREFIX_TOKENS', estimatedStorageCostUsd: null, estimatedWriteCostUsd: null, estimatedAvoidedInputUsd: null, estimatedNetSavingsUsd: null, estimatedSavingsRatio: null };
  }
  if (currentActiveEntriesCount >= policy.maxActiveEntries) {
    return { eligible: false, reasonCode: 'QUOTA_EXCEEDED', estimatedStorageCostUsd: null, estimatedWriteCostUsd: null, estimatedAvoidedInputUsd: null, estimatedNetSavingsUsd: null, estimatedSavingsRatio: null };
  }
  if (
    !price ||
    price.inputUncachedPer1mUsd === null ||
    price.inputCachedReadPer1mUsd === null ||
    price.cacheStoragePer1mTokenHourUsd === null
  ) {
    return { eligible: false, reasonCode: 'UNKNOWN_PRICING_FOR_CACHE_ECONOMICS', estimatedStorageCostUsd: null, estimatedWriteCostUsd: null, estimatedAvoidedInputUsd: null, estimatedNetSavingsUsd: null, estimatedSavingsRatio: null };
  }

  const hits = Math.max(expectedHits, policy.minExpectedHits);
  const ttlHours = policy.defaultTtlMinutes / 60;
  const tokensInMillions = estimatedPrefixTokens / 1_000_000;

  const storageCostUsd = Number((tokensInMillions * ttlHours * price.cacheStoragePer1mTokenHourUsd).toFixed(6));
  const writeRate =
    price.cacheWriteClass === 'SEPARATE_WRITE_RATE' || price.cacheWriteClass === 'SURCHARGE'
      ? (price.cacheWritePer1mUsd ?? price.inputUncachedPer1mUsd)
      : 0;
  const writeCostUsd = Number((tokensInMillions * writeRate).toFixed(6));
  const perHitDiscountPer1m = Math.max(0, price.inputUncachedPer1mUsd - price.inputCachedReadPer1mUsd);
  const avoidedInputUsd = Number((tokensInMillions * perHitDiscountPer1m * hits).toFixed(6));
  const baselineUncachedTotalUsd = tokensInMillions * price.inputUncachedPer1mUsd * hits;
  const netSavingsUsd = Number((avoidedInputUsd - storageCostUsd - writeCostUsd).toFixed(6));
  const savingsRatio = baselineUncachedTotalUsd > 0 ? Number((netSavingsUsd / baselineUncachedTotalUsd).toFixed(4)) : 0;

  if (netSavingsUsd <= 0 || savingsRatio < policy.minNetSavingsRatio) {
    return {
      eligible: false,
      reasonCode: 'NEGATIVE_OR_INSUFFICIENT_NET_SAVINGS',
      estimatedStorageCostUsd: storageCostUsd,
      estimatedWriteCostUsd: writeCostUsd,
      estimatedAvoidedInputUsd: avoidedInputUsd,
      estimatedNetSavingsUsd: netSavingsUsd,
      estimatedSavingsRatio: savingsRatio,
    };
  }

  return {
    eligible: true,
    reasonCode: 'ELIGIBLE_POSITIVE_NET_SAVINGS',
    estimatedStorageCostUsd: storageCostUsd,
    estimatedWriteCostUsd: writeCostUsd,
    estimatedAvoidedInputUsd: avoidedInputUsd,
    estimatedNetSavingsUsd: netSavingsUsd,
    estimatedSavingsRatio: savingsRatio,
  };
}

// ---------------------------------------------------------------------------
// 2. Multi-Dimensional Scoped Cache Key Fingerprint (CAC-03, CAC-04)
// ---------------------------------------------------------------------------

export function computeScopedCacheKeyHash(params: {
  model: ModelRegistryRecord;
  scope: AiExecutionScope;
  compiled: CompiledScopedContext;
}): string {
  const { model, scope, compiled } = params;
  const m = compiled.manifest;
  // Include learnerId & shipmentId whenever NOT shareable across learners so L2/L3/private data NEVER cross-leaks!
  const includePrivateIds = m.visibilityScope === 'PRIVATE_LEARNER_SHIPMENT';
  const payload = JSON.stringify({
    providerKey: model.providerKey,
    exactApiModelId: model.exactApiModelId,
    modelRevisionId: model.id,
    serviceTier: model.serviceTier,
    dataRegion: model.dataRegion,
    retentionClass: model.retentionClass,
    environmentLabel: scope.environmentLabel,
    courseId: scope.courseId ?? null,
    caseId: scope.caseId ?? null,
    personaRole: scope.personaRole ?? null,
    contactId: scope.contactId ?? null,
    learnerId: includePrivateIds ? (scope.learnerId ?? null) : null,
    shipmentId: includePrivateIds ? (scope.shipmentId ?? null) : null,
    shipmentScopeMode: includePrivateIds ? (scope.shipmentScopeMode ?? null) : null,
    multiShipmentIds: includePrivateIds && Array.isArray(scope.multiShipmentIds) && scope.multiShipmentIds.length > 0
      ? [...scope.multiShipmentIds].sort()
      : null,
    visibilityScope: m.visibilityScope,
    b13RevisionFingerprint: m.b13RevisionFingerprint,
    l1RevisionFingerprint: m.l1RevisionFingerprint,
    a05AclFingerprint: m.a05AclFingerprint,
    personaConfigFingerprint: m.personaConfigFingerprint,
    toolSchemaVersion: m.toolSchemaVersion,
    compiledPrefixHash: m.compiledPrefixHash,
  });
  return createHash('sha256').update(payload, 'utf8').digest('hex');
}

function defaultCachePolicy(environmentLabel: string): CachePolicyRecord {
  return {
    environmentLabel,
    implicitCacheEnabled: false,
    explicitCacheEnabled: false,
    minPrefixTokens: 4096,
    defaultTtlMinutes: 45,
    minExpectedHits: 3,
    minNetSavingsRatio: 0.15,
    maxActiveEntries: 50,
    stateVersion: 0,
    updatedAt: new Date(0).toISOString(),
  };
}

function mapCachePolicyRow(row: any): CachePolicyRecord {
  return {
    environmentLabel: String(row.environment_label),
    implicitCacheEnabled: Boolean(row.implicit_cache_enabled),
    explicitCacheEnabled: Boolean(row.explicit_cache_enabled),
    minPrefixTokens: Number(row.min_prefix_tokens),
    defaultTtlMinutes: Number(row.default_ttl_minutes),
    minExpectedHits: Number(row.min_expected_hits),
    minNetSavingsRatio: Number(row.min_net_savings_ratio),
    maxActiveEntries: Number(row.max_active_entries),
    stateVersion: Number(row.state_version),
    updatedAt: new Date(row.updated_at).toISOString(),
  };
}

function mapRedactedCacheEntryRow(row: any): RedactedCacheEntryDto {
  return {
    id: String(row.id),
    cacheKeyHash: String(row.cache_key_hash),
    providerKey: row.provider_key,
    exactApiModelId: String(row.exact_api_model_id),
    modelRevisionId: String(row.model_revision_id),
    serviceTier: String(row.service_tier),
    dataRegion: String(row.data_region),
    retentionClass: String(row.retention_class),
    environmentLabel: String(row.environment_label),
    cacheMode: row.cache_mode,
    hasProviderCacheHandle: Boolean(row.provider_cache_name),
    scopeCourseId: row.scope_course_id ? String(row.scope_course_id) : null,
    scopeCaseId: row.scope_case_id ? String(row.scope_case_id) : null,
    scopePersonaRole: row.scope_persona_role ? String(row.scope_persona_role) : null,
    scopeContactId: row.scope_contact_id ? String(row.scope_contact_id) : null,
    scopeLearnerId: row.scope_learner_id ? String(row.scope_learner_id) : null,
    scopeShipmentId: row.scope_shipment_id ? String(row.scope_shipment_id) : null,
    visibilityScope: String(row.visibility_scope),
    compiledPrefixHash: String(row.compiled_prefix_hash),
    estimatedPrefixTokens: Number(row.estimated_prefix_tokens),
    status: row.status,
    createdAtReal: new Date(row.created_at_real).toISOString(),
    expiresAtReal: new Date(row.expires_at_real).toISOString(),
    lastHitAtReal: row.last_hit_at_real ? new Date(row.last_hit_at_real).toISOString() : null,
    hitCount: Number(row.hit_count),
    storageCostAccruedUsd: Number(row.storage_cost_accrued_usd),
    invalidationReason: row.invalidation_reason ? String(row.invalidation_reason) : null,
    invalidatedAt: row.invalidated_at ? new Date(row.invalidated_at).toISOString() : null,
    deleteFailureNote: row.delete_failure_note ? String(row.delete_failure_note) : null,
    stateVersion: Number(row.state_version),
  };
}

// ---------------------------------------------------------------------------
// 3. Admin Cache Policy, Listing & Immediate Invalidation (CAC-07, UI-06)
// ---------------------------------------------------------------------------

export async function getCachePolicy(
  environmentLabel = 'STAGING',
  db: Sql = defaultSql,
): Promise<CachePolicyRecord> {
  const [row] = await db`
    SELECT * FROM simulation_ai_cache_policies WHERE environment_label = ${environmentLabel} LIMIT 1
  `;
  return row ? mapCachePolicyRow(row) : defaultCachePolicy(environmentLabel);
}

export async function upsertCachePolicy(
  actor: BusinessAccount,
  rawPayload: unknown,
  db: Sql = defaultSql,
): Promise<CachePolicyRecord> {
  const input = upsertCachePolicySchema.parse(rawPayload);
  return db.begin(async (tx: any) => {
    const [existing] = await tx`
      SELECT * FROM simulation_ai_cache_policies
      WHERE environment_label = ${input.environment_label}
      FOR UPDATE
    `;
    const currentVersion = existing ? Number(existing.state_version) : 0;
    if (currentVersion !== input.expected_state_version) {
      throw new BusinessCommandError('AI_CACHE_POLICY_REVISION_CONFLICT', 409);
    }
    const [saved] = existing
      ? await tx`
          UPDATE simulation_ai_cache_policies
          SET implicit_cache_enabled = ${input.implicit_cache_enabled},
              explicit_cache_enabled = ${input.explicit_cache_enabled},
              min_prefix_tokens = ${input.min_prefix_tokens},
              default_ttl_minutes = ${input.default_ttl_minutes},
              min_expected_hits = ${input.min_expected_hits},
              min_net_savings_ratio = ${input.min_net_savings_ratio},
              max_active_entries = ${input.max_active_entries},
              state_version = state_version + 1,
              updated_by = ${actor.id},
              updated_at = clock_timestamp()
          WHERE environment_label = ${input.environment_label}
          RETURNING *
        `
      : await tx`
          INSERT INTO simulation_ai_cache_policies (
            environment_label, implicit_cache_enabled, explicit_cache_enabled,
            min_prefix_tokens, default_ttl_minutes, min_expected_hits,
            min_net_savings_ratio, max_active_entries, state_version, updated_by
          ) VALUES (
            ${input.environment_label},
            ${input.implicit_cache_enabled},
            ${input.explicit_cache_enabled},
            ${input.min_prefix_tokens},
            ${input.default_ttl_minutes},
            ${input.min_expected_hits},
            ${input.min_net_savings_ratio},
            ${input.max_active_entries},
            1,
            ${actor.id}
          )
          RETURNING *
        `;
    const record = mapCachePolicyRow(saved);
    await tx`
      INSERT INTO simulation_ai_opt02_audits (
        id, entity_type, entity_id, action, admin_user_id, expected_revision, new_revision, reason, redacted_diff
      ) VALUES (
        ${input.operation_id},
        'CACHE_POLICY',
        ${record.environmentLabel},
        'UPSERT_CACHE_POLICY',
        ${actor.id},
        ${existing ? Number(existing.state_version) : null},
        ${record.stateVersion},
        ${input.reason},
        ${tx.json(JSON.parse(JSON.stringify({ before: existing ? mapCachePolicyRow(existing) : null, after: record })))}
      )
    `;
    return record;
  });
}

export async function listRedactedCacheEntries(
  db: Sql = defaultSql,
  filters: { environmentLabel?: string; status?: string; limit?: number } = {},
): Promise<RedactedCacheEntryDto[]> {
  const lim = Math.min(Math.max(1, filters.limit ?? 100), 500);
  const rows = await db`
    SELECT *
    FROM simulation_ai_context_cache_entries
    WHERE (${filters.environmentLabel ?? null}::text IS NULL OR environment_label = ${filters.environmentLabel ?? null})
      AND (${filters.status ?? null}::text IS NULL OR status = ${filters.status ?? null})
    ORDER BY created_at_real DESC
    LIMIT ${lim}
  `;
  return rows.map(mapRedactedCacheEntryRow);
}

/**
 * Immediate invalidation of matching context caches (on B13 pin change, L1/Case revision change,
 * A05 revocation, disclosure/ACL change, model/tool change, or Admin manual request).
 * Marks rows INVALIDATED immediately in PostgreSQL (never waits for TTL!), then performs
 * best-effort provider `caches.delete` OUTSIDE the transaction and records any deletion failures.
 */
export async function invalidateContextCaches(
  params: {
    actor?: BusinessAccount | null;
    operationId?: string;
    environmentLabel?: string;
    courseId?: string;
    caseId?: string;
    personaRole?: string;
    providerKey?: AiProviderKey;
    exactApiModelId?: string;
    entryId?: string;
    reason: string;
  },
  db: Sql = defaultSql,
  transports: ProviderAdapterTransports = {},
): Promise<{ invalidatedCount: number; providerDeleteAttempted: number; providerDeleteFailures: number }> {
  const targets = await db.begin(async (tx: any) => {
    const rows = await tx`
      UPDATE simulation_ai_context_cache_entries
      SET status = 'INVALIDATED',
          invalidation_reason = ${params.reason.slice(0, 160)},
          invalidated_at = clock_timestamp(),
          state_version = state_version + 1,
          updated_at = clock_timestamp()
      WHERE status IN ('CREATING', 'ACTIVE')
        AND (${params.entryId ?? null}::uuid IS NULL OR id = ${params.entryId ?? null}::uuid)
        AND (${params.environmentLabel ?? null}::text IS NULL OR environment_label = ${params.environmentLabel ?? null})
        AND (${params.courseId ?? null}::text IS NULL OR scope_course_id = ${params.courseId ?? null})
        AND (${params.caseId ?? null}::text IS NULL OR scope_case_id = ${params.caseId ?? null})
        AND (${params.personaRole ?? null}::text IS NULL OR scope_persona_role = ${params.personaRole ?? null})
        AND (${params.providerKey ?? null}::text IS NULL OR provider_key = ${params.providerKey ?? null})
        AND (${params.exactApiModelId ?? null}::text IS NULL OR exact_api_model_id = ${params.exactApiModelId ?? null})
      RETURNING id, provider_key, provider_cache_name
    `;
    if (params.actor && params.operationId) {
      await tx`
        INSERT INTO simulation_ai_opt02_audits (
          id, entity_type, entity_id, action, admin_user_id, reason, redacted_diff
        ) VALUES (
          ${params.operationId},
          'CONTEXT_CACHE',
          ${params.entryId ?? params.caseId ?? params.courseId ?? params.environmentLabel ?? 'SCOPED_BATCH'},
          'INVALIDATE_CONTEXT_CACHE',
          ${params.actor.id},
          ${params.reason.slice(0, 500)},
          ${tx.json({ invalidatedCount: rows.length })}
        )
      `;
    }
    return rows;
  });

  let providerDeleteAttempted = 0;
  let providerDeleteFailures = 0;

  // Best-effort provider deletion OUTSIDE DB tx (never claims guaranteed instant erasure!)
  for (const row of targets) {
    if (row.provider_key === 'GEMINI' && typeof row.provider_cache_name === 'string' && row.provider_cache_name.startsWith('cachedContents/')) {
      providerDeleteAttempted++;
      const del = await deleteGeminiExplicitCache(row.provider_cache_name, transports);
      if (!del.deleted) {
        providerDeleteFailures++;
        await db`
          UPDATE simulation_ai_context_cache_entries
          SET status = 'FAILED_DELETE',
              delete_failure_note = ${`provider_delete_failed:${del.errorCode ?? 'UNKNOWN'}`},
              updated_at = clock_timestamp()
          WHERE id = ${row.id}
        `;
      }
    }
  }

  return {
    invalidatedCount: targets.length,
    providerDeleteAttempted,
    providerDeleteFailures,
  };
}

// ---------------------------------------------------------------------------
// 4. Runtime Scoped Cache Resolution & Single-Flight Lazy Creation (CAC-02..09)
// ---------------------------------------------------------------------------

export interface RuntimeCacheResolution {
  cacheModeUsed: 'OFF' | 'IMPLICIT' | 'EXPLICIT_IF_SUPPORTED';
  cacheOutcome:
    | 'NOT_APPLICABLE'
    | 'ELIGIBLE_MISS'
    | 'IMPLICIT_HIT'
    | 'EXPLICIT_HIT'
    | 'EXPLICIT_CREATED'
    | 'EXPLICIT_FALLBACK';
  cacheEntryId: string | null;
  /** Server-only Gemini explicit cache handle (`cachedContents/...`), NEVER set for OpenAI */
  geminiExplicitCacheName: string | null;
  /** Safe opaque SHA-256 routing hint for OpenAI `prompt_cache_key`, NEVER set for Gemini */
  openAiPromptCacheKey: string | null;
  /** Validated OpenAI TTL (`prompt_cache_options.ttl`) ONLY when capability supports it */
  openAiPromptCacheTtl: '30m' | '1h' | '24h' | null;
  cacheKeyHash: string;
}

export async function resolveOrCreateScopedProviderCache(params: {
  interactionId: string;
  operationId: string;
  taskType: AiTaskType;
  model: ModelRegistryRecord;
  price: EffectivePriceScheduleSnapshot | null;
  scope: AiExecutionScope;
  compiled: CompiledScopedContext;
  expectedHits?: number;
  allowExplicitCreate?: boolean;
  now?: Date;
  db?: Sql;
  budgetHook?: AiBudgetHook;
  transports?: ProviderAdapterTransports;
}): Promise<RuntimeCacheResolution> {
  const db = params.db ?? defaultSql;
  const now = params.now ?? new Date();
  const cacheKeyHash = computeScopedCacheKeyHash({
    model: params.model,
    scope: params.scope,
    compiled: params.compiled,
  });

  if (params.model.capabilities.cacheModeSupported === 'OFF') {
    return {
      cacheModeUsed: 'OFF',
      cacheOutcome: 'NOT_APPLICABLE',
      cacheEntryId: null,
      geminiExplicitCacheName: null,
      openAiPromptCacheKey: null,
      openAiPromptCacheTtl: null,
      cacheKeyHash,
    };
  }

  let policy: CachePolicyRecord;
  try {
    policy = await getCachePolicy(params.scope.environmentLabel, db);
  } catch {
    // Migration 043 absent -> safe implicit-only fallback with no DB writes
    policy = defaultCachePolicy(params.scope.environmentLabel);
  }

  // OpenAI Prompt Caching (IMPLICIT + opaque prompt_cache_key + capability-gated prompt_cache_options)
  if (params.model.providerKey === 'OPENAI') {
    if (!policy.implicitCacheEnabled) {
      return {
        cacheModeUsed: 'OFF',
        cacheOutcome: 'NOT_APPLICABLE',
        cacheEntryId: null,
        geminiExplicitCacheName: null,
        openAiPromptCacheKey: null,
        openAiPromptCacheTtl: null,
        cacheKeyHash,
      };
    }
    const promptCacheKey = `ns_${cacheKeyHash.slice(0, 48)}`;
    const openAiPromptCacheTtl =
      params.model.capabilities.supportsPromptCacheOptions === true
        ? (policy.defaultTtlMinutes <= 30 ? '30m' : '1h')
        : null;
    return {
      cacheModeUsed: 'IMPLICIT',
      cacheOutcome: 'ELIGIBLE_MISS', // Actual hit is proven ONLY by provider `cached_tokens > 0`!
      cacheEntryId: null,
      geminiExplicitCacheName: null,
      openAiPromptCacheKey: promptCacheKey,
      openAiPromptCacheTtl,
      cacheKeyHash,
    };
  }

  // Gemini IMPLICIT-only models (e.g. Gemini 4, when explicit caching disabled, or TRIAL_MODE where explicit cache is forbidden!)
  if (
    params.scope.executionMode === 'TRIAL_MODE' ||
    params.model.capabilities.cacheModeSupported === 'IMPLICIT' ||
    !policy.explicitCacheEnabled
  ) {
    return {
      cacheModeUsed: policy.implicitCacheEnabled ? 'IMPLICIT' : 'OFF',
      cacheOutcome: policy.implicitCacheEnabled ? 'ELIGIBLE_MISS' : 'NOT_APPLICABLE',
      cacheEntryId: null,
      geminiExplicitCacheName: null,
      openAiPromptCacheKey: null,
      openAiPromptCacheTtl: null,
      cacheKeyHash,
    };
  }

  // Gemini EXPLICIT_IF_SUPPORTED path:
  // 1. Check for existing ACTIVE unexpired cache entry matching exact multi-dimensional cacheKeyHash
  const [existing] = await db`
    SELECT *
    FROM simulation_ai_context_cache_entries
    WHERE cache_key_hash = ${cacheKeyHash}
    LIMIT 1
  `;

  if (existing && existing.status === 'ACTIVE' && existing.provider_cache_name) {
    const expiresMs = new Date(existing.expires_at_real).getTime();
    if (expiresMs > now.getTime() + 15_000) {
      await db`
        UPDATE simulation_ai_context_cache_entries
        SET hit_count = hit_count + 1,
            last_hit_at_real = ${now.toISOString()}::timestamptz,
            updated_at = clock_timestamp()
        WHERE id = ${existing.id} AND status = 'ACTIVE'
      `;
      return {
        cacheModeUsed: 'EXPLICIT_IF_SUPPORTED',
        cacheOutcome: 'EXPLICIT_HIT',
        cacheEntryId: String(existing.id),
        geminiExplicitCacheName: String(existing.provider_cache_name),
        openAiPromptCacheKey: null,
        openAiPromptCacheTtl: null,
        cacheKeyHash,
      };
    }
    // Expired in real wall clock -> mark EXPIRED immediately!
    await db`
      UPDATE simulation_ai_context_cache_entries
      SET status = 'EXPIRED', updated_at = clock_timestamp()
      WHERE id = ${existing.id} AND status = 'ACTIVE'
    `;
  }

  // If another replica holds an active CREATING lease -> fall back to IMPLICIT (single-flight — zero duplicate create!)
  if (existing && existing.status === 'CREATING') {
    const leaseExp = existing.lease_expires_at ? new Date(existing.lease_expires_at).getTime() : 0;
    if (leaseExp > now.getTime()) {
      return {
        cacheModeUsed: 'IMPLICIT',
        cacheOutcome: 'ELIGIBLE_MISS',
        cacheEntryId: null,
        geminiExplicitCacheName: null,
        openAiPromptCacheKey: null,
        openAiPromptCacheTtl: null,
        cacheKeyHash,
      };
    }
  }

  if (params.allowExplicitCreate === false) {
    return {
      cacheModeUsed: 'IMPLICIT',
      cacheOutcome: 'ELIGIBLE_MISS',
      cacheEntryId: null,
      geminiExplicitCacheName: null,
      openAiPromptCacheKey: null,
      openAiPromptCacheTtl: null,
      cacheKeyHash,
    };
  }

  // 2. Lazy Economic Gate (CAC-05)
  const [{ active_cnt }] = await db`
    SELECT COUNT(*)::int AS active_cnt
    FROM simulation_ai_context_cache_entries
    WHERE environment_label = ${params.scope.environmentLabel}
      AND status IN ('CREATING', 'ACTIVE')
      AND expires_at_real > ${now.toISOString()}::timestamptz
  `;
  const econ = evaluateExplicitCacheEconomics({
    policy,
    model: params.model,
    price: params.price,
    estimatedPrefixTokens: params.compiled.manifest.estimatedPrefixTokens,
    expectedHits: params.expectedHits ?? policy.minExpectedHits,
    currentActiveEntriesCount: active_cnt,
  });

  if (!econ.eligible || econ.estimatedStorageCostUsd === null || econ.estimatedWriteCostUsd === null) {
    return {
      cacheModeUsed: policy.implicitCacheEnabled ? 'IMPLICIT' : 'OFF',
      cacheOutcome: policy.implicitCacheEnabled ? 'ELIGIBLE_MISS' : 'NOT_APPLICABLE',
      cacheEntryId: null,
      geminiExplicitCacheName: null,
      openAiPromptCacheKey: null,
      openAiPromptCacheTtl: null,
      cacheKeyHash,
    };
  }

  // 3. Atomic single-flight DB lease acquisition (NO DB tx held across network call!)
  const leaseOwner = `worker-${randomUUID().slice(0, 12)}`;
  const ttlSeconds = policy.defaultTtlMinutes * 60;
  const expiresAtReal = new Date(now.getTime() + ttlSeconds * 1000);
  const leaseExpiresAt = new Date(now.getTime() + 30_000);
  const m = params.compiled.manifest;

  const acquiredRow = await db.begin(async (tx: any) => {
    const [cur] = await tx`
      SELECT id, status, lease_expires_at FROM simulation_ai_context_cache_entries
      WHERE cache_key_hash = ${cacheKeyHash}
      FOR UPDATE
    `;
    if (cur && cur.status === 'CREATING' && cur.lease_expires_at && new Date(cur.lease_expires_at).getTime() > now.getTime()) {
      return null; // Another replica already creating!
    }
    if (cur && cur.status === 'ACTIVE') {
      return null; // Another replica just finished creating!
    }
    if (cur) {
      const [updated] = await tx`
        UPDATE simulation_ai_context_cache_entries
        SET status = 'CREATING',
            provider_cache_name = NULL,
            lease_owner = ${leaseOwner},
            lease_expires_at = ${leaseExpiresAt.toISOString()}::timestamptz,
            created_at_real = ${now.toISOString()}::timestamptz,
            expires_at_real = ${expiresAtReal.toISOString()}::timestamptz,
            invalidation_reason = NULL,
            invalidated_at = NULL,
            state_version = state_version + 1,
            updated_at = clock_timestamp()
        WHERE id = ${cur.id}
        RETURNING id
      `;
      return updated;
    }
    const [inserted] = await tx`
      INSERT INTO simulation_ai_context_cache_entries (
        cache_key_hash, provider_key, exact_api_model_id, model_revision_id,
        service_tier, data_region, retention_class, environment_label, cache_mode,
        scope_course_id, scope_case_id, scope_persona_role, scope_contact_id,
        scope_learner_id, scope_shipment_id, visibility_scope,
        b13_revision_fingerprint, l1_revision_fingerprint, a05_acl_fingerprint,
        tool_schema_version, compiled_prefix_hash, estimated_prefix_tokens,
        status, lease_owner, lease_expires_at, created_at_real, expires_at_real
      ) VALUES (
        ${cacheKeyHash},
        ${params.model.providerKey},
        ${params.model.exactApiModelId},
        ${params.model.id},
        ${params.model.serviceTier},
        ${params.model.dataRegion},
        ${params.model.retentionClass},
        ${params.scope.environmentLabel},
        'EXPLICIT_IF_SUPPORTED',
        ${params.scope.courseId ?? null},
        ${params.scope.caseId ?? null},
        ${params.scope.personaRole ?? null},
        ${params.scope.contactId ?? null},
        ${m.visibilityScope === 'PRIVATE_LEARNER_SHIPMENT' ? (params.scope.learnerId ?? null) : null},
        ${m.visibilityScope === 'PRIVATE_LEARNER_SHIPMENT' ? (params.scope.shipmentId ?? null) : null},
        ${m.visibilityScope},
        ${m.b13RevisionFingerprint},
        ${m.l1RevisionFingerprint},
        ${m.a05AclFingerprint},
        ${m.toolSchemaVersion},
        ${m.compiledPrefixHash},
        ${m.estimatedPrefixTokens},
        'CREATING',
        ${leaseOwner},
        ${leaseExpiresAt.toISOString()}::timestamptz,
        ${now.toISOString()}::timestamptz,
        ${expiresAtReal.toISOString()}::timestamptz
      )
      ON CONFLICT (cache_key_hash) DO NOTHING
      RETURNING id
    `;
    return inserted ?? null;
  });

  if (!acquiredRow) {
    return {
      cacheModeUsed: 'IMPLICIT',
      cacheOutcome: 'ELIGIBLE_MISS',
      cacheEntryId: null,
      geminiExplicitCacheName: null,
      openAiPromptCacheKey: null,
      openAiPromptCacheTtl: null,
      cacheKeyHash,
    };
  }

  const cacheEntryId = String(acquiredRow.id);
  const cacheCreateAttemptId = randomUUID();
  const conservativeCacheOpCostUsd = Number((econ.estimatedStorageCostUsd + econ.estimatedWriteCostUsd).toFixed(6));

  // 4. Atomic Budget Reservation BEFORE calling Gemini `caches.create` (BUD-02)!
  const budgetReserve = params.budgetHook
    ? await params.budgetHook.reserve({
        interactionId: params.interactionId,
        operationId: params.operationId,
        attemptId: cacheCreateAttemptId,
        taskType: params.taskType,
        tier: params.model.logicalTierAlias,
        providerKey: 'GEMINI',
        exactApiModelId: params.model.exactApiModelId,
        modelRevisionId: params.model.id,
        priceScheduleId: params.price?.id ?? null,
        estimatedMaxInputTokens: m.estimatedPrefixTokens,
        estimatedMaxOutputTokens: 0,
        estimatedMaxThinkingTokens: 0,
        estimatedMaxCostUsd: conservativeCacheOpCostUsd,
        scope: params.scope,
      })
    : await reserveDurableBudgetAtomically(
        {
          interactionId: params.interactionId,
          operationId: params.operationId,
          attemptId: cacheCreateAttemptId,
          taskType: params.taskType,
          tier: params.model.logicalTierAlias,
          providerKey: 'GEMINI',
          exactApiModelId: params.model.exactApiModelId,
          modelRevisionId: params.model.id,
          priceScheduleId: params.price?.id ?? null,
          estimatedMaxInputTokens: m.estimatedPrefixTokens,
          estimatedMaxOutputTokens: 0,
          estimatedMaxThinkingTokens: 0,
          estimatedMaxCostUsd: conservativeCacheOpCostUsd,
          scope: params.scope,
        },
        db,
        { reservationKind: 'EXPLICIT_CACHE_CREATE', now },
      );

  if (!budgetReserve.allowed || !budgetReserve.reservationId) {
    await db`
      UPDATE simulation_ai_context_cache_entries
      SET status = 'INVALIDATED', invalidation_reason = 'CACHE_CREATE_BUDGET_DENIED', invalidated_at = clock_timestamp(), updated_at = clock_timestamp()
      WHERE id = ${cacheEntryId} AND lease_owner = ${leaseOwner}
    `;
    return {
      cacheModeUsed: 'IMPLICIT',
      cacheOutcome: 'EXPLICIT_FALLBACK',
      cacheEntryId: null,
      geminiExplicitCacheName: null,
      openAiPromptCacheKey: null,
      openAiPromptCacheTtl: null,
      cacheKeyHash,
    };
  }

  // 5. Call real Gemini explicit cache creation (OUTSIDE any DB transaction!)
  const createStart = Date.now();
  let createdProviderCacheName: string | null = null;
  try {
    const created = await createGeminiExplicitCache(
      {
        model: params.model,
        systemInstruction: params.compiled.systemInstruction,
        stablePrefixParts: params.compiled.stablePrefixParts,
        authorizedTools: params.compiled.authorizedTools,
        ttlSeconds,
        displayName: `ns_${cacheKeyHash.slice(0, 24)}`,
      },
      params.transports,
    );
    createdProviderCacheName = created.name;

    const providerExpiresAt = created.expireTime ? new Date(created.expireTime) : expiresAtReal;
    const actualTokens = created.usageMetadata?.totalTokenCount ?? m.estimatedPrefixTokens;
    const actualStorageCostUsd = Number(
      ((actualTokens / 1_000_000) * (ttlSeconds / 3600) * (params.price?.cacheStoragePer1mTokenHourUsd ?? 0)).toFixed(6),
    );

    await db`
      UPDATE simulation_ai_context_cache_entries
      SET status = 'ACTIVE',
          provider_cache_name = ${created.name},
          expires_at_real = ${providerExpiresAt.toISOString()}::timestamptz,
          estimated_prefix_tokens = ${Math.max(1, actualTokens)},
          storage_cost_accrued_usd = storage_cost_accrued_usd + ${formatUsd6(actualStorageCostUsd)}::numeric,
          lease_owner = NULL,
          lease_expires_at = NULL,
          state_version = state_version + 1,
          updated_at = clock_timestamp()
      WHERE id = ${cacheEntryId} AND lease_owner = ${leaseOwner}
    `;

    // Settle budget & record separate CACHE_CREATE + storage event ONCE at resource owner scope (USE-04)!
    if (params.budgetHook) {
      await params.budgetHook.settle({
        reservationId: budgetReserve.reservationId,
        attemptId: cacheCreateAttemptId,
        interactionId: params.interactionId,
        operationId: params.operationId,
        status: 'SUCCEEDED',
        actualUsage: null,
        actualCostUsd: Number((actualStorageCostUsd + (econ.estimatedWriteCostUsd ?? 0)).toFixed(6)),
      });
    } else {
      await settleDurableBudgetAtomically(
        {
          reservationId: budgetReserve.reservationId,
          attemptId: cacheCreateAttemptId,
          interactionId: params.interactionId,
          operationId: params.operationId,
          status: 'SUCCEEDED',
          actualUsage: null,
          actualCostUsd: Number((actualStorageCostUsd + (econ.estimatedWriteCostUsd ?? 0)).toFixed(6)),
        },
        db,
      );
    }

    await recordDurableUsageAttempt(
      {
        attemptId: cacheCreateAttemptId,
        interactionId: params.interactionId,
        operationId: params.operationId,
        parentTraceId: null,
        callerModule: params.scope.callerModule,
        taskType: params.taskType,
        tier: params.model.logicalTierAlias,
        providerKey: 'GEMINI',
        exactApiModelId: params.model.exactApiModelId,
        modelRevisionId: params.model.id,
        priceScheduleId: params.price?.id ?? null,
        routingPolicyId: null,
        serviceTier: params.model.serviceTier,
        status: 'SUCCEEDED',
        attemptStatusOverride: 'CACHE_CREATE',
        errorClass: null,
        providerRequestId: null,
        latencyMs: Date.now() - createStart,
        usage: {
          inputTokens: actualTokens,
          uncachedInputTokens: 0,
          cachedReadTokens: 0,
          cacheWriteTokens: actualTokens,
          outputTokens: 0,
          reasoningTokens: 0,
          totalTokens: actualTokens,
          reasoningIncludedInOutput: true,
          usageSource: created.usageMetadata?.totalTokenCount ? 'PROVIDER_OBSERVED' : 'UNMETERED',
        },
        estimatedCostUsd: econ.estimatedWriteCostUsd,
        reservedCostUsd: conservativeCacheOpCostUsd,
        cacheStorageCostUsd: actualStorageCostUsd,
        cacheModeUsed: 'EXPLICIT_IF_SUPPORTED',
        cacheOutcome: 'EXPLICIT_CREATED',
        cacheEntryId,
        scope: params.scope,
        recordedAtUtc: new Date().toISOString(),
      },
      db,
    );

    return {
      cacheModeUsed: 'EXPLICIT_IF_SUPPORTED',
      cacheOutcome: 'EXPLICIT_CREATED',
      cacheEntryId,
      geminiExplicitCacheName: created.name,
      openAiPromptCacheKey: null,
      openAiPromptCacheTtl: null,
      cacheKeyHash,
    };
  } catch {
    // If Gemini already created a billable remote cache resource before DB metadata write failed:
    // 1. Best-effort delete remote provider cache so it does not leak storage cost.
    // 2. Preserve UNKNOWN_EXPOSURE in budget ledger AND record UNKNOWN CACHE_CREATE attempt in usage ledger!
    if (createdProviderCacheName) {
      await deleteGeminiExplicitCache(createdProviderCacheName, params.transports).catch(() => {});
    }
    const invalidationReason = createdProviderCacheName
      ? 'POST_CREATE_METADATA_WRITE_FAILED'
      : 'PROVIDER_CACHE_CREATE_FAILED';
    await db`
      UPDATE simulation_ai_context_cache_entries
      SET status = 'INVALIDATED',
          invalidation_reason = ${invalidationReason},
          invalidated_at = clock_timestamp(),
          lease_owner = NULL,
          lease_expires_at = NULL,
          updated_at = clock_timestamp()
      WHERE id = ${cacheEntryId} AND lease_owner = ${leaseOwner}
    `.catch(() => {});
    const settleStatus = createdProviderCacheName ? ('UNKNOWN' as const) : ('FAILED' as const);
    if (params.budgetHook) {
      await params.budgetHook.settle({
        reservationId: budgetReserve.reservationId,
        attemptId: cacheCreateAttemptId,
        interactionId: params.interactionId,
        operationId: params.operationId,
        status: settleStatus,
        actualUsage: null,
        actualCostUsd: createdProviderCacheName ? null : 0,
      }).catch(() => {});
    } else {
      await settleDurableBudgetAtomically(
        {
          reservationId: budgetReserve.reservationId,
          attemptId: cacheCreateAttemptId,
          interactionId: params.interactionId,
          operationId: params.operationId,
          status: settleStatus,
          actualUsage: null,
          actualCostUsd: createdProviderCacheName ? null : 0,
        },
        db,
      ).catch(() => {});
    }
    await recordDurableUsageAttempt(
      {
        attemptId: cacheCreateAttemptId,
        interactionId: params.interactionId,
        operationId: params.operationId,
        parentTraceId: null,
        callerModule: params.scope.callerModule,
        taskType: params.taskType,
        tier: params.model.logicalTierAlias,
        providerKey: 'GEMINI',
        exactApiModelId: params.model.exactApiModelId,
        modelRevisionId: params.model.id,
        priceScheduleId: params.price?.id ?? null,
        routingPolicyId: null,
        serviceTier: params.model.serviceTier,
        status: settleStatus,
        attemptStatusOverride: 'CACHE_CREATE',
        errorClass: invalidationReason,
        providerRequestId: null,
        latencyMs: Date.now() - createStart,
        usage: null,
        estimatedCostUsd: null,
        reservedCostUsd: conservativeCacheOpCostUsd,
        cacheStorageCostUsd: null,
        cacheModeUsed: 'EXPLICIT_IF_SUPPORTED',
        cacheOutcome: 'UNKNOWN',
        cacheEntryId,
        scope: params.scope,
        recordedAtUtc: new Date().toISOString(),
      },
      db,
    ).catch(() => {});
    return {
      cacheModeUsed: 'IMPLICIT',
      cacheOutcome: 'EXPLICIT_FALLBACK',
      cacheEntryId: null,
      geminiExplicitCacheName: null,
      openAiPromptCacheKey: null,
      openAiPromptCacheTtl: null,
      cacheKeyHash,
    };
  }
}
