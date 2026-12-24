/**
 * NETSTUDY ACADEMY — NS58-AI-OPT-01 CHECKPOINT E:
 * ADMIN-ONLY AI MANAGEMENT API (`/api/admin/simulation/ai-management`)
 *
 * Non-negotiable security & contract guarantees (UI-01..07, MOD-07..08, ROU-01):
 * - Strictly ADMIN-only (`req.user.role === 'ADMIN'` + live DB `users.status = 'ACTIVE'`).
 *   Returns 403 for STUDENT/TEACHER/non-admin.
 * - ZERO secret setting/reading endpoints: credentials stay exclusively in Railway/server env.
 * - Read-only `POST /routing-preview` is strictly deterministic and makes ZERO provider calls.
 * - Fails closed with `503 AI_OPTIMIZATION_MIGRATION_042_REQUIRED` if Migration 042 is not applied.
 * - Preserves existing `GET /api/admin/simulation/operations/ai-usage` untouched.
 */

import { Router, type Request, type Response } from 'express';
import { z } from 'zod';
import { evaluateSimulationTrialPaidAiActivation, evaluateStagingKeyAndFlagReadiness } from './config/stagingRuntimeGuard.ts';
import { isMock, sql } from './db.ts';
import { requireAuth } from './auth.ts';
import { BusinessCommandError, type BusinessAccount } from './services/authoritativeBusinessContext.ts';
import {
  appendPriceScheduleRevision,
  createModelDraftRevision,
  createRoutingPolicyDraft,
  DOCUMENTED_CANDIDATE_MODELS_REFERENCE,
  listManagementAudits,
  listModelRegistry,
  listPriceSchedules,
  listProviderConfigs,
  listRoutingPolicies,
  providerKeySchema,
  publishRoutingPolicy,
  taskTypeSchema,
  transitionModelLifecycle,
  updateRoutingPolicyDraft,
  upsertProviderConfig,
} from './services/aiOptimizationRegistry.ts';
import {
  defaultProviderCircuitBreaker,
  previewRoutingDecision,
  trustedTaskSignalsSchema,
} from './services/aiTaskRouter.ts';
import {
  createBudgetPolicy,
  getBudgetStatusSnapshots,
  listBudgetPolicies,
  listBudgetReservations,
  listUsageAttempts,
  countUsageAttempts,
  queryUsageSummary,
  reconcileUnknownBudgetReservation,
  recoverOrphanedBudgetReservations,
  updateBudgetPolicy,
} from './services/aiBudgetAndUsageService.ts';
import {
  getCachePolicy,
  invalidateCacheRequestSchema,
  invalidateContextCaches,
  listRedactedCacheEntries,
  upsertCachePolicy,
} from './services/aiContextCacheManager.ts';
import {
  ANONYMIZED_EVALUATION_FIXTURES,
  listEvaluationRuns,
  runDryRunEvaluationSuite,
} from './services/aiEvaluationHarness.ts';
import {
  queryAdminLearnerAiAnalytics,
  queryAdminLearnerAiDetail,
  queryAdminTrialConversionAnalytics,
} from './services/aiLearnerAnalyticsService.ts';
import {
  getTrialPolicy,
  upsertTrialPolicy,
} from './services/simulationTrialService.ts';

const UUID_REGEX = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

function isValidUuid(value: unknown): value is string {
  return typeof value === 'string' && UUID_REGEX.test(value);
}

async function requireLiveServerAdmin(req: Request, res: Response): Promise<BusinessAccount | null> {
  if (!req.user || req.user.role !== 'ADMIN') {
    res.status(403).json({
      success: false,
      errorType: 'ADMIN_REQUIRED',
      message: 'Chỉ Quản trị viên (ADMIN) được phép truy cập cấu hình tối ưu AI.',
    });
    return null;
  }
  if (isMock) {
    res.status(503).json({
      success: false,
      errorType: 'REAL_DATABASE_REQUIRED',
      message: 'Quản trị cấu hình AI yêu cầu PostgreSQL thực.',
    });
    return null;
  }
  const [admin] = await sql`
    SELECT id FROM users WHERE id = ${req.user.userId} AND role = 'ADMIN' AND status = 'ACTIVE' LIMIT 1
  `;
  if (!admin) {
    res.status(403).json({
      success: false,
      errorType: 'ADMIN_REQUIRED',
      message: 'Tài khoản không còn quyền Quản trị viên hợp lệ.',
    });
    return null;
  }
  return { id: req.user.userId, role: 'ADMIN' };
}

function q(req: Request, name: string): string | undefined {
  const v = req.query[name];
  return v === undefined || v === '' ? undefined : String(v);
}

function handleAiManagementError(res: Response, error: unknown): Response {
  if (error instanceof BusinessCommandError) {
    return res.status(error.status).json({
      success: false,
      errorType: error.code,
      message: error.message,
    });
  }
  if (error instanceof z.ZodError) {
    return res.status(400).json({
      success: false,
      errorType: 'INVALID_AI_MANAGEMENT_PAYLOAD',
      message: 'Dữ liệu cấu hình AI không hợp lệ.',
      issues: error.issues.map((i) => ({ path: i.path.join('.'), code: i.code })),
    });
  }
  const pgCode = (error as { code?: string })?.code;
  if (pgCode === '42P01' || pgCode === '42703') {
    const msg = String((error as { message?: string })?.message ?? '');
    const is044 = /(simulation_trial_|execution_mode|trial_accounting_id)/.test(msg);
    const is043 = /(budget|usage_attempts|cache_policies|context_cache_entries|evaluation_runs|opt02_audits)/.test(msg);
    return res.status(503).json({
      success: false,
      errorType: is044
        ? 'AI_OPTIMIZATION_MIGRATION_044_REQUIRED'
        : is043
        ? 'AI_OPTIMIZATION_MIGRATION_043_REQUIRED'
        : 'AI_OPTIMIZATION_MIGRATION_042_REQUIRED',
      message: is044
        ? 'Chưa áp dụng Migration 044 cho Simulation Trial và phân tích chi phí AI theo học viên.'
        : is043
        ? 'Chưa áp dụng Migration 043 cho cache, usage và ngân sách AI.'
        : 'Chưa áp dụng Migration 042 cho quản trị cấu hình AI.',
    });
  }
  if (pgCode === '23505') {
    return res.status(409).json({
      success: false,
      errorType: 'AI_MANAGEMENT_OPERATION_CONFLICT',
      message: 'Xung đột mã thao tác hoặc phiên bản cấu hình AI.',
    });
  }
  return res.status(500).json({
    success: false,
    errorType: 'AI_MANAGEMENT_INTERNAL_ERROR',
    message: 'Không thể hoàn tất thao tác quản trị AI.',
  });
}

export const simulationAiManagementRouter = Router();
simulationAiManagementRouter.use(requireAuth);

// 1. Zero-secret readiness, guard posture, documented candidates & circuit breaker snapshot
simulationAiManagementRouter.get('/readiness', async (req: Request, res: Response) => {
  try {
    const admin = await requireLiveServerAdmin(req, res);
    if (!admin) return;
    const readiness = evaluateStagingKeyAndFlagReadiness(process.env, { isMockDb: isMock });
    const trialPaidAiGuard = evaluateSimulationTrialPaidAiActivation(process.env, { isMockDb: isMock });
    let providers: Awaited<ReturnType<typeof listProviderConfigs>> | null = null;
    let migration042Applied = true;
    let migration043Applied = true;
    let migration044Applied = true;
    try {
      providers = await listProviderConfigs(sql, process.env);
    } catch (err: any) {
      if (err?.code === '42P01' || err?.code === '42703') {
        migration042Applied = false;
      } else {
        throw err;
      }
    }
    try {
      await sql`SELECT 1 FROM simulation_ai_budget_policies LIMIT 1`;
    } catch (err: any) {
      if (err?.code === '42P01' || err?.code === '42703') {
        migration043Applied = false;
      } else {
        throw err;
      }
    }
    try {
      await sql`SELECT 1 FROM simulation_trial_policies LIMIT 1`;
      await sql`SELECT execution_mode, trial_accounting_id FROM simulation_ai_usage_attempts LIMIT 1`;
    } catch (err: any) {
      if (err?.code === '42P01' || err?.code === '42703') {
        migration044Applied = false;
      } else {
        throw err;
      }
    }
    let activeModelsCount = 0;
    let verifiedPriceSchedulesCount = 0;
    let publishedRoutingPoliciesCount = 0;
    let activeBudgetPoliciesCount = 0;
    let trialPolicyEnabled = false;
    let trialPermittedModelConfigured = false;
    if (migration042Applied) {
      const [m042] = await sql`
        SELECT
          (SELECT COUNT(*)::int FROM simulation_ai_model_registry WHERE lifecycle_status = 'ACTIVE') AS active_models,
          (SELECT COUNT(*)::int FROM simulation_ai_price_schedules WHERE verification_status = 'VERIFIED_OFFICIAL') AS verified_prices,
          (SELECT COUNT(*)::int FROM simulation_ai_routing_policies WHERE lifecycle_status = 'PUBLISHED') AS published_policies
      `;
      activeModelsCount = Number(m042?.active_models ?? 0);
      verifiedPriceSchedulesCount = Number(m042?.verified_prices ?? 0);
      publishedRoutingPoliciesCount = Number(m042?.published_policies ?? 0);
    }
    if (migration043Applied) {
      const [m043] = await sql`
        SELECT COUNT(*)::int AS active_budgets
        FROM simulation_ai_budget_policies
        WHERE is_active = TRUE
      `;
      activeBudgetPoliciesCount = Number(m043?.active_budgets ?? 0);
    }
    if (migration044Applied) {
      const [m044] = await sql`
        SELECT
          EXISTS(SELECT 1 FROM simulation_trial_policies WHERE is_trial_enabled = TRUE AND emergency_deactivated = FALSE) AS trial_enabled,
          EXISTS(SELECT 1 FROM simulation_trial_policies WHERE permitted_model_revision_id IS NOT NULL) AS trial_model_set
      `;
      trialPolicyEnabled = Boolean(m044?.trial_enabled);
      trialPermittedModelConfigured = Boolean(m044?.trial_model_set);
    }
    return res.json({
      success: true,
      data: {
        migration042Applied,
        migration043Applied,
        migration044Applied,
        routingGuard: readiness.aiOptimization.routingDecision,
        contextCacheGuard: readiness.aiOptimization.contextCacheDecision,
        trialPaidAiGuard,
        flags: {
          aiOptimizationRoutingEnabled: readiness.flags.aiOptimizationRoutingEnabled,
          aiBudgetEnforcementReady: readiness.flags.aiBudgetEnforcementReady,
          aiContextCacheEnabled: readiness.flags.aiContextCacheEnabled,
          legacyDirectAiAllowed: readiness.flags.legacyDirectAiAllowed,
          simulationTrialPaidAiEnabled: String(process.env.V06_SIMULATION_TRIAL_PAID_AI_ENABLED ?? '').trim().toLowerCase() === 'true',
          runtimeKillSwitchActive: readiness.flags.runtimeKillSwitchActive,
        },
        credentialsPresent: {
          gemini: readiness.aiOptimization.geminiCredentialPresent,
          openai: readiness.aiOptimization.openaiCredentialPresent,
        },
        configurationSummary: {
          activeModelsCount,
          verifiedPriceSchedulesCount,
          publishedRoutingPoliciesCount,
          activeBudgetPoliciesCount,
          trialPolicyEnabled,
          trialPermittedModelConfigured,
        },
        providers,
        circuitBreakers: defaultProviderCircuitBreaker.snapshot(),
        documentedCandidateModels: DOCUMENTED_CANDIDATE_MODELS_REFERENCE,
        realProviderStatus: 'REAL_PROVIDER_NOT_RUN' as const,
      },
    });
  } catch (error) {
    return handleAiManagementError(res, error);
  }
});

// 2. Provider Configs (ZERO secret fields!)
simulationAiManagementRouter.get('/providers', async (req: Request, res: Response) => {
  try {
    const admin = await requireLiveServerAdmin(req, res);
    if (!admin) return;
    const data = await listProviderConfigs(sql, process.env);
    return res.json({ success: true, data });
  } catch (error) {
    return handleAiManagementError(res, error);
  }
});

simulationAiManagementRouter.put('/providers/:providerKey', async (req: Request, res: Response) => {
  try {
    const admin = await requireLiveServerAdmin(req, res);
    if (!admin) return;
    const data = await upsertProviderConfig(admin, String(req.params.providerKey || ''), req.body, sql, process.env);
    return res.json({ success: true, data });
  } catch (error) {
    return handleAiManagementError(res, error);
  }
});

// 3. Model Registry CRUD & Lifecycle Transitions (DRAFT -> VERIFIED -> ACTIVE -> INACTIVE)
simulationAiManagementRouter.get('/models', async (req: Request, res: Response) => {
  try {
    const admin = await requireLiveServerAdmin(req, res);
    if (!admin) return;
    const providerKey = req.query.provider_key
      ? providerKeySchema.parse(String(req.query.provider_key).toUpperCase())
      : undefined;
    const lifecycleStatus = req.query.lifecycle_status ? String(req.query.lifecycle_status).toUpperCase() : undefined;
    const logicalTierAlias = req.query.tier ? String(req.query.tier).toUpperCase() : undefined;
    const data = await listModelRegistry(sql, { providerKey, lifecycleStatus, logicalTierAlias });
    return res.json({
      success: true,
      data,
      documentedCandidates: DOCUMENTED_CANDIDATE_MODELS_REFERENCE,
    });
  } catch (error) {
    return handleAiManagementError(res, error);
  }
});

simulationAiManagementRouter.post('/models', async (req: Request, res: Response) => {
  try {
    const admin = await requireLiveServerAdmin(req, res);
    if (!admin) return;
    const data = await createModelDraftRevision(admin, req.body, sql);
    return res.status(201).json({ success: true, data });
  } catch (error) {
    return handleAiManagementError(res, error);
  }
});

simulationAiManagementRouter.post('/models/:id/verify', async (req: Request, res: Response) => {
  try {
    const admin = await requireLiveServerAdmin(req, res);
    if (!admin) return;
    if (!isValidUuid(req.params.id)) {
      return res.status(400).json({ success: false, errorType: 'INVALID_MODEL_ID', message: 'Mã model không hợp lệ.' });
    }
    const data = await transitionModelLifecycle(admin, req.params.id, 'VERIFIED', req.body, sql);
    return res.json({ success: true, data });
  } catch (error) {
    return handleAiManagementError(res, error);
  }
});

simulationAiManagementRouter.post('/models/:id/activate', async (req: Request, res: Response) => {
  try {
    const admin = await requireLiveServerAdmin(req, res);
    if (!admin) return;
    if (!isValidUuid(req.params.id)) {
      return res.status(400).json({ success: false, errorType: 'INVALID_MODEL_ID', message: 'Mã model không hợp lệ.' });
    }
    const data = await transitionModelLifecycle(admin, req.params.id, 'ACTIVE', req.body, sql);
    return res.json({ success: true, data });
  } catch (error) {
    return handleAiManagementError(res, error);
  }
});

simulationAiManagementRouter.post('/models/:id/deactivate', async (req: Request, res: Response) => {
  try {
    const admin = await requireLiveServerAdmin(req, res);
    if (!admin) return;
    if (!isValidUuid(req.params.id)) {
      return res.status(400).json({ success: false, errorType: 'INVALID_MODEL_ID', message: 'Mã model không hợp lệ.' });
    }
    const data = await transitionModelLifecycle(admin, req.params.id, 'INACTIVE', req.body, sql);
    return res.json({ success: true, data });
  } catch (error) {
    return handleAiManagementError(res, error);
  }
});

// 4. Append-Only Price Schedules
simulationAiManagementRouter.get('/prices', async (req: Request, res: Response) => {
  try {
    const admin = await requireLiveServerAdmin(req, res);
    if (!admin) return;
    const providerKey = req.query.provider_key
      ? providerKeySchema.parse(String(req.query.provider_key).toUpperCase())
      : undefined;
    const exactApiModelId = req.query.exact_api_model_id ? String(req.query.exact_api_model_id) : undefined;
    const data = await listPriceSchedules(sql, { providerKey, exactApiModelId });
    return res.json({ success: true, data });
  } catch (error) {
    return handleAiManagementError(res, error);
  }
});

simulationAiManagementRouter.post('/prices', async (req: Request, res: Response) => {
  try {
    const admin = await requireLiveServerAdmin(req, res);
    if (!admin) return;
    const data = await appendPriceScheduleRevision(admin, req.body, sql);
    return res.status(201).json({ success: true, data });
  } catch (error) {
    return handleAiManagementError(res, error);
  }
});

// 5. Versioned Routing Policies & Read-Only Deterministic Dry-Run Preview
simulationAiManagementRouter.get('/routing-policies', async (req: Request, res: Response) => {
  try {
    const admin = await requireLiveServerAdmin(req, res);
    if (!admin) return;
    const taskType = req.query.task_type
      ? taskTypeSchema.parse(String(req.query.task_type).toUpperCase())
      : undefined;
    const lifecycleStatus = req.query.lifecycle_status ? String(req.query.lifecycle_status).toUpperCase() : undefined;
    const data = await listRoutingPolicies(sql, { taskType, lifecycleStatus });
    return res.json({ success: true, data });
  } catch (error) {
    return handleAiManagementError(res, error);
  }
});

simulationAiManagementRouter.post('/routing-policies', async (req: Request, res: Response) => {
  try {
    const admin = await requireLiveServerAdmin(req, res);
    if (!admin) return;
    const data = await createRoutingPolicyDraft(admin, req.body, sql);
    return res.status(201).json({ success: true, data });
  } catch (error) {
    return handleAiManagementError(res, error);
  }
});

simulationAiManagementRouter.put('/routing-policies/:id', async (req: Request, res: Response) => {
  try {
    const admin = await requireLiveServerAdmin(req, res);
    if (!admin) return;
    if (!isValidUuid(req.params.id)) {
      return res.status(400).json({ success: false, errorType: 'INVALID_POLICY_ID', message: 'Mã chính sách không hợp lệ.' });
    }
    const data = await updateRoutingPolicyDraft(admin, req.params.id, req.body, sql);
    return res.json({ success: true, data });
  } catch (error) {
    return handleAiManagementError(res, error);
  }
});

simulationAiManagementRouter.post('/routing-policies/:id/publish', async (req: Request, res: Response) => {
  try {
    const admin = await requireLiveServerAdmin(req, res);
    if (!admin) return;
    if (!isValidUuid(req.params.id)) {
      return res.status(400).json({ success: false, errorType: 'INVALID_POLICY_ID', message: 'Mã chính sách không hợp lệ.' });
    }
    const data = await publishRoutingPolicy(admin, req.params.id, req.body, sql);
    return res.json({ success: true, data });
  } catch (error) {
    return handleAiManagementError(res, error);
  }
});

// Read-only deterministic dry-run preview — ZERO provider calls, ZERO paid cost!
simulationAiManagementRouter.post('/routing-preview', async (req: Request, res: Response) => {
  try {
    const admin = await requireLiveServerAdmin(req, res);
    if (!admin) return;
    const signals = trustedTaskSignalsSchema.parse(req.body);
    const data = await previewRoutingDecision(signals, {
      db: sql,
      env: process.env,
      circuitBreaker: defaultProviderCircuitBreaker,
    });
    return res.json({ success: true, data });
  } catch (error) {
    return handleAiManagementError(res, error);
  }
});

// 6. Redacted Admin Management Audit Log
simulationAiManagementRouter.get('/audits', async (req: Request, res: Response) => {
  try {
    const admin = await requireLiveServerAdmin(req, res);
    if (!admin) return;
    const limit = Number(req.query.limit ?? 100);
    const data = await listManagementAudits(sql, Number.isFinite(limit) ? limit : 100);
    return res.json({ success: true, data });
  } catch (error) {
    return handleAiManagementError(res, error);
  }
});

// 7. Scoped Context Cache Policy, Redacted Metadata & Invalidation (CAC-01..09, ZERO raw cache handles/prompts!)
simulationAiManagementRouter.get('/cache/policy', async (req: Request, res: Response) => {
  try {
    const admin = await requireLiveServerAdmin(req, res);
    if (!admin) return;
    const envLabel = req.query.environment_label ? String(req.query.environment_label) : 'STAGING';
    const data = await getCachePolicy(envLabel, sql);
    return res.json({ success: true, data });
  } catch (error) {
    return handleAiManagementError(res, error);
  }
});

simulationAiManagementRouter.put('/cache/policy', async (req: Request, res: Response) => {
  try {
    const admin = await requireLiveServerAdmin(req, res);
    if (!admin) return;
    const data = await upsertCachePolicy(admin, req.body, sql);
    return res.json({ success: true, data });
  } catch (error) {
    return handleAiManagementError(res, error);
  }
});

simulationAiManagementRouter.get('/cache/entries', async (req: Request, res: Response) => {
  try {
    const admin = await requireLiveServerAdmin(req, res);
    if (!admin) return;
    const data = await listRedactedCacheEntries(sql, {
      environmentLabel: req.query.environment_label ? String(req.query.environment_label) : undefined,
      status: req.query.status ? String(req.query.status).toUpperCase() : undefined,
      limit: req.query.limit ? Number(req.query.limit) : 100,
    });
    return res.json({ success: true, data });
  } catch (error) {
    return handleAiManagementError(res, error);
  }
});

simulationAiManagementRouter.post('/cache/invalidate', async (req: Request, res: Response) => {
  try {
    const admin = await requireLiveServerAdmin(req, res);
    if (!admin) return;
    const parsed = invalidateCacheRequestSchema.parse(req.body);
    const data = await invalidateContextCaches(
      {
        actor: admin,
        operationId: parsed.operation_id,
        environmentLabel: parsed.environment_label,
        courseId: parsed.course_id,
        caseId: parsed.case_id,
        personaRole: parsed.persona_role,
        providerKey: parsed.provider_key,
        exactApiModelId: parsed.exact_api_model_id,
        entryId: parsed.entry_id,
        reason: parsed.reason,
      },
      sql,
    );
    return res.json({ success: true, data });
  } catch (error) {
    return handleAiManagementError(res, error);
  }
});

// 8. Canonical Append-Only Usage & Cost Ledger (USE-01..07 — Platform OPEX only, zero raw prompts!)
simulationAiManagementRouter.get('/usage/summary', async (req: Request, res: Response) => {
  try {
    const admin = await requireLiveServerAdmin(req, res);
    if (!admin) return;
    const data = await queryUsageSummary(sql, {
      days: req.query.days ? Number(req.query.days) : 7,
      providerKey: req.query.provider_key ? String(req.query.provider_key).toUpperCase() : undefined,
      taskType: req.query.task_type ? String(req.query.task_type).toUpperCase() : undefined,
      courseId: req.query.course_id ? String(req.query.course_id) : undefined,
      caseId: req.query.case_id ? String(req.query.case_id) : undefined,
      learnerId: req.query.learner_id ? String(req.query.learner_id) : undefined,
      shipmentId: req.query.shipment_id ? String(req.query.shipment_id) : undefined,
      modelId: q(req, 'model_id'),
      modelRevisionId: q(req, 'model_revision_id'),
      tier: q(req, 'tier')?.toUpperCase(),
      contactId: q(req, 'contact_id'),
      from: q(req, 'from'),
      to: q(req, 'to'),
    });
    return res.json({ success: true, data });
  } catch (error) {
    return handleAiManagementError(res, error);
  }
});

simulationAiManagementRouter.get('/usage/attempts', async (req: Request, res: Response) => {
  try {
    const admin = await requireLiveServerAdmin(req, res);
    if (!admin) return;
    const lim = Math.min(Math.max(1, req.query.limit ? Number(req.query.limit) : 50), 200);
    const off = Math.max(0, req.query.offset ? Number(req.query.offset) : 0);
    const attemptFilters = {
      days: q(req, 'days') !== undefined ? Number(q(req, 'days')) : undefined,
      providerKey: req.query.provider_key ? String(req.query.provider_key).toUpperCase() : undefined,
      taskType: req.query.task_type ? String(req.query.task_type).toUpperCase() : undefined,
      courseId: req.query.course_id ? String(req.query.course_id) : undefined,
      caseId: req.query.case_id ? String(req.query.case_id) : undefined,
      learnerId: req.query.learner_id ? String(req.query.learner_id) : undefined,
      shipmentId: req.query.shipment_id ? String(req.query.shipment_id) : undefined,
      modelId: q(req, 'model_id'),
      modelRevisionId: q(req, 'model_revision_id'),
      tier: q(req, 'tier')?.toUpperCase(),
      contactId: q(req, 'contact_id'),
      from: q(req, 'from'),
      to: q(req, 'to'),
    };
    const data = await listUsageAttempts(sql, { ...attemptFilters, limit: lim, offset: off });
    const total = await countUsageAttempts(sql, attemptFilters);
    return res.json({ success: true, data, meta: { total, limit: lim, offset: off } });
  } catch (error) {
    return handleAiManagementError(res, error);
  }
});

// 9. Hierarchical Atomic Budget Policies, Consumption & Unknown Exposure Reconciliation (BUD-01..06)
simulationAiManagementRouter.get('/budgets/policies', async (req: Request, res: Response) => {
  try {
    const admin = await requireLiveServerAdmin(req, res);
    if (!admin) return;
    const data = await listBudgetPolicies(sql, {
      environmentLabel: req.query.environment_label ? String(req.query.environment_label) : undefined,
    });
    return res.json({ success: true, data });
  } catch (error) {
    return handleAiManagementError(res, error);
  }
});

simulationAiManagementRouter.post('/budgets/policies', async (req: Request, res: Response) => {
  try {
    const admin = await requireLiveServerAdmin(req, res);
    if (!admin) return;
    const data = await createBudgetPolicy(admin, req.body, sql);
    return res.status(201).json({ success: true, data });
  } catch (error) {
    return handleAiManagementError(res, error);
  }
});

simulationAiManagementRouter.put('/budgets/policies/:id', async (req: Request, res: Response) => {
  try {
    const admin = await requireLiveServerAdmin(req, res);
    if (!admin) return;
    if (!isValidUuid(req.params.id)) {
      return res.status(400).json({ success: false, errorType: 'INVALID_BUDGET_POLICY_ID', message: 'Mã chính sách ngân sách không hợp lệ.' });
    }
    const data = await updateBudgetPolicy(admin, req.params.id, req.body, sql);
    return res.json({ success: true, data });
  } catch (error) {
    return handleAiManagementError(res, error);
  }
});

simulationAiManagementRouter.get('/budgets/status', async (req: Request, res: Response) => {
  try {
    const admin = await requireLiveServerAdmin(req, res);
    if (!admin) return;
    const envLabel = req.query.environment_label ? String(req.query.environment_label) : undefined;
    const data = await getBudgetStatusSnapshots(sql, envLabel);
    return res.json({ success: true, data });
  } catch (error) {
    return handleAiManagementError(res, error);
  }
});

simulationAiManagementRouter.get('/budgets/reservations', async (req: Request, res: Response) => {
  try {
    const admin = await requireLiveServerAdmin(req, res);
    if (!admin) return;
    const data = await listBudgetReservations(sql, {
      status: req.query.status ? String(req.query.status).toUpperCase() : undefined,
      limit: req.query.limit ? Number(req.query.limit) : 100,
    });
    return res.json({ success: true, data });
  } catch (error) {
    return handleAiManagementError(res, error);
  }
});

simulationAiManagementRouter.post('/budgets/reservations/:id/reconcile', async (req: Request, res: Response) => {
  try {
    const admin = await requireLiveServerAdmin(req, res);
    if (!admin) return;
    if (!isValidUuid(req.params.id)) {
      return res.status(400).json({ success: false, errorType: 'INVALID_RESERVATION_ID', message: 'Mã đặt chỗ ngân sách không hợp lệ.' });
    }
    const data = await reconcileUnknownBudgetReservation(admin, req.params.id, req.body, sql);
    return res.json({ success: true, data });
  } catch (error) {
    return handleAiManagementError(res, error);
  }
});

simulationAiManagementRouter.post('/budgets/recover-orphans', async (req: Request, res: Response) => {
  try {
    const admin = await requireLiveServerAdmin(req, res);
    if (!admin) return;
    const rawOpId = req.body?.operation_id;
    if (rawOpId !== undefined && !isValidUuid(String(rawOpId))) {
      return res.status(400).json({ success: false, errorType: 'INVALID_OPERATION_ID', message: 'operation_id phải là UUID hợp lệ.' });
    }
    const olderThanSeconds = Number(req.body?.older_than_seconds ?? 180);
    const envLabel = typeof req.body?.environment_label === 'string' && req.body.environment_label.trim()
      ? req.body.environment_label.trim()
      : undefined;
    const reason = typeof req.body?.reason === 'string' ? req.body.reason : undefined;
    const data = await recoverOrphanedBudgetReservations(
      sql,
      Number.isFinite(olderThanSeconds) ? olderThanSeconds : 180,
      { actor: admin, operationId: rawOpId ? String(rawOpId) : undefined, environmentLabel: envLabel, reason },
    );
    return res.json({ success: true, data });
  } catch (error) {
    return handleAiManagementError(res, error);
  }
});

// 10. Provider-Neutral Dry-Run Evaluation Boundary (EVAL-01..06, CODEX-07 Compatible, ZERO paid calls!)
simulationAiManagementRouter.get('/evaluations', async (req: Request, res: Response) => {
  try {
    const admin = await requireLiveServerAdmin(req, res);
    if (!admin) return;
    const limit = Number(req.query.limit ?? 50);
    const runs = await listEvaluationRuns(sql, Number.isFinite(limit) ? limit : 50);
    return res.json({
      success: true,
      data: {
        runs,
        fixtures: ANONYMIZED_EVALUATION_FIXTURES,
        realProviderStatus: 'REAL_PROVIDER_NOT_RUN' as const,
      },
    });
  } catch (error) {
    return handleAiManagementError(res, error);
  }
});

simulationAiManagementRouter.post('/evaluations/dry-run', async (req: Request, res: Response) => {
  try {
    const admin = await requireLiveServerAdmin(req, res);
    if (!admin) return;
    const data = await runDryRunEvaluationSuite(admin, req.body, sql);
    return res.status(201).json({ success: true, data });
  } catch (error) {
    return handleAiManagementError(res, error);
  }
});

// ---------------------------------------------------------------------------
// NS58-ANTI-12: Admin Learner AI Analytics, Trial Conversion & Policy Control
// ---------------------------------------------------------------------------

// 13. Per-Learner AI Cost & Usage Analytics (Trial + Practice + explicit LEGACY_UNCLASSIFIED; zero raw prompts)
simulationAiManagementRouter.get('/analytics/learners', async (req: Request, res: Response) => {
  try {
    const admin = await requireLiveServerAdmin(req, res);
    if (!admin) return;
    const rawDays = q(req, 'days');
    const rawLimit = q(req, 'limit');
    const rawOffset = q(req, 'offset');
    const sortBy = q(req, 'sort_by');
    const sortDir = q(req, 'sort_dir');
    const executionMode = q(req, 'execution_mode')?.toUpperCase() as
      | 'TRIAL_MODE'
      | 'PRACTICE_MODE'
      | 'LEGACY_UNCLASSIFIED'
      | undefined;

    if (
      sortBy !== undefined &&
      !['combined_cost', 'trial_cost', 'practice_cost', 'total_tokens', 'unknown_exposure', 'last_activity'].includes(sortBy)
    ) {
      throw new BusinessCommandError('AI_ANALYTICS_FILTER_INVALID:sort_by', 400);
    }
    if (sortDir !== undefined && !['asc', 'desc'].includes(sortDir.toLowerCase())) {
      throw new BusinessCommandError('AI_ANALYTICS_FILTER_INVALID:sort_dir', 400);
    }

    const data = await queryAdminLearnerAiAnalytics(sql, {
      learnerId: q(req, 'learner_id'),
      executionMode,
      courseId: q(req, 'course_id'),
      caseId: q(req, 'case_id'),
      providerKey: q(req, 'provider_key')?.toUpperCase(),
      modelId: q(req, 'model_id'),
      modelRevisionId: q(req, 'model_revision_id'),
      taskType: q(req, 'task_type')?.toUpperCase(),
      personaRole: q(req, 'persona_role')?.toUpperCase(),
      shipmentId: q(req, 'shipment_id'),
      from: q(req, 'from'),
      to: q(req, 'to'),
      days: rawDays !== undefined ? Number(rawDays) : undefined,
      sortBy: sortBy as any,
      sortDir: sortDir ? (sortDir.toLowerCase() as 'asc' | 'desc') : undefined,
      limit: rawLimit !== undefined ? Number(rawLimit) : undefined,
      offset: rawOffset !== undefined ? Number(rawOffset) : undefined,
    });
    return res.json({ success: true, data });
  } catch (error) {
    return handleAiManagementError(res, error);
  }
});

// 14. Trial-to-Practice Conversion & AI Efficiency Cohort Analytics
simulationAiManagementRouter.get('/analytics/conversion', async (req: Request, res: Response) => {
  try {
    const admin = await requireLiveServerAdmin(req, res);
    if (!admin) return;
    const data = await queryAdminTrialConversionAnalytics(sql, {
      from: q(req, 'from'),
      to: q(req, 'to'),
      courseId: q(req, 'course_id'),
    });
    return res.json({ success: true, data });
  } catch (error) {
    return handleAiManagementError(res, error);
  }
});

// 15. Simulation Trial Policy Read, Update & Emergency Deactivate (CAS + Immutable Audit; safe default OFF)
function toAdminTrialPolicyCompatDto(policy: Awaited<ReturnType<typeof getTrialPolicy>>) {
  return {
    ...policy,
    trialEnabled: policy.isTrialEnabled,
    maxTrialMessagesPerUser: policy.maxMessagesPerAccount,
    maxTrialTotalTokensPerUser: policy.maxTotalTokensPerAccount,
    programBudgetCapUsd: policy.programBudgetHardCapUsd,
    allowedModelRevisionIds: policy.permittedModelRevisionId ? [policy.permittedModelRevisionId] : [],
    maxAttemptsPerInteraction: policy.maxAttemptsPerMessage,
    sessionLifetimeMinutes: policy.sessionLifetimeHours * 60,
    emergencyDeactivatedAt: policy.emergencyDeactivated ? policy.updatedAt : null,
    emergencyDeactivationReason: null,
  };
}

function normalizeTrialPolicyUpdateBody(body: Record<string, unknown>): Record<string, unknown> {
  if (!body || typeof body !== 'object') return body;
  if ('trial_enabled' in body || 'max_trial_messages_per_user' in body) {
    const allowedModels = Array.isArray(body.allowed_model_revision_ids)
      ? body.allowed_model_revision_ids.filter((v): v is string => typeof v === 'string' && v.trim().length > 0)
      : [];
    const lifetimeMins = Number(body.session_lifetime_minutes ?? 1440);
    return {
      operation_id: body.operation_id,
      environment_label: body.environment_label ?? 'STAGING',
      expected_state_version: body.expected_state_version,
      is_trial_enabled: Boolean(body.trial_enabled),
      emergency_deactivated: Boolean(body.emergency_deactivated ?? false),
      eligible_course_ids: body.eligible_course_ids ?? [],
      eligible_case_ids: body.eligible_case_ids ?? [],
      approved_guidance_ids: body.approved_guidance_ids ?? [],
      max_messages_per_account: Number(body.max_trial_messages_per_user ?? 5),
      max_input_tokens_per_call: Number(body.max_input_tokens_per_call ?? 2000),
      max_output_tokens_per_call: Number(body.max_output_tokens_per_call ?? 256),
      max_total_tokens_per_account: Number(body.max_trial_total_tokens_per_user ?? 11280),
      session_lifetime_hours: Math.max(1, Math.min(168, Math.round(lifetimeMins / 60))),
      program_budget_hard_cap_usd: Number(body.program_budget_cap_usd ?? 5),
      permitted_model_revision_id: allowedModels[0] ?? null,
      reason: body.reason,
    };
  }
  return body;
}

simulationAiManagementRouter.get('/trial/policy', async (req: Request, res: Response) => {
  try {
    const admin = await requireLiveServerAdmin(req, res);
    if (!admin) return;
    const envLabel = (q(req, 'environment_label') ?? 'STAGING').toUpperCase();
    const policy = await getTrialPolicy(envLabel, sql);
    const paidAiGuard = evaluateSimulationTrialPaidAiActivation(process.env, { isMockDb: isMock });
    return res.json({
      success: true,
      data: {
        ...toAdminTrialPolicyCompatDto(policy),
        policy,
        paidAiGuard,
      },
    });
  } catch (error) {
    return handleAiManagementError(res, error);
  }
});

simulationAiManagementRouter.put('/trial/policy', async (req: Request, res: Response) => {
  try {
    const admin = await requireLiveServerAdmin(req, res);
    if (!admin) return;
    const normalizedBody = normalizeTrialPolicyUpdateBody(req.body);
    const policy = await upsertTrialPolicy(admin, normalizedBody, sql);
    const paidAiGuard = evaluateSimulationTrialPaidAiActivation(process.env, { isMockDb: isMock });
    return res.json({
      success: true,
      data: {
        ...toAdminTrialPolicyCompatDto(policy),
        policy,
        paidAiGuard,
      },
    });
  } catch (error) {
    return handleAiManagementError(res, error);
  }
});

// 16. STUDIO-12 Emergency Deactivate Trial Policy (`POST /trial/policy/emergency-deactivate`)
simulationAiManagementRouter.post('/trial/policy/emergency-deactivate', async (req: Request, res: Response) => {
  try {
    const admin = await requireLiveServerAdmin(req, res);
    if (!admin) return;
    const schema = z.object({
      operation_id: z.string().uuid(),
      expected_state_version: z.number().int().min(0),
      environment_label: z.string().trim().min(2).max(32).default('STAGING'),
      reason: z.string().trim().min(5).max(500),
    }).strict();
    const parsed = schema.parse(req.body);
    const current = await getTrialPolicy(parsed.environment_label.toUpperCase(), sql);
    const updated = await upsertTrialPolicy(admin, {
      operation_id: parsed.operation_id,
      environment_label: parsed.environment_label.toUpperCase(),
      expected_state_version: parsed.expected_state_version,
      is_trial_enabled: false,
      emergency_deactivated: true,
      eligible_course_ids: current.eligibleCourseIds,
      eligible_case_ids: current.eligibleCaseIds,
      approved_guidance_ids: current.approvedGuidanceIds,
      max_messages_per_account: current.maxMessagesPerAccount,
      max_input_tokens_per_call: current.maxInputTokensPerCall,
      max_output_tokens_per_call: current.maxOutputTokensPerCall,
      max_total_tokens_per_account: current.maxTotalTokensPerAccount,
      session_lifetime_hours: current.sessionLifetimeHours,
      program_budget_hard_cap_usd: current.programBudgetHardCapUsd,
      permitted_model_revision_id: current.permittedModelRevisionId,
      reason: parsed.reason,
    }, sql);
    return res.json({
      success: true,
      data: {
        ...toAdminTrialPolicyCompatDto(updated),
        emergencyDeactivationReason: parsed.reason,
      },
    });
  } catch (error) {
    return handleAiManagementError(res, error);
  }
});

// 17. STUDIO-12 Learner AI Usage List (`GET /learners/usage`)
simulationAiManagementRouter.get('/learners/usage', async (req: Request, res: Response) => {
  try {
    const admin = await requireLiveServerAdmin(req, res);
    if (!admin) return;
    const rawUsageMode = q(req, 'usage_mode')?.toUpperCase();
    const executionMode =
      rawUsageMode === 'TRIAL' || rawUsageMode === 'TRIAL_MODE'
        ? 'TRIAL_MODE'
        : rawUsageMode === 'PRACTICE' || rawUsageMode === 'PRACTICE_MODE'
        ? 'PRACTICE_MODE'
        : rawUsageMode === 'LEGACY_UNCLASSIFIED'
        ? 'LEGACY_UNCLASSIFIED'
        : undefined;
    const rawSortBy = q(req, 'sort_by');
    const sortMap: Record<string, 'combined_cost' | 'trial_cost' | 'practice_cost' | 'total_tokens' | 'unknown_exposure' | 'last_activity'> = {
      combined_cost_usd: 'combined_cost',
      combined_cost: 'combined_cost',
      trial_cost_usd: 'trial_cost',
      trial_cost: 'trial_cost',
      practice_cost_usd: 'practice_cost',
      practice_cost: 'practice_cost',
      trial_messages: 'total_tokens',
      practice_messages: 'total_tokens',
      last_activity_utc: 'last_activity',
      last_activity: 'last_activity',
    };
    const rawDays = q(req, 'days');
    const rawLimit = q(req, 'limit');
    const rawOffset = q(req, 'offset');
    const result = await queryAdminLearnerAiAnalytics(sql, {
      executionMode,
      courseId: q(req, 'course_id'),
      caseId: q(req, 'case_id'),
      providerKey: q(req, 'provider_key')?.toUpperCase(),
      modelId: q(req, 'model_id'),
      modelRevisionId: q(req, 'model_revision_id'),
      taskType: q(req, 'task_type')?.toUpperCase(),
      personaRole: q(req, 'persona_role')?.toUpperCase(),
      from: q(req, 'from'),
      to: q(req, 'to'),
      days: rawDays !== undefined ? Number(rawDays) : undefined,
      sortBy: rawSortBy ? sortMap[rawSortBy] : undefined,
      sortDir: q(req, 'sort_dir')?.toLowerCase() === 'asc' ? 'asc' : 'desc',
      limit: rawLimit !== undefined ? Number(rawLimit) : undefined,
      offset: rawOffset !== undefined ? Number(rawOffset) : undefined,
    });

    const learnerIds = result.learners.map((l) => l.learnerId).filter((id) => isValidUuid(id));
    const userRows = learnerIds.length
      ? await sql`SELECT id, name, email FROM users WHERE id = ANY(${learnerIds}::uuid[])`
      : [];
    const userMap = new Map<string, { name: string | null; email: string | null }>(
      userRows.map((u: any): [string, { name: string | null; email: string | null }] => [
        String(u.id),
        { name: u.name ? String(u.name) : null, email: u.email ? String(u.email) : null },
      ]),
    );

    const rows = result.learners.map((l) => {
      const u = userMap.get(l.learnerId);
      const modesPresent: Array<'TRIAL' | 'PRACTICE' | 'LEGACY_UNCLASSIFIED'> = [];
      if (l.trial.messages > 0) modesPresent.push('TRIAL');
      if (l.practice.messages > 0) modesPresent.push('PRACTICE');
      if (l.legacyUnclassified.messages > 0) modesPresent.push('LEGACY_UNCLASSIFIED');
      return {
        learnerId: l.learnerId,
        learnerName: u?.name ?? null,
        learnerEmail: u?.email ?? null,
        usageModesPresent: modesPresent,
        trial: {
          messages: l.trial.messages,
          inputTokens: l.trial.tokens,
          outputTokens: null,
          cachedReadTokens: null,
          cacheWriteTokens: null,
          reasoningTokens: null,
          observedCostUsd: l.trial.observedCostUsd,
          estimatedCostUsd: null,
          unmeteredAttempts: l.unmeteredAttempts,
        },
        practice: {
          messages: l.practice.messages,
          inputTokens: l.practice.tokens,
          outputTokens: null,
          cachedReadTokens: l.cachedReadTokens,
          cacheWriteTokens: l.cacheWriteTokens,
          reasoningTokens: l.reasoningTokens,
          observedCostUsd: l.practice.observedCostUsd,
          estimatedCostUsd: null,
          unmeteredAttempts: 0,
        },
        legacyUnclassified: {
          messages: l.legacyUnclassified.messages,
          observedCostUsd: l.legacyUnclassified.observedCostUsd,
          unmeteredAttempts: 0,
        },
        combined: {
          observedLifetimeCostUsd: l.combinedLifetimeCostUsd,
          estimatedLifetimeCostUsd: null,
          reservedUsd: l.outstandingReservedUsd,
          settledUsd: l.combinedLifetimeCostUsd,
          unknownExposureUsd: l.unknownExposureUsd,
          hasUnmetered: l.unmeteredAttempts > 0 || l.unknownCostAttempts > 0,
          hasEstimated: false,
        },
        lastActivityUtc: l.lastRecordedAt,
      };
    });

    return res.json({
      success: true,
      data: rows,
      meta: result.meta,
      totals: result.totals,
      accountingScope: result.accountingScope,
    });
  } catch (error) {
    return handleAiManagementError(res, error);
  }
});

// 18. STUDIO-12 Per-Learner AI Detail Breakdown (`GET /learners/:learnerId/usage`)
simulationAiManagementRouter.get('/learners/:learnerId/usage', async (req: Request, res: Response) => {
  try {
    const admin = await requireLiveServerAdmin(req, res);
    if (!admin) return;
    const rawDays = q(req, 'days');
    const rawUsageMode = q(req, 'usage_mode')?.toUpperCase();
    const executionMode =
      rawUsageMode === 'TRIAL' || rawUsageMode === 'TRIAL_MODE'
        ? 'TRIAL_MODE'
        : rawUsageMode === 'PRACTICE' || rawUsageMode === 'PRACTICE_MODE'
        ? 'PRACTICE_MODE'
        : rawUsageMode === 'LEGACY_UNCLASSIFIED'
        ? 'LEGACY_UNCLASSIFIED'
        : undefined;
    const data = await queryAdminLearnerAiDetail(sql, String(req.params.learnerId || ''), {
      executionMode,
      courseId: q(req, 'course_id'),
      caseId: q(req, 'case_id'),
      providerKey: q(req, 'provider_key')?.toUpperCase(),
      modelId: q(req, 'model_id'),
      modelRevisionId: q(req, 'model_revision_id'),
      taskType: q(req, 'task_type')?.toUpperCase(),
      personaRole: q(req, 'persona_role')?.toUpperCase(),
      from: q(req, 'from'),
      to: q(req, 'to'),
      days: rawDays !== undefined ? Number(rawDays) : undefined,
    });
    return res.json({ success: true, data });
  } catch (error) {
    return handleAiManagementError(res, error);
  }
});

// 19. STUDIO-12 Trial Conversion Cohort Analytics (`GET /trial/conversion-analytics`)
simulationAiManagementRouter.get('/trial/conversion-analytics', async (req: Request, res: Response) => {
  try {
    const admin = await requireLiveServerAdmin(req, res);
    if (!admin) return;
    const rawDays = q(req, 'days');
    let from = q(req, 'from');
    const to = q(req, 'to');
    if (!from && rawDays && [1, 7, 30, 90, 365].includes(Number(rawDays))) {
      const endMs = to ? Date.parse(to) : Date.now();
      from = new Date(endMs - Number(rawDays) * 86_400_000).toISOString();
    }
    const conv = await queryAdminTrialConversionAnalytics(sql, {
      from,
      to,
      courseId: q(req, 'course_id'),
    });
    return res.json({
      success: true,
      data: {
        cohortLabel: conv.cohortDefinition.courseId ? `Course ${conv.cohortDefinition.courseId}` : 'All Eligible Trial Courses',
        windowStartUtc: conv.cohortDefinition.observationWindowUtc.from,
        windowEndUtc: conv.cohortDefinition.observationWindowUtc.to,
        currency: 'USD' as const,
        distinctTrialUsers: conv.funnel.distinctTrialStarters,
        distinctConvertedLearners: conv.funnel.distinctConvertedLearners,
        conversionRate: conv.funnel.conversionRate,
        totalTrialAiOpexUsd: conv.trialEconomics.observedMeteredCostUsd,
        avgTrialCostPerUserUsd: conv.trialEconomics.avgTrialObservedCostPerStarterUsd,
        trialCostPerConvertedLearnerUsd: conv.trialEconomics.trialObservedCostPerConvertedLearnerUsd,
        avgPracticeCostPerLearnerUsd: conv.practiceEconomics.avgPracticeCostPerLearnerUsd,
        avgPracticeCostPerShipmentUsd: conv.practiceEconomics.avgPracticeCostPerShipmentUsd,
        hasUnmeteredCosts:
          conv.trialEconomics.unmeteredAttempts > 0 ||
          conv.trialEconomics.unknownCostAttempts > 0 ||
          conv.trialEconomics.unknownExposureUsd > 0 ||
          conv.practiceEconomics.unknownCostAttempts > 0,
        disclaimer: 'Chi phí OPEX nền tảng tách biệt với AP/AR lô hàng mô phỏng; các lệnh gọi unmetered/unknown exposure được tách riêng khỏi $0.',
      },
    });
  } catch (error) {
    return handleAiManagementError(res, error);
  }
});


