/**
 * NETSTUDY ACADEMY — NS57-ANTI-05 CHECKPOINT A: STAGING RUNTIME ACTIVATION GUARD
 *
 * Fail-closed guard for B12 (Persona Task Engine + Worker) and B13 (Business Knowledge Library).
 * Default runtime state on Railway Staging remains DISABLED unless Owner explicitly enables
 * the Staging opt-in and subsystem flags.
 *
 * Non-negotiable rules:
 * 1. Local / Dev / Test (!isDeployedEnvironment && nodeMode !== 'other'):
 *    - Preserves existing Local/Dev/Test behavior (unless V06_RUNTIME_KILL_SWITCH='true').
 * 2. Trusted Railway Staging Identity:
 *    - Railway Staging commonly runs a production build with NODE_ENV='production'.
 *      NEVER mutate NODE_ENV to bypass guards.
 *    - Verified Railway Staging requires ALL of:
 *      a) Effective Railway environment name === 'staging' (and if both RAILWAY_ENVIRONMENT_NAME
 *         and RAILWAY_ENVIRONMENT are present, they MUST match; any conflict fails closed).
 *      b) Trusted Railway deployment identity present: RAILWAY_ENVIRONMENT_ID or RAILWAY_SERVICE_ID
 *         (plus exact match with V06_EXPECTED_STAGING_RAILWAY_ENVIRONMENT_ID if configured).
 *      c) NODE_ENV is a valid deployed mode ('production' | 'staging' | unset); 'test' or unknown
 *         NODE_ENV on Railway Staging fails closed as identity mismatch.
 *      d) Real PostgreSQL (hasDatabaseUrl && !isMockDb && !isDbMockAllowed).
 *      e) V06_RUNTIME_KILL_SWITCH !== 'true' AND V06_STAGING_RUNTIME_ACTIVATION_ALLOWED === 'true'.
 * 3. True Production -> HARD-DENY ALWAYS:
 *    - Any Railway environment marker equal to 'production'/'prod' (regardless of NODE_ENV or flags),
 *      OR NODE_ENV='production' without Verified Railway Staging identity -> HARD-DENY ALWAYS.
 * 4. Unknown / Mismatched / Unverified Deployed Environments -> FAIL-CLOSED ALWAYS.
 * 5. B14.3 remains PAUSED (HARD-DENY ALWAYS).
 * 6. Kill Switch mechanism (truthful):
 *    - Setting V06_RUNTIME_KILL_SWITCH='true' in Railway Staging env vars takes effect after
 *      service redeploy/process restart (no unverified latency SLA).
 *    - Inside a running process, all new guard evaluations deny immediately and a running B12
 *      worker stops itself on its next 5-second interval tick via stopPersonaTaskWorker().
 */

import {
  evaluateRuntimeEnvironment,
  type RuntimeEnvironmentEvaluation,
  type RuntimeEnvironmentInput,
} from './runtimeEnvironment.ts';

export interface StagingRuntimeGuardEnv extends RuntimeEnvironmentInput {
  V06_STAGING_RUNTIME_ACTIVATION_ALLOWED?: string;
  V06_EXPECTED_STAGING_RAILWAY_ENVIRONMENT_ID?: string;
  V06_RUNTIME_KILL_SWITCH?: string;
  V06_WORKSTREAM_PERSISTENCE_ENABLED?: string;
  V06_PERSONA_TASK_ENGINE_ENABLED?: string;
  V06_PERSONA_TASK_WORKER_ENABLED?: string;
  V06_BUSINESS_KNOWLEDGE_LIBRARY_ENABLED?: string;
  V06_B14_3_ENABLED?: string;
  V06_AI_OPTIMIZATION_ROUTING_ENABLED?: string;
  V06_AI_BUDGET_ENFORCEMENT_READY?: string;
  /** Context cache runtime activation gate — defaults OFF in deployed environments; respects kill switch */
  V06_AI_CONTEXT_CACHE_ENABLED?: string;
  /** Explicit opt-in required before unbudgeted legacy direct Gemini/OpenAI calls may run with API keys present (default OFF) */
  V06_ALLOW_LEGACY_DIRECT_AI_CALLS?: string;
  /** Independent Simulation Trial paid AI gate — defaults OFF; respects V06_RUNTIME_KILL_SWITCH */
  V06_SIMULATION_TRIAL_PAID_AI_ENABLED?: string;
  /** NS58-AI-OPT-03 Evidence Intelligence, Scope Guard, Runtime Gap & Observer runtime activation gate — defaults OFF */
  V06_AI_OPT03_ENABLED?: string;
  OPENAI_API_KEY?: string;
}

export type RuntimeGuardReasonCode =
  | 'ALLOWED_LOCAL_DEV_TEST'
  | 'ALLOWED_VERIFIED_STAGING'
  | 'DENIED_KILL_SWITCH_ACTIVE'
  | 'DENIED_PRODUCTION_HARD_LOCK'
  | 'DENIED_RAILWAY_ENV_CONFLICT'
  | 'DENIED_RAILWAY_ENV_ID_MISMATCH'
  | 'DENIED_UNVERIFIED_RAILWAY_IDENTITY'
  | 'DENIED_UNKNOWN_NODE_ENV'
  | 'DENIED_NODE_ENV_MISMATCH_ON_STAGING'
  | 'DENIED_UNKNOWN_RAILWAY_ENV'
  | 'DENIED_UNVERIFIED_STAGING_IDENTITY'
  | 'DENIED_MOCK_DB_NOT_ALLOWED'
  | 'DENIED_UNSAFE_PARTIAL_BUDGET_WITHOUT_ROUTING'
  | 'DENIED_LEGACY_DIRECT_AI_DISABLED_REQUIRES_ROUTING_AND_BUDGET'
  | 'DENIED_AI_CONTEXT_CACHE_DISABLED'
  | 'DENIED_MISSING_DATABASE_URL'
  | 'DENIED_STAGING_OPT_IN_NOT_ENABLED'
  | 'DENIED_WORKSTREAM_PERSISTENCE_DISABLED'
  | 'DENIED_B12_ENGINE_FLAG_DISABLED'
  | 'DENIED_B12_WORKER_FLAG_DISABLED'
  | 'DENIED_B13_LIBRARY_FLAG_DISABLED'
  | 'DENIED_B14_3_PAUSED_BY_OWNER'
  | 'DENIED_AI_ROUTING_FLAG_DISABLED'
  | 'DENIED_OPT02_BUDGET_GATE_NOT_READY'
  | 'DENIED_SIMULATION_TRIAL_PAID_AI_DISABLED'
  | 'DENIED_AI_OPT03_DISABLED';

export interface RuntimeGuardDecision {
  allowed: boolean;
  reasonCode: RuntimeGuardReasonCode;
  environmentClass: 'LOCAL_DEV_TEST' | 'VERIFIED_STAGING' | 'PRODUCTION' | 'UNKNOWN_OR_MISMATCHED';
  effectiveEnvironmentLabel: string;
  killSwitchActive: boolean;
  stagingOptInEnabled: boolean;
}

export interface StagingRuntimeActivationSnapshot {
  environmentClass: RuntimeGuardDecision['environmentClass'];
  effectiveEnvironmentLabel: string;
  killSwitchActive: boolean;
  stagingOptInEnabled: boolean;
  b12Engine: RuntimeGuardDecision;
  b12Worker: RuntimeGuardDecision;
  b13Library: RuntimeGuardDecision;
  b143Runtime: RuntimeGuardDecision;
}

function isTrueFlag(value?: string): boolean {
  return (value ?? '').trim().toLowerCase() === 'true';
}

function isFalseFlag(value?: string): boolean {
  return (value ?? '').trim().toLowerCase() === 'false';
}

function normalizeMarker(value?: string): string {
  return (value ?? '').trim().toLowerCase();
}

function isProdMarker(marker: string): boolean {
  return marker === 'production' || marker === 'prod';
}

interface EnvironmentGateCheck {
  environmentClass: RuntimeGuardDecision['environmentClass'];
  denyReason: RuntimeGuardReasonCode | null;
  runtime: RuntimeEnvironmentEvaluation;
  killSwitchActive: boolean;
  stagingOptInEnabled: boolean;
}

function evaluateBaseEnvironmentGate(
  env: StagingRuntimeGuardEnv = process.env,
  options: { isMockDb?: boolean; requireNonMockInLocal?: boolean } = {},
): EnvironmentGateCheck {
  const runtime = evaluateRuntimeEnvironment(env);
  const killSwitchActive = isTrueFlag(env.V06_RUNTIME_KILL_SWITCH);
  const stagingOptInEnabled = isTrueFlag(env.V06_STAGING_RUNTIME_ACTIVATION_ALLOWED);

  const rawEnvName = normalizeMarker(env.RAILWAY_ENVIRONMENT_NAME);
  const rawEnvLegacy = normalizeMarker(env.RAILWAY_ENVIRONMENT);
  const railwayEnvId = (env.RAILWAY_ENVIRONMENT_ID ?? '').trim();
  const railwayServiceId = (env.RAILWAY_SERVICE_ID ?? '').trim();
  const expectedStagingEnvId = (env.V06_EXPECTED_STAGING_RAILWAY_ENVIRONMENT_ID ?? '').trim();
  const hasTrustedRailwayIdentity = Boolean(railwayEnvId || railwayServiceId);

  // 1. Any explicit Railway Production marker -> HARD-DENY ALWAYS (checked before Staging!).
  if (isProdMarker(rawEnvName) || isProdMarker(rawEnvLegacy)) {
    return {
      environmentClass: 'PRODUCTION',
      denyReason: 'DENIED_PRODUCTION_HARD_LOCK',
      runtime,
      killSwitchActive,
      stagingOptInEnabled,
    };
  }

  // 2. Conflicting Railway environment markers (e.g. RAILWAY_ENVIRONMENT_NAME='staging' vs RAILWAY_ENVIRONMENT='preview') -> fail closed.
  if (rawEnvName && rawEnvLegacy && rawEnvName !== rawEnvLegacy) {
    return {
      environmentClass: 'UNKNOWN_OR_MISMATCHED',
      denyReason: 'DENIED_RAILWAY_ENV_CONFLICT',
      runtime,
      killSwitchActive,
      stagingOptInEnabled,
    };
  }

  // 3. Kill switch overrides everything else (Staging & Local).
  if (killSwitchActive) {
    const isVerifiedStagingShape =
      runtime.isRailway &&
      runtime.railwayEnvironment === 'staging' &&
      hasTrustedRailwayIdentity &&
      runtime.nodeMode !== 'other' &&
      runtime.nodeMode !== 'test';
    const envClass: RuntimeGuardDecision['environmentClass'] = isVerifiedStagingShape
      ? 'VERIFIED_STAGING'
      : runtime.nodeMode === 'production' && !runtime.isRailway
      ? 'PRODUCTION'
      : !runtime.isDeployedEnvironment && runtime.nodeMode !== 'other'
      ? 'LOCAL_DEV_TEST'
      : 'UNKNOWN_OR_MISMATCHED';
    return {
      environmentClass: envClass,
      denyReason: 'DENIED_KILL_SWITCH_ACTIVE',
      runtime,
      killSwitchActive,
      stagingOptInEnabled,
    };
  }

  // 4. Unknown NODE_ENV -> fail closed ALWAYS.
  if (runtime.nodeMode === 'other') {
    return {
      environmentClass: 'UNKNOWN_OR_MISMATCHED',
      denyReason: 'DENIED_UNKNOWN_NODE_ENV',
      runtime,
      killSwitchActive,
      stagingOptInEnabled,
    };
  }

  // 5. Unknown Railway environment (e.g. preview / custom / ID without staging name) -> fail closed.
  if (runtime.isRailway && runtime.railwayEnvironment === 'other') {
    return {
      environmentClass: 'UNKNOWN_OR_MISMATCHED',
      denyReason: 'DENIED_UNKNOWN_RAILWAY_ENV',
      runtime,
      killSwitchActive,
      stagingOptInEnabled,
    };
  }

  // 6. Local / Dev / Test (non-deployed, non-production, known nodeMode) -> preserve existing behavior.
  if (!runtime.isDeployedEnvironment) {
    if (options.requireNonMockInLocal && options.isMockDb) {
      return {
        environmentClass: 'LOCAL_DEV_TEST',
        denyReason: 'DENIED_MOCK_DB_NOT_ALLOWED',
        runtime,
        killSwitchActive,
        stagingOptInEnabled,
      };
    }
    return {
      environmentClass: 'LOCAL_DEV_TEST',
      denyReason: null,
      runtime,
      killSwitchActive,
      stagingOptInEnabled,
    };
  }

  // 7. Non-Railway Production (NODE_ENV=production without Railway) -> HARD-DENY ALWAYS.
  if (runtime.nodeMode === 'production' && !runtime.isRailway) {
    return {
      environmentClass: 'PRODUCTION',
      denyReason: 'DENIED_PRODUCTION_HARD_LOCK',
      runtime,
      killSwitchActive,
      stagingOptInEnabled,
    };
  }

  // 8. Standalone NODE_ENV=staging without Railway identity -> fail closed.
  if (!runtime.isRailway || runtime.railwayEnvironment !== 'staging') {
    return {
      environmentClass: 'UNKNOWN_OR_MISMATCHED',
      denyReason: 'DENIED_UNVERIFIED_STAGING_IDENTITY',
      runtime,
      killSwitchActive,
      stagingOptInEnabled,
    };
  }

  // 9. Railway Staging MUST have trusted Railway deployment identity (RAILWAY_ENVIRONMENT_ID or RAILWAY_SERVICE_ID)
  //    so a spoofed RAILWAY_ENVIRONMENT_NAME='staging' alone cannot unlock a production/unknown host.
  if (!hasTrustedRailwayIdentity) {
    return {
      environmentClass: 'UNKNOWN_OR_MISMATCHED',
      denyReason: 'DENIED_UNVERIFIED_RAILWAY_IDENTITY',
      runtime,
      killSwitchActive,
      stagingOptInEnabled,
    };
  }

  // 10. If operator pinned V06_EXPECTED_STAGING_RAILWAY_ENVIRONMENT_ID, require exact match with RAILWAY_ENVIRONMENT_ID.
  if (expectedStagingEnvId && railwayEnvId !== expectedStagingEnvId) {
    return {
      environmentClass: 'UNKNOWN_OR_MISMATCHED',
      denyReason: 'DENIED_RAILWAY_ENV_ID_MISMATCH',
      runtime,
      killSwitchActive,
      stagingOptInEnabled,
    };
  }

  // 11. On Railway Staging, NODE_ENV='production' (standard production build), 'staging', or unset ('development' default when empty)
  //     is valid; NODE_ENV='test' or explicit NODE_ENV='development' on Railway Staging is an environment mismatch -> fail closed.
  const rawNodeEnv = normalizeMarker(env.NODE_ENV);
  if (rawNodeEnv === 'test' || rawNodeEnv === 'development') {
    return {
      environmentClass: 'UNKNOWN_OR_MISMATCHED',
      denyReason: 'DENIED_NODE_ENV_MISMATCH_ON_STAGING',
      runtime,
      killSwitchActive,
      stagingOptInEnabled,
    };
  }

  // 12. Verified Railway Staging: require real PostgreSQL + explicit opt-in flag.
  if (options.isMockDb || runtime.isDbMockAllowed) {
    return {
      environmentClass: 'VERIFIED_STAGING',
      denyReason: 'DENIED_MOCK_DB_NOT_ALLOWED',
      runtime,
      killSwitchActive,
      stagingOptInEnabled,
    };
  }
  if (!runtime.hasDatabaseUrl) {
    return {
      environmentClass: 'VERIFIED_STAGING',
      denyReason: 'DENIED_MISSING_DATABASE_URL',
      runtime,
      killSwitchActive,
      stagingOptInEnabled,
    };
  }
  if (!stagingOptInEnabled) {
    return {
      environmentClass: 'VERIFIED_STAGING',
      denyReason: 'DENIED_STAGING_OPT_IN_NOT_ENABLED',
      runtime,
      killSwitchActive,
      stagingOptInEnabled,
    };
  }

  return {
    environmentClass: 'VERIFIED_STAGING',
    denyReason: null,
    runtime,
    killSwitchActive,
    stagingOptInEnabled,
  };
}

function decision(
  gate: EnvironmentGateCheck,
  allowed: boolean,
  reasonCode: RuntimeGuardReasonCode,
): RuntimeGuardDecision {
  return {
    allowed,
    reasonCode,
    environmentClass: gate.environmentClass,
    effectiveEnvironmentLabel: gate.runtime.effectiveEnvironmentLabel,
    killSwitchActive: gate.killSwitchActive,
    stagingOptInEnabled: gate.stagingOptInEnabled,
  };
}

export function evaluateB12EngineActivation(
  env: StagingRuntimeGuardEnv = process.env,
  options: { isMockDb?: boolean } = {},
): RuntimeGuardDecision {
  const gate = evaluateBaseEnvironmentGate(env, {
    isMockDb: options.isMockDb,
    requireNonMockInLocal: true,
  });
  if (gate.denyReason) {
    return decision(gate, false, gate.denyReason);
  }
  if (!isTrueFlag(env.V06_WORKSTREAM_PERSISTENCE_ENABLED)) {
    return decision(gate, false, 'DENIED_WORKSTREAM_PERSISTENCE_DISABLED');
  }
  if (!isTrueFlag(env.V06_PERSONA_TASK_ENGINE_ENABLED)) {
    return decision(gate, false, 'DENIED_B12_ENGINE_FLAG_DISABLED');
  }
  return decision(
    gate,
    true,
    gate.environmentClass === 'VERIFIED_STAGING'
      ? 'ALLOWED_VERIFIED_STAGING'
      : 'ALLOWED_LOCAL_DEV_TEST',
  );
}

export function evaluateB12WorkerActivation(
  env: StagingRuntimeGuardEnv = process.env,
  options: { isMockDb?: boolean } = {},
): RuntimeGuardDecision {
  const engineDecision = evaluateB12EngineActivation(env, options);
  if (!engineDecision.allowed) {
    return engineDecision;
  }

  // On Verified Staging, worker requires explicit separate opt-in (V06_PERSONA_TASK_WORKER_ENABLED='true').
  if (engineDecision.environmentClass === 'VERIFIED_STAGING') {
    if (!isTrueFlag(env.V06_PERSONA_TASK_WORKER_ENABLED)) {
      return {
        ...engineDecision,
        allowed: false,
        reasonCode: 'DENIED_B12_WORKER_FLAG_DISABLED',
      };
    }
    return engineDecision;
  }

  // On Local/Dev/Test: allowed unless explicitly disabled via V06_PERSONA_TASK_WORKER_ENABLED='false'.
  if (isFalseFlag(env.V06_PERSONA_TASK_WORKER_ENABLED)) {
    return {
      ...engineDecision,
      allowed: false,
      reasonCode: 'DENIED_B12_WORKER_FLAG_DISABLED',
    };
  }
  return engineDecision;
}

export function evaluateB13LibraryActivation(
  env: StagingRuntimeGuardEnv = process.env,
  options: { isMockDb?: boolean } = {},
): RuntimeGuardDecision {
  // Preserve existing Local/Dev/Test behavior for B13 policy checks while still requiring real DB on Staging.
  const gate = evaluateBaseEnvironmentGate(env, {
    isMockDb: options.isMockDb,
    requireNonMockInLocal: false,
  });
  if (gate.denyReason) {
    return decision(gate, false, gate.denyReason);
  }
  if (!isTrueFlag(env.V06_BUSINESS_KNOWLEDGE_LIBRARY_ENABLED)) {
    return decision(gate, false, 'DENIED_B13_LIBRARY_FLAG_DISABLED');
  }
  return decision(
    gate,
    true,
    gate.environmentClass === 'VERIFIED_STAGING'
      ? 'ALLOWED_VERIFIED_STAGING'
      : 'ALLOWED_LOCAL_DEV_TEST',
  );
}

/**
 * NS58-AI-OPT-01: Fail-closed rollout guard for Unified AI Optimization Routing.
 * - Disabled by default (`V06_AI_OPTIMIZATION_ROUTING_ENABLED !== 'true'`).
 * - Blocks live/deployed routed calls until OPT-02 budget enforcement is ready
 *   (`V06_AI_BUDGET_ENFORCEMENT_READY === 'true'` or explicit local test budget hook).
 * - Preserves legacy caller behavior 100% when disabled.
 */
export function evaluateAiOptimizationRoutingActivation(
  env: StagingRuntimeGuardEnv = process.env,
  options: { isMockDb?: boolean; hasBudgetHook?: boolean } = {},
): RuntimeGuardDecision {
  const gate = evaluateBaseEnvironmentGate(env, {
    isMockDb: options.isMockDb,
    requireNonMockInLocal: false,
  });
  if (gate.denyReason) {
    return decision(gate, false, gate.denyReason);
  }
  if (!isTrueFlag(env.V06_AI_OPTIMIZATION_ROUTING_ENABLED)) {
    return decision(gate, false, 'DENIED_AI_ROUTING_FLAG_DISABLED');
  }
  const budgetGateReady =
    isTrueFlag(env.V06_AI_BUDGET_ENFORCEMENT_READY) ||
    (gate.environmentClass === 'LOCAL_DEV_TEST' && options.hasBudgetHook === true);
  if (!budgetGateReady) {
    return decision(gate, false, 'DENIED_OPT02_BUDGET_GATE_NOT_READY');
  }
  return decision(
    gate,
    true,
    gate.environmentClass === 'VERIFIED_STAGING'
      ? 'ALLOWED_VERIFIED_STAGING'
      : 'ALLOWED_LOCAL_DEV_TEST',
  );
}

/**
 * NS58-ANTI-13 P0: Fail-closed caller execution mode for all 7 runtime LLM call sites.
 *
 * Non-negotiable guarantees:
 * 1. `V06_RUNTIME_KILL_SWITCH=true` ALWAYS returns `FAIL_CLOSED` (even if Routing/Budget are OFF!).
 * 2. Adding `GEMINI_API_KEY` or `OPENAI_API_KEY` while Routing=OFF and Budget=OFF MUST NOT
 *    unexpectedly activate unbudgeted legacy paid provider calls!
 *    - Deployed environments (`VERIFIED_STAGING`, `PRODUCTION`, `UNKNOWN_OR_MISMATCHED`) or ANY
 *      environment with real provider credentials present fail closed with
 *      `DENIED_LEGACY_DIRECT_AI_DISABLED_REQUIRES_ROUTING_AND_BUDGET` unless explicit
 *      `V06_ALLOW_LEGACY_DIRECT_AI_CALLS=true` (non-production, kill-switch OFF) is set.
 *    - Pure local offline/test harnesses (`LOCAL_DEV_TEST` with NO provider credentials) preserve
 *      `'LEGACY'` so deterministic offline tests remain unaffected.
 * 3. Unsafe partial activation (`BUDGET=true`, `ROUTING=false` OR `ROUTING=true`, `BUDGET=false`)
 *    ALWAYS returns `'FAIL_CLOSED'` — NEVER silently falls back to unbudgeted legacy calls.
 * 4. `'UNIFIED_GATEWAY'` activates ONLY when both Routing + Budget gates pass.
 */
export function resolveAiCallerRoutingMode(
  env: StagingRuntimeGuardEnv = process.env,
  options: { isMockDb?: boolean; hasBudgetHook?: boolean } = {},
):
  | { mode: 'LEGACY'; decision: RuntimeGuardDecision }
  | { mode: 'UNIFIED_GATEWAY'; environmentLabel: string; decision: RuntimeGuardDecision }
  | { mode: 'FAIL_CLOSED'; reasonCode: string; decision: RuntimeGuardDecision } {
  const routingEnabled = isTrueFlag(env.V06_AI_OPTIMIZATION_ROUTING_ENABLED);
  const budgetReady = isTrueFlag(env.V06_AI_BUDGET_ENFORCEMENT_READY);
  const decisionRes = evaluateAiOptimizationRoutingActivation(env, options);

  // Global Kill Switch overrides EVERY mode including legacy direct calls.
  if (decisionRes.killSwitchActive) {
    const killDecision: RuntimeGuardDecision = {
      ...decisionRes,
      allowed: false,
      reasonCode: 'DENIED_KILL_SWITCH_ACTIVE',
    };
    return {
      mode: 'FAIL_CLOSED',
      reasonCode: 'DENIED_KILL_SWITCH_ACTIVE',
      decision: killDecision,
    };
  }

  // Both Optimization Routing and Budget Enforcement are OFF:
  if (!routingEnabled && !budgetReady) {
    const hasAnyProviderKey = isNonEmptyKey(env.GEMINI_API_KEY) || isNonEmptyKey(env.OPENAI_API_KEY);
    const explicitLegacyOptIn = isTrueFlag(env.V06_ALLOW_LEGACY_DIRECT_AI_CALLS);

    if (explicitLegacyOptIn) {
      if (decisionRes.environmentClass === 'PRODUCTION') {
        const prodDenied: RuntimeGuardDecision = {
          ...decisionRes,
          allowed: false,
          reasonCode: 'DENIED_PRODUCTION_HARD_LOCK',
        };
        return {
          mode: 'FAIL_CLOSED',
          reasonCode: 'DENIED_PRODUCTION_HARD_LOCK',
          decision: prodDenied,
        };
      }
      return { mode: 'LEGACY', decision: decisionRes };
    }

    // Pure local offline/unit-test without API keys preserves legacy/deterministic mock paths.
    if (decisionRes.environmentClass === 'LOCAL_DEV_TEST' && !hasAnyProviderKey) {
      return { mode: 'LEGACY', decision: decisionRes };
    }

    // Deployed environment OR API keys present without Routing+Budget -> FAIL CLOSED!
    const legacyBlocked: RuntimeGuardDecision = {
      ...decisionRes,
      allowed: false,
      reasonCode: 'DENIED_LEGACY_DIRECT_AI_DISABLED_REQUIRES_ROUTING_AND_BUDGET',
    };
    return {
      mode: 'FAIL_CLOSED',
      reasonCode: 'DENIED_LEGACY_DIRECT_AI_DISABLED_REQUIRES_ROUTING_AND_BUDGET',
      decision: legacyBlocked,
    };
  }

  // Unsafe partial activation: budget enforcement asserted ON while optimized routing is OFF.
  // Never allow unbudgeted paid legacy bypass when budget enforcement has been asserted!
  if (!routingEnabled && budgetReady) {
    const partialDecision: RuntimeGuardDecision = {
      ...decisionRes,
      allowed: false,
      reasonCode: 'DENIED_UNSAFE_PARTIAL_BUDGET_WITHOUT_ROUTING',
    };
    return {
      mode: 'FAIL_CLOSED',
      reasonCode: 'DENIED_UNSAFE_PARTIAL_BUDGET_WITHOUT_ROUTING',
      decision: partialDecision,
    };
  }

  if (!decisionRes.allowed) {
    return { mode: 'FAIL_CLOSED', reasonCode: decisionRes.reasonCode, decision: decisionRes };
  }
  return {
    mode: 'UNIFIED_GATEWAY',
    environmentLabel: decisionRes.effectiveEnvironmentLabel,
    decision: decisionRes,
  };
}

/**
 * NS58-ANTI-13 P1: Fail-closed runtime activation guard for Scoped Provider Context Caching.
 * - Defaults OFF in deployed environments (`V06_AI_CONTEXT_CACHE_ENABLED !== 'true'`).
 * - Setting `V06_AI_CONTEXT_CACHE_ENABLED='false'` disables caching in ALL environments.
 * - Always obeys `V06_RUNTIME_KILL_SWITCH`, production hard-lock, and Staging opt-in.
 * - Trial NEVER uses explicit caching regardless of this flag.
 */
export function evaluateAiContextCacheActivation(
  env: StagingRuntimeGuardEnv = process.env,
  options: { isMockDb?: boolean } = {},
): RuntimeGuardDecision {
  const gate = evaluateBaseEnvironmentGate(env, {
    isMockDb: options.isMockDb,
    requireNonMockInLocal: false,
  });
  if (gate.denyReason) {
    return decision(gate, false, gate.denyReason);
  }
  if (isFalseFlag(env.V06_AI_CONTEXT_CACHE_ENABLED)) {
    return decision(gate, false, 'DENIED_AI_CONTEXT_CACHE_DISABLED');
  }
  if (gate.runtime.isDeployedEnvironment && !isTrueFlag(env.V06_AI_CONTEXT_CACHE_ENABLED)) {
    return decision(gate, false, 'DENIED_AI_CONTEXT_CACHE_DISABLED');
  }
  return decision(
    gate,
    true,
    gate.environmentClass === 'VERIFIED_STAGING'
      ? 'ALLOWED_VERIFIED_STAGING'
      : 'ALLOWED_LOCAL_DEV_TEST',
  );
}

/**
 * B14.3 remains explicitly PAUSED by Owner directive — hard-denied in every environment.
 */
export function evaluateB143Activation(
  env: StagingRuntimeGuardEnv = process.env,
): RuntimeGuardDecision {
  const gate = evaluateBaseEnvironmentGate(env, { requireNonMockInLocal: false });
  return decision(gate, false, 'DENIED_B14_3_PAUSED_BY_OWNER');
}

const VALID_TRIAL_ENV_LABEL_RE = /^[A-Z0-9_-]{2,32}$/;

export interface AuthoritativeTrialEnvResult {
  allowed: boolean;
  environmentLabel: string | null;
  environmentClass: RuntimeGuardDecision['environmentClass'];
  killSwitchActive: boolean;
  reasonCode: string;
}

/**
 * SEC-LMS-003 / SEC-TRIAL-002:
 * Server-authoritative environment label for Simulation Trial & Popup Trial fallback.
 * Never trusts client-supplied `environment_label` to select another environment's policy.
 * Rejects any mismatched client label BEFORE querying resources.
 */
export function resolveAuthoritativeTrialEnvironmentLabel(
  env: StagingRuntimeGuardEnv = process.env,
  requestedLabel?: string | null,
): AuthoritativeTrialEnvResult {
  const gate = evaluateBaseEnvironmentGate(env, { requireNonMockInLocal: false });
  const rawRequested = typeof requestedLabel === 'string' && requestedLabel.trim().length > 0
    ? requestedLabel.trim().toUpperCase()
    : null;

  if (gate.environmentClass === 'UNKNOWN_OR_MISMATCHED') {
    return {
      allowed: false,
      environmentLabel: null,
      environmentClass: gate.environmentClass,
      killSwitchActive: gate.killSwitchActive,
      reasonCode: gate.denyReason ?? 'TRIAL_ENVIRONMENT_UNVERIFIED',
    };
  }

  let authoritativeLabel: string;
  if (gate.environmentClass === 'PRODUCTION') {
    authoritativeLabel = 'PRODUCTION';
  } else if (gate.environmentClass === 'VERIFIED_STAGING') {
    authoritativeLabel = 'STAGING';
  } else {
    // LOCAL_DEV_TEST: server-controlled override or default 'STAGING' (matches local/CI fixtures)
    const configured = String((env as Record<string, string | undefined>).V06_TRIAL_ENVIRONMENT_LABEL ?? '')
      .trim()
      .toUpperCase();
    authoritativeLabel = configured && VALID_TRIAL_ENV_LABEL_RE.test(configured) ? configured : 'STAGING';
  }

  if (rawRequested !== null) {
    if (!VALID_TRIAL_ENV_LABEL_RE.test(rawRequested) || rawRequested !== authoritativeLabel) {
      return {
        allowed: false,
        environmentLabel: authoritativeLabel,
        environmentClass: gate.environmentClass,
        killSwitchActive: gate.killSwitchActive,
        reasonCode: 'TRIAL_ENVIRONMENT_MISMATCH',
      };
    }
  }

  return {
    allowed: true,
    environmentLabel: authoritativeLabel,
    environmentClass: gate.environmentClass,
    killSwitchActive: gate.killSwitchActive,
    reasonCode: 'ALLOWED_AUTHORITATIVE_TRIAL_ENV',
  };
}

/**
 * Independent Simulation Trial paid AI gate (NS58-ANTI-12 Section 7).
 * Defaults OFF. Does NOT automatically enable full simulation routing flags and
 * ALWAYS obeys V06_RUNTIME_KILL_SWITCH, real-DB requirement, and production hard-lock.
 */
export function evaluateSimulationTrialPaidAiActivation(
  env: StagingRuntimeGuardEnv = process.env,
  options: { isMockDb?: boolean } = {},
): RuntimeGuardDecision {
  const gate = evaluateBaseEnvironmentGate(env, { isMockDb: options.isMockDb, requireNonMockInLocal: true });
  if (gate.denyReason) {
    return decision(gate, false, gate.denyReason);
  }
  if (!isTrueFlag(env.V06_SIMULATION_TRIAL_PAID_AI_ENABLED)) {
    return decision(gate, false, 'DENIED_SIMULATION_TRIAL_PAID_AI_DISABLED');
  }
  return decision(
    gate,
    true,
    gate.runtime.isDeployedEnvironment ? 'ALLOWED_VERIFIED_STAGING' : 'ALLOWED_LOCAL_DEV_TEST',
  );
}

/**
 * SEC-AI-001: Deterministic Persona Scope Guard (pre-provider refusal & post-output validation)
 * is ALWAYS enforced regardless of `V06_AI_OPT03_ENABLED`. Only OPT-03 telemetry persistence,
 * attachment semantic extraction, evidence consistency, and observer APIs remain gated by
 * `evaluateAiOpt03Activation`.
 */
export function isPersonaScopeGuardAlwaysEnforced(): true {
  return true;
}

/**
 * NS58-AI-OPT-03 runtime activation gate (Evidence Intelligence, Runtime Gap & Observer telemetry).
 * Defaults OFF (`V06_AI_OPT03_ENABLED !== 'true'`).
 * Always obeys V06_RUNTIME_KILL_SWITCH, real-DB requirement, Staging opt-in, and production hard-lock.
 * Note: Deterministic Scope Guard enforcement itself is ALWAYS ON (see `isPersonaScopeGuardAlwaysEnforced`).
 */
export function evaluateAiOpt03Activation(
  env: StagingRuntimeGuardEnv = process.env,
  options: { isMockDb?: boolean } = {},
): RuntimeGuardDecision {
  const gate = evaluateBaseEnvironmentGate(env, { isMockDb: options.isMockDb, requireNonMockInLocal: true });
  if (gate.denyReason) {
    return decision(gate, false, gate.denyReason);
  }
  if (!isTrueFlag(env.V06_AI_OPT03_ENABLED)) {
    return decision(gate, false, 'DENIED_AI_OPT03_DISABLED');
  }
  return decision(
    gate,
    true,
    gate.runtime.isDeployedEnvironment ? 'ALLOWED_VERIFIED_STAGING' : 'ALLOWED_LOCAL_DEV_TEST',
  );
}

export function getStagingRuntimeActivationSnapshot(
  env: StagingRuntimeGuardEnv = process.env,
  options: { isMockDb?: boolean } = {},
): StagingRuntimeActivationSnapshot {
  const b12Engine = evaluateB12EngineActivation(env, options);
  const b12Worker = evaluateB12WorkerActivation(env, options);
  const b13Library = evaluateB13LibraryActivation(env, options);
  const b143Runtime = evaluateB143Activation(env);
  return {
    environmentClass: b12Engine.environmentClass,
    effectiveEnvironmentLabel: b12Engine.effectiveEnvironmentLabel,
    killSwitchActive: b12Engine.killSwitchActive,
    stagingOptInEnabled: b12Engine.stagingOptInEnabled,
    b12Engine,
    b12Worker,
    b13Library,
    b143Runtime,
  };
}

export const OWNER_PINNED_STAGING_RAILWAY_ENVIRONMENT_ID =
  'a6ba11bb-0680-4817-b422-008d9158b28d' as const;

export interface StagingKeyAndFlagReadinessEnv extends StagingRuntimeGuardEnv {
  V06_MENTOR_BUSINESS_CONFIG_ENABLED?: string;
  V06_BOOKING_AUTHORITY_CONFIG_ENABLED?: string;
  V06_BOOKING_BUSINESS_ENABLED?: string;
  SIMULATION_TOOL_GATEWAY_ENABLED?: string;
  V06_ACCOUNTING_ADAPTER_HMAC_KEY?: string;
  V06_OPERATIONS_ADAPTER_HMAC_KEY?: string;
  V06_REGULATORY_ADAPTER_HMAC_KEY?: string;
  V06_CO_ADAPTER_HMAC_KEY?: string;
  V06_CONTAINER_DEPOSIT_ADAPTER_HMAC_KEY?: string;
  V06_REGULATORY_PAYMENT_ADAPTER_HMAC_KEY?: string;
  GEMINI_API_KEY?: string;
  OPENAI_API_KEY?: string;
}

export interface StagingKeyAndFlagReadinessReport {
  guard: StagingRuntimeActivationSnapshot;
  pinnedStagingEnvCheck: {
    expectedPinConfigured: boolean;
    matchesOwnerPinnedStagingId: boolean;
    railwayEnvIdMatchesPin: boolean;
  };
  flags: {
    workstreamPersistenceEnabled: boolean;
    mentorBusinessConfigEnabled: boolean;
    bookingAuthorityConfigEnabled: boolean;
    bookingBusinessEnabled: boolean;
    simulationToolGatewayEnabled: boolean;
    businessKnowledgeLibraryEnabled: boolean;
    personaTaskEngineEnabled: boolean;
    personaTaskWorkerEnabled: boolean;
    stagingRuntimeActivationAllowed: boolean;
    runtimeKillSwitchActive: boolean;
    aiOptimizationRoutingEnabled: boolean;
    aiBudgetEnforcementReady: boolean;
    aiContextCacheEnabled: boolean;
    legacyDirectAiAllowed: boolean;
  };
  /** Strictly boolean presence/minimum-length checks ONLY — NEVER reads or returns any secret values or lengths. */
  keysConfigured: {
    accountingAdapterHmacKeyReady: boolean;
    operationsAdapterHmacKeyReady: boolean;
    regulatoryAdapterHmacKeyReady: boolean;
    coAdapterHmacKeyReady: boolean;
    containerDepositAdapterHmacKeyReady: boolean;
    regulatoryPaymentAdapterHmacKeyReady: boolean;
    geminiApiKeyPresent: boolean;
    openaiApiKeyPresent: boolean;
  };
  aiOptimization: {
    routingDecision: RuntimeGuardDecision;
    contextCacheDecision: RuntimeGuardDecision;
    geminiCredentialPresent: boolean;
    openaiCredentialPresent: boolean;
    realProviderVerificationStatus: 'REAL_PROVIDER_NOT_RUN';
  };
  authoringPhaseReady: boolean;
  pilotRuntimePhaseReady: boolean;
  missingForPilotRuntime: string[];
  liveAcceptance: {
    stagingBrowserE2e: 'NOT_RUN';
    realProvider: 'NOT_RUN';
    liveStorage: 'NOT_RUN';
    liveRuntime: 'NOT_RUN';
    liveL01L20: 'NOT_RUN';
  };
}

function isValidHmacKey(raw?: string): boolean {
  return typeof raw === 'string' && Buffer.byteLength(raw, 'utf8') >= 32;
}

function isNonEmptyKey(raw?: string): boolean {
  return typeof raw === 'string' && raw.trim().length > 0;
}

/**
 * NS58-ANTI-09 Checkpoint F + NS58-AI-OPT-01:
 * Zero-secret readiness check for Railway Staging (`a6ba11bb-0680-4817-b422-008d9158b28d`).
 * Reports ONLY booleans, guard reason codes, and missing configuration key names — NEVER leaks secrets.
 */
export function evaluateStagingKeyAndFlagReadiness(
  env: StagingKeyAndFlagReadinessEnv = process.env,
  options: { isMockDb?: boolean } = {},
): StagingKeyAndFlagReadinessReport {
  const guard = getStagingRuntimeActivationSnapshot(env, options);
  const aiRoutingDecision = evaluateAiOptimizationRoutingActivation(env, options);
  const aiContextCacheDecision = evaluateAiContextCacheActivation(env, options);
  const expectedPin = (env.V06_EXPECTED_STAGING_RAILWAY_ENVIRONMENT_ID ?? '').trim();
  const railwayEnvId = (env.RAILWAY_ENVIRONMENT_ID ?? '').trim();

  const flags = {
    workstreamPersistenceEnabled: isTrueFlag(env.V06_WORKSTREAM_PERSISTENCE_ENABLED),
    mentorBusinessConfigEnabled: isTrueFlag(env.V06_MENTOR_BUSINESS_CONFIG_ENABLED),
    bookingAuthorityConfigEnabled: isTrueFlag(env.V06_BOOKING_AUTHORITY_CONFIG_ENABLED),
    bookingBusinessEnabled: isTrueFlag(env.V06_BOOKING_BUSINESS_ENABLED),
    simulationToolGatewayEnabled: isTrueFlag(env.SIMULATION_TOOL_GATEWAY_ENABLED),
    businessKnowledgeLibraryEnabled: isTrueFlag(env.V06_BUSINESS_KNOWLEDGE_LIBRARY_ENABLED),
    personaTaskEngineEnabled: isTrueFlag(env.V06_PERSONA_TASK_ENGINE_ENABLED),
    personaTaskWorkerEnabled: isTrueFlag(env.V06_PERSONA_TASK_WORKER_ENABLED),
    stagingRuntimeActivationAllowed: isTrueFlag(env.V06_STAGING_RUNTIME_ACTIVATION_ALLOWED),
    runtimeKillSwitchActive: isTrueFlag(env.V06_RUNTIME_KILL_SWITCH),
    aiOptimizationRoutingEnabled: isTrueFlag(env.V06_AI_OPTIMIZATION_ROUTING_ENABLED),
    aiBudgetEnforcementReady: isTrueFlag(env.V06_AI_BUDGET_ENFORCEMENT_READY),
    aiContextCacheEnabled: isTrueFlag(env.V06_AI_CONTEXT_CACHE_ENABLED),
    legacyDirectAiAllowed: isTrueFlag(env.V06_ALLOW_LEGACY_DIRECT_AI_CALLS),
  };

  const keysConfigured = {
    accountingAdapterHmacKeyReady: isValidHmacKey(env.V06_ACCOUNTING_ADAPTER_HMAC_KEY),
    operationsAdapterHmacKeyReady: isValidHmacKey(env.V06_OPERATIONS_ADAPTER_HMAC_KEY),
    regulatoryAdapterHmacKeyReady: isValidHmacKey(env.V06_REGULATORY_ADAPTER_HMAC_KEY),
    coAdapterHmacKeyReady: isValidHmacKey(env.V06_CO_ADAPTER_HMAC_KEY),
    containerDepositAdapterHmacKeyReady: isValidHmacKey(env.V06_CONTAINER_DEPOSIT_ADAPTER_HMAC_KEY),
    regulatoryPaymentAdapterHmacKeyReady: isValidHmacKey(env.V06_REGULATORY_PAYMENT_ADAPTER_HMAC_KEY),
    geminiApiKeyPresent: isNonEmptyKey(env.GEMINI_API_KEY),
    openaiApiKeyPresent: isNonEmptyKey(env.OPENAI_API_KEY),
  };

  const missingForPilotRuntime: string[] = [];
  if (!expectedPin) missingForPilotRuntime.push('V06_EXPECTED_STAGING_RAILWAY_ENVIRONMENT_ID');
  if (!flags.workstreamPersistenceEnabled) missingForPilotRuntime.push('V06_WORKSTREAM_PERSISTENCE_ENABLED');
  if (!flags.mentorBusinessConfigEnabled) missingForPilotRuntime.push('V06_MENTOR_BUSINESS_CONFIG_ENABLED');
  if (!flags.bookingAuthorityConfigEnabled) missingForPilotRuntime.push('V06_BOOKING_AUTHORITY_CONFIG_ENABLED');
  if (!flags.bookingBusinessEnabled) missingForPilotRuntime.push('V06_BOOKING_BUSINESS_ENABLED');
  if (!flags.simulationToolGatewayEnabled) missingForPilotRuntime.push('SIMULATION_TOOL_GATEWAY_ENABLED');
  if (!guard.b12Engine.allowed) missingForPilotRuntime.push(`B12_ENGINE:${guard.b12Engine.reasonCode}`);
  if (!guard.b12Worker.allowed) missingForPilotRuntime.push(`B12_WORKER:${guard.b12Worker.reasonCode}`);
  if (!guard.b13Library.allowed) missingForPilotRuntime.push(`B13_LIBRARY:${guard.b13Library.reasonCode}`);
  if (!keysConfigured.accountingAdapterHmacKeyReady) missingForPilotRuntime.push('V06_ACCOUNTING_ADAPTER_HMAC_KEY(>=32_bytes)');
  if (!keysConfigured.operationsAdapterHmacKeyReady) missingForPilotRuntime.push('V06_OPERATIONS_ADAPTER_HMAC_KEY(>=32_bytes)');
  if (!keysConfigured.geminiApiKeyPresent && !keysConfigured.openaiApiKeyPresent) {
    missingForPilotRuntime.push('GEMINI_API_KEY_OR_OPENAI_API_KEY');
  }

  return {
    guard,
    pinnedStagingEnvCheck: {
      expectedPinConfigured: expectedPin.length > 0,
      matchesOwnerPinnedStagingId: expectedPin === OWNER_PINNED_STAGING_RAILWAY_ENVIRONMENT_ID,
      railwayEnvIdMatchesPin: Boolean(expectedPin && railwayEnvId && expectedPin === railwayEnvId),
    },
    flags,
    keysConfigured,
    aiOptimization: {
      routingDecision: aiRoutingDecision,
      contextCacheDecision: aiContextCacheDecision,
      geminiCredentialPresent: keysConfigured.geminiApiKeyPresent,
      openaiCredentialPresent: keysConfigured.openaiApiKeyPresent,
      realProviderVerificationStatus: 'REAL_PROVIDER_NOT_RUN',
    },
    authoringPhaseReady:
      !options.isMockDb &&
      flags.mentorBusinessConfigEnabled &&
      flags.bookingAuthorityConfigEnabled &&
      !flags.runtimeKillSwitchActive,
    pilotRuntimePhaseReady: !options.isMockDb && missingForPilotRuntime.length === 0,
    missingForPilotRuntime,
    liveAcceptance: {
      stagingBrowserE2e: 'NOT_RUN',
      realProvider: 'NOT_RUN',
      liveStorage: 'NOT_RUN',
      liveRuntime: 'NOT_RUN',
      liveL01L20: 'NOT_RUN',
    },
  };
}

