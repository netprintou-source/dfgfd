/**
 * NETSTUDY ACADEMY — CENTRALIZED RUNTIME ENVIRONMENT CLASSIFIER
 *
 * Phân tách rõ ràng 3 chiều cấu hình môi trường:
 * 1. Node Runtime Mode (NODE_ENV: production | staging | development | test | other)
 * 2. Cloud / Railway Environment (RAILWAY_ENVIRONMENT_NAME | RAILWAY_ENVIRONMENT | RAILWAY_SERVICE_ID | RAILWAY_ENVIRONMENT_ID)
 * 3. Explicit Mock / Test Authorization (AI_PROVIDER, USE_MOCK_AI, DB_MODE, REQUIRE_REAL_AI)
 *
 * Nguyên tắc Fail-Closed (TASK SIM-P0-01):
 * - Trên Railway (bất kỳ môi trường nào: staging, production, ...) hoặc khi NODE_ENV là 'production' / 'staging':
 *   + CẤM tuyệt đối fallback sang Mock AI dù thiếu GEMINI_API_KEY hay có AI_PROVIDER='mock' / USE_MOCK_AI='true'.
 *   + CẤM tuyệt đối Mock Database trừ ngoại lệ AI Studio Sandbox khi không chạy trên Railway và không chỉ định NODE_ENV='production'|'staging'.
 *   + CẤM tuyệt đối các endpoint Preview Mode (/api/simulation/preview/status, isPreviewMode trên /clock/enter).
 * - Trong môi trường Local có kết nối PostgreSQL thật (có DATABASE_URL hoặc DB_MODE='postgres'):
 *   + KHÔNG tự động fallback sang Mock AI chỉ vì thiếu GEMINI_API_KEY (chỉ mock khi dev chỉ định rõ AI_PROVIDER='mock' / USE_MOCK_AI='true').
 * - Tuyệt đối không ghi log hay trả về secrets/connection strings.
 */

export interface RuntimeEnvironmentInput {
  NODE_ENV?: string;
  RAILWAY_ENVIRONMENT?: string;
  RAILWAY_ENVIRONMENT_NAME?: string;
  RAILWAY_ENVIRONMENT_ID?: string;
  RAILWAY_SERVICE_ID?: string;
  DATABASE_URL?: string;
  DB_MODE?: string;
  AI_PROVIDER?: string;
  USE_MOCK_AI?: string;
  REQUIRE_REAL_AI?: string;
  GEMINI_API_KEY?: string;
  K_SERVICE?: string;
  IS_AI_STUDIO?: string;
}

export type NodeRuntimeMode = 'production' | 'staging' | 'development' | 'test' | 'other';
export type RailwayEnvironmentKind = 'production' | 'staging' | 'other' | 'none';

export interface RuntimeEnvironmentEvaluation {
  nodeMode: NodeRuntimeMode;
  railwayEnvironment: RailwayEnvironmentKind;
  isRailway: boolean;
  isAiStudioSandbox: boolean;
  isProductionOrStagingNode: boolean;
  isDeployedEnvironment: boolean;
  hasDatabaseUrl: boolean;
  hasGeminiKey: boolean;
  dbMode?: string;
  requireRealAi: boolean;
  explicitMockAiRequested: boolean;
  isDbMockAllowed: boolean;
  isMockAiAllowed: boolean;
  isPreviewModeAllowed: boolean;
  effectiveEnvironmentLabel: string;
}

export function evaluateRuntimeEnvironment(
  env: RuntimeEnvironmentInput = process.env
): RuntimeEnvironmentEvaluation {
  const rawNodeEnv = (env.NODE_ENV || '').trim().toLowerCase();
  const nodeMode: NodeRuntimeMode =
    rawNodeEnv === 'production'
      ? 'production'
      : rawNodeEnv === 'staging'
      ? 'staging'
      : rawNodeEnv === 'development' || rawNodeEnv === ''
      ? 'development'
      : rawNodeEnv === 'test'
      ? 'test'
      : 'other';

  const rawRailway = (env.RAILWAY_ENVIRONMENT_NAME || env.RAILWAY_ENVIRONMENT || '').trim().toLowerCase();
  const hasRailwayIdentity = Boolean(
    rawRailway || env.RAILWAY_SERVICE_ID?.trim() || env.RAILWAY_ENVIRONMENT_ID?.trim()
  );

  const railwayEnvironment: RailwayEnvironmentKind = !hasRailwayIdentity
    ? 'none'
    : rawRailway === 'production'
    ? 'production'
    : rawRailway === 'staging'
    ? 'staging'
    : 'other';

  const isRailway = railwayEnvironment !== 'none';
  const isAiStudioSandbox = Boolean(env.K_SERVICE || env.IS_AI_STUDIO) && !isRailway;
  const isProductionOrStagingNode = nodeMode === 'production' || nodeMode === 'staging';
  const isDeployedEnvironment = isProductionOrStagingNode || isRailway;

  const rawDatabaseUrl = env.DATABASE_URL?.trim();
  const hasDatabaseUrl = Boolean(rawDatabaseUrl && rawDatabaseUrl !== '');
  const dbMode = env.DB_MODE?.trim().toLowerCase() || undefined;
  const hasGeminiKey = Boolean(env.GEMINI_API_KEY && env.GEMINI_API_KEY.trim() !== '');

  const requireRealAi = env.REQUIRE_REAL_AI?.trim().toLowerCase() === 'true';
  const explicitMockAiRequested =
    env.AI_PROVIDER?.trim().toLowerCase() === 'mock' ||
    env.USE_MOCK_AI?.trim().toLowerCase() === 'true';

  // DB Mock chỉ được phép khi không phải môi trường deployed (hoặc là AI Studio Sandbox thuần túy)
  // và không ép DB_MODE='postgres' và chưa cấu hình DATABASE_URL (hoặc chỉ định DB_MODE='mock' ở local)
  const isDbMockAllowed =
    (!isDeployedEnvironment || isAiStudioSandbox) &&
    dbMode !== 'postgres' &&
    (!hasDatabaseUrl || dbMode === 'mock');

  // AI Mock Rules:
  // 1. Deployed (Production / Staging / Railway) hoặc REQUIRE_REAL_AI=true -> TUYỆT ĐỐI CẤM (false)
  // 2. Local non-deployed + explicitMockAiRequested (AI_PROVIDER=mock / USE_MOCK_AI=true) -> true
  // 3. Local non-deployed + có GEMINI_API_KEY -> false (ưu tiên AI thật)
  // 4. Local non-deployed + có DB thật (hasDatabaseUrl || dbMode==='postgres') nhưng thiếu GEMINI_API_KEY -> false (cấm âm thầm mock)
  // 5. Local pure offline/unit-test sandbox (không DB thật, không deployed, không GEMINI_API_KEY) -> true
  let isMockAiAllowed = false;
  if (!isDeployedEnvironment && !requireRealAi) {
    if (explicitMockAiRequested) {
      isMockAiAllowed = true;
    } else if (hasGeminiKey) {
      isMockAiAllowed = false;
    } else if (hasDatabaseUrl && dbMode !== 'mock') {
      isMockAiAllowed = false;
    } else if (dbMode === 'postgres') {
      isMockAiAllowed = false;
    } else {
      isMockAiAllowed = true;
    }
  }

  // Preview mode chỉ cho phép ở local dev/test, tuyệt đối khóa trên Staging / Production / Railway
  const isPreviewModeAllowed = !isDeployedEnvironment;

  const effectiveEnvironmentLabel = isRailway
    ? `railway-${railwayEnvironment}`
    : nodeMode;

  return {
    nodeMode,
    railwayEnvironment,
    isRailway,
    isAiStudioSandbox,
    isProductionOrStagingNode,
    isDeployedEnvironment,
    hasDatabaseUrl,
    hasGeminiKey,
    dbMode,
    requireRealAi,
    explicitMockAiRequested,
    isDbMockAllowed,
    isMockAiAllowed,
    isPreviewModeAllowed,
    effectiveEnvironmentLabel,
  };
}
