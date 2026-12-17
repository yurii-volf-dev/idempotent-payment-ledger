/**
 * Runtime configuration for Idempotent Payment Ledger.
 */
export interface LedgerConfig {
  readonly host: string;
  readonly port: number;
  readonly operatorApiKey: string;
  readonly quoteSigningSecret: string;
  readonly webhookSigningSecret: string;
  readonly quoteTtlMs: number;
  readonly proofWindowMs: number;
  readonly reconcileWindowDays: number;
  readonly walPath: string;
  readonly rateLimitMax: number;
  readonly rateLimitWindowMs: number;
}

function parsePositiveInt(raw: string | undefined, fallback: number, min = 1): number {
  if (!raw) {
    return fallback;
  }
  const parsed = Number.parseInt(raw, 10);
  if (!Number.isFinite(parsed) || parsed < min) {
    return fallback;
  }
  return parsed;
}

/**
 * Loads validated runtime configuration from environment variables.
 */
export function loadConfig(env: NodeJS.ProcessEnv = process.env): LedgerConfig {
  return {
    host: env["HOST"]?.trim() || "127.0.0.1",
    port: parsePositiveInt(env["PORT"], 3336, 0),
    operatorApiKey: env["OPERATOR_API_KEY"]?.trim() || "demo-operator-key-change-me",
    quoteSigningSecret: env["QUOTE_SIGNING_SECRET"]?.trim() || "demo-quote-secret-change-me",
    webhookSigningSecret: env["WEBHOOK_SIGNING_SECRET"]?.trim() || "demo-webhook-secret-change-me",
    quoteTtlMs: parsePositiveInt(env["QUOTE_TTL_MS"], 300_000, 1_000),
    proofWindowMs: parsePositiveInt(env["PROOF_WINDOW_MS"], 300_000, 1_000),
    reconcileWindowDays: parsePositiveInt(env["RECONCILE_WINDOW_DAYS"], 7, 1),
    walPath: env["LEDGER_WAL_PATH"]?.trim() ?? "",
    rateLimitMax: parsePositiveInt(env["RATE_LIMIT_MAX"], 120, 1),
    rateLimitWindowMs: parsePositiveInt(env["RATE_LIMIT_WINDOW_MS"], 60_000, 1_000),
  };
}
