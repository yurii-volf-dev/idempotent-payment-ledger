import { readFileSync } from "node:fs";
import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { loadConfig, type LedgerConfig } from "./config.js";
import { LedgerHttpError, PaymentLedger } from "./core/ledger.js";
import { type ExternalReceipt } from "./core/reconciler.js";
import {
  constantTimeTokenEquals,
  verifyWebhookSignature,
  type Ed25519OwnershipProof,
} from "./security/proofs.js";

const MAX_BODY_BYTES = 256 * 1024;
const startTimeMs = Date.now();

export interface LedgerServerContext {
  readonly server: Server;
  readonly ledger: PaymentLedger;
  readonly config: LedgerConfig;
}

export interface CreateLedgerServerOptions {
  readonly config?: Partial<LedgerConfig>;
  readonly ledger?: PaymentLedger;
}

function resolvePublicHtmlPath(): string {
  const here = dirname(fileURLToPath(import.meta.url));
  const candidate = resolve(here, "../../public/index.html");
  try {
    readFileSync(candidate, "utf8");
    return candidate;
  } catch {
    return resolve(process.cwd(), "public/index.html");
  }
}

function applySecurityHeaders(res: ServerResponse): void {
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("X-Frame-Options", "DENY");
  res.setHeader("Referrer-Policy", "no-referrer");
  res.setHeader(
    "Content-Security-Policy",
    "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'"
  );
}

function sendJson(res: ServerResponse, statusCode: number, body: unknown): void {
  applySecurityHeaders(res);
  res.statusCode = statusCode;
  res.setHeader("Content-Type", "application/json; charset=utf-8");
  res.end(JSON.stringify(body));
}

function sendHtml(res: ServerResponse, html: string): void {
  applySecurityHeaders(res);
  res.statusCode = 200;
  res.setHeader("Content-Type", "text/html; charset=utf-8");
  res.end(html);
}

function verifyOperatorKey(req: IncomingMessage, expectedKey: string): boolean {
  const auth = req.headers.authorization;
  const headerKey = req.headers["x-api-key"];
  let presented = "";

  if (typeof auth === "string" && auth.toLowerCase().startsWith("bearer ")) {
    presented = auth.slice(7).trim();
  } else if (typeof headerKey === "string") {
    presented = headerKey.trim();
  }
  if (!presented) {
    return false;
  }
  return constantTimeTokenEquals(presented, expectedKey);
}

async function readRawBody(req: IncomingMessage): Promise<string> {
  const chunks: Buffer[] = [];
  let totalBytes = 0;

  for await (const chunk of req) {
    const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    totalBytes += buf.length;
    if (totalBytes > MAX_BODY_BYTES) {
      throw new LedgerHttpError(
        413,
        "PAYLOAD_TOO_LARGE",
        `Request body exceeds ${MAX_BODY_BYTES} bytes limit`
      );
    }
    chunks.push(buf);
  }
  return Buffer.concat(chunks).toString("utf8");
}

function parseJsonObject(raw: string): Record<string, unknown> {
  const trimmed = raw.trim();
  if (!trimmed) {
    return {};
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(trimmed);
  } catch {
    throw new LedgerHttpError(400, "BAD_JSON", "Invalid JSON request body");
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new LedgerHttpError(400, "BAD_JSON", "Request body must be a JSON object");
  }
  return parsed as Record<string, unknown>;
}

class SlidingWindowRateLimiter {
  private readonly hits = new Map<string, number[]>();
  private readonly maxRequests: number;
  private readonly windowMs: number;

  constructor(maxRequests: number, windowMs: number) {
    this.maxRequests = maxRequests;
    this.windowMs = windowMs;
  }

  check(ip: string): { readonly allowed: boolean; readonly retryAfterSec: number } {
    const now = Date.now();
    const cutoff = now - this.windowMs;
    const prev = this.hits.get(ip) ?? [];
    const active = prev.filter((ts) => ts > cutoff);

    if (active.length >= this.maxRequests) {
      const oldest = active[0] ?? now;
      const retryAfterSec = Math.max(1, Math.ceil((oldest + this.windowMs - now) / 1000));
      this.hits.set(ip, active);
      return { allowed: false, retryAfterSec };
    }
    active.push(now);
    this.hits.set(ip, active);
    return { allowed: true, retryAfterSec: 0 };
  }
}

function asString(value: unknown): string {
  return typeof value === "string" ? value : "";
}

function asNumber(value: unknown): number {
  return typeof value === "number" && Number.isFinite(value) ? value : Number.NaN;
}

/**
 * Creates the hardened HTTP Payment Ledger & Treasury Reconciler server without binding yet.
 */
export function createLedgerServer(options: CreateLedgerServerOptions = {}): LedgerServerContext {
  const base = loadConfig();
  const config: LedgerConfig = {
    ...base,
    ...options.config,
  };

  const ledger = options.ledger ?? new PaymentLedger(config);
  const limiter = new SlidingWindowRateLimiter(config.rateLimitMax, config.rateLimitWindowMs);
  let cachedHtml: string | null = null;

  const getIndexHtml = (): string => {
    if (cachedHtml === null) {
      cachedHtml = readFileSync(resolvePublicHtmlPath(), "utf8");
    }
    return cachedHtml;
  };

  const server = createServer(async (req, res) => {
    const clientIp = req.socket.remoteAddress ?? "unknown";
    const rate = limiter.check(clientIp);
    if (!rate.allowed) {
      res.setHeader("Retry-After", String(rate.retryAfterSec));
      sendJson(res, 429, { error: "RATE_LIMIT_EXCEEDED", retryAfterSec: rate.retryAfterSec });
      return;
    }

    const method = req.method ?? "GET";
    const parsedUrl = new URL(req.url ?? "/", `http://${req.headers.host ?? "localhost"}`);
    const pathname = parsedUrl.pathname;

    try {
      if (method === "GET" && pathname === "/") {
        sendHtml(res, getIndexHtml());
        return;
      }

      if (method === "GET" && pathname === "/health") {
        const auditStatus = ledger.verifyAudit();
        sendJson(res, 200, {
          status: "ok",
          service: "idempotent-payment-ledger",
          uptimeSeconds: Math.floor((Date.now() - startTimeMs) / 1000),
          ordersCount: ledger.listOrders().length,
          auditLength: auditStatus.entries,
          auditValid: auditStatus.valid,
        });
        return;
      }

      if (method === "GET" && pathname === "/api/inventory") {
        sendJson(res, 200, { items: ledger.listInventory() });
        return;
      }

      if (method === "GET" && pathname === "/api/orders") {
        sendJson(res, 200, { orders: ledger.listOrders() });
        return;
      }

      if (method === "GET" && pathname === "/api/audit/verify") {
        sendJson(res, 200, ledger.verifyAudit());
        return;
      }

      if (method === "POST" && pathname === "/api/quotes") {
        const body = parseJsonObject(await readRawBody(req));
        const buyerId = asString(body["buyerId"]);
        const skuId = asString(body["skuId"]);
        const quantity = asNumber(body["quantity"]);
        const currency = typeof body["currency"] === "string" ? body["currency"] : undefined;

        const quote = ledger.issueQuote({
          buyerId,
          skuId,
          quantity,
          ...(currency !== undefined ? { currency } : {}),
        });
        sendJson(res, 201, quote);
        return;
      }

      if (method === "POST" && pathname === "/api/orders/reserve") {
        const body = parseJsonObject(await readRawBody(req));
        const headerIdem = req.headers["idempotency-key"];
        const idempotencyKey =
          typeof headerIdem === "string" && headerIdem.trim().length > 0
            ? headerIdem
            : asString(body["idempotencyKey"]);

        const quoteId = asString(body["quoteId"]);
        const buyerId = asString(body["buyerId"]);
        const rawProof = body["walletProof"];
        const walletProof =
          rawProof && typeof rawProof === "object" && !Array.isArray(rawProof)
            ? (rawProof as Ed25519OwnershipProof)
            : undefined;

        const result = ledger.reserveOrder({
          idempotencyKey,
          quoteId,
          buyerId,
          ...(walletProof !== undefined ? { walletProof } : {}),
        });
        sendJson(res, result.replayed ? 200 : 201, result);
        return;
      }

      if (method === "POST" && pathname === "/api/webhooks/settlement") {
        const rawBody = await readRawBody(req);
        const sigHeader = req.headers["x-webhook-signature"];
        const headerValue = typeof sigHeader === "string" ? sigHeader : "";
        const toleranceSec = Math.floor(config.proofWindowMs / 1000);
        const sigCheck = verifyWebhookSignature(
          config.webhookSigningSecret,
          rawBody,
          headerValue,
          toleranceSec
        );
        if (!sigCheck.valid) {
          sendJson(res, 401, { error: "INVALID_WEBHOOK_SIGNATURE", message: sigCheck.reason });
          return;
        }

        const body = parseJsonObject(rawBody);
        const result = ledger.settleOrder({
          orderId: asString(body["orderId"]),
          memoHash: asString(body["memoHash"]),
          amountMinor: asNumber(body["amountMinor"]),
          currency: asString(body["currency"]),
          externalRef: asString(body["externalRef"]),
        });
        sendJson(res, 200, result);
        return;
      }

      if (method === "POST" && pathname.startsWith("/api/orders/") && pathname.endsWith("/refund")) {
        if (!verifyOperatorKey(req, config.operatorApiKey)) {
          sendJson(res, 401, { error: "UNAUTHORIZED", message: "Operator API key required" });
          return;
        }
        const rawOrderId = pathname.slice("/api/orders/".length, -"/refund".length);
        const orderId = decodeURIComponent(rawOrderId).trim();
        if (!orderId || orderId.includes("/")) {
          sendJson(res, 400, { error: "BAD_REQUEST", message: "Invalid orderId parameter" });
          return;
        }
        const body = parseJsonObject(await readRawBody(req));
        const order = ledger.refundOrder({
          orderId,
          reason: asString(body["reason"]) || "operator_refund",
          actor: asString(body["actor"]) || "operator",
        });
        sendJson(res, 200, { order });
        return;
      }

      if (method === "POST" && pathname === "/api/reconcile") {
        if (!verifyOperatorKey(req, config.operatorApiKey)) {
          sendJson(res, 401, { error: "UNAUTHORIZED", message: "Operator API key required" });
          return;
        }
        const body = parseJsonObject(await readRawBody(req));
        const externalReceipts = Array.isArray(body["externalReceipts"])
          ? (body["externalReceipts"] as ExternalReceipt[])
          : [];
        const windowDays =
          typeof body["windowDays"] === "number" && Number.isFinite(body["windowDays"])
            ? body["windowDays"]
            : config.reconcileWindowDays;
        const report = ledger.reconcile(externalReceipts, windowDays);
        sendJson(res, 200, report);
        return;
      }

      sendJson(res, 404, { error: "NOT_FOUND", message: `Route ${method} ${pathname} not found` });
    } catch (err) {
      if (err instanceof LedgerHttpError) {
        sendJson(res, err.statusCode, { error: err.code, message: err.message });
        return;
      }
      const message = err instanceof Error ? err.message : "Unexpected server error";
      sendJson(res, 500, { error: "INTERNAL_ERROR", message });
    }
  });

  return { server, ledger, config };
}
