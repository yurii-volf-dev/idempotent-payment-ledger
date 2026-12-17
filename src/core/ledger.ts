import { randomUUID } from "node:crypto";
import { loadConfig, type LedgerConfig } from "../config.js";
import { AuditChain, type AuditVerifyResult } from "./auditChain.js";
import {
  reconcileWindow,
  type ExternalReceipt,
  type LedgerOrderView,
  type ReconciliationReport,
} from "./reconciler.js";
import { FileWriteAheadLog, MemoryWriteAheadLog, type WalRecord, type WriteAheadLog } from "./wal.js";
import {
  canonicalStringify,
  sha256Hex,
  signQuoteMemo,
  verifyEd25519OwnershipProof,
  verifyQuoteSignature,
  type Ed25519OwnershipProof,
} from "../security/proofs.js";

export class LedgerHttpError extends Error {
  readonly statusCode: number;
  readonly code: string;

  constructor(statusCode: number, code: string, message: string) {
    super(message);
    this.statusCode = statusCode;
    this.code = code;
  }
}

export interface CatalogItem {
  readonly skuId: string;
  readonly name: string;
  readonly unitPriceMinor: number;
  readonly currency: string;
  readonly totalCapacity: number;
  available: number;
  reserved: number;
  sold: number;
  refunded: number;
}

export interface SignedQuote {
  readonly quoteId: string;
  readonly buyerId: string;
  readonly skuId: string;
  readonly quantity: number;
  readonly amountMinor: number;
  readonly currency: string;
  readonly memoHash: string;
  readonly quoteSignature: string;
  readonly createdAt: string;
  readonly expiresAtMs: number;
  readonly expiresAt: string;
  consumedByOrderId?: string;
}

export interface LedgerOrder {
  readonly orderId: string;
  readonly idempotencyKey: string;
  readonly quoteId: string;
  readonly buyerId: string;
  readonly skuId: string;
  readonly quantity: number;
  readonly amountMinor: number;
  readonly currency: string;
  readonly memoHash: string;
  status: "RESERVED" | "SETTLED" | "EXPIRED" | "REFUNDED";
  readonly walletPublicKey?: string;
  externalRef?: string;
  refundReason?: string;
  readonly createdAt: string;
  readonly expiresAtMs: number;
  settledAt?: string;
  refundedAt?: string;
}

export interface IssueQuoteInput {
  readonly buyerId: string;
  readonly skuId: string;
  readonly quantity: number;
  readonly currency?: string;
}

export interface ReserveOrderInput {
  readonly idempotencyKey: string;
  readonly quoteId: string;
  readonly buyerId: string;
  readonly walletProof?: Ed25519OwnershipProof;
}

export interface ReserveOrderResult {
  readonly replayed: boolean;
  readonly order: LedgerOrder;
}

export interface SettleOrderInput {
  readonly orderId: string;
  readonly memoHash: string;
  readonly amountMinor: number;
  readonly currency: string;
  readonly externalRef: string;
}

export interface SettleOrderResult {
  readonly replayed: boolean;
  readonly order: LedgerOrder;
}

export interface RefundOrderInput {
  readonly orderId: string;
  readonly reason: string;
  readonly actor: string;
}

interface IdempotencyRecord {
  readonly fingerprint: string;
  readonly orderId: string;
}

const DEFAULT_CATALOG: ReadonlyArray<{
  readonly skuId: string;
  readonly name: string;
  readonly unitPriceMinor: number;
  readonly currency: string;
  readonly totalCapacity: number;
}> = [
  {
    skuId: "sku-pro-seat",
    name: "Pro Workspace Annual Seat",
    unitPriceMinor: 4900,
    currency: "USD",
    totalCapacity: 10,
  },
  {
    skuId: "sku-gpu-pack",
    name: "Inference Compute 100k Pack",
    unitPriceMinor: 12500,
    currency: "USD",
    totalCapacity: 5,
  },
  {
    skuId: "sku-genesis-pass",
    name: "Founding Validator Pass",
    unitPriceMinor: 25000,
    currency: "USD",
    totalCapacity: 3,
  },
];

/**
 * Deterministic financial payment ledger with atomic inventory reservation,
 * HTTP Idempotency-Key locks, server-signed quotes, Ed25519 wallet ownership verification,
 * SHA-256 hash-chained audit logs, fsync Write-Ahead Log replay, and 7-day reconciliation.
 */
export class PaymentLedger {
  readonly config: LedgerConfig;
  readonly wal: WriteAheadLog;
  readonly audit = new AuditChain();
  private readonly catalog = new Map<string, CatalogItem>();
  private readonly quotes = new Map<string, SignedQuote>();
  private readonly orders = new Map<string, LedgerOrder>();
  private readonly idempotencyRecords = new Map<string, IdempotencyRecord>();
  private readonly consumedProofNonces = new Set<string>();

  constructor(config: Partial<LedgerConfig> = {}) {
    this.config = {
      ...loadConfig(),
      ...config,
    };

    for (const item of DEFAULT_CATALOG) {
      this.catalog.set(item.skuId, {
        ...item,
        available: item.totalCapacity,
        reserved: 0,
        sold: 0,
        refunded: 0,
      });
    }

    this.wal = this.config.walPath
      ? new FileWriteAheadLog(this.config.walPath)
      : new MemoryWriteAheadLog();

    const existingRecords = this.wal.readAll();
    if (existingRecords.length === 0) {
      const seedTs = new Date().toISOString();
      const rec = this.wal.append("CATALOG_SEEDED", seedTs, {
        skus: DEFAULT_CATALOG.map((item) => item.skuId),
      });
      this.applyWalRecord(rec);
    } else {
      for (const rec of existingRecords) {
        this.applyWalRecord(rec);
      }
    }
  }

  private applyWalRecord(record: WalRecord): void {
    const data = record.data;
    switch (record.op) {
      case "CATALOG_SEEDED": {
        this.audit.append("CATALOG_SEEDED", "system", "catalog", data, record.timestamp);
        break;
      }
      case "QUOTE_ISSUED": {
        const quote = data["quote"] as SignedQuote;
        this.quotes.set(quote.quoteId, { ...quote });
        this.audit.append(
          "QUOTE_ISSUED",
          quote.buyerId,
          quote.quoteId,
          { skuId: quote.skuId, quantity: quote.quantity, amountMinor: quote.amountMinor, memoHash: quote.memoHash },
          record.timestamp
        );
        break;
      }
      case "ORDER_RESERVED": {
        const order = data["order"] as LedgerOrder;
        const fingerprint = String(data["fingerprint"]);
        const proofNonce = typeof data["proofNonce"] === "string" ? data["proofNonce"] : undefined;

        const sku = this.catalog.get(order.skuId);
        if (sku) {
          sku.available -= order.quantity;
          sku.reserved += order.quantity;
        }
        const quote = this.quotes.get(order.quoteId);
        if (quote) {
          quote.consumedByOrderId = order.orderId;
        }
        this.orders.set(order.orderId, { ...order });
        this.idempotencyRecords.set(order.idempotencyKey, {
          fingerprint,
          orderId: order.orderId,
        });
        if (proofNonce) {
          this.consumedProofNonces.add(proofNonce);
        }
        this.audit.append(
          "ORDER_RESERVED",
          order.buyerId,
          order.orderId,
          {
            skuId: order.skuId,
            quantity: order.quantity,
            amountMinor: order.amountMinor,
            memoHash: order.memoHash,
            idempotencyKey: order.idempotencyKey,
          },
          record.timestamp
        );
        break;
      }
      case "RESERVATION_EXPIRED": {
        const orderId = String(data["orderId"]);
        const order = this.orders.get(orderId);
        if (order && order.status === "RESERVED") {
          order.status = "EXPIRED";
          const sku = this.catalog.get(order.skuId);
          if (sku) {
            sku.reserved -= order.quantity;
            sku.available += order.quantity;
          }
          this.audit.append(
            "RESERVATION_EXPIRED",
            "system-sweeper",
            order.orderId,
            { skuId: order.skuId, quantity: order.quantity },
            record.timestamp
          );
        }
        break;
      }
      case "ORDER_SETTLED": {
        const orderId = String(data["orderId"]);
        const externalRef = String(data["externalRef"]);
        const order = this.orders.get(orderId);
        if (order && order.status === "RESERVED") {
          order.status = "SETTLED";
          order.externalRef = externalRef;
          order.settledAt = record.timestamp;
          const sku = this.catalog.get(order.skuId);
          if (sku) {
            sku.reserved -= order.quantity;
            sku.sold += order.quantity;
          }
          this.audit.append(
            "ORDER_SETTLED",
            "settlement-webhook",
            order.orderId,
            { externalRef, amountMinor: order.amountMinor, memoHash: order.memoHash },
            record.timestamp
          );
        }
        break;
      }
      case "ORDER_REFUNDED": {
        const orderId = String(data["orderId"]);
        const reason = String(data["reason"]);
        const actor = String(data["actor"]);
        const order = this.orders.get(orderId);
        if (order && order.status === "SETTLED") {
          order.status = "REFUNDED";
          order.refundReason = reason;
          order.refundedAt = record.timestamp;
          const sku = this.catalog.get(order.skuId);
          if (sku) {
            sku.sold -= order.quantity;
            sku.available += order.quantity;
            sku.refunded += order.quantity;
          }
          this.audit.append(
            "ORDER_REFUNDED",
            actor,
            order.orderId,
            { reason, amountMinor: order.amountMinor },
            record.timestamp
          );
        }
        break;
      }
      case "RECONCILIATION_RUN": {
        const report = data["report"] as ReconciliationReport;
        this.audit.append(
          "RECONCILIATION_RUN",
          "operator",
          `reconcile-${record.seq}`,
          report.summary,
          record.timestamp
        );
        break;
      }
      default:
        throw new Error(`Unknown WAL operation "${record.op}"`);
    }
  }

  private commitWal(op: string, nowMs: number, data: Readonly<Record<string, unknown>>): WalRecord {
    const rec = this.wal.append(op, new Date(nowMs).toISOString(), data);
    this.applyWalRecord(rec);
    return rec;
  }

  sweepExpiredReservations(nowMs: number = Date.now()): number {
    let expiredCount = 0;
    for (const order of this.orders.values()) {
      if (order.status === "RESERVED" && nowMs > order.expiresAtMs) {
        this.commitWal("RESERVATION_EXPIRED", nowMs, { orderId: order.orderId });
        expiredCount += 1;
      }
    }
    return expiredCount;
  }

  issueQuote(input: IssueQuoteInput, nowMs: number = Date.now()): SignedQuote {
    this.sweepExpiredReservations(nowMs);

    const buyerId = input.buyerId.trim();
    const skuId = input.skuId.trim();
    const quantity = Math.floor(input.quantity);

    if (!buyerId) {
      throw new LedgerHttpError(400, "BAD_REQUEST", "buyerId must not be empty");
    }
    if (!Number.isInteger(input.quantity) || quantity < 1 || quantity > 100) {
      throw new LedgerHttpError(400, "BAD_REQUEST", "quantity must be an integer between 1 and 100");
    }

    const sku = this.catalog.get(skuId);
    if (!sku) {
      throw new LedgerHttpError(404, "SKU_NOT_FOUND", `Catalog SKU "${skuId}" not found`);
    }

    const currency = (input.currency ?? sku.currency).trim().toUpperCase();
    if (currency !== sku.currency) {
      throw new LedgerHttpError(
        400,
        "CURRENCY_MISMATCH",
        `SKU "${skuId}" requires currency ${sku.currency}, got ${currency}`
      );
    }

    if (sku.available < quantity) {
      throw new LedgerHttpError(
        409,
        "INSUFFICIENT_INVENTORY",
        `Only ${sku.available} unit(s) available for ${skuId}, requested ${quantity}`
      );
    }

    const quoteId = `q_${randomUUID().replace(/-/g, "").slice(0, 16)}`;
    const amountMinor = sku.unitPriceMinor * quantity;
    const createdAt = new Date(nowMs).toISOString();
    const expiresAtMs = nowMs + this.config.quoteTtlMs;
    const expiresAt = new Date(expiresAtMs).toISOString();

    const memoHash = sha256Hex(
      canonicalStringify({
        quoteId,
        buyerId,
        skuId,
        quantity,
        amountMinor,
        currency,
        expiresAtMs,
      })
    );
    const quoteSignature = signQuoteMemo(this.config.quoteSigningSecret, memoHash);

    const quote: SignedQuote = {
      quoteId,
      buyerId,
      skuId,
      quantity,
      amountMinor,
      currency,
      memoHash,
      quoteSignature,
      createdAt,
      expiresAtMs,
      expiresAt,
    };

    this.commitWal("QUOTE_ISSUED", nowMs, { quote });
    return quote;
  }

  reserveOrder(input: ReserveOrderInput, nowMs: number = Date.now()): ReserveOrderResult {
    this.sweepExpiredReservations(nowMs);

    const idempotencyKey = input.idempotencyKey.trim();
    const quoteId = input.quoteId.trim();
    const buyerId = input.buyerId.trim();

    if (!idempotencyKey) {
      throw new LedgerHttpError(400, "MISSING_IDEMPOTENCY_KEY", "Idempotency-Key is required");
    }
    if (!quoteId || !buyerId) {
      throw new LedgerHttpError(400, "BAD_REQUEST", "quoteId and buyerId are required");
    }

    const fingerprint = sha256Hex(
      canonicalStringify({
        quoteId,
        buyerId,
        walletPublicKey: input.walletProof?.publicKeyPem ?? null,
      })
    );

    const existingIdem = this.idempotencyRecords.get(idempotencyKey);
    if (existingIdem) {
      if (existingIdem.fingerprint !== fingerprint) {
        throw new LedgerHttpError(
          409,
          "IDEMPOTENCY_CONFLICT",
          `Idempotency-Key "${idempotencyKey}" already used with different request parameters`
        );
      }
      const existingOrder = this.orders.get(existingIdem.orderId);
      if (existingOrder) {
        return { replayed: true, order: { ...existingOrder } };
      }
    }

    const quote = this.quotes.get(quoteId);
    if (!quote) {
      throw new LedgerHttpError(404, "QUOTE_NOT_FOUND", `Quote "${quoteId}" not found`);
    }

    if (quote.buyerId !== buyerId) {
      throw new LedgerHttpError(403, "BUYER_MISMATCH", "Quote buyerId does not match reservation buyerId");
    }

    if (!verifyQuoteSignature(this.config.quoteSigningSecret, quote.memoHash, quote.quoteSignature)) {
      throw new LedgerHttpError(403, "INVALID_QUOTE_SIGNATURE", "Server quote HMAC signature failed");
    }

    if (nowMs > quote.expiresAtMs) {
      throw new LedgerHttpError(410, "QUOTE_EXPIRED", `Quote "${quoteId}" expired at ${quote.expiresAt}`);
    }

    if (quote.consumedByOrderId) {
      throw new LedgerHttpError(
        409,
        "QUOTE_ALREADY_CONSUMED",
        `Quote "${quoteId}" already reserved by order ${quote.consumedByOrderId}`
      );
    }

    if (input.walletProof) {
      const proof = input.walletProof;
      if (this.consumedProofNonces.has(proof.nonce)) {
        throw new LedgerHttpError(409, "PROOF_NONCE_REPLAYED", "Ed25519 proof nonce already consumed");
      }
      if (!proof.message.includes(quote.quoteId) && !proof.message.includes(quote.memoHash)) {
        throw new LedgerHttpError(
          403,
          "PROOF_MESSAGE_MISMATCH",
          "Ed25519 proof message must bind quoteId or memoHash"
        );
      }
      const verified = verifyEd25519OwnershipProof(proof, this.config.proofWindowMs, nowMs);
      if (!verified.valid) {
        throw new LedgerHttpError(403, "INVALID_WALLET_PROOF", verified.reason);
      }
    }

    const sku = this.catalog.get(quote.skuId);
    if (!sku || sku.available < quote.quantity) {
      throw new LedgerHttpError(
        409,
        "OUT_OF_STOCK",
        `Insufficient inventory for SKU "${quote.skuId}"`
      );
    }

    const orderId = `ord_${randomUUID().replace(/-/g, "").slice(0, 16)}`;
    const order: LedgerOrder = {
      orderId,
      idempotencyKey,
      quoteId: quote.quoteId,
      buyerId,
      skuId: quote.skuId,
      quantity: quote.quantity,
      amountMinor: quote.amountMinor,
      currency: quote.currency,
      memoHash: quote.memoHash,
      status: "RESERVED",
      ...(input.walletProof ? { walletPublicKey: input.walletProof.publicKeyPem } : {}),
      createdAt: new Date(nowMs).toISOString(),
      expiresAtMs: quote.expiresAtMs,
    };

    this.commitWal("ORDER_RESERVED", nowMs, {
      order,
      fingerprint,
      ...(input.walletProof ? { proofNonce: input.walletProof.nonce } : {}),
    });

    return { replayed: false, order: { ...order } };
  }

  settleOrder(input: SettleOrderInput, nowMs: number = Date.now()): SettleOrderResult {
    this.sweepExpiredReservations(nowMs);

    const order = this.orders.get(input.orderId.trim());
    if (!order) {
      throw new LedgerHttpError(404, "ORDER_NOT_FOUND", `Order "${input.orderId}" not found`);
    }

    const externalRef = input.externalRef.trim();
    if (!externalRef) {
      throw new LedgerHttpError(400, "BAD_REQUEST", "externalRef must not be empty");
    }

    if (order.status === "SETTLED") {
      if (order.externalRef === externalRef) {
        return { replayed: true, order: { ...order } };
      }
      throw new LedgerHttpError(
        409,
        "ALREADY_SETTLED_CONFLICT",
        `Order "${order.orderId}" already settled under externalRef "${order.externalRef}"`
      );
    }

    if (order.status !== "RESERVED") {
      throw new LedgerHttpError(
        409,
        "INVALID_ORDER_STATE",
        `Order "${order.orderId}" cannot settle from state ${order.status}`
      );
    }

    if (
      input.memoHash !== order.memoHash ||
      input.amountMinor !== order.amountMinor ||
      input.currency.trim().toUpperCase() !== order.currency
    ) {
      throw new LedgerHttpError(
        403,
        "SETTLEMENT_MEMO_MISMATCH",
        "Settlement webhook memoHash, amountMinor, or currency does not match locked quote"
      );
    }

    this.commitWal("ORDER_SETTLED", nowMs, {
      orderId: order.orderId,
      externalRef,
    });

    return { replayed: false, order: { ...order } };
  }

  refundOrder(input: RefundOrderInput, nowMs: number = Date.now()): LedgerOrder {
    const order = this.orders.get(input.orderId.trim());
    if (!order) {
      throw new LedgerHttpError(404, "ORDER_NOT_FOUND", `Order "${input.orderId}" not found`);
    }
    if (order.status === "REFUNDED") {
      throw new LedgerHttpError(409, "ALREADY_REFUNDED", `Order "${order.orderId}" is already refunded`);
    }
    if (order.status !== "SETTLED") {
      throw new LedgerHttpError(
        409,
        "INVALID_ORDER_STATE",
        `Only SETTLED orders can be refunded (current status: ${order.status})`
      );
    }
    const reason = input.reason.trim() || "operator_refund";
    const actor = input.actor.trim() || "operator";

    this.commitWal("ORDER_REFUNDED", nowMs, {
      orderId: order.orderId,
      reason,
      actor,
    });

    return { ...order };
  }

  reconcile(
    externalReceipts: readonly ExternalReceipt[],
    windowDays: number = this.config.reconcileWindowDays,
    nowMs: number = Date.now()
  ): ReconciliationReport {
    this.sweepExpiredReservations(nowMs);
    const views: LedgerOrderView[] = Array.from(this.orders.values()).map((o) => ({
      orderId: o.orderId,
      status: o.status,
      memoHash: o.memoHash,
      amountMinor: o.amountMinor,
      currency: o.currency,
      ...(o.externalRef !== undefined ? { externalRef: o.externalRef } : {}),
      createdAt: o.createdAt,
      ...(o.settledAt !== undefined ? { settledAt: o.settledAt } : {}),
      ...(o.refundedAt !== undefined ? { refundedAt: o.refundedAt } : {}),
    }));

    const report = reconcileWindow(views, externalReceipts, windowDays, nowMs);
    this.commitWal("RECONCILIATION_RUN", nowMs, { report });
    return report;
  }

  listInventory(): readonly CatalogItem[] {
    this.sweepExpiredReservations();
    return Array.from(this.catalog.values()).map((item) => ({ ...item }));
  }

  listOrders(): readonly LedgerOrder[] {
    this.sweepExpiredReservations();
    return Array.from(this.orders.values())
      .map((order) => ({ ...order }))
      .sort((a, b) => b.createdAt.localeCompare(a.createdAt));
  }

  verifyAudit(): AuditVerifyResult & { readonly walRecords: number; readonly persistentWal: boolean } {
    const auditRes = this.audit.verify();
    const walRecords = this.wal.readAll().length;
    return {
      ...auditRes,
      walRecords,
      persistentWal: this.wal.persistent,
    };
  }
}
