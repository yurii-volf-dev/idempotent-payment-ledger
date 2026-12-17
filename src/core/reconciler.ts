export interface LedgerOrderView {
  readonly orderId: string;
  readonly status: "RESERVED" | "SETTLED" | "EXPIRED" | "REFUNDED";
  readonly memoHash: string;
  readonly amountMinor: number;
  readonly currency: string;
  readonly externalRef?: string;
  readonly createdAt: string;
  readonly settledAt?: string;
  readonly refundedAt?: string;
}

export interface ExternalReceipt {
  readonly externalRef: string;
  readonly orderId: string;
  readonly memoHash: string;
  readonly amountMinor: number;
  readonly currency: string;
  readonly settledAt: string;
}

export type ReconciliationDiscrepancyKind =
  | "missing_external"
  | "orphan_external"
  | "amount_mismatch";

export interface ReconciliationDiscrepancy {
  readonly kind: ReconciliationDiscrepancyKind;
  readonly orderId: string;
  readonly reason: string;
  readonly ledgerAmountMinor?: number;
  readonly externalAmountMinor?: number;
  readonly externalRef?: string;
}

export interface ReconciliationReport {
  readonly windowDays: number;
  readonly evaluatedFromIso: string;
  readonly evaluatedToIso: string;
  readonly summary: {
    readonly settledOrdersCount: number;
    readonly refundedOrdersCount: number;
    readonly externalReceiptsCount: number;
    readonly matchedCount: number;
    readonly missingExternalCount: number;
    readonly orphanExternalCount: number;
    readonly amountMismatchCount: number;
    readonly discrepancyCount: number;
    readonly grossSettledMinor: number;
    readonly totalRefundedMinor: number;
    readonly netTreasuryMinor: number;
  };
  readonly discrepancies: readonly ReconciliationDiscrepancy[];
}

function inWindow(isoTs: string | undefined, fromMs: number, toMs: number): boolean {
  if (!isoTs) {
    return false;
  }
  const ms = Date.parse(isoTs);
  return Number.isFinite(ms) && ms >= fromMs && ms <= toMs;
}

/**
 * Reconciles ledger orders against external bank/PSP/on-chain settlement receipts within a rolling N-day window.
 */
export function reconcileWindow(
  orders: readonly LedgerOrderView[],
  externalReceipts: readonly ExternalReceipt[],
  windowDays = 7,
  nowMs: number = Date.now()
): ReconciliationReport {
  const safeDays = Math.max(1, Math.floor(windowDays));
  const fromMs = nowMs - safeDays * 86_400_000;

  const ordersById = new Map<string, LedgerOrderView>();
  for (const order of orders) {
    ordersById.set(order.orderId, order);
  }

  const externalByOrderId = new Map<string, ExternalReceipt>();
  const windowReceipts = externalReceipts.filter((rec) => inWindow(rec.settledAt, fromMs, nowMs));
  for (const rec of windowReceipts) {
    externalByOrderId.set(rec.orderId, rec);
  }

  let settledOrdersCount = 0;
  let refundedOrdersCount = 0;
  let matchedCount = 0;
  let missingExternalCount = 0;
  let orphanExternalCount = 0;
  let amountMismatchCount = 0;
  let grossSettledMinor = 0;
  let totalRefundedMinor = 0;

  const discrepancies: ReconciliationDiscrepancy[] = [];

  for (const order of orders) {
    if (order.status === "SETTLED" && inWindow(order.settledAt ?? order.createdAt, fromMs, nowMs)) {
      settledOrdersCount += 1;
      grossSettledMinor += order.amountMinor;

      const ext = externalByOrderId.get(order.orderId);
      if (!ext) {
        missingExternalCount += 1;
        discrepancies.push({
          kind: "missing_external",
          orderId: order.orderId,
          reason: `Settled order ${order.orderId} has no matching external receipt in window`,
          ledgerAmountMinor: order.amountMinor,
          ...(order.externalRef !== undefined ? { externalRef: order.externalRef } : {}),
        });
        continue;
      }

      if (
        ext.amountMinor !== order.amountMinor ||
        ext.currency !== order.currency ||
        ext.memoHash !== order.memoHash
      ) {
        amountMismatchCount += 1;
        discrepancies.push({
          kind: "amount_mismatch",
          orderId: order.orderId,
          reason: `External receipt mismatch for order ${order.orderId}`,
          ledgerAmountMinor: order.amountMinor,
          externalAmountMinor: ext.amountMinor,
          externalRef: ext.externalRef,
        });
        continue;
      }

      matchedCount += 1;
    } else if (
      order.status === "REFUNDED" &&
      inWindow(order.refundedAt ?? order.settledAt ?? order.createdAt, fromMs, nowMs)
    ) {
      refundedOrdersCount += 1;
      grossSettledMinor += order.amountMinor;
      totalRefundedMinor += order.amountMinor;
    }
  }

  for (const ext of windowReceipts) {
    const ledgerOrder = ordersById.get(ext.orderId);
    if (!ledgerOrder || (ledgerOrder.status !== "SETTLED" && ledgerOrder.status !== "REFUNDED")) {
      orphanExternalCount += 1;
      discrepancies.push({
        kind: "orphan_external",
        orderId: ext.orderId,
        reason: `External receipt ${ext.externalRef} references unsettled or unknown order ${ext.orderId}`,
        externalAmountMinor: ext.amountMinor,
        externalRef: ext.externalRef,
      });
    }
  }

  return {
    windowDays: safeDays,
    evaluatedFromIso: new Date(fromMs).toISOString(),
    evaluatedToIso: new Date(nowMs).toISOString(),
    summary: {
      settledOrdersCount,
      refundedOrdersCount,
      externalReceiptsCount: windowReceipts.length,
      matchedCount,
      missingExternalCount,
      orphanExternalCount,
      amountMismatchCount,
      discrepancyCount: discrepancies.length,
      grossSettledMinor,
      totalRefundedMinor,
      netTreasuryMinor: grossSettledMinor - totalRefundedMinor,
    },
    discrepancies,
  };
}
