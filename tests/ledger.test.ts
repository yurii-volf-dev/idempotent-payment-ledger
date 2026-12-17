import test, { after } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { LedgerHttpError, PaymentLedger } from "../src/core/ledger.js";
import { reconcileWindow, type ExternalReceipt, type LedgerOrderView } from "../src/core/reconciler.js";
import {
  createEd25519TestKeyPair,
  createWebhookSignatureHeader,
  signEd25519OwnershipProof,
  verifyQuoteSignature,
  verifyWebhookSignature,
} from "../src/security/proofs.js";

const tempDirs: string[] = [];

after(() => {
  for (const dir of tempDirs) {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("Quotes enforce HMAC lock, expiry, and atomic inventory exhaustion with TTL sweep release", () => {
  const baseNow = 1_760_000_000_000;
  const ledger = new PaymentLedger({
    quoteTtlMs: 10_000,
    proofWindowMs: 60_000,
    quoteSigningSecret: "test-quote-secret",
  });

  const quote1 = ledger.issueQuote({ buyerId: "buyer-a", skuId: "sku-genesis-pass", quantity: 2 }, baseNow);
  assert.equal(quote1.amountMinor, 50_000);
  assert.equal(verifyQuoteSignature("test-quote-secret", quote1.memoHash, quote1.quoteSignature), true);
  assert.equal(verifyQuoteSignature("wrong-secret", quote1.memoHash, quote1.quoteSignature), false);

  const quoteExpired = ledger.issueQuote({ buyerId: "buyer-b", skuId: "sku-pro-seat", quantity: 1 }, baseNow);
  assert.throws(
    () =>
      ledger.reserveOrder(
        { idempotencyKey: "k-exp", quoteId: quoteExpired.quoteId, buyerId: "buyer-b" },
        baseNow + 15_000
      ),
    (err: unknown) => err instanceof LedgerHttpError && err.code === "QUOTE_EXPIRED"
  );

  // Reserve 2 of 3 units of sku-genesis-pass -> only 1 remains
  const quoteLive = ledger.issueQuote({ buyerId: "buyer-a", skuId: "sku-genesis-pass", quantity: 2 }, baseNow + 20_000);
  const res1 = ledger.reserveOrder(
    { idempotencyKey: "idem-gen-1", quoteId: quoteLive.quoteId, buyerId: "buyer-a" },
    baseNow + 20_000
  );
  assert.equal(res1.replayed, false);

  // Requesting 2 more fails immediately while 2 are locked
  assert.throws(
    () => ledger.issueQuote({ buyerId: "buyer-c", skuId: "sku-genesis-pass", quantity: 2 }, baseNow + 21_000),
    (err: unknown) => err instanceof LedgerHttpError && err.code === "INSUFFICIENT_INVENTORY"
  );

  // Exact idempotent replay returns original order without decrementing inventory again
  const replay = ledger.reserveOrder(
    { idempotencyKey: "idem-gen-1", quoteId: quoteLive.quoteId, buyerId: "buyer-a" },
    baseNow + 22_000
  );
  assert.equal(replay.replayed, true);
  assert.equal(replay.order.orderId, res1.order.orderId);

  // Reusing same Idempotency-Key with altered buyer throws 409 IDEMPOTENCY_CONFLICT
  assert.throws(
    () =>
      ledger.reserveOrder(
        { idempotencyKey: "idem-gen-1", quoteId: quoteLive.quoteId, buyerId: "buyer-other" },
        baseNow + 23_000
      ),
    (err: unknown) => err instanceof LedgerHttpError && err.statusCode === 409
  );

  // Sweep after quote TTL releases the locked 2 units back to available capacity (3)
  const expiredCount = ledger.sweepExpiredReservations(baseNow + 35_000);
  assert.equal(expiredCount, 1);
  const passItem = ledger.listInventory().find((i) => i.skuId === "sku-genesis-pass");
  assert.equal(passItem?.available, 3);
  assert.equal(passItem?.reserved, 0);
});

test("Ed25519 wallet ownership proof and Stripe-style HMAC webhook verifier reject tampering & replays", () => {
  const now = 1_760_000_000_000;
  const kp = createEd25519TestKeyPair();
  const ledger = new PaymentLedger({
    quoteTtlMs: 300_000,
    proofWindowMs: 60_000,
    webhookSigningSecret: "whsec_test_secret",
  });

  const q1 = ledger.issueQuote({ buyerId: "wallet-buyer", skuId: "sku-pro-seat", quantity: 1 }, now);
  const q2 = ledger.issueQuote({ buyerId: "wallet-buyer", skuId: "sku-pro-seat", quantity: 1 }, now);

  const msg1 = `Authorize order reservation for ${q1.quoteId} (${q1.memoHash})`;
  const validProof = {
    publicKeyPem: kp.publicKeyPem,
    message: msg1,
    signatureBase64: signEd25519OwnershipProof(kp.privateKeyPem, msg1),
    issuedAtMs: now,
    nonce: "nonce-unique-001",
  };

  // Binding mismatch against wrong quote is rejected
  assert.throws(
    () =>
      ledger.reserveOrder(
        { idempotencyKey: "idem-mismatch", quoteId: q2.quoteId, buyerId: "wallet-buyer", walletProof: validProof },
        now
      ),
    (err: unknown) => err instanceof LedgerHttpError && err.code === "PROOF_MESSAGE_MISMATCH"
  );

  // Stale timestamp outside replay window is rejected
  assert.throws(
    () =>
      ledger.reserveOrder(
        {
          idempotencyKey: "idem-stale-proof",
          quoteId: q1.quoteId,
          buyerId: "wallet-buyer",
          walletProof: { ...validProof, issuedAtMs: now - 120_000, nonce: "nonce-stale" },
        },
        now
      ),
    (err: unknown) => err instanceof LedgerHttpError && err.code === "INVALID_WALLET_PROOF"
  );

  // Valid proof succeeds cleanly
  const reserved = ledger.reserveOrder(
    { idempotencyKey: "idem-valid-ed25519", quoteId: q1.quoteId, buyerId: "wallet-buyer", walletProof: validProof },
    now + 1000
  );
  assert.equal(reserved.order.status, "RESERVED");

  // Reusing the same Ed25519 nonce on another quote fails with PROOF_NONCE_REPLAYED
  assert.throws(
    () =>
      ledger.reserveOrder(
        {
          idempotencyKey: "idem-nonce-replay",
          quoteId: q2.quoteId,
          buyerId: "wallet-buyer",
          walletProof: {
            publicKeyPem: kp.publicKeyPem,
            message: `Authorize ${q2.quoteId}`,
            signatureBase64: signEd25519OwnershipProof(kp.privateKeyPem, `Authorize ${q2.quoteId}`),
            issuedAtMs: now + 1000,
            nonce: "nonce-unique-001",
          },
        },
        now + 1000
      ),
    (err: unknown) => err instanceof LedgerHttpError && err.code === "PROOF_NONCE_REPLAYED"
  );

  // Stripe-style webhook HMAC verification
  const rawBody = JSON.stringify({ orderId: reserved.order.orderId, amountMinor: q1.amountMinor });
  const tsSec = Math.floor(now / 1000);
  const header = createWebhookSignatureHeader("whsec_test_secret", rawBody, tsSec);

  assert.equal(verifyWebhookSignature("whsec_test_secret", rawBody, header, 300, now).valid, true);
  assert.equal(verifyWebhookSignature("whsec_test_secret", rawBody + " ", header, 300, now).valid, false);
  assert.equal(verifyWebhookSignature("whsec_test_secret", rawBody, header, 300, now + 400_000).valid, false);
});

test("FileWriteAheadLog enables exact crash recovery and detects single-byte corruption", () => {
  const dir = mkdtempSync(join(tmpdir(), "ledger-wal-test-"));
  tempDirs.push(dir);
  const walPath = join(dir, "ledger.wal.ndjson");

  const ledgerA = new PaymentLedger({ walPath, quoteTtlMs: 300_000 });
  const quote = ledgerA.issueQuote({ buyerId: "cust_1", skuId: "sku-gpu-pack", quantity: 2 });
  const reserved = ledgerA.reserveOrder({
    idempotencyKey: "crash-idem-1",
    quoteId: quote.quoteId,
    buyerId: "cust_1",
  });
  ledgerA.settleOrder({
    orderId: reserved.order.orderId,
    memoHash: quote.memoHash,
    amountMinor: quote.amountMinor,
    currency: quote.currency,
    externalRef: "stripe_pi_123",
  });
  const tipBeforeCrash = ledgerA.verifyAudit();
  assert.equal(tipBeforeCrash.valid, true);

  // Simulate process restart against same WAL file
  const ledgerB = new PaymentLedger({ walPath, quoteTtlMs: 300_000 });
  const tipAfterRecovery = ledgerB.verifyAudit();
  assert.equal(tipAfterRecovery.valid, true);
  assert.equal(tipAfterRecovery.tipHash, tipBeforeCrash.tipHash);
  assert.equal(tipAfterRecovery.walRecords, tipBeforeCrash.walRecords);

  const recoveredGpu = ledgerB.listInventory().find((i) => i.skuId === "sku-gpu-pack");
  assert.equal(recoveredGpu?.sold, 2);
  assert.equal(recoveredGpu?.available, 3);

  // Idempotency survives crash recovery identically
  const postCrashReplay = ledgerB.reserveOrder({
    idempotencyKey: "crash-idem-1",
    quoteId: quote.quoteId,
    buyerId: "cust_1",
  });
  assert.equal(postCrashReplay.replayed, true);
  assert.equal(postCrashReplay.order.status, "SETTLED");

  // Tampering a byte in WAL must fail fast cleanly
  const corruptedContent = readFileSync(walPath, "utf8").replace("stripe_pi_123", "stripe_pi_999");
  writeFileSync(walPath, corruptedContent, "utf8");
  assert.throws(() => new PaymentLedger({ walPath }), /WAL corruption/);
});

test("reconcileWindow identifies matched, missing_external, orphan_external, and amount_mismatch within 7-day window", () => {
  const now = Date.parse("2026-12-17T12:00:00.000Z");
  const within = "2026-12-16T10:00:00.000Z";
  const stale = "2026-11-01T10:00:00.000Z";

  const orders: LedgerOrderView[] = [
    { orderId: "ord_1", status: "SETTLED", memoHash: "m1", amountMinor: 4900, currency: "USD", createdAt: within, settledAt: within },
    { orderId: "ord_2", status: "SETTLED", memoHash: "m2", amountMinor: 12500, currency: "USD", createdAt: within, settledAt: within },
    { orderId: "ord_3", status: "SETTLED", memoHash: "m3", amountMinor: 25000, currency: "USD", createdAt: within, settledAt: within },
    { orderId: "ord_4_refunded", status: "REFUNDED", memoHash: "m4", amountMinor: 4900, currency: "USD", createdAt: within, settledAt: within, refundedAt: within },
    { orderId: "ord_old", status: "SETTLED", memoHash: "mold", amountMinor: 9999, currency: "USD", createdAt: stale, settledAt: stale },
  ];

  const externalReceipts: ExternalReceipt[] = [
    { externalRef: "ext_1", orderId: "ord_1", memoHash: "m1", amountMinor: 4900, currency: "USD", settledAt: within },
    // ord_2 missing external receipt!
    { externalRef: "ext_3", orderId: "ord_3", memoHash: "m3", amountMinor: 24000, currency: "USD", settledAt: within }, // mismatch!
    { externalRef: "ext_orphan", orderId: "ord_unknown", memoHash: "mx", amountMinor: 1000, currency: "USD", settledAt: within },
  ];

  const report = reconcileWindow(orders, externalReceipts, 7, now);
  assert.equal(report.summary.settledOrdersCount, 3);
  assert.equal(report.summary.refundedOrdersCount, 1);
  assert.equal(report.summary.matchedCount, 1);
  assert.equal(report.summary.missingExternalCount, 1);
  assert.equal(report.summary.amountMismatchCount, 1);
  assert.equal(report.summary.orphanExternalCount, 1);
  assert.equal(report.summary.discrepancyCount, 3);
  assert.equal(report.summary.grossSettledMinor, 4900 + 12500 + 25000 + 4900);
  assert.equal(report.summary.totalRefundedMinor, 4900);
  assert.equal(report.summary.netTreasuryMinor, 42400);
});
