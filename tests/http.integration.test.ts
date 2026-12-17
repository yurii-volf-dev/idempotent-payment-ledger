import test, { after, before } from "node:test";
import assert from "node:assert/strict";
import { type AddressInfo } from "node:net";
import { createLedgerServer, type LedgerServerContext } from "../src/server.js";
import { createWebhookSignatureHeader } from "../src/security/proofs.js";

const OP_KEY = "test-op-key";
const WEBHOOK_SECRET = "test-wh-secret";
let ctx: LedgerServerContext;
let baseUrl = "";

before(async () => {
  ctx = createLedgerServer({
    config: {
      host: "127.0.0.1",
      port: 0,
      operatorApiKey: OP_KEY,
      quoteSigningSecret: "test-q-secret",
      webhookSigningSecret: WEBHOOK_SECRET,
      quoteTtlMs: 300_000,
      proofWindowMs: 300_000,
      reconcileWindowDays: 7,
      walPath: "",
      rateLimitMax: 200,
      rateLimitWindowMs: 60_000,
    },
  });

  await new Promise<void>((resolve) => {
    ctx.server.listen(0, "127.0.0.1", () => {
      const addr = ctx.server.address() as AddressInfo;
      baseUrl = `http://127.0.0.1:${addr.port}`;
      resolve();
    });
  });
});

after(async () => {
  await new Promise<void>((resolve, reject) => {
    ctx.server.close((err) => (err ? reject(err) : resolve()));
  });
});

test("HTTP Workbench UI, security headers, health, and inventory load cleanly", async () => {
  const uiRes = await fetch(`${baseUrl}/`);
  assert.equal(uiRes.status, 200);
  assert.equal(uiRes.headers.get("x-frame-options"), "DENY");
  assert.equal(uiRes.headers.get("x-content-type-options"), "nosniff");
  const html = await uiRes.text();
  assert.ok(html.includes("Idempotent Payment Ledger &amp; Reconciler"));

  const healthRes = await fetch(`${baseUrl}/health`);
  assert.equal(healthRes.status, 200);
  const health = (await healthRes.json()) as { status: string; auditValid: boolean };
  assert.equal(health.status, "ok");
  assert.equal(health.auditValid, true);

  const invRes = await fetch(`${baseUrl}/api/inventory`);
  assert.equal(invRes.status, 200);
  const inv = (await invRes.json()) as { items: Array<{ skuId: string }> };
  assert.equal(inv.items.length, 3);
});

test("End-to-end quote -> idempotent reserve -> HMAC webhook settlement -> refund -> reconcile -> audit", async () => {
  const quoteRes = await fetch(`${baseUrl}/api/quotes`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ buyerId: "acct_http_1", skuId: "sku-pro-seat", quantity: 2 }),
  });
  assert.equal(quoteRes.status, 201);
  const quote = (await quoteRes.json()) as {
    quoteId: string;
    memoHash: string;
    amountMinor: number;
    currency: string;
  };
  assert.equal(quote.amountMinor, 9800);

  // Reserve
  const res1 = await fetch(`${baseUrl}/api/orders/reserve`, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      "Idempotency-Key": "http-idem-100",
    },
    body: JSON.stringify({ quoteId: quote.quoteId, buyerId: "acct_http_1" }),
  });
  assert.equal(res1.status, 201);
  const order1 = (await res1.json()) as { replayed: boolean; order: { orderId: string; status: string } };
  assert.equal(order1.replayed, false);
  assert.equal(order1.order.status, "RESERVED");

  // Exact retry returns 200 replayed=true
  const resReplay = await fetch(`${baseUrl}/api/orders/reserve`, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      "Idempotency-Key": "http-idem-100",
    },
    body: JSON.stringify({ quoteId: quote.quoteId, buyerId: "acct_http_1" }),
  });
  assert.equal(resReplay.status, 200);
  const orderReplay = (await resReplay.json()) as { replayed: boolean; order: { orderId: string } };
  assert.equal(orderReplay.replayed, true);
  assert.equal(orderReplay.order.orderId, order1.order.orderId);

  // Different buyer on same key -> 409 IDEMPOTENCY_CONFLICT
  const resConflict = await fetch(`${baseUrl}/api/orders/reserve`, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      "Idempotency-Key": "http-idem-100",
    },
    body: JSON.stringify({ quoteId: quote.quoteId, buyerId: "acct_attacker" }),
  });
  assert.equal(resConflict.status, 409);

  // Unsigned webhook rejected with 401
  const settlePayload = JSON.stringify({
    orderId: order1.order.orderId,
    memoHash: quote.memoHash,
    amountMinor: quote.amountMinor,
    currency: quote.currency,
    externalRef: "wh_tx_http_001",
  });
  const unauthWh = await fetch(`${baseUrl}/api/webhooks/settlement`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: settlePayload,
  });
  assert.equal(unauthWh.status, 401);

  // Signed webhook settles cleanly -> 200
  const sigHeader = createWebhookSignatureHeader(WEBHOOK_SECRET, settlePayload);
  const settleRes = await fetch(`${baseUrl}/api/webhooks/settlement`, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      "X-Webhook-Signature": sigHeader,
    },
    body: settlePayload,
  });
  assert.equal(settleRes.status, 200);
  const settled = (await settleRes.json()) as {
    replayed: boolean;
    order: { status: string; settledAt: string };
  };
  assert.equal(settled.replayed, false);
  assert.equal(settled.order.status, "SETTLED");

  // Reconcile requires operator API key
  const recUnauth = await fetch(`${baseUrl}/api/reconcile`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ externalReceipts: [], windowDays: 7 }),
  });
  assert.equal(recUnauth.status, 401);

  const recOk = await fetch(`${baseUrl}/api/reconcile`, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      "X-API-Key": OP_KEY,
    },
    body: JSON.stringify({
      windowDays: 7,
      externalReceipts: [
        {
          externalRef: "wh_tx_http_001",
          orderId: order1.order.orderId,
          memoHash: quote.memoHash,
          amountMinor: quote.amountMinor,
          currency: quote.currency,
          settledAt: settled.order.settledAt,
        },
      ],
    }),
  });
  assert.equal(recOk.status, 200);
  const rep = (await recOk.json()) as {
    summary: { matchedCount: number; discrepancyCount: number; netTreasuryMinor: number };
  };
  assert.equal(rep.summary.matchedCount, 1);
  assert.equal(rep.summary.discrepancyCount, 0);
  assert.equal(rep.summary.netTreasuryMinor, 9800);

  // Refund flow requires auth and rejects duplicate refund
  const refUnauth = await fetch(`${baseUrl}/api/orders/${order1.order.orderId}/refund`, {
    method: "POST",
  });
  assert.equal(refUnauth.status, 401);

  const refOk = await fetch(`${baseUrl}/api/orders/${order1.order.orderId}/refund`, {
    method: "POST",
    headers: { "Content-Type": "application/json", Authorization: `Bearer ${OP_KEY}` },
    body: JSON.stringify({ reason: "customer_request", actor: "support-lead" }),
  });
  assert.equal(refOk.status, 200);

  const refDup = await fetch(`${baseUrl}/api/orders/${order1.order.orderId}/refund`, {
    method: "POST",
    headers: { "Content-Type": "application/json", "X-API-Key": OP_KEY },
    body: JSON.stringify({ reason: "duplicate" }),
  });
  assert.equal(refDup.status, 409);

  // Audit chain still cryptographically valid
  const auditRes = await fetch(`${baseUrl}/api/audit/verify`);
  assert.equal(auditRes.status, 200);
  const audit = (await auditRes.json()) as { valid: boolean; entries: number };
  assert.equal(audit.valid, true);
  assert.ok(audit.entries >= 6);
});
