# Idempotent Payment Ledger & Reconciler

[![CI](https://img.shields.io/badge/CI-GitHub%20Actions-2088FF?logo=githubactions&logoColor=white)](.github/workflows/ci.yml)
[![Node.js](https://img.shields.io/badge/Node.js-24%20ESM-339933?logo=nodedotjs&logoColor=white)](package.json)
[![TypeScript](https://img.shields.io/badge/TypeScript-5.8%20Strict-3178C6?logo=typescript&logoColor=white)](tsconfig.json)
[![Runtime Deps](https://img.shields.io/badge/Runtime%20Dependencies-0-0F766E)](package.json)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

A **zero-runtime-dependency Financial Payment Reservation, Webhook Settlement & Treasury Reconciliation Engine** in strict TypeScript & Node.js v24. Unifies **server-locked HMAC quotes**, **HTTP `Idempotency-Key` locks**, **Ed25519 wallet ownership proofs**, **Stripe-style HMAC-SHA256 webhook verification**, a **crash-safe `fsync` SHA-256 Write-Ahead Log (WAL)**, and a **7-day rolling treasury reconciler** with an interactive Workbench UI.

---

## Architecture

```mermaid
flowchart TD
    Q["POST /api/quotes"] --> SIGN["Server-Locked Price & MemoHash<br/>(HMAC-SHA256 + TTL)"]
    R["POST /api/orders/reserve<br/>(Idempotency-Key + Ed25519 Proof)"] --> IDEM{"Same Key &<br/>Fingerprint?"}
    IDEM -->|Replay| REP["200 Exact Order Returned<br/>(0 Double Decrements)"]
    IDEM -->|Mismatch| C409["409 IDEMPOTENCY_CONFLICT"]
    IDEM -->|Fresh| INV["Atomic Capacity Reserve<br/>+ fsync SHA-256 WAL + Audit Chain"]
    W["POST /api/webhooks/settlement<br/>(X-Webhook-Signature: t=...,v1=...)"] --> HMAC{"HMAC-SHA256<br/>& Replay Window?"}
    HMAC -->|Invalid / Stale| U401["401 Rejected"]
    HMAC -->|Valid| MEMO{"memoHash &<br/>amountMinor Match?"}
    MEMO -->|Yes| SET["SETTLED + WAL Commit<br/>+ Audit Chain Entry"]
    REC["POST /api/reconcile"] --> RPT["7-Day Treasury Reconciler<br/>(matched / missing / orphan / mismatch)"]
```

---

## Financial & Security Controls

| Control | Behavior | Source |
|---|---|---|
| **Server-Locked Quotes & Memo Hashes** | Locks SKU price, currency, buyer, and expiration behind canonical SHA-256 `memoHash` + HMAC-SHA256 signature verification. | [`src/core/ledger.ts`](src/core/ledger.ts) |
| **Idempotency-Key Lock & Conflict Guard** | Returns identical cached reservations safely on retries (`200 replayed=true`) while rejecting reused keys with mutated parameters (`409`). | [`src/core/ledger.ts`](src/core/ledger.ts) |
| **Ed25519 Ownership & Anti-Replay Window** | Verifies native Node `crypto.verify` Ed25519 signatures bound to quote IDs/memos within configurable TTL windows and single-use nonces. | [`src/security/proofs.ts`](src/security/proofs.ts) |
| **Stripe-Style Webhook Verifier** | Validates `t=<sec>,v1=<hex>` over raw wire payloads using constant-time `timingSafeEqual` and strict timestamp tolerance windows. | [`src/security/proofs.ts`](src/security/proofs.ts) |
| **Crash-Safe WAL & Hash-Chained Audit** | Persists checksummed NDJSON WAL records (`fsync`) so crashed ledgers recover identical inventory, nonces, and SHA-256 audit tips. | [`src/core/wal.ts`](src/core/wal.ts), [`src/core/auditChain.ts`](src/core/auditChain.ts) |
| **7-Day Treasury Reconciler** | Classifies `matched`, `missing_external`, `orphan_external`, and `amount_mismatch` receipts and computes net settled minus refunded totals. | [`src/core/reconciler.ts`](src/core/reconciler.ts) |

---

## Quickstart

```bash
npm install
npm run typecheck
npm test
```

### Start Server & Ledger Workbench UI

```bash
cp .env.example .env
npm run build
npm start
# Open http://127.0.0.1:3336/
```

### Run Hardened Docker Container

```bash
docker compose up --build
```

---

## REST API Walkthrough (`curl`)

1. **Issue a server-locked quote for `sku-pro-seat`:**
   ```bash
   curl -s -X POST http://127.0.0.1:3336/api/quotes \
     -H "Content-Type: application/json" \
     -d '{"buyerId":"acct_acme","skuId":"sku-pro-seat","quantity":2}'
   ```

2. **Reserve inventory atomically with an `Idempotency-Key`:**
   ```bash
   curl -s -X POST http://127.0.0.1:3336/api/orders/reserve \
     -H "Content-Type: application/json" \
     -H "Idempotency-Key: checkout-acme-001" \
     -d '{"quoteId":"<QUOTE_ID>","buyerId":"acct_acme"}'
   ```

3. **Run 7-day reconciliation & verify SHA-256 audit integrity:**
   ```bash
   curl -s -X POST http://127.0.0.1:3336/api/reconcile \
     -H "X-API-Key: demo-operator-key-change-me" \
     -H "Content-Type: application/json" \
     -d '{"externalReceipts":[],"windowDays":7}'

   curl -s http://127.0.0.1:3336/api/audit/verify
   ```

---

Built by **Yurii Volf** · [yuriivolf.dev](https://yuriivolf.dev) · [yurii.volf.dev@gmail.com](mailto:yurii.volf.dev@gmail.com)
