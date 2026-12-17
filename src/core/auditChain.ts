import { canonicalStringify, sha256Hex } from "../security/proofs.js";

export type AuditEventType =
  | "CATALOG_SEEDED"
  | "QUOTE_ISSUED"
  | "ORDER_RESERVED"
  | "RESERVATION_EXPIRED"
  | "ORDER_SETTLED"
  | "ORDER_REFUNDED"
  | "RECONCILIATION_RUN";

export interface AuditEntry {
  readonly seq: number;
  readonly timestamp: string;
  readonly type: AuditEventType;
  readonly actor: string;
  readonly entityId: string;
  readonly details: Readonly<Record<string, unknown>>;
  readonly prevHash: string;
  readonly entryHash: string;
}

export interface AuditVerifyResult {
  readonly valid: boolean;
  readonly entries: number;
  readonly tipHash: string;
  readonly reason: string;
  readonly brokenSeq?: number;
}

const GENESIS_HASH = "0".repeat(64);

function hashAuditBody(
  seq: number,
  timestamp: string,
  type: AuditEventType,
  actor: string,
  entityId: string,
  details: Readonly<Record<string, unknown>>,
  prevHash: string
): string {
  return sha256Hex(
    canonicalStringify({
      seq,
      timestamp,
      type,
      actor,
      entityId,
      details,
      prevHash,
    })
  );
}

/**
 * Tamper-evident SHA-256 hash-chained audit journal tracking every ledger state transition.
 */
export class AuditChain {
  private readonly entries: AuditEntry[] = [];

  append(
    type: AuditEventType,
    actor: string,
    entityId: string,
    details: Readonly<Record<string, unknown>>,
    timestamp: string = new Date().toISOString()
  ): AuditEntry {
    const prev = this.entries[this.entries.length - 1];
    const seq = this.entries.length;
    const prevHash = prev ? prev.entryHash : GENESIS_HASH;
    const entryHash = hashAuditBody(seq, timestamp, type, actor, entityId, details, prevHash);

    const entry: AuditEntry = {
      seq,
      timestamp,
      type,
      actor,
      entityId,
      details,
      prevHash,
      entryHash,
    };
    this.entries.push(entry);
    return entry;
  }

  list(): readonly AuditEntry[] {
    return [...this.entries];
  }

  verify(): AuditVerifyResult {
    let expectedPrev = GENESIS_HASH;

    for (let i = 0; i < this.entries.length; i += 1) {
      const entry = this.entries[i];
      if (!entry) {
        continue;
      }
      if (entry.seq !== i || entry.prevHash !== expectedPrev) {
        return {
          valid: false,
          entries: this.entries.length,
          tipHash: this.entries[this.entries.length - 1]?.entryHash ?? GENESIS_HASH,
          reason: `Hash chain link broken at seq ${i}`,
          brokenSeq: i,
        };
      }
      const recomputed = hashAuditBody(
        entry.seq,
        entry.timestamp,
        entry.type,
        entry.actor,
        entry.entityId,
        entry.details,
        entry.prevHash
      );
      if (recomputed !== entry.entryHash) {
        return {
          valid: false,
          entries: this.entries.length,
          tipHash: this.entries[this.entries.length - 1]?.entryHash ?? GENESIS_HASH,
          reason: `Hash digest mismatch at seq ${i}`,
          brokenSeq: i,
        };
      }
      expectedPrev = entry.entryHash;
    }

    return {
      valid: true,
      entries: this.entries.length,
      tipHash: expectedPrev,
      reason: "SHA-256 audit hash chain verified",
    };
  }
}
