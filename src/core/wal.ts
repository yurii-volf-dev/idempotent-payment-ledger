import { closeSync, existsSync, fsyncSync, mkdirSync, openSync, readFileSync, writeSync } from "node:fs";
import { dirname } from "node:path";
import { canonicalStringify, sha256Hex } from "../security/proofs.js";

export interface WalRecord {
  readonly seq: number;
  readonly op: string;
  readonly timestamp: string;
  readonly data: Readonly<Record<string, unknown>>;
  readonly checksum: string;
}

export interface WriteAheadLog {
  readonly persistent: boolean;
  readonly pathLabel: string;
  append(op: string, timestamp: string, data: Readonly<Record<string, unknown>>): WalRecord;
  readAll(): readonly WalRecord[];
}

function computeWalChecksum(
  seq: number,
  op: string,
  timestamp: string,
  data: Readonly<Record<string, unknown>>
): string {
  return sha256Hex(canonicalStringify({ seq, op, timestamp, data }));
}

function validateWalRecord(raw: unknown, expectedSeq: number): WalRecord {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    throw new Error(`WAL corruption at seq ${expectedSeq}: record must be an object`);
  }
  const obj = raw as Record<string, unknown>;
  const seq = obj["seq"];
  const op = obj["op"];
  const timestamp = obj["timestamp"];
  const data = obj["data"];
  const checksum = obj["checksum"];

  if (
    typeof seq !== "number" ||
    seq !== expectedSeq ||
    typeof op !== "string" ||
    typeof timestamp !== "string" ||
    !data ||
    typeof data !== "object" ||
    Array.isArray(data) ||
    typeof checksum !== "string"
  ) {
    throw new Error(`WAL corruption at seq ${expectedSeq}: malformed record schema`);
  }

  const typedData = data as Readonly<Record<string, unknown>>;
  const expectedChecksum = computeWalChecksum(seq, op, timestamp, typedData);
  if (checksum !== expectedChecksum) {
    throw new Error(`WAL corruption at seq ${expectedSeq}: SHA-256 checksum mismatch`);
  }

  return {
    seq,
    op,
    timestamp,
    data: typedData,
    checksum,
  };
}

/**
 * In-memory Write-Ahead Log implementation for stateless testing and ephemeral runs.
 */
export class MemoryWriteAheadLog implements WriteAheadLog {
  readonly persistent = false;
  readonly pathLabel = "memory";
  private readonly records: WalRecord[] = [];

  append(op: string, timestamp: string, data: Readonly<Record<string, unknown>>): WalRecord {
    const seq = this.records.length;
    const record: WalRecord = {
      seq,
      op,
      timestamp,
      data,
      checksum: computeWalChecksum(seq, op, timestamp, data),
    };
    this.records.push(record);
    return record;
  }

  readAll(): readonly WalRecord[] {
    return this.records.map((rec, idx) => validateWalRecord(rec, idx));
  }
}

/**
 * Crash-safe append-only NDJSON Write-Ahead Log calling fsync() on every commit and
 * verifying per-line SHA-256 checksums on startup recovery.
 */
export class FileWriteAheadLog implements WriteAheadLog {
  readonly persistent = true;
  readonly pathLabel: string;
  private nextSeq = 0;

  constructor(filePath: string) {
    this.pathLabel = filePath;
    mkdirSync(dirname(filePath), { recursive: true });
    if (existsSync(filePath)) {
      const existing = this.readAll();
      this.nextSeq = existing.length;
    }
  }

  append(op: string, timestamp: string, data: Readonly<Record<string, unknown>>): WalRecord {
    const seq = this.nextSeq;
    const record: WalRecord = {
      seq,
      op,
      timestamp,
      data,
      checksum: computeWalChecksum(seq, op, timestamp, data),
    };
    const fd = openSync(this.pathLabel, "a");
    try {
      writeSync(fd, `${JSON.stringify(record)}\n`, undefined, "utf8");
      fsyncSync(fd);
    } finally {
      closeSync(fd);
    }
    this.nextSeq += 1;
    return record;
  }

  readAll(): readonly WalRecord[] {
    if (!existsSync(this.pathLabel)) {
      return [];
    }
    const content = readFileSync(this.pathLabel, "utf8");
    const lines = content
      .split("\n")
      .map((line) => line.trim())
      .filter((line) => line.length > 0);

    return lines.map((line, idx) => {
      let parsed: unknown;
      try {
        parsed = JSON.parse(line);
      } catch {
        throw new Error(`WAL corruption at line ${idx + 1}: invalid JSON`);
      }
      return validateWalRecord(parsed, idx);
    });
  }
}
