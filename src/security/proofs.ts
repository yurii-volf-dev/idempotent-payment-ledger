import {
  createHash,
  createHmac,
  generateKeyPairSync,
  sign,
  timingSafeEqual,
  verify,
} from "node:crypto";

export interface Ed25519KeyPair {
  readonly publicKeyPem: string;
  readonly privateKeyPem: string;
}

export interface Ed25519OwnershipProof {
  readonly publicKeyPem: string;
  readonly message: string;
  readonly signatureBase64: string;
  readonly issuedAtMs: number;
  readonly nonce: string;
}

export interface ProofVerifyResult {
  readonly valid: boolean;
  readonly reason: string;
  readonly timestampSec?: number;
}

/**
 * Deterministic canonical JSON serializer sorting object keys lexicographically at every depth.
 */
export function canonicalStringify(value: unknown): string {
  if (value === null || typeof value !== "object") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => canonicalStringify(item)).join(",")}]`;
  }
  const obj = value as Record<string, unknown>;
  const keys = Object.keys(obj)
    .filter((k) => obj[k] !== undefined)
    .sort();
  const entries = keys.map((k) => `${JSON.stringify(k)}:${canonicalStringify(obj[k])}`);
  return `{${entries.join(",")}}`;
}

export function sha256Hex(value: string): string {
  return createHash("sha256").update(value, "utf8").digest("hex");
}

export function constantTimeHexEquals(a: string, b: string): boolean {
  if (!/^[a-f0-9]+$/i.test(a) || !/^[a-f0-9]+$/i.test(b) || a.length !== b.length) {
    return false;
  }
  return timingSafeEqual(Buffer.from(a.toLowerCase(), "utf8"), Buffer.from(b.toLowerCase(), "utf8"));
}

export function constantTimeTokenEquals(presented: string, expected: string): boolean {
  const hashA = createHash("sha256").update(presented, "utf8").digest();
  const hashB = createHash("sha256").update(expected, "utf8").digest();
  return timingSafeEqual(hashA, hashB);
}

/**
 * Signs a canonical quote memo hash using HMAC-SHA256.
 */
export function signQuoteMemo(secret: string, memoHash: string): string {
  return createHmac("sha256", secret).update(memoHash, "utf8").digest("hex");
}

/**
 * Verifies a server-issued quote HMAC signature in constant time.
 */
export function verifyQuoteSignature(secret: string, memoHash: string, signature: string): boolean {
  const expected = signQuoteMemo(secret, memoHash);
  return constantTimeHexEquals(expected, signature);
}

/**
 * Formats a Stripe-compatible `t=<sec>,v1=<hmac_sha256>` webhook signature header.
 */
export function createWebhookSignatureHeader(
  secret: string,
  rawBody: string,
  timestampSec: number = Math.floor(Date.now() / 1000)
): string {
  const signedPayload = `${timestampSec}.${rawBody}`;
  const sig = createHmac("sha256", secret).update(signedPayload, "utf8").digest("hex");
  return `t=${timestampSec},v1=${sig}`;
}

/**
 * Verifies a Stripe-compatible `t=...,v1=...` HMAC-SHA256 webhook signature and replay window.
 */
export function verifyWebhookSignature(
  secret: string,
  rawBody: string,
  signatureHeader: string,
  toleranceSec = 300,
  nowMs: number = Date.now()
): ProofVerifyResult {
  if (!signatureHeader.trim()) {
    return { valid: false, reason: "Missing X-Webhook-Signature header" };
  }

  let parsedTs: number | undefined;
  const signatures: string[] = [];

  for (const part of signatureHeader.split(",")) {
    const [rawKey, rawVal] = part.split("=", 2);
    const key = rawKey?.trim();
    const val = rawVal?.trim();
    if (!key || !val) {
      continue;
    }
    if (key === "t") {
      const ts = Number.parseInt(val, 10);
      if (Number.isFinite(ts) && ts > 0) {
        parsedTs = ts;
      }
    } else if (key === "v1") {
      signatures.push(val);
    }
  }

  if (parsedTs === undefined || signatures.length === 0) {
    return { valid: false, reason: "Malformed webhook signature header (expected t=...,v1=...)" };
  }

  const nowSec = Math.floor(nowMs / 1000);
  if (nowSec - parsedTs > toleranceSec) {
    return {
      valid: false,
      reason: `Webhook timestamp expired (${nowSec - parsedTs}s > ${toleranceSec}s window)`,
      timestampSec: parsedTs,
    };
  }
  if (parsedTs - nowSec > 30) {
    return {
      valid: false,
      reason: "Webhook timestamp is too far in the future",
      timestampSec: parsedTs,
    };
  }

  const expected = createHmac("sha256", secret)
    .update(`${parsedTs}.${rawBody}`, "utf8")
    .digest("hex");

  const matched = signatures.some((sig) => constantTimeHexEquals(expected, sig));
  return matched
    ? { valid: true, reason: "Webhook signature verified", timestampSec: parsedTs }
    : { valid: false, reason: "Webhook HMAC signature mismatch", timestampSec: parsedTs };
}

/**
 * Generates an Ed25519 key pair (PEM SPKI/PKCS8) for deterministic wallet proof tests and demos.
 */
export function createEd25519TestKeyPair(): Ed25519KeyPair {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519", {
    publicKeyEncoding: { type: "spki", format: "pem" },
    privateKeyEncoding: { type: "pkcs8", format: "pem" },
  });
  return { publicKeyPem: publicKey, privateKeyPem: privateKey };
}

/**
 * Signs an ownership challenge message using an Ed25519 private key.
 */
export function signEd25519OwnershipProof(privateKeyPem: string, message: string): string {
  return sign(null, Buffer.from(message, "utf8"), privateKeyPem).toString("base64");
}

/**
 * Verifies an Ed25519 wallet ownership proof and enforces its freshness replay window.
 */
export function verifyEd25519OwnershipProof(
  proof: Ed25519OwnershipProof,
  maxWindowMs: number,
  nowMs: number = Date.now()
): ProofVerifyResult {
  if (!proof.nonce.trim() || !proof.message.trim() || !proof.publicKeyPem.trim() || !proof.signatureBase64.trim()) {
    return { valid: false, reason: "Incomplete Ed25519 ownership proof payload" };
  }

  if (!Number.isFinite(proof.issuedAtMs)) {
    return { valid: false, reason: "Invalid proof issuedAtMs timestamp" };
  }

  const ageMs = nowMs - proof.issuedAtMs;
  if (ageMs > maxWindowMs) {
    return { valid: false, reason: `Ed25519 proof expired (${ageMs}ms > ${maxWindowMs}ms)` };
  }
  if (proof.issuedAtMs - nowMs > 30_000) {
    return { valid: false, reason: "Ed25519 proof issuedAtMs is too far in the future" };
  }

  try {
    const ok = verify(
      null,
      Buffer.from(proof.message, "utf8"),
      proof.publicKeyPem,
      Buffer.from(proof.signatureBase64, "base64")
    );
    return ok
      ? { valid: true, reason: "Ed25519 signature verified" }
      : { valid: false, reason: "Invalid Ed25519 signature" };
  } catch {
    return { valid: false, reason: "Malformed Ed25519 public key or signature encoding" };
  }
}
