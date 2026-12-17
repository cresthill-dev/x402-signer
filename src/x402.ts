/**
 * x402 v2 wire format: PAYMENT-REQUIRED parsing, strict EIP-3009 Base USDC
 * option selection, PAYMENT-SIGNATURE encoding, PAYMENT-RESPONSE parsing.
 *
 * Untrusted input in, validated data out. Nothing from the upstream's
 * `extensions` (e.g. Exa's agentkit/SIWX challenge) is ever echoed back.
 */
import { getAddress, isAddress, type Address, type Hex } from "viem";
import { z } from "zod";
import { MAX_UINT256, ZERO_AMOUNT_MAX_TTL_SECONDS } from "./config.js";
import { ALLOWED_USDC, type AllowedAsset } from "./signer.js";

export { ZERO_AMOUNT_MAX_TTL_SECONDS };
export const MAX_HEADER_BYTES = 65_536;
export const MAX_ACCEPTS = 64;
export const VALID_AFTER_SKEW_SECONDS = 60;
/** Reference x402 EIP-3009 facilitator rejects authorizations with < 6s of validity (mirrored in signer.ts). */
export const MIN_SIGN_TTL_SECONDS = 6;

export type RejectionReason =
  | "spoofed_contract"
  | "non_eip3009"
  | "wrong_chain"
  | "payee_mismatch"
  | "per_call_cap_exceeded"
  | "malformed_payment_required"
  | "invalid_amount"
  | "invalid_timeout"
  | "domain_mismatch"
  | "origin_mismatch"
  | "unsupported_extension"
  | "no_supported_option";

/** When every entry fails, surface the most security-relevant reason first. */
const REASON_PRIORITY: readonly RejectionReason[] = [
  "spoofed_contract",
  "non_eip3009",
  "payee_mismatch",
  "per_call_cap_exceeded",
  "invalid_amount",
  "invalid_timeout",
  "domain_mismatch",
  "wrong_chain",
  "no_supported_option",
  "malformed_payment_required",
];

const clip = (v: unknown, n = 80): string => {
  const s = typeof v === "string" ? v : JSON.stringify(v) ?? String(v);
  // eslint-disable-next-line no-control-regex
  const clean = s.replace(/[\u0000-\u001f\u007f]/g, "?");
  return clean.length > n ? clean.slice(0, n) + "…" : clean;
};

// ---------------------------------------------------------------------------
// PAYMENT-REQUIRED
// ---------------------------------------------------------------------------

const ResourceSchema = z
  .object({
    url: z.string().refine((u) => URL.canParse(u), { message: "resource.url must be an absolute URL" }),
    description: z.string().optional(),
    mimeType: z.string().optional(),
  })
  .passthrough();

const PaymentRequiredSchema = z.object({
  x402Version: z.literal(2),
  resource: ResourceSchema,
  accepts: z.array(z.unknown()).min(1).max(MAX_ACCEPTS),
  /** Optional extensions are ignored, but one that declares itself required is a hard stop. */
  extensions: z.record(z.string(), z.unknown()).optional(),
});

/** Shape of one `accepts[]` entry; amount/timeout/extra are validated by hand for precise reasons. */
const RequirementsShape = z
  .object({
    scheme: z.string(),
    network: z.string(),
    asset: z.string(),
    payTo: z.string(),
    amount: z.unknown(),
    maxTimeoutSeconds: z.unknown(),
    extra: z.unknown().optional(),
  })
  .passthrough();

export interface PaymentRequired {
  x402Version: 2;
  resource: z.infer<typeof ResourceSchema>;
  accepts: unknown[];
  extensions?: Record<string, unknown>;
}

export type ParseResult<T> = { ok: true; value: T } | { ok: false; reason: RejectionReason; detail: string };

const BASE64_RE = /^[A-Za-z0-9+/]*={0,2}$/;

/** Strict base64 (standard alphabet, canonical padding) -> UTF-8 -> JSON. */
export function decodeBase64Json(header: string): { ok: true; value: unknown } | { ok: false; detail: string } {
  if (header.length > MAX_HEADER_BYTES) return { ok: false, detail: "header oversized" };
  if (header.length === 0 || header.length % 4 !== 0 || !BASE64_RE.test(header)) {
    return { ok: false, detail: "not strict base64" };
  }
  const buf = Buffer.from(header, "base64");
  if (buf.toString("base64") !== header) return { ok: false, detail: "non-canonical base64" };
  let text: string;
  try {
    text = new TextDecoder("utf-8", { fatal: true }).decode(buf);
  } catch {
    return { ok: false, detail: "invalid UTF-8" };
  }
  try {
    return { ok: true, value: JSON.parse(text) };
  } catch {
    return { ok: false, detail: "invalid JSON" };
  }
}

function declaresRequired(ext: unknown): boolean {
  if (typeof ext !== "object" || ext === null) return false;
  const e = ext as { required?: unknown; info?: unknown };
  if (e.required === true) return true;
  return typeof e.info === "object" && e.info !== null && (e.info as { required?: unknown }).required === true;
}

/**
 * `expectedOrigin` is the origin we actually requested; the challenge's `resource.url` must be on it,
 * otherwise a compromised/misconfigured upstream could have us pay for some other service's resource.
 */
export function parsePaymentRequired(
  header: string | null | undefined,
  expectedOrigin?: string | readonly string[],
): ParseResult<PaymentRequired> {
  if (header == null || header === "") {
    return { ok: false, reason: "malformed_payment_required", detail: "missing PAYMENT-REQUIRED header" };
  }
  const decoded = decodeBase64Json(header);
  if (!decoded.ok) return { ok: false, reason: "malformed_payment_required", detail: decoded.detail };
  // Inspect the RAW parsed object: zod's record normalisation can drop an own "__proto__" key.
  const rawExt = (decoded.value as { extensions?: unknown } | null)?.extensions;
  if (typeof rawExt === "object" && rawExt !== null && !Array.isArray(rawExt)) {
    for (const name of Object.getOwnPropertyNames(rawExt)) {
      if (declaresRequired(Object.getOwnPropertyDescriptor(rawExt, name)?.value)) {
        return { ok: false, reason: "unsupported_extension", detail: `required extension ${clip(name, 40)} is not supported` };
      }
    }
  }
  const parsed = PaymentRequiredSchema.safeParse(decoded.value);
  if (!parsed.success) {
    const first = parsed.error.issues[0];
    return {
      ok: false,
      reason: "malformed_payment_required",
      detail: `schema: ${first ? `${first.path.join(".") || "(root)"}: ${first.message}` : "invalid"}`,
    };
  }
  const pr = parsed.data as PaymentRequired;
  if (expectedOrigin !== undefined) {
    const allowedOrigins = typeof expectedOrigin === "string" ? [expectedOrigin] : expectedOrigin;
    const origin = new URL(pr.resource.url).origin;
    if (origin === "null" || !allowedOrigins.includes(origin)) {
      return { ok: false, reason: "origin_mismatch", detail: `resource.url ${clip(pr.resource.url)} is not on an allowed origin` };
    }
  }
  for (const [name, ext] of Object.entries(pr.extensions ?? {})) {
    if (declaresRequired(ext)) {
      return { ok: false, reason: "unsupported_extension", detail: `required extension ${clip(name, 40)} is not supported` };
    }
  }
  return { ok: true, value: pr };
}

// ---------------------------------------------------------------------------
// Option selection
// ---------------------------------------------------------------------------

export interface SelectionContext {
  nowSec: number;
  perCallCapAtomic: bigint;
  /** policy.maxTtlSeconds (<= 600) */
  maxTtlSeconds: number;
  /** lowercase addresses; undefined => no payee pinning for this domain */
  allowedPayees?: readonly string[];
  /** Permit amount === 0 (auth-only) options; requires non-empty allowedPayees. Default false. */
  allowZeroAmount?: boolean;
}

export interface SelectedPayment {
  index: number;
  /** The upstream's original entry, echoed verbatim as `accepted`. */
  accepted: unknown;
  network: string;
  chainId: number;
  asset: Address;
  payTo: Address;
  amount: bigint;
  validAfter: bigint;
  validBefore: bigint;
  ttlSeconds: number;
  domain: { name: string; version: string; chainId: number; verifyingContract: Address };
}

export interface EntryRejection {
  index: number;
  reason: RejectionReason;
  detail: string;
}

export type SelectionResult =
  | { ok: true; selected: SelectedPayment }
  | { ok: false; reason: RejectionReason; detail: string; rejections: EntryRejection[] };

const AMOUNT_RE = /^[0-9]+$/;

type EntryEval = { ok: true; selected: SelectedPayment } | { ok: false; reason: RejectionReason; detail: string };

function reject(reason: RejectionReason, detail: string): EntryEval {
  return { ok: false, reason, detail };
}

function evaluateEntry(index: number, raw: unknown, ctx: SelectionContext): EntryEval {
  const shape = RequirementsShape.safeParse(raw);
  if (!shape.success) return reject("malformed_payment_required", "entry has invalid shape");
  const e = shape.data;

  if (e.scheme !== "exact") return reject("no_supported_option", `unsupported scheme ${clip(e.scheme)}`);

  const allowed: AllowedAsset | undefined = Object.prototype.hasOwnProperty.call(ALLOWED_USDC, e.network)
    ? ALLOWED_USDC[e.network]
    : undefined;
  if (!allowed) return reject("wrong_chain", `network ${clip(e.network)} not allowlisted`);

  if (e.asset.toLowerCase() !== allowed.asset.toLowerCase()) {
    return reject("spoofed_contract", `asset ${clip(e.asset)} is not canonical USDC for ${allowed.network}`);
  }

  const extra = e.extra;
  if (typeof extra !== "object" || extra === null || Array.isArray(extra)) {
    return reject("domain_mismatch", "extra must be an object with name/version");
  }
  const x = extra as Record<string, unknown>;

  if (Object.prototype.hasOwnProperty.call(x, "verifyingContract")) {
    const vc = x.verifyingContract;
    if (typeof vc !== "string" || vc.toLowerCase() !== allowed.asset.toLowerCase()) {
      return reject("spoofed_contract", `extra.verifyingContract ${clip(vc)} is not canonical USDC`);
    }
  }
  if (Object.prototype.hasOwnProperty.call(x, "assetTransferMethod") && x.assetTransferMethod !== "eip3009") {
    return reject("non_eip3009", `assetTransferMethod ${clip(x.assetTransferMethod)} is not eip3009`);
  }
  if (Object.prototype.hasOwnProperty.call(x, "paymentFlow") && x.paymentFlow !== "authorization") {
    return reject("non_eip3009", `paymentFlow ${clip(x.paymentFlow)} is not authorization`);
  }
  if (x.name !== allowed.name || x.version !== allowed.version) {
    return reject("domain_mismatch", `extra.name/version must be ${allowed.name}/${allowed.version}`);
  }

  if (!isAddress(e.payTo, { strict: false })) return reject("malformed_payment_required", "payTo is not an address");
  const payTo = getAddress(e.payTo);
  if (ctx.allowedPayees && !ctx.allowedPayees.some((p) => p.toLowerCase() === payTo.toLowerCase())) {
    return reject("payee_mismatch", `payTo ${payTo} not in allowedPayees`);
  }

  if (typeof e.amount !== "string" || !AMOUNT_RE.test(e.amount) || e.amount.length > 78) {
    return reject("invalid_amount", "amount must be a base-10 unsigned integer string");
  }
  const amount = BigInt(e.amount);
  if (amount > MAX_UINT256) return reject("invalid_amount", "amount out of range");
  const zero = amount === 0n;
  if (zero) {
    if (ctx.allowZeroAmount !== true) return reject("invalid_amount", "zero amount is not allowed for this domain");
    if (!ctx.allowedPayees || ctx.allowedPayees.length === 0) {
      return reject("payee_mismatch", "zero-amount authorization requires allowedPayees");
    }
  }
  if (amount > ctx.perCallCapAtomic) {
    return reject("per_call_cap_exceeded", `amount ${amount} exceeds per-call cap ${ctx.perCallCapAtomic}`);
  }

  const t = e.maxTimeoutSeconds;
  if (typeof t !== "number" || !Number.isSafeInteger(t) || t <= 0) {
    return reject("invalid_timeout", "maxTimeoutSeconds must be a positive integer");
  }

  const ttl = zero ? Math.min(t, ctx.maxTtlSeconds, ZERO_AMOUNT_MAX_TTL_SECONDS) : Math.min(t, ctx.maxTtlSeconds);
  if (ttl < MIN_SIGN_TTL_SECONDS) {
    return reject("invalid_timeout", `effective validity ${ttl}s is below the ${MIN_SIGN_TTL_SECONDS}s minimum`);
  }
  // Zero-amount: small clock-skew cushion only, so both (validBefore - validAfter) and (validBefore - now) stay <= ttl.
  const skew = zero ? Math.min(10, Math.floor((ttl - MIN_SIGN_TTL_SECONDS) / 2)) : VALID_AFTER_SKEW_SECONDS;
  const validAfterNum = ctx.nowSec - skew;
  if (validAfterNum < 0) throw new Error("system clock is before the unix epoch");
  const validBeforeNum = zero ? validAfterNum + ttl : ctx.nowSec + ttl;
  return {
    ok: true,
    selected: {
      index,
      accepted: raw,
      network: allowed.network,
      chainId: allowed.chainId,
      asset: allowed.asset,
      payTo,
      amount,
      validAfter: BigInt(validAfterNum),
      validBefore: BigInt(validBeforeNum),
      ttlSeconds: ttl,
      domain: {
        name: allowed.name,
        version: allowed.version,
        chainId: allowed.chainId,
        verifyingContract: allowed.asset,
      },
    },
  };
}

/**
 * Pick the cheapest entry that is a valid EIP-3009 Base USDC `exact` option.
 * If none qualifies, report the highest-priority (most security-relevant) reason.
 */
export function selectPaymentOption(pr: PaymentRequired, ctx: SelectionContext): SelectionResult {
  const rejections: EntryRejection[] = [];
  let best: SelectedPayment | undefined;
  pr.accepts.forEach((raw, index) => {
    const r = evaluateEntry(index, raw, ctx);
    if (r.ok) {
      if (!best || r.selected.amount < best.amount) best = r.selected;
    } else {
      rejections.push({ index, reason: r.reason, detail: r.detail });
    }
  });
  if (best) return { ok: true, selected: best };

  for (const reason of REASON_PRIORITY) {
    const hit = rejections.find((r) => r.reason === reason);
    if (hit) return { ok: false, reason, detail: `entry ${hit.index}: ${hit.detail}`, rejections };
  }
  return { ok: false, reason: "no_supported_option", detail: "no usable accepts entry", rejections };
}

// ---------------------------------------------------------------------------
// PAYMENT-SIGNATURE
// ---------------------------------------------------------------------------

export interface PaymentAuthorization {
  from: Address;
  to: Address;
  value: bigint;
  validAfter: bigint;
  validBefore: bigint;
  nonce: Hex;
}

export function encodePaymentSignature(args: {
  resource: PaymentRequired["resource"];
  accepted: unknown;
  signature: Hex;
  authorization: PaymentAuthorization;
}): string {
  const a = args.authorization;
  const payload = {
    x402Version: 2,
    resource: args.resource,
    accepted: args.accepted,
    payload: {
      signature: args.signature,
      authorization: {
        from: a.from,
        to: a.to,
        value: a.value.toString(),
        validAfter: a.validAfter.toString(),
        validBefore: a.validBefore.toString(),
        nonce: a.nonce.toLowerCase(),
      },
    },
  };
  return Buffer.from(JSON.stringify(payload), "utf8").toString("base64");
}

// ---------------------------------------------------------------------------
// PAYMENT-RESPONSE
// ---------------------------------------------------------------------------

const SettlementResponseSchema = z.object({
  success: z.boolean(),
  transaction: z.string().max(256).nullable().optional(),
  network: z.string().max(128),
  payer: z.string().max(128).optional(),
  errorReason: z.string().max(512).optional(),
  amount: z.string().max(100).optional(),
});

export type SettlementResponse = z.infer<typeof SettlementResponseSchema>;

/** Never throws; returns null if absent or malformed. */
export function parsePaymentResponse(header: string | null | undefined): SettlementResponse | null {
  if (header == null || header === "") return null;
  try {
    const decoded = decodeBase64Json(header);
    if (!decoded.ok) return null;
    const parsed = SettlementResponseSchema.safeParse(decoded.value);
    return parsed.success ? parsed.data : null;
  } catch {
    return null;
  }
}

const TX_HASH_RE = /^0x[0-9a-fA-F]{64}$/;

export interface SettlementEvidence {
  /** A PAYMENT-RESPONSE header was supplied at all (even an empty / malformed one). */
  present: boolean;
  /** Well-formed AND consistent with the authorization we signed (network, payer, tx hash). */
  valid: boolean;
  /** `success` as reported; only meaningful when `valid`. */
  success: boolean;
  /** 32-byte tx hash if `valid` and non-empty, else null. */
  txHash: string | null;
  /** valid && success === true && 32-byte tx hash (&& payer, if given, matches the signer). */
  confirmed: boolean;
  /** The header carried a `payer` and it matched the signer address. */
  payerVerified: boolean;
}

/**
 * Parse + cross-check PAYMENT-RESPONSE against what we signed. Never throws.
 * `null`/`undefined` = absent; an empty/whitespace/malformed header is present-but-invalid.
 */
export function interpretPaymentResponse(
  header: string | null | undefined,
  expected: { network: string; payer: string; allowEmptyTransaction?: boolean },
): SettlementEvidence {
  const none: SettlementEvidence = {
    present: header != null,
    valid: false,
    success: false,
    txHash: null,
    confirmed: false,
    payerVerified: false,
  };
  const r = parsePaymentResponse(header);
  if (!r) return none;
  if (r.network !== expected.network) return none;
  const payerVerified = r.payer !== undefined && r.payer.toLowerCase() === expected.payer.toLowerCase();
  if (r.payer !== undefined && !payerVerified) return none;
  // Paid calls: a missing/null transaction is invalid (strict). Zero-amount auth calls settle nothing on-chain.
  if ((r.transaction === undefined || r.transaction === null) && !expected.allowEmptyTransaction) return none;
  const tx = r.transaction ?? "";
  const txOk = TX_HASH_RE.test(tx);
  if (tx !== "" && !txOk) return none;
  if (r.success && !txOk && !expected.allowEmptyTransaction) return none; // claiming success requires a real tx hash
  return {
    present: true,
    valid: true,
    success: r.success,
    txHash: txOk ? tx : null,
    confirmed: r.success && txOk,
    payerVerified,
  };
}
