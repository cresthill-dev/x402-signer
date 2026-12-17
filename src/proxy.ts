/**
 * Outbound payment proxy: URL/SSRF validation, header hygiene, the 402 ->
 * select -> reserve -> sign -> retry-once loop, and conservative accounting.
 */
import { createHash } from "node:crypto";
import {
  formatUsdc,
  silentLogger,
  type Caller,
  type DomainPolicy,
  type Logger,
  type Policy,
} from "./config.js";
import { Alerter } from "./alerts.js";
import { isBusyError, Ledger, type Decision, type LedgerRow, type ReserveResult } from "./ledger.js";
import { generateNonce, type Eip3009Signer } from "./signer.js";
import {
  encodePaymentSignature,
  interpretPaymentResponse,
  MIN_SIGN_TTL_SECONDS,
  parsePaymentRequired,
  selectPaymentOption,
  ZERO_AMOUNT_MAX_TTL_SECONDS,
} from "./x402.js";

export const DEFAULT_REQUEST_TIMEOUT_MS = 250_000;
export const DEFAULT_MAX_RESPONSE_BYTES = 10 * 1024 * 1024;
const MAX_URL_LENGTH = 8192;
const ALLOWED_METHODS = new Set(["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"]);

export interface PolicySource {
  get(): Policy;
  /** Monotonic config version (logged when a mid-flight change is detected). */
  readonly generation?: number;
}

/** Live caller registry: lets the payment leg confirm the caller is still authorized. */
export interface CallerLookup {
  lookupByHash(hashHex: string | undefined): Caller | null;
}

export interface ProxyDeps {
  policy: PolicySource;
  /** When set, callers are re-verified (by token hash) right before reservation and signing. */
  callers?: CallerLookup;
  ledger: Ledger;
  signer: Eip3009Signer;
  alerts: Alerter;
  logger?: Logger;
  fetch?: typeof fetch;
  /** Clock in ms; injectable for tests. */
  now?: () => number;
  /** Time to upstream response headers (and, for buffered responses, the whole body). */
  requestTimeoutMs?: number;
  /** Max silence between chunks of a streamed (SSE) response. Defaults to requestTimeoutMs. */
  streamIdleTimeoutMs?: number;
  maxResponseBytes?: number;
  /**
   * Exact origins (e.g. "http://127.0.0.1:4021") allowed over plain HTTP / non-standard ports.
   * FOR LOCAL TESTS ONLY — the production CLI never sets this.
   */
  allowInsecureTestOrigins?: string[];
}

export interface ProxyRequest {
  caller: Caller;
  method: string;
  url: string;
  headers?: Record<string, string>;
  body?: Buffer | string;
  /**
   * Downstream-disconnect signal. Honoured during the unpaid probe and at the final pre-dispatch gate
   * (reservation released, nothing sent); once a signed retry is dispatched it is ignored so accounting completes.
   */
  signal?: AbortSignal;
  /** Validated Idempotency-Key (max 128 printable ASCII); binds this caller+key to one request. */
  idempotencyKey?: string;
  /**
   * Always apply the chat-completions guard (max_tokens default + stream handling), even when the target
   * host is not blockrun.ai. Set by the dedicated /v1/blockrun/chat/completions route.
   */
  forceChatGuard?: boolean;
}

export interface ProxyResponse {
  status: number;
  headers: Record<string, string>;
  /** Empty (Buffer.alloc(0)) when `stream` is set. */
  body: Buffer;
  /**
   * Live SSE body. For paid responses, ledger finalization (settled / unsettled_timeout) has already been
   * attempted and the durable X-X402-Receipt / X-Should-Retry headers are attached to `headers` before any
   * chunk is delivered; a later downstream or upstream failure never changes that decision.
   */
  stream?: ReadableStream<Uint8Array>;
}

export interface Receipt {
  /** `bookkeeping_error_unknown`: the ledger update failed and the durable row could not be read. */
  decision: Decision | "bookkeeping_error_unknown";
  amountAtomic: string;
  amountUsd: string;
  txHash: string | null;
  nonce: string;
  chain: string;
  payee: string;
}

// ---------------------------------------------------------------------------
// URL validation (SSRF defense + domain/path allowlist)
// ---------------------------------------------------------------------------

export type TargetResult =
  | { ok: true; url: URL; domain: DomainPolicy }
  | { ok: false; reason: string; status: number; detail: string };

function pathAllowed(path: string, prefixes: readonly string[] | undefined): boolean {
  if (!prefixes) return true;
  return prefixes.some((p) => p === "/" || path === p || path.startsWith(p + "/"));
}

export function validateTarget(
  urlStr: string,
  policy: Policy,
  allowInsecureTestOrigins: readonly string[] = [],
): TargetResult {
  const bad = (reason: string, detail: string, status = 403): TargetResult => ({ ok: false, reason, status, detail });
  if (typeof urlStr !== "string" || urlStr.length === 0 || urlStr.length > MAX_URL_LENGTH) {
    return bad("invalid_url", "url missing or too long", 400);
  }
  let url: URL;
  try {
    url = new URL(urlStr);
  } catch {
    return bad("invalid_url", "url is not parseable", 400);
  }
  const testOrigin = allowInsecureTestOrigins.includes(url.origin);
  if (url.protocol !== "https:" && !(url.protocol === "http:" && testOrigin)) {
    return bad("insecure_scheme", "only https is allowed");
  }
  if (url.username !== "" || url.password !== "") return bad("invalid_url", "userinfo is not allowed");
  if (url.port !== "" && !testOrigin) return bad("invalid_port", "non-standard ports are not allowed");

  const domain = policy.domains.get(url.hostname.toLowerCase());
  if (!domain) return bad("unlisted_domain", `host ${url.hostname.slice(0, 100)} is not allowlisted`);

  // The URL parser already collapses dot segments (incl. %2e). Anything still percent-encoded, or
  // using backslashes / control characters, could be decoded differently by an upstream edge vs.
  // origin and slip past allowedPathPrefixes, so it is refused outright.
  const path = url.pathname;
  const rawPath = urlStr.split(/[?#]/, 1)[0] ?? "";
  if (
    path.includes("%") ||
    path.includes("\\") ||
    rawPath.includes("\\") ||
    // eslint-disable-next-line no-control-regex
    /[\u0000-\u001f\u007f]/.test(rawPath)
  ) {
    return bad("path_not_allowed", "path contains percent-encoding, backslashes or control characters");
  }
  if (!pathAllowed(path, domain.allowedPathPrefixes)) {
    return bad("path_not_allowed", `path ${path.slice(0, 100)} is not allowlisted for ${domain.host}`);
  }
  url.hash = "";
  return { ok: true, url, domain };
}

// ---------------------------------------------------------------------------
// Header hygiene
// ---------------------------------------------------------------------------

/** Never forwarded upstream, regardless of what the caller supplies. */
const STRIPPED_REQUEST_HEADERS = new Set([
  // hop-by-hop / framing
  "host",
  "connection",
  "keep-alive",
  "proxy-connection",
  "proxy-authenticate",
  "proxy-authorization",
  "te",
  "trailer",
  "transfer-encoding",
  "upgrade",
  "content-length",
  "expect",
  "accept-encoding",
  // caller identity / ambient credentials: the daemon pays, callers don't bring creds
  "authorization",
  "cookie",
  "x-proxy-caller-token",
  // provider API keys would let a caller bypass x402 billing (or probe paid paths) on the daemon's IP
  "x-api-key",
  "api-key",
  "x-exa-api-key",
  // payment headers are ours alone
  "payment-signature",
  "x-payment",
  "payment-required",
  "payment-response",
  "x-payment-response",
  // proxy metadata only (consumed by the daemon, never forwarded upstream)
  "idempotency-key",
  "x-idempotency-key",
  // proxy provenance
  "forwarded",
  "x-forwarded-for",
  "x-forwarded-host",
  "x-forwarded-proto",
  "x-real-ip",
  "via",
]);

export class HeaderError extends Error {}

export function buildUpstreamHeaders(raw: Record<string, string> | undefined): Headers {
  const out = new Headers();
  for (const [k, v] of Object.entries(raw ?? {})) {
    if (typeof v !== "string") throw new HeaderError("header values must be strings");
    if (STRIPPED_REQUEST_HEADERS.has(k.toLowerCase())) continue;
    try {
      out.set(k, v);
    } catch {
      throw new HeaderError(`invalid header ${k.slice(0, 40)}`);
    }
  }
  return out;
}

const FORWARDED_RESPONSE_HEADERS = new Set([
  "content-type",
  "content-language",
  "cache-control",
  "etag",
  "last-modified",
  "retry-after",
  "x-request-id",
  "payment-response",
]);

function pickResponseHeaders(h: Headers): Record<string, string> {
  const out: Record<string, string> = {};
  h.forEach((value, name) => {
    const n = name.toLowerCase();
    if (FORWARDED_RESPONSE_HEADERS.has(n) || n.startsWith("x-ratelimit-")) out[n] = value;
  });
  return out;
}

// ---------------------------------------------------------------------------
// Chat-completions guard (max_tokens, streaming)
// ---------------------------------------------------------------------------

const BLOCKRUN_HOST = "blockrun.ai";
const BLOCKRUN_CHAT_PATH = "/api/v1/chat/completions";
const FALLBACK_MAX_TOKENS = 1024;
const JSON_CONTENT_TYPE_RE = /^application\/json\s*(;.*)?$/i;

/** The default `max_tokens` to enforce for this target, or undefined if the guard doesn't apply. */
export function chatGuardLimit(url: URL, domain: DomainPolicy, force = false): number | undefined {
  const path = url.pathname;
  if (force) return domain.defaultMaxTokens ?? FALLBACK_MAX_TOKENS;
  if (url.hostname.toLowerCase() === BLOCKRUN_HOST) {
    return path === BLOCKRUN_CHAT_PATH || path === BLOCKRUN_CHAT_PATH + "/"
      ? (domain.defaultMaxTokens ?? FALLBACK_MAX_TOKENS)
      : undefined;
  }
  if (
    domain.defaultMaxTokens !== undefined &&
    (path === "/v1/chat/completions" || path === BLOCKRUN_CHAT_PATH || path === BLOCKRUN_CHAT_PATH + "/")
  ) {
    return domain.defaultMaxTokens;
  }
  return undefined;
}

type GuardResult =
  | { ok: true; body: Buffer; stream: boolean; includeUsage: boolean }
  | { ok: false; status: number; reason: string; message: string };

/**
 * Pre-payment validation + normalisation of a chat-completions request. `stream: true` is allowed (the
 * response is relayed as native SSE); `stream` must otherwise be a boolean or null. Token limits are
 * validated and defaulted. The body is always re-serialised, so upstream parses exactly what was
 * validated (no duplicate-key tricks); every other field (tools, tool_choice, stream_options, ...) is preserved.
 */
export function applyChatGuard(body: Buffer | undefined, contentType: string | null, defaultMaxTokens: number): GuardResult {
  const bad = (reason: string, message: string, status = 400): GuardResult => ({ ok: false, status, reason, message });
  if (contentType === null || !JSON_CONTENT_TYPE_RE.test(contentType.trim())) {
    return bad("invalid_request", "chat completions require content-type: application/json");
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse((body ?? Buffer.alloc(0)).toString("utf8"));
  } catch {
    return bad("invalid_request", "chat completions body must be valid JSON");
  }
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
    return bad("invalid_request", "chat completions body must be a JSON object");
  }
  const obj = parsed as Record<string, unknown>;

  if (obj.stream !== undefined && obj.stream !== null && typeof obj.stream !== "boolean") {
    return bad("invalid_request", "stream must be a boolean");
  }

  for (const key of ["max_tokens", "max_completion_tokens"] as const) {
    const v = obj[key];
    if (v === null) delete obj[key];
    else if (v !== undefined && !(typeof v === "number" && Number.isSafeInteger(v) && v > 0)) {
      return bad("invalid_max_tokens", `${key} must be a positive integer`);
    }
  }
  if (obj.max_tokens === undefined && obj.max_completion_tokens === undefined) obj.max_tokens = defaultMaxTokens;
  const includeUsage = isRecord(obj.stream_options) && obj.stream_options.include_usage === true;
  return { ok: true, body: Buffer.from(JSON.stringify(obj), "utf8"), stream: obj.stream === true, includeUsage };
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

class BodyTooLargeError extends Error {}

async function readBody(res: Response, max: number): Promise<Buffer> {
  if (!res.body) return Buffer.alloc(0);
  const reader = res.body.getReader();
  const chunks: Buffer[] = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > max) {
      await reader.cancel().catch(() => undefined);
      throw new BodyTooLargeError("upstream response too large");
    }
    chunks.push(Buffer.from(value));
  }
  return Buffer.concat(chunks);
}

async function discardBody(res: Response): Promise<void> {
  await res.body?.cancel().catch(() => undefined);
}

const isRecord = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null && !Array.isArray(v);

const VALID_COMPLETION_ROLES = new Set(["assistant", "developer", "system", "user", "tool"]);

/** Parse a buffered upstream body as an OpenAI chat.completion object (object with a non-empty choices array). */
function parseChatCompletion(contentType: string | null, body: Buffer): Record<string, unknown> | undefined {
  if (contentType === null || !JSON_CONTENT_TYPE_RE.test(contentType.trim())) return undefined;
  let parsed: unknown;
  try {
    parsed = JSON.parse(body.toString("utf8"));
  } catch {
    return undefined;
  }
  if (!isRecord(parsed) || !Array.isArray(parsed.choices) || parsed.choices.length === 0) return undefined;
  if (parsed.object !== undefined && parsed.object !== "chat.completion") return undefined;
  const choices = parsed.choices as unknown[];
  const seen = new Set<number>();
  const normalized: Record<string, unknown>[] = [];
  for (let i = 0; i < choices.length; i++) {
    const choice = choices[i];
    if (!isRecord(choice)) return undefined;
    if (!isRecord(choice.message) || typeof choice.message.role !== "string" || !VALID_COMPLETION_ROLES.has(choice.message.role)) {
      return undefined;
    }
    const content = choice.message.content;
    if (content !== undefined && content !== null && typeof content !== "string") return undefined;
    const logprobs = choice.logprobs;
    if (logprobs !== undefined && logprobs !== null && !isRecord(logprobs)) return undefined;
    const toolCalls = choice.message.tool_calls;
    if (toolCalls !== undefined && toolCalls !== null && (!Array.isArray(toolCalls) || !toolCalls.every(isRecord))) {
      return undefined;
    }
    const index = choice.index === undefined ? i : choice.index;
    if (typeof index !== "number" || !Number.isSafeInteger(index) || index < 0 || index >= choices.length || seen.has(index)) return undefined;
    seen.add(index);
    normalized.push({ ...choice, index });
  }
  normalized.sort((a, b) => (a.index as number) - (b.index as number));
  return { ...parsed, choices: normalized };
}

/** Render a non-streamed chat.completion as an OpenAI-compatible SSE body (ending in `data: [DONE]`). */
function synthesizeSse(c: Record<string, unknown>, includeUsage: boolean): Buffer {
  const base = {
    id: typeof c.id === "string" ? c.id : "chatcmpl-synth",
    object: "chat.completion.chunk",
    created: typeof c.created === "number" ? c.created : 0,
    model: typeof c.model === "string" ? c.model : "",
    ...(typeof c.system_fingerprint === "string" ? { system_fingerprint: c.system_fingerprint } : {}),
  };
  const out: string[] = [];
  const emit = (obj: unknown): void => void out.push(`data: ${JSON.stringify(obj)}\n\n`);
  const chunk = (index: number, delta: Record<string, unknown>, finish: unknown = null, extra: Record<string, unknown> = {}): void =>
    emit({ ...base, choices: [{ index, delta, finish_reason: finish, ...extra }] });

  (c.choices as Record<string, unknown>[]).forEach((choice) => {
    const index = choice.index as number;
    const msg = choice.message as Record<string, unknown>;
    chunk(index, { role: msg.role });
    if (typeof msg.reasoning_content === "string" && msg.reasoning_content !== "") {
      chunk(index, { reasoning_content: msg.reasoning_content });
    }
    if (typeof msg.refusal === "string" && msg.refusal !== "") chunk(index, { refusal: msg.refusal });
    if (typeof msg.content === "string" && msg.content !== "") chunk(index, { content: msg.content });
    if (isRecord(msg.function_call)) chunk(index, { function_call: msg.function_call });
    if (Array.isArray(msg.tool_calls) && msg.tool_calls.length > 0) {
      chunk(index, { tool_calls: msg.tool_calls.map((t, ti) => (isRecord(t) ? { ...t, index: ti } : t)) });
    }
    const hasLogprobs = choice.logprobs !== undefined && choice.logprobs !== null;
    chunk(index, {}, typeof choice.finish_reason === "string" ? choice.finish_reason : "stop", hasLogprobs ? { logprobs: choice.logprobs } : {});
  });
  if (includeUsage && isRecord(c.usage)) emit({ ...base, choices: [], usage: c.usage });
  out.push("data: [DONE]\n\n");
  return Buffer.from(out.join(""), "utf8");
}

const SSE_HEADERS = { "content-type": "text/event-stream", "cache-control": "no-cache", "x-accel-buffering": "no" } as const;

/** For `stream: true` + 2xx + non-SSE upstream reply: synthesized SSE, or a 502 if it isn't a chat.completion. */
function streamFallback(res: { status: number; headers: Record<string, string> }, body: Buffer, includeUsage: boolean): ProxyResponse {
  const c = parseChatCompletion(res.headers["content-type"] ?? null, body);
  if (!c) {
    return jsonResponse(502, "upstream_unexpected_content_type", "stream was requested but upstream did not return an SSE stream or a chat.completion object");
  }
  const { "content-type": _ct, "cache-control": _cc, ...rest } = res.headers;
  return { status: res.status, headers: { ...rest, ...SSE_HEADERS }, body: synthesizeSse(c, includeUsage) };
}

const SSE_CONTENT_TYPE_RE = /^text\/event-stream\s*(;|$)/i;

class StreamIdleTimeoutError extends Error {
  constructor() {
    super("upstream stream idle timeout");
    this.name = "TimeoutError";
  }
}

/**
 * Wrap an upstream SSE body: pull-driven (so a slow downstream applies backpressure to upstream), with a
 * per-chunk idle timer that only runs while we are waiting on upstream. Cancelling the returned stream (or
 * aborting `clientSignal`) releases the upstream reader and aborts `ctl`; an idle timeout or upstream error
 * errors the stream so the server can tear the downstream connection down.
 */
function guardStream(
  body: ReadableStream<Uint8Array>,
  ctl: AbortController,
  idleMs: number,
  clientSignal?: AbortSignal,
): ReadableStream<Uint8Array> {
  const reader = body.getReader();
  let timer: ReturnType<typeof setTimeout> | undefined;
  let done = false;
  let failure: Error | undefined;
  let ctrl: ReadableStreamDefaultController<Uint8Array> | undefined;

  const release = (err?: Error): void => {
    if (done) return;
    done = true;
    clearTimeout(timer);
    clientSignal?.removeEventListener("abort", onClientAbort);
    failure = err;
    ctl.abort();
    reader.cancel().catch(() => undefined);
  };
  const onClientAbort = (): void => {
    release(new Error("client disconnected"));
    try {
      ctrl?.error(failure);
    } catch {
      /* already closed */
    }
  };
  clientSignal?.addEventListener("abort", onClientAbort, { once: true });

  const stream = new ReadableStream<Uint8Array>(
    {
      start(c) {
        ctrl = c;
      },
      async pull(c) {
        if (done) return;
        timer = setTimeout(() => release(new StreamIdleTimeoutError()), idleMs);
        try {
          const r = await reader.read();
          clearTimeout(timer);
          // release() resolves a pending read() as `done`, so check for a recorded failure first.
          if (failure) return c.error(failure);
          if (r.done) {
            done = true;
            clientSignal?.removeEventListener("abort", onClientAbort);
            return c.close();
          }
          c.enqueue(r.value);
        } catch (e) {
          clearTimeout(timer);
          const err = failure ?? (e instanceof Error ? e : new Error("upstream stream error"));
          release(err);
          c.error(err);
        }
      },
      cancel() {
        release(new Error("stream cancelled"));
      },
    },
    { highWaterMark: 0 },
  );
  if (clientSignal?.aborted) onClientAbort();
  return stream;
}

const isTimeout = (e: unknown): boolean =>
  e instanceof Error && (e.name === "TimeoutError" || e.name === "AbortError");

export function jsonResponse(
  status: number,
  error: string,
  message?: string,
  extraHeaders: Record<string, string> = {},
): ProxyResponse {
  return {
    status,
    headers: { "content-type": "application/json", ...extraHeaders },
    body: Buffer.from(JSON.stringify({ error, ...(message ? { message } : {}) })),
  };
}

function fingerprint(method: string, url: string, body: Buffer | undefined): string {
  const h = createHash("sha256").update(`${method}\0${url}\0`);
  if (body) h.update(body);
  return h.digest("hex");
}

const NO_RETRY = { "x-should-retry": "false" } as const;

function toBuffer(body: Buffer | string | undefined): Buffer | undefined {
  if (body === undefined) return undefined;
  return typeof body === "string" ? Buffer.from(body, "utf8") : body;
}

// ---------------------------------------------------------------------------
// PaymentProxy
// ---------------------------------------------------------------------------

export class PaymentProxy {
  private readonly fetchFn: typeof fetch;
  private readonly now: () => number;
  private readonly logger: Logger;
  private readonly timeoutMs: number;
  private readonly streamIdleMs: number;
  private readonly maxResponseBytes: number;
  private readonly insecureOrigins: readonly string[];
  /** Signed retries dispatched but not yet finalized (see drain()). */
  private readonly inflight = new Set<Promise<void>>();

  constructor(private readonly deps: ProxyDeps) {
    this.fetchFn = deps.fetch ?? fetch;
    this.now = deps.now ?? Date.now;
    this.logger = deps.logger ?? silentLogger;
    this.timeoutMs = deps.requestTimeoutMs ?? DEFAULT_REQUEST_TIMEOUT_MS;
    this.streamIdleMs = deps.streamIdleTimeoutMs ?? this.timeoutMs;
    this.maxResponseBytes = deps.maxResponseBytes ?? DEFAULT_MAX_RESPONSE_BYTES;
    this.insecureOrigins = deps.allowInsecureTestOrigins ?? [];
  }

  async handle(req: ProxyRequest): Promise<ProxyResponse> {
    try {
      return await this.run(req);
    } catch (e) {
      this.logger.error("proxy internal error", { caller: req.caller.name, error: (e as Error).message });
      return jsonResponse(500, "internal_error");
    }
  }

  private deny(
    req: ProxyRequest,
    where: { domain: string; path: string },
    reason: string,
    status: number,
    message: string,
    extra: { payee?: string; chain?: string; asset?: string; amountAtomic?: bigint } = {},
  ): ProxyResponse {
    try {
      this.deps.ledger.recordDenied({ caller: req.caller.name, ...where, reason, httpStatus: status, ...extra });
    } catch (e) {
      this.logger.error("failed to record denial", { error: (e as Error).message });
    }
    this.deps.alerts.notify({ caller: req.caller.name, domain: where.domain, reason, detail: message });
    this.logger.warn("request denied", { caller: req.caller.name, domain: where.domain, path: where.path, reason });
    return jsonResponse(status, reason, message);
  }

  /**
   * Re-read live policy + caller registry. The snapshot taken when the request arrived may be stale by
   * the time the (slow) upstream answers 402, so the payment leg must never rely on it.
   */
  private revalidate(
    req: ProxyRequest,
    url: URL,
  ): { ok: true; policy: Policy; domain: DomainPolicy; caller: Caller } | { ok: false; reason: string; message: string } {
    const policy = this.deps.policy.get();
    if (policy.paused) return { ok: false, reason: "policy_paused", message: "policy is paused" };
    const target = validateTarget(url.href, policy, this.insecureOrigins);
    if (!target.ok) return { ok: false, reason: target.reason, message: target.detail };
    let caller = req.caller;
    if (this.deps.callers) {
      const current = this.deps.callers.lookupByHash(req.caller.hash);
      if (!current) return { ok: false, reason: "caller_revoked", message: "caller is no longer registered" };
      caller = current;
    }
    return { ok: true, policy, domain: target.domain, caller };
  }

  /** Final gate before the signed request leaves the process (reservation already held). */
  private paymentStillAllowed(
    req: ProxyRequest,
    url: URL,
    pay: { payTo: string; amount: bigint },
    res: { reservedUtcDay: string; reservedCallerName: string; validAfter: bigint; validBefore: bigint; resourceUrl: string },
  ): { reason: string; message: string; status?: number } | undefined {
    if (req.signal?.aborted) return { reason: "client_aborted", message: "client disconnected before dispatch", status: 499 };
    const cur = this.revalidate(req, url);
    if (!cur.ok) return cur;
    const { policy, domain, caller } = cur;
    if (caller.name !== res.reservedCallerName) {
      return { reason: "caller_config_changed", message: "caller was renamed after reservation" };
    }
    const resourceOrigin = URL.canParse(res.resourceUrl) ? new URL(res.resourceUrl).origin : "null";
    if (resourceOrigin === "null" || ![url.origin, ...(domain.allowedResourceOrigins ?? [])].includes(resourceOrigin)) {
      return { reason: "origin_mismatch", message: "resource origin no longer allowlisted" };
    }
    const zero = pay.amount === 0n;
    if (zero && domain.allowZeroAmount !== true) {
      return { reason: "invalid_amount", message: "zero-amount authorizations are no longer allowed" };
    }
    if ((zero || resourceOrigin !== url.origin) && (!domain.allowedPayees || domain.allowedPayees.length === 0)) {
      return { reason: "payee_mismatch", message: "allowedPayees is required for this payment" };
    }
    if (domain.allowedPayees && !domain.allowedPayees.includes(pay.payTo.toLowerCase())) {
      return { reason: "payee_mismatch", message: "payee no longer allowlisted" };
    }
    if (pay.amount > (domain.maxPerCallAtomic ?? policy.defaultPerCallCapAtomic)) {
      return { reason: "per_call_cap_exceeded", message: "per-call cap was lowered" };
    }
    if (!this.deps.ledger.withinCaps(caller.name, policy.dailyCapAtomic, caller.dailyCapAtomic, res.reservedUtcDay)) {
      return { reason: "daily_cap_exceeded", message: "daily cap was lowered" };
    }
    // Check timing last (after SQLite read) so no I/O separates this check from dispatch.
    const nowSec = BigInt(Math.floor(this.now() / 1000));
    if (res.validBefore - nowSec < BigInt(MIN_SIGN_TTL_SECONDS)) {
      return { reason: "ttl_expired", message: "authorization no longer has enough validity remaining" };
    }
    const maxTtl = BigInt(zero ? Math.min(ZERO_AMOUNT_MAX_TTL_SECONDS, policy.maxTtlSeconds) : policy.maxTtlSeconds);
    if (res.validBefore - nowSec > maxTtl || (zero && res.validBefore - res.validAfter > maxTtl)) {
      return { reason: "ttl_exceeded", message: "max TTL was shortened" };
    }
    return undefined;
  }

  private idempotencyConflict(r: Extract<ReserveResult, { reason: "idempotency_conflict" }>): ProxyResponse {
    if (!r.sameRequest) {
      return jsonResponse(
        409,
        "idempotency_key_reused_with_different_request",
        "this Idempotency-Key was already used for a different request",
        NO_RETRY,
      );
    }
    const row: LedgerRow | undefined = r.existing;
    const receipt = row
      ? {
          decision: row.decision,
          amountAtomic: row.amount_atomic,
          amountUsd: formatUsdc(BigInt(row.amount_atomic)),
          txHash: row.tx_hash,
          nonce: row.nonce,
          chain: row.chain,
          payee: row.payee,
        }
      : undefined;
    const error =
      row?.decision === "settled"
        ? "idempotency_conflict_already_settled"
        : row?.decision === "reserved"
          ? "idempotency_conflict_in_flight"
          : row?.decision === "unsettled_timeout"
            ? "idempotency_conflict_unsettled"
            : "idempotency_conflict";
    return {
      status: 409,
      headers: {
        "content-type": "application/json",
        ...NO_RETRY,
        ...(receipt ? { "x-x402-receipt": JSON.stringify(receipt) } : {}),
      },
      body: Buffer.from(
        JSON.stringify({
          error,
          message: "this request was already authorized; no new authorization was signed",
          ...(receipt ? { receipt } : {}),
        }),
      ),
    };
  }

  private async run(req: ProxyRequest): Promise<ProxyResponse> {
    const policy = this.deps.policy.get();
    const method = String(req.method).toUpperCase();

    // Best-effort metadata for audit rows, even when the URL turns out to be invalid.
    let where = { domain: "-", path: "-" };
    try {
      const u = new URL(req.url);
      where = { domain: u.hostname, path: u.pathname };
    } catch {
      /* keep placeholders */
    }

    // Kill switch: fail closed on entry, before any network I/O.
    if (policy.paused) return this.deny(req, where, "policy_paused", 403, "policy is paused");

    if (!ALLOWED_METHODS.has(method)) return this.deny(req, where, "method_not_allowed", 405, "method not allowed");

    const target = validateTarget(req.url, policy, this.insecureOrigins);
    if (!target.ok) return this.deny(req, where, target.reason, target.status, target.detail);
    const { url, domain } = target;

    let headers: Headers;
    try {
      headers = buildUpstreamHeaders(req.headers);
    } catch (e) {
      return this.deny(req, where, "invalid_headers", 400, (e as Error).message);
    }

    let body = toBuffer(req.body);
    if (method === "GET" || method === "HEAD") {
      if (body && body.length > 0) return this.deny(req, where, "invalid_request", 400, `${method} requests must not carry a body`);
      body = undefined;
    }
    let wantsStream = false;
    let includeUsage = false;
    const tokenLimit = method === "POST" || method === "PUT" || method === "PATCH" ? chatGuardLimit(url, domain, req.forceChatGuard === true) : undefined;
    if (tokenLimit !== undefined) {
      const g = applyChatGuard(body, headers.get("content-type"), tokenLimit);
      if (!g.ok) return this.deny(req, where, g.reason, g.status, g.message);
      body = g.body;
      wantsStream = g.stream;
      includeUsage = g.includeUsage;
    }

    // ---- 1. initial (unpaid) request: the ONLY phase a downstream disconnect may cancel -------------
    const clientClosed = (): ProxyResponse => jsonResponse(499, "client_closed_request");
    if (req.signal?.aborted) return clientClosed();
    // Manual controller + timer (instead of AbortSignal.timeout) so the header timer can be cleared once an
    // SSE response starts and replaced by a per-chunk idle timeout.
    const probeCtl = new AbortController();
    const probeTimer = setTimeout(() => probeCtl.abort(), this.timeoutMs);
    const probeSignal = req.signal ? AbortSignal.any([probeCtl.signal, req.signal]) : probeCtl.signal;
    let res1: Response;
    try {
      res1 = await this.fetchFn(url, { method, headers, body, redirect: "manual", signal: probeSignal });
    } catch (e) {
      clearTimeout(probeTimer);
      if (req.signal?.aborted) return clientClosed();
      this.logger.warn("upstream request failed", { caller: req.caller.name, domain: where.domain });
      return isTimeout(e)
        ? jsonResponse(504, "upstream_timeout")
        : jsonResponse(502, "upstream_unreachable");
    }

    if (res1.status >= 300 && res1.status < 400 && res1.status !== 304) {
      try {
        await discardBody(res1);
      } finally {
        clearTimeout(probeTimer);
      }
      return this.deny(req, where, "redirect_blocked", 502, "upstream attempted a redirect; redirects are never followed");
    }

    if (res1.status !== 402) {
      // Free (unpaid) native SSE: relay incrementally, guarded by a per-chunk idle timeout.
      if (wantsStream && res1.status >= 200 && res1.status < 300 && SSE_CONTENT_TYPE_RE.test(res1.headers.get("content-type") ?? "") && res1.body) {
        clearTimeout(probeTimer);
        return {
          status: res1.status,
          headers: pickResponseHeaders(res1.headers),
          body: Buffer.alloc(0),
          stream: guardStream(res1.body, probeCtl, this.streamIdleMs, req.signal),
        };
      }
      try {
        const buf = await readBody(res1, this.maxResponseBytes);
        const out = { status: res1.status, headers: pickResponseHeaders(res1.headers), body: buf };
        return wantsStream && res1.status >= 200 && res1.status < 300 ? streamFallback(out, buf, includeUsage) : out;
      } catch (e) {
        if (req.signal?.aborted) return clientClosed();
        return e instanceof BodyTooLargeError
          ? jsonResponse(502, "upstream_too_large")
          : isTimeout(e)
            ? jsonResponse(504, "upstream_timeout")
            : jsonResponse(502, "upstream_error");
      } finally {
        clearTimeout(probeTimer);
      }
    }

    // ---- 2. 402: parse + select (against LIVE policy, not the pre-probe snapshot) -------------------
    const paymentRequiredHeader = res1.headers.get("payment-required");
    try {
      await discardBody(res1);
    } finally {
      clearTimeout(probeTimer);
    }
    if (req.signal?.aborted) return clientClosed(); // caller left during the probe: nothing reserved or signed

    // Live policy first: allowedResourceOrigins must come from it, not the pre-probe snapshot.
    const live = this.revalidate(req, url);
    if (!live.ok) {
      this.logger.warn("config changed while awaiting 402", { generation: this.deps.policy.generation });
      return this.deny(req, where, live.reason, 403, live.message);
    }
    const { policy: curPolicy, domain: curDomain, caller } = live;

    const parsed = parsePaymentRequired(paymentRequiredHeader, [url.origin, ...(curDomain.allowedResourceOrigins ?? [])]);
    if (!parsed.ok) return this.deny(req, where, parsed.reason, 403, parsed.detail);
    const perCallCap = curDomain.maxPerCallAtomic ?? curPolicy.defaultPerCallCapAtomic;

    const nowSec = Math.floor(this.now() / 1000);
    const sel = selectPaymentOption(parsed.value, {
      nowSec,
      perCallCapAtomic: perCallCap,
      maxTtlSeconds: curPolicy.maxTtlSeconds,
      allowedPayees: curDomain.allowedPayees,
      allowZeroAmount: curDomain.allowZeroAmount === true,
    });
    if (!sel.ok) return this.deny(req, where, sel.reason, 403, sel.detail);
    const pay = sel.selected;

    // ---- 3. atomic budget reservation -------------------------------------
    const nonce = generateNonce();
    let reservation: ReserveResult;
    try {
      reservation = this.deps.ledger.reserveAtomic({
        caller: caller.name,
        domain: where.domain,
        path: where.path,
        payee: pay.payTo,
        chain: pay.network,
        asset: pay.asset,
        amountAtomic: pay.amount,
        nonce,
        validBefore: pay.validBefore,
        dailyCapAtomic: curPolicy.dailyCapAtomic,
        callerDailyCapAtomic: caller.dailyCapAtomic,
        callerKey: caller.hash ?? caller.name,
        allowZeroAmount: pay.amount === 0n && curDomain.allowZeroAmount === true,
        idempotency: req.idempotencyKey
          ? { key: req.idempotencyKey, fingerprint: fingerprint(method, url.href, body) }
          : undefined,
      });
    } catch (e) {
      if (isBusyError(e)) {
        // Nothing was signed, so the caller may safely retry.
        this.logger.warn("ledger busy", { caller: caller.name });
        return jsonResponse(503, "ledger_busy", "ledger is busy; retry shortly", { "x-should-retry": "true", "retry-after": "1" });
      }
      throw e;
    }
    if (!reservation.ok) {
      if (reservation.reason === "idempotency_conflict") return this.idempotencyConflict(reservation);
      // reserveAtomic already logged the denied row.
      const msg = `${reservation.scope} daily cap exceeded`;
      this.deps.alerts.notify({ caller: caller.name, domain: where.domain, reason: "daily_cap_exceeded", detail: msg });
      this.logger.warn("request denied", { caller: caller.name, domain: where.domain, reason: "daily_cap_exceeded" });
      return jsonResponse(403, "daily_cap_exceeded", msg);
    }
    const rowId = reservation.id;

    // ---- 4. sign -----------------------------------------------------------
    let signatureHeader: string;
    try {
      const authorization = {
        from: this.deps.signer.address,
        to: pay.payTo,
        value: pay.amount,
        validAfter: pay.validAfter,
        validBefore: pay.validBefore,
        nonce,
      };
      const signature = await this.deps.signer.signTransferWithAuthorization({
        domain: pay.domain,
        message: authorization,
        maxValueAtomic: perCallCap,
        allowZeroValue: pay.amount === 0n && curDomain.allowZeroAmount === true,
      });
      signatureHeader = encodePaymentSignature({
        resource: parsed.value.resource,
        accepted: pay.accepted,
        signature,
        authorization,
      });
    } catch (e) {
      // Nothing left the process, so don't let this eat budget.
      this.safely(() => this.deps.ledger.releaseReservation(rowId, "signing_failed"));
      this.logger.error("signing failed", { caller: caller.name, error: (e as Error).message });
      return jsonResponse(500, "signing_failed");
    }

    // ---- 5. last look at live config, then retry exactly once with PAYMENT-SIGNATURE ---------------
    // Releasing is only legitimate here: the signature has not left the process yet. This check and the
    // fetch below are in the same synchronous run, so nothing can change in between.
    let stale: { reason: string; message: string; status?: number } | undefined;
    try {
      stale = this.paymentStillAllowed(req, url, pay, {
        reservedUtcDay: reservation.utcDay,
        reservedCallerName: caller.name,
        validAfter: pay.validAfter,
        validBefore: pay.validBefore,
        resourceUrl: parsed.value.resource.url,
      });
    } catch (e) {
      this.logger.error("pre-dispatch policy re-check failed", { error: (e as Error).message });
      stale = { reason: "policy_recheck_failed", message: "policy could not be re-checked" };
    }
    if (stale) {
      this.safely(() => this.deps.ledger.releaseReservation(rowId, `policy_changed:${stale.reason}`));
      this.deps.alerts.notify({ caller: caller.name, domain: where.domain, reason: stale.reason, detail: stale.message });
      this.logger.warn("payment aborted before dispatch: config changed", {
        caller: caller.name,
        domain: where.domain,
        reason: stale.reason,
        generation: this.deps.policy.generation,
      });
      return jsonResponse(stale.status ?? 403, stale.reason, stale.message);
    }

    const retryHeaders = new Headers(headers);
    retryHeaders.set("payment-signature", signatureHeader);

    const receipt = (decision: Receipt["decision"], txHash: string | null): Receipt => ({
      decision,
      amountAtomic: pay.amount.toString(),
      amountUsd: formatUsdc(pay.amount),
      txHash,
      nonce,
      chain: pay.network,
      payee: pay.payTo,
    });

    type Outcome =
      | { settled: true; tx: string | null; confirmed: boolean }
      | { settled: false; reason: string; tx: string | null };

    /**
     * Record the outcome and report what the DURABLE state actually is. Past this point the authorization
     * may be spent upstream, so a row is never released, and any response that isn't a clean settled 2xx
     * tells retrying SDKs (X-Should-Retry) not to pay twice.
     */
    const finalize = (o: Outcome, r: ProxyResponse, status: number | undefined): ProxyResponse => {
      let decision: Receipt["decision"];
      let ok: boolean;
      if (o.settled) {
        ok = this.safely(() => this.deps.ledger.markSettled(rowId, status, o.tx));
        decision = "settled";
        if (ok) {
          this.logger.info("payment settled", { caller: caller.name, domain: where.domain, amountAtomic: pay.amount, status });
        }
      } else {
        ok = this.safely(() => this.deps.ledger.markUnsettledTimeout(rowId, o.reason, status, o.tx));
        decision = "unsettled_timeout";
        this.logger.warn("payment unsettled", { caller: caller.name, domain: where.domain, reason: o.reason, status });
      }
      if (!ok) {
        // Report what is actually durable, never what we intended to write.
        decision = "bookkeeping_error_unknown";
        try {
          decision = this.deps.ledger.getRow(rowId)?.decision ?? "bookkeeping_error_unknown";
        } catch {
          /* unreadable */
        }
        this.logger.error("ledger update failed", { caller: caller.name, rowId, durable: decision });
      }
      let txOut: string | null = o.tx;
      if (!ok) {
        txOut = null;
        try {
          txOut = this.deps.ledger.getRow(rowId)?.tx_hash ?? null;
        } catch {
          /* unreadable */
        }
      }
      const cleanSuccess = ok && o.settled && r.status >= 200 && r.status < 300;
      return {
        ...r,
        headers: { ...r.headers, ...(cleanSuccess ? {} : NO_RETRY), "x-x402-receipt": JSON.stringify(receipt(decision, txOut)) },
      };
    };

    // Deliberately NOT tied to the downstream request (req.signal): a client disconnect must not abandon
    // accounting. Only this timer, or the stream guard after headers arrive, can abort the signed retry.
    let doneTracking!: () => void;
    const tracker = new Promise<void>((resolve) => {
      doneTracking = resolve;
    });
    this.inflight.add(tracker);
    try {
      const retryCtl = new AbortController();
      const retryTimer = setTimeout(() => retryCtl.abort(), this.timeoutMs);
      let res2: Response;
      try {
        res2 = await this.fetchFn(url, {
          method,
          headers: retryHeaders,
          body,
          redirect: "manual",
          signal: retryCtl.signal,
        });
      } catch (e) {
        clearTimeout(retryTimer);
        return isTimeout(e)
          ? finalize({ settled: false, reason: "timeout", tx: null }, jsonResponse(504, "upstream_timeout"), undefined)
          : finalize({ settled: false, reason: "network_error", tx: null }, jsonResponse(502, "upstream_error"), undefined);
      }

      // Settlement evidence comes from headers, so capture it BEFORE touching the body: a body read
      // error or size limit must never discard proof that the payment settled.
      const status2 = res2.status;
      const evidence = interpretPaymentResponse(res2.headers.get("payment-response"), {
        network: pay.network,
        payer: this.deps.signer.address,
        allowEmptyTransaction: pay.amount === 0n,
      });
      const classify = (): Outcome => {
        if (status2 >= 200 && status2 < 300) {
          if (!evidence.present) return { settled: true, tx: null, confirmed: false };
          if (!evidence.valid) return { settled: false, reason: "settlement_evidence_invalid", tx: null };
          if (!evidence.success) return { settled: false, reason: "settlement_reported_failure", tx: evidence.txHash };
          return { settled: true, tx: evidence.txHash, confirmed: evidence.confirmed };
        }
        // Non-2xx after signing: the authorization may still be broadcast before validBefore, so stay
        // conservative unless upstream proves settlement with a matching, non-empty tx hash.
        if (evidence.confirmed) {
          return { settled: true, tx: evidence.txHash, confirmed: true };
        }
        return { settled: false, reason: status2 >= 500 ? "upstream_5xx" : `upstream_${status2}`, tx: evidence.txHash };
      };

      if (status2 >= 300 && status2 < 400) {
        try {
          await discardBody(res2);
        } finally {
          clearTimeout(retryTimer);
        }
        const redirected: Outcome = evidence.confirmed
          ? { settled: true, tx: evidence.txHash, confirmed: true }
          : { settled: false, reason: "redirect_blocked", tx: evidence.txHash };
        return finalize(redirected, jsonResponse(502, "redirect_blocked"), status2);
      }

      // Paid native SSE: commit settlement (ledger row + receipt headers) BEFORE the first chunk is relayed.
      if (wantsStream && status2 >= 200 && status2 < 300 && SSE_CONTENT_TYPE_RE.test(res2.headers.get("content-type") ?? "") && res2.body) {
        clearTimeout(retryTimer);
        const stream = guardStream(res2.body, retryCtl, this.streamIdleMs);
        try {
          return finalize(classify(), { status: status2, headers: pickResponseHeaders(res2.headers), body: Buffer.alloc(0), stream }, status2);
        } catch (e) {
          await stream.cancel().catch(() => undefined);
          throw e;
        }
      }

      let buf2: Buffer;
      try {
        buf2 = await readBody(res2, this.maxResponseBytes);
      } catch (e) {
        const reason = e instanceof BodyTooLargeError ? "response_too_large" : isTimeout(e) ? "timeout" : "body_read_error";
        let o = classify();
        if (o.settled && !o.confirmed) o = { settled: false, reason, tx: o.tx };
        return finalize(o, jsonResponse(502, "upstream_body_error"), status2);
      } finally {
        clearTimeout(retryTimer);
      }

      const paidOut = { status: status2, headers: pickResponseHeaders(res2.headers), body: buf2 };
      return finalize(classify(), wantsStream && status2 >= 200 && status2 < 300 ? streamFallback(paidOut, buf2, includeUsage) : paidOut, status2);
    } finally {
      this.inflight.delete(tracker);
      doneTracking();
    }
  }

  /**
   * Wait until every signed retry dispatched so far has finalized its ledger decision. Resolves true when
   * none remain, false on timeout. Never throws.
   */
  async drain(timeoutMs = 15_000): Promise<boolean> {
    let timer: ReturnType<typeof setTimeout> | undefined;
    const timeout = new Promise<false>((resolve) => {
      timer = setTimeout(() => resolve(false), timeoutMs);
    });
    try {
      while (this.inflight.size > 0) {
        const all = Promise.allSettled([...this.inflight]).then(() => true as const);
        if (!(await Promise.race([all, timeout]))) return this.inflight.size === 0;
      }
      return true;
    } catch {
      return false;
    } finally {
      clearTimeout(timer);
    }
  }

  /** Ledger bookkeeping must never throw into the HTTP path. Returns whether the update took effect. */
  private safely(fn: () => unknown): boolean {
    try {
      return fn() !== false;
    } catch (e) {
      this.logger.error("ledger update failed (row stays reserved and counted)", { error: (e as Error).message });
      return false;
    }
  }
}
