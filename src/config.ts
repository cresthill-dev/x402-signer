import { createHash, timingSafeEqual } from "node:crypto";
import { isAddress } from "viem";
import { z } from "zod";
import { MAX_CONFIG_BYTES, ownedByRootOrSelf, readFileNoFollow } from "./safe-file.js";

// ---------------------------------------------------------------------------
// Logging (shared plumbing; never log secrets, headers, or bodies)
// ---------------------------------------------------------------------------

export interface Logger {
  info(msg: string, fields?: Record<string, unknown>): void;
  warn(msg: string, fields?: Record<string, unknown>): void;
  error(msg: string, fields?: Record<string, unknown>): void;
}

export function createLogger(write: (line: string) => void = (l) => process.stderr.write(l + "\n")): Logger {
  const emit = (level: string, msg: string, fields?: Record<string, unknown>) => {
    try {
      write(
        JSON.stringify({ ts: new Date().toISOString(), level, msg, ...fields }, (_k, v) =>
          typeof v === "bigint" ? v.toString() : v,
        ),
      );
    } catch {
      /* logging must never throw */
    }
  };
  return {
    info: (m, f) => emit("info", m, f),
    warn: (m, f) => emit("warn", m, f),
    error: (m, f) => emit("error", m, f),
  };
}

export const silentLogger: Logger = { info() {}, warn() {}, error() {} };

// ---------------------------------------------------------------------------
// Exact USD <-> atomic USDC (6 decimals). No floating-point arithmetic, ever.
// ---------------------------------------------------------------------------

export const USDC_DECIMALS = 6;
const ATOMIC_PER_USD = 1_000_000n;
export const MAX_UINT256 = (1n << 256n) - 1n;

const USD_DECIMAL_RE = /^([0-9]+)(?:\.([0-9]{1,6}))?$/;

/**
 * Parse an exact decimal USD amount ("0.50", 4, "4.00") into atomic USDC.
 * Numbers are converted through their shortest round-trip decimal string, so
 * scientific notation (1e-7), NaN, Infinity, negatives and >6 decimals are
 * rejected rather than silently rounded.
 */
export function parseUsdToAtomic(input: string | number): bigint {
  let s: string;
  if (typeof input === "number") {
    if (!Number.isFinite(input)) throw new Error("USD amount must be finite");
    s = String(input);
  } else if (typeof input === "string") {
    s = input;
  } else {
    throw new Error("USD amount must be a string or number");
  }
  const m = USD_DECIMAL_RE.exec(s);
  if (!m) throw new Error(`invalid USD amount ${JSON.stringify(s)} (non-negative decimal, max 6 places)`);
  const whole = BigInt(m[1]!);
  const frac = BigInt((m[2] ?? "").padEnd(USDC_DECIMALS, "0") || "0");
  const atomic = whole * ATOMIC_PER_USD + frac;
  if (atomic > MAX_UINT256) throw new Error("USD amount too large");
  return atomic;
}

/** Format atomic USDC as a decimal USD string with at least 2 and at most 6 places. */
export function formatUsdc(atomic: bigint): string {
  if (atomic < 0n) throw new Error("negative amount");
  const whole = atomic / ATOMIC_PER_USD;
  const frac = (atomic % ATOMIC_PER_USD).toString().padStart(USDC_DECIMALS, "0").replace(/0+$/, "").padEnd(2, "0");
  return `${whole}.${frac}`;
}

const usdAtomic = z.union([z.string(), z.number()]).transform((v, ctx): bigint => {
  try {
    return parseUsdToAtomic(v);
  } catch (e) {
    ctx.addIssue({ code: "custom", message: (e as Error).message });
    return z.NEVER;
  }
});
const positiveUsdAtomic = usdAtomic.refine((v) => v > 0n, { message: "must be > 0" });

// ---------------------------------------------------------------------------
// policy.json
// ---------------------------------------------------------------------------

const HOSTNAME_RE = /^(?=.{1,253}$)[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*$/;

export const MAX_TTL_CEILING_SECONDS = 600;

const pathPrefix = z
  .string()
  .max(512)
  .refine((p) => p.startsWith("/"), { message: "path prefix must start with '/'" })
  .refine((p) => !/[?#\\]/.test(p) && !p.split("/").some((seg) => seg === ".." || seg === "."), {
    message: "path prefix must not contain ?, #, backslash or dot segments",
  })
  .transform((p) => (p.length > 1 ? p.replace(/\/+$/, "") || "/" : p));

const payeeAddress = z
  .string()
  .refine((a) => isAddress(a, { strict: false }), { message: "invalid EVM address" })
  .transform((a) => a.toLowerCase());

/** Max validity window (seconds) of a zero-amount ($0) authorization. */
export const ZERO_AMOUNT_MAX_TTL_SECONDS = 60;

/** Strict canonical https origin: exactly what `new URL(s).origin` would print. */
const resourceOrigin = z
  .string()
  .max(512)
  .refine(
    (s) => {
      if (/[*\s]/.test(s) || !URL.canParse(s)) return false;
      const u = new URL(s);
      return (
        u.protocol === "https:" &&
        u.username === "" &&
        u.password === "" &&
        u.pathname === "/" &&
        u.search === "" &&
        u.hash === "" &&
        HOSTNAME_RE.test(u.hostname) &&
        s === u.origin
      );
    },
    { message: "must be a canonical https origin (e.g. https://api.example.com[:port]; no path, wildcard or userinfo)" },
  );

const DomainPolicySchema = z
  .object({
    maxPerCallUsd: positiveUsdAtomic.optional(),
    allowedPayees: z.array(payeeAddress).min(1).max(64).optional(),
    /** Omitted => every path on the host is allowed. */
    allowedPathPrefixes: z.array(pathPrefix).min(1).max(64).optional(),
    defaultMaxTokens: z.number().int().min(1).max(1_000_000).optional(),
    /** Extra origins a challenge's `resource.url` may name (opt-in; requires allowedPayees). */
    allowedResourceOrigins: z.array(resourceOrigin).min(1).max(64).optional(),
    /** Permit $0 authorizations (auth-only flows; opt-in; requires allowedPayees). */
    allowZeroAmount: z.boolean().optional(),
  })
  .strict()
  .superRefine((d, ctx) => {
    const optsIn = (d.allowedResourceOrigins !== undefined && d.allowedResourceOrigins.length > 0) || d.allowZeroAmount === true;
    if (optsIn && (d.allowedPayees === undefined || d.allowedPayees.length === 0)) {
      ctx.addIssue({
        code: "custom",
        path: ["allowedPayees"],
        message: "allowedPayees is required when allowedResourceOrigins or allowZeroAmount is set",
      });
    }
  });

export interface DomainPolicy {
  host: string;
  maxPerCallAtomic?: bigint;
  /** lowercase 0x addresses */
  allowedPayees?: string[];
  allowedPathPrefixes?: string[];
  defaultMaxTokens?: number;
  /** Canonical https origins (besides the requested one) that `resource.url` may name. */
  allowedResourceOrigins?: string[];
  allowZeroAmount?: boolean;
}

export interface Policy {
  paused: boolean;
  defaultPerCallCapAtomic: bigint;
  dailyCapAtomic: bigint;
  maxTtlSeconds: number;
  domains: ReadonlyMap<string, DomainPolicy>;
}

const PolicyFileSchema = z
  .object({
    paused: z.boolean().default(false),
    defaultPerCallCapUsd: positiveUsdAtomic,
    dailyCapUsd: positiveUsdAtomic,
    maxTtlSeconds: z.number().int().min(1).max(MAX_TTL_CEILING_SECONDS).default(MAX_TTL_CEILING_SECONDS),
    allowedDomains: z.record(z.string(), DomainPolicySchema),
  })
  .strict()
  .superRefine((p, ctx) => {
    for (const host of Object.keys(p.allowedDomains)) {
      if (!HOSTNAME_RE.test(host)) {
        ctx.addIssue({
          code: "custom",
          path: ["allowedDomains", host],
          message: "domain key must be a lowercase hostname (no scheme, port or path)",
        });
      }
    }
  })
  .transform((p): Policy => {
    const domains = new Map<string, DomainPolicy>();
    for (const [host, d] of Object.entries(p.allowedDomains)) {
      domains.set(host, {
        host,
        maxPerCallAtomic: d.maxPerCallUsd,
        allowedPayees: d.allowedPayees,
        allowedPathPrefixes: d.allowedPathPrefixes,
        defaultMaxTokens: d.defaultMaxTokens,
        allowedResourceOrigins: d.allowedResourceOrigins,
        allowZeroAmount: d.allowZeroAmount,
      });
    }
    return {
      paused: p.paused,
      defaultPerCallCapAtomic: p.defaultPerCallCapUsd,
      dailyCapAtomic: p.dailyCapUsd,
      maxTtlSeconds: p.maxTtlSeconds,
      domains,
    };
  });

export function parsePolicy(raw: unknown): Policy {
  return PolicyFileSchema.parse(raw);
}

// ---------------------------------------------------------------------------
// callers.json  (sha256(token) hex -> name | { name, dailyCapUsd? })
// ---------------------------------------------------------------------------

export interface Caller {
  name: string;
  dailyCapAtomic?: bigint;
  /** Lowercase hex sha256 of the bearer token (never the token itself). Set by the registry. */
  hash?: string;
}

interface CallerEntry {
  hash: Buffer;
  caller: Caller;
}

const hexOf = (b: Buffer): string => b.toString("hex");

export interface CallerTable {
  entries: CallerEntry[];
}

const callerName = z
  .string()
  .min(1)
  .max(64)
  .regex(/^[A-Za-z0-9._-]+$/, "caller name must match [A-Za-z0-9._-]+");

const CallerValueSchema = z.union([
  callerName.transform((name): Caller => ({ name })),
  z
    .object({ name: callerName, dailyCapUsd: positiveUsdAtomic.optional() })
    .strict()
    .transform((c): Caller => ({ name: c.name, dailyCapAtomic: c.dailyCapUsd })),
]);

const SHA256_HEX_RE = /^[0-9a-fA-F]{64}$/;

const CallersFileSchema = z
  .record(z.string(), CallerValueSchema)
  .superRefine((rec, ctx) => {
    const seen = new Set<string>();
    for (const k of Object.keys(rec)) {
      if (!SHA256_HEX_RE.test(k)) {
        ctx.addIssue({ code: "custom", path: [k], message: "key must be a 64-char sha256 hex digest" });
        continue;
      }
      const lower = k.toLowerCase();
      if (seen.has(lower)) ctx.addIssue({ code: "custom", path: [k], message: "duplicate token hash" });
      seen.add(lower);
    }
  })
  .transform((rec): CallerTable => ({
    entries: Object.entries(rec).map(([hash, caller]) => {
      const h = Buffer.from(hash, "hex");
      return { hash: h, caller: { ...caller, hash: hexOf(h) } };
    }),
  }));

/**
 * Validation errors never echo a map key (a mistakenly pasted raw token would otherwise leak into
 * logs): entries are reported as `callers[<index>]`.
 */
export function parseCallers(raw: unknown): CallerTable {
  const result = CallersFileSchema.safeParse(raw);
  if (result.success) return result.data;
  const keys = typeof raw === "object" && raw !== null && !Array.isArray(raw) ? Object.keys(raw) : [];
  const msgs = result.error.issues.map((i) => {
    const [first, ...rest] = i.path;
    const idx = typeof first === "string" ? keys.indexOf(first) : -1;
    const where = idx >= 0 ? [`callers[${idx}]`, ...rest].join(".") : i.path.length === 0 ? "(root)" : "callers[?]";
    return `${where}: ${i.message}`;
  });
  throw new Error(`invalid callers file (keys must be 64-hex SHA-256 digests): ${msgs.join("; ")}`);
}

export function hashToken(token: string): Buffer {
  return createHash("sha256").update(token, "utf8").digest();
}

const MAX_TOKEN_LENGTH = 4096;

/** Constant-time (w.r.t. which entry matches) token lookup. Never short-circuits. */
export function authenticateToken(table: CallerTable, token: string | undefined): Caller | null {
  if (typeof token !== "string" || token.length === 0 || token.length > MAX_TOKEN_LENGTH) return null;
  const digest = hashToken(token);
  let found: Caller | null = null;
  for (const e of table.entries) {
    if (timingSafeEqual(digest, e.hash)) found = e.caller;
  }
  return found;
}

// ---------------------------------------------------------------------------
// Reloadable config files (atomic swap; keep previous on any failure)
// ---------------------------------------------------------------------------

/**
 * Load a JSON config through the shared no-symlink loader. Refuses group/world-writable files and
 * files owned by anyone but root / the daemon user; `secret` files (callers.json) must also not be
 * world-readable.
 */
export function readJsonFile(path: string, opts: { secret?: boolean } = {}): unknown {
  const text = readFileNoFollow(path, {
    maxBytes: MAX_CONFIG_BYTES,
    validate: (st) => {
      if ((st.mode & 0o022) !== 0) throw new Error(`${path} must not be group- or world-writable`);
      if (opts.secret && (st.mode & 0o004) !== 0) throw new Error(`${path} must not be world-readable`);
      if (!ownedByRootOrSelf(st)) throw new Error(`${path} must be owned by root or the daemon user`);
      const uid = process.getuid?.();
      if (uid !== undefined && uid !== 0 && st.uid !== 0) {
        throw new Error(`${path} must be owned by root (root-controlled config)`);
      }
    },
  });
  try {
    return JSON.parse(text);
  } catch (e) {
    if (opts.secret && e instanceof SyntaxError) throw new Error(`${path}: invalid JSON syntax`); // never echo input
    throw e;
  }
}

export type ReloadResult = { ok: true } | { ok: false; error: string };
export type StageResult<T> = { ok: true; value: T } | { ok: false; error: string };

export class ReloadableFile<T> {
  private current: T;
  private loaded: Date;
  private gen = 0;

  /** Throws if the initial load fails (daemon must not start without valid config). */
  constructor(
    readonly path: string,
    private readonly parse: (raw: unknown) => T,
    private readonly label: string,
    protected readonly logger: Logger,
    private readonly now: () => Date = () => new Date(),
    private readonly secret = false,
  ) {
    this.current = parse(readJsonFile(path, { secret }));
    this.loaded = now();
  }

  get(): T {
    return this.current;
  }

  get loadedAt(): Date {
    return this.loaded;
  }

  /** Monotonic; bumped on every successful install so in-flight work can detect config changes. */
  get generation(): number {
    return this.gen;
  }

  /** Read + validate the file without installing it. */
  stage(): StageResult<T> {
    try {
      return { ok: true, value: this.parse(readJsonFile(this.path, { secret: this.secret })) };
    } catch (e) {
      return { ok: false, error: formatConfigError(e) };
    }
  }

  install(next: T): void {
    this.current = next;
    this.loaded = this.now();
    this.gen++;
    this.logger.info(`${this.label} reloaded`, { path: this.path, generation: this.gen });
  }

  reload(): ReloadResult {
    const s = this.stage();
    if (!s.ok) {
      this.logger.error(`${this.label} reload failed; keeping previous config`, { path: this.path, error: s.error });
      return s;
    }
    this.install(s.value);
    return { ok: true };
  }
}

export function formatConfigError(e: unknown): string {
  if (e instanceof z.ZodError) {
    return e.issues.map((i) => `${i.path.join(".") || "(root)"}: ${i.message}`).join("; ");
  }
  return e instanceof Error ? e.message : String(e);
}

export class PolicyManager extends ReloadableFile<Policy> {
  constructor(path: string, logger: Logger = silentLogger, now?: () => Date) {
    super(path, parsePolicy, "policy", logger, now);
  }

  /** Fail-closed partial reload: keep the current policy but force the kill switch on. */
  forcePause(): void {
    this.install({ ...this.get(), paused: true });
  }
}

export class CallerRegistry extends ReloadableFile<CallerTable> {
  constructor(path: string, logger: Logger = silentLogger, now?: () => Date) {
    super(path, parseCallers, "callers", logger, now, true);
  }

  authenticate(token: string | undefined): Caller | null {
    return authenticateToken(this.get(), token);
  }

  /** Current record for a token hash (lowercase hex), or null if it is no longer registered. */
  lookupByHash(hashHex: string | undefined): Caller | null {
    if (typeof hashHex !== "string" || !SHA256_HEX_RE.test(hashHex)) return null;
    const digest = Buffer.from(hashHex, "hex");
    let found: Caller | null = null;
    for (const e of this.get().entries) {
      if (timingSafeEqual(digest, e.hash)) found = e.caller;
    }
    return found;
  }

  isActive(hashHex: string | undefined): boolean {
    return this.lookupByHash(hashHex) !== null;
  }
}

/**
 * SIGHUP reload of BOTH files: stage and validate each before installing either, so a half-applied
 * reload never happens. The one exception is the emergency kill switch: if callers.json is broken but
 * the new policy.json says `paused: true`, only that pause is applied (fail closed).
 */
export function reloadConfigs(
  policy: PolicyManager,
  callers: CallerRegistry,
  logger: Logger = silentLogger,
): { policy: ReloadResult; callers: ReloadResult; applied: "both" | "pause_only" | "none" } {
  const p = policy.stage();
  const c = callers.stage();
  if (p.ok && c.ok) {
    policy.install(p.value);
    callers.install(c.value);
    return { policy: { ok: true }, callers: { ok: true }, applied: "both" };
  }
  if (!p.ok) logger.error("policy reload failed; keeping previous config", { path: policy.path, error: p.error });
  if (!c.ok) logger.error("callers reload failed; keeping previous config", { path: callers.path, error: c.error });
  let applied: "pause_only" | "none" = "none";
  if (p.ok && p.value.paused) {
    policy.forcePause();
    applied = "pause_only";
    logger.warn("new policy requests pause but callers reload failed: applied pause only");
  } else if (p.ok) {
    logger.error("reload aborted: previous policy and callers kept");
  }
  return {
    policy: p.ok ? { ok: true } : p,
    callers: c.ok ? { ok: true } : c,
    applied,
  };
}

/** Validate a policy file without installing it (used by `x402-signer reload`). */
export function validatePolicyFile(path: string): Policy {
  return parsePolicy(readJsonFile(path));
}

export function validateCallersFile(path: string): CallerTable {
  return parseCallers(readJsonFile(path, { secret: true }));
}

// ---------------------------------------------------------------------------
// Daemon runtime config
// ---------------------------------------------------------------------------

export const DEFAULT_SOCKET_PATH = "/run/x402-signer/proxy.sock";
export const DEFAULT_BLOCKRUN_BASE_URL = "https://blockrun.ai";
/** BlockRun's Claude first-token timeout is 240s; leave headroom for the 402 round trip. */
export const DEFAULT_DAEMON_REQUEST_TIMEOUT_MS = 250_000;
/** Node 22 / Undici transport limit (headersTimeout/bodyTimeout default 300s). */
export const MAX_REQUEST_TIMEOUT_MS = 300_000;

export interface ListenAddress {
  host: "127.0.0.1" | "::1";
  port: number;
}

const LISTEN_V4_RE = /^127\.0\.0\.1:([1-9][0-9]{0,4})$/;
const LISTEN_V6_RE = /^\[::1\]:([1-9][0-9]{0,4})$/;

/**
 * Parse an optional loopback-only TCP listen address. Only the literal forms `127.0.0.1:<port>` and
 * `[::1]:<port>` (port 1..65535, no leading zeros) are accepted: no wildcard binds, no hostnames
 * (`localhost` may resolve elsewhere), no other 127/8 addresses, no IPv4-mapped IPv6, no scheme, no whitespace.
 */
export function parseListenAddress(raw: string): ListenAddress {
  const fail = (): never => {
    throw new Error("listen must be exactly '127.0.0.1:<port>' or '[::1]:<port>' (port 1-65535); non-loopback binds are refused");
  };
  if (typeof raw !== "string") return fail();
  const v4 = LISTEN_V4_RE.exec(raw);
  const v6 = v4 ? null : LISTEN_V6_RE.exec(raw);
  const m = v4 ?? v6;
  if (!m) return fail();
  const port = Number(m[1]);
  if (!Number.isInteger(port) || port < 1 || port > 65535) return fail();
  return { host: v4 ? "127.0.0.1" : "::1", port };
}

export function formatListenAddress(a: ListenAddress): string {
  return a.host === "::1" ? `[::1]:${a.port}` : `${a.host}:${a.port}`;
}

const listenField = z.string().transform((v, ctx): ListenAddress => {
  try {
    return parseListenAddress(v);
  } catch (e) {
    ctx.addIssue({ code: "custom", message: (e as Error).message });
    return z.NEVER;
  }
});

/** Accepts a number, or a plain decimal string (CLI flag / environment variable). */
const timeoutMsField = z
  .union([z.number(), z.string().regex(/^[0-9]{1,9}$/, "must be a plain integer number of milliseconds").transform(Number)])
  .pipe(z.number().int().min(1000).max(MAX_REQUEST_TIMEOUT_MS));

const socketMode = z
  .union([z.string().regex(/^[0-7]{3,4}$/, "octal string like \"0660\""), z.number().int()])
  .transform((v) => (typeof v === "string" ? parseInt(v, 8) : v))
  .refine((m) => m >= 0 && m <= 0o777, { message: "invalid mode" })
  .refine((m) => (m & 0o007) === 0, { message: "socket must not be world-accessible" });

export const DaemonConfigSchema = z
  .object({
    policyPath: z.string().min(1),
    callersPath: z.string().min(1),
    keyFile: z.string().min(1),
    dbPath: z.string().min(1),
    socketPath: z.string().min(1).default(DEFAULT_SOCKET_PATH),
    socketMode: socketMode.default(0o660),
    jsonlPath: z.string().min(1).optional(),
    pidFile: z.string().min(1).optional(),
    blockrunBaseUrl: z
      .string()
      .url()
      .refine((u) => new URL(u).protocol === "https:", { message: "blockrunBaseUrl must be https" })
      .default(DEFAULT_BLOCKRUN_BASE_URL),
    /** Optional loopback-only TCP listener (in addition to the Unix socket). */
    listen: listenField.optional(),
    requestTimeoutMs: timeoutMsField.default(DEFAULT_DAEMON_REQUEST_TIMEOUT_MS),
    alertCooldownMs: z.number().int().min(0).max(24 * 3600 * 1000).default(15 * 60 * 1000),
  })
  .strict();

export type DaemonConfig = z.infer<typeof DaemonConfigSchema>;

/** Precedence: CLI flags > environment > config file. */
export function resolveDaemonConfig(
  flags: Record<string, string | undefined>,
  env: Record<string, string | undefined>,
  file: Record<string, unknown> = {},
): DaemonConfig {
  const pick = (key: string, envName: string): unknown => flags[key] ?? env[envName] ?? file[key];
  const merged: Record<string, unknown> = {
    ...file,
    policyPath: pick("policyPath", "X402_SIGNER_POLICY"),
    callersPath: pick("callersPath", "X402_SIGNER_CALLERS"),
    keyFile: pick("keyFile", "X402_SIGNER_KEY_FILE"),
    dbPath: pick("dbPath", "X402_SIGNER_DB"),
    socketPath: pick("socketPath", "X402_SIGNER_SOCKET"),
    socketMode: pick("socketMode", "X402_SIGNER_SOCKET_MODE"),
    jsonlPath: pick("jsonlPath", "X402_SIGNER_JSONL"),
    pidFile: pick("pidFile", "X402_SIGNER_PID_FILE"),
    blockrunBaseUrl: pick("blockrunBaseUrl", "X402_SIGNER_BLOCKRUN_BASE_URL"),
    listen: pick("listen", "X402_SIGNER_LISTEN"),
    requestTimeoutMs: pick("requestTimeoutMs", "X402_SIGNER_REQUEST_TIMEOUT_MS"),
  };
  for (const k of Object.keys(merged)) if (merged[k] === undefined) delete merged[k];
  return DaemonConfigSchema.parse(merged);
}
