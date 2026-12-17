/**
 * Shared offline test harness. Everything is ephemeral: keys are generated in
 * memory, files live under os.tmpdir(), upstreams are local mock HTTP servers.
 */
import { createHash, randomBytes } from "node:crypto";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import http from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { verifyTypedData, type Hex } from "viem";
import { generatePrivateKey } from "viem/accounts";
import { vi } from "vitest";
import { Alerter } from "../../src/alerts.js";
import { CallerRegistry, PolicyManager, type ListenAddress } from "../../src/config.js";
import { Ledger } from "../../src/ledger.js";
import { PaymentProxy } from "../../src/proxy.js";
import { startServer, type RunningServer } from "../../src/server.js";
import { createEip3009Signer, TRANSFER_WITH_AUTHORIZATION_TYPES, type Eip3009Signer } from "../../src/signer.js";
import { b64, BASE_USDC } from "./exa-fixture.js";

export const BASE_DOMAIN = { name: "USD Coin", version: "2", chainId: 8453, verifyingContract: BASE_USDC } as const;

export const tmpDir = (prefix = "x402t-"): string => mkdtempSync(join(tmpdir(), prefix));
export const rmDir = (d: string): void => rmSync(d, { recursive: true, force: true });
export const newKey = (): Hex => generatePrivateKey();
export const newSigner = (nowSec?: () => number): Eip3009Signer => createEip3009Signer(newKey(), { nowSec });
export const sha256Hex = (s: string): string => createHash("sha256").update(s, "utf8").digest("hex");
export const newToken = (): string => `tok_${randomBytes(16).toString("hex")}`;

// ---------------------------------------------------------------------------
// Mock upstream HTTP servers
// ---------------------------------------------------------------------------

export interface Recorded {
  method: string;
  url: string;
  headers: http.IncomingHttpHeaders;
  body: string;
}
export type MockHandler = (req: http.IncomingMessage, res: http.ServerResponse, rec: Recorded) => void | Promise<void>;
export interface Mock {
  host: string;
  port: number;
  origin: string;
  requests: Recorded[];
  close(): Promise<void>;
}

/** Listens on a loopback address (127.0.0.x are all loopback on Linux) on an ephemeral port. */
export async function startMock(host: string, handler: MockHandler): Promise<Mock> {
  const requests: Recorded[] = [];
  const server = http.createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on("data", (c: Buffer) => chunks.push(c));
    req.on("end", () => {
      const rec: Recorded = {
        method: req.method ?? "",
        url: req.url ?? "",
        headers: req.headers,
        body: Buffer.concat(chunks).toString("utf8"),
      };
      requests.push(rec);
      Promise.resolve(handler(req, res, rec)).catch(() => {
        if (!res.headersSent) res.writeHead(500);
        res.end();
      });
    });
  });
  await new Promise<void>((r) => server.listen(0, host, r));
  const port = (server.address() as import("node:net").AddressInfo).port;
  return {
    host,
    port,
    origin: `http://${host}:${port}`,
    requests,
    close: () =>
      new Promise<void>((r) => {
        server.close(() => r());
        server.closeAllConnections();
      }),
  };
}

export interface PaidPayload {
  x402Version: number;
  resource?: unknown;
  accepted: Record<string, any>;
  payload: {
    signature: Hex;
    authorization: { from: Hex; to: Hex; value: string; validAfter: string; validBefore: string; nonce: Hex };
  };
  [k: string]: unknown;
}

export interface PaidMockOptions {
  /** PAYMENT-REQUIRED body (object => base64(JSON)); a string is sent verbatim as the header. */
  required: unknown;
  /** Called after a signature verified. Return true if you wrote the response yourself. */
  onVerified?: (req: http.IncomingMessage, res: http.ServerResponse, p: PaidPayload) => boolean | Promise<boolean>;
  /** Response body for a successful paid call. */
  okBody?: (rec: Recorded) => unknown;
}

export interface PaidMockState {
  /** Signed retries received (header present), verified or not. */
  signed: number;
  verified: PaidPayload[];
  invalid: string[];
  /** Requests that carried no payment header. */
  unpaid: number;
}

/** A 402-then-200 x402 upstream that cryptographically verifies PAYMENT-SIGNATURE with viem. */
export function paidHandler(opts: PaidMockOptions): { handler: MockHandler; state: PaidMockState } {
  const state: PaidMockState = { signed: 0, verified: [], invalid: [], unpaid: 0 };
  const handler: MockHandler = async (req, res, rec) => {
    const sig = req.headers["payment-signature"];
    if (typeof sig !== "string") {
      state.unpaid++;
      // x402 v2 requires resource.url to be on the origin that served the challenge: point it at this mock.
      const required =
        typeof opts.required === "object" && opts.required !== null && "resource" in opts.required
          ? {
              ...opts.required,
              resource: { ...(opts.required as any).resource, url: `http://${req.headers.host}${rec.url}` },
            }
          : opts.required;
      res.writeHead(402, {
        "content-type": "application/json",
        "payment-required": typeof required === "string" ? required : b64(required),
      });
      res.end("{}");
      return;
    }
    state.signed++;
    let p: PaidPayload;
    try {
      p = JSON.parse(Buffer.from(sig, "base64").toString("utf8")) as PaidPayload;
      const a = p.payload.authorization;
      const ok = await verifyTypedData({
        address: a.from,
        domain: BASE_DOMAIN,
        types: TRANSFER_WITH_AUTHORIZATION_TYPES,
        primaryType: "TransferWithAuthorization",
        message: {
          from: a.from,
          to: a.to,
          value: BigInt(a.value),
          validAfter: BigInt(a.validAfter),
          validBefore: BigInt(a.validBefore),
          nonce: a.nonce,
        },
        signature: p.payload.signature,
      });
      if (!ok) throw new Error("bad signature");
    } catch (e) {
      state.invalid.push((e as Error).message);
      res.writeHead(402, { "content-type": "application/json" });
      res.end('{"error":"invalid_signature"}');
      return;
    }
    state.verified.push(p);
    if (opts.onVerified && (await opts.onVerified(req, res, p))) return;
    res.writeHead(200, {
      "content-type": "application/json",
      "payment-response": b64({
        success: true,
        transaction: "0x" + randomBytes(32).toString("hex"),
        network: "eip155:8453",
        payer: p.payload.authorization.from,
      }),
    });
    res.end(JSON.stringify(opts.okBody ? opts.okBody(rec) : { ok: true }));
  };
  return { handler, state };
}

// ---------------------------------------------------------------------------
// Unix-socket client
// ---------------------------------------------------------------------------

export interface SockResponse {
  status: number;
  headers: http.IncomingHttpHeaders;
  text: string;
  json<T = any>(): T;
}

export function sockRequest(
  socketPath: string,
  path: string,
  o: { method?: string; headers?: Record<string, string>; body?: unknown } = {},
): Promise<SockResponse> {
  return new Promise((resolve, reject) => {
    const payload = o.body === undefined ? undefined : typeof o.body === "string" ? o.body : JSON.stringify(o.body);
    const req = http.request(
      {
        socketPath,
        path,
        method: o.method ?? (payload === undefined ? "GET" : "POST"),
        headers: {
          ...(payload !== undefined ? { "content-type": "application/json", "content-length": String(Buffer.byteLength(payload)) } : {}),
          ...(o.headers ?? {}),
        },
      },
      (res) => {
        const chunks: Buffer[] = [];
        res.on("data", (c: Buffer) => chunks.push(c));
        res.on("end", () => {
          const text = Buffer.concat(chunks).toString("utf8");
          resolve({ status: res.statusCode ?? 0, headers: res.headers, text, json: () => JSON.parse(text) });
        });
      },
    );
    req.on("error", reject);
    if (payload !== undefined) req.write(payload);
    req.end();
  });
}

/**
 * Like sockRequest, but hands back the live ClientRequest so a test can destroy the socket mid-flight.
 * `done` never rejects: a client-side abort resolves to the Error.
 */
export function startSockRequest(
  socketPath: string,
  path: string,
  o: { method?: string; headers?: Record<string, string>; body?: unknown } = {},
): { req: http.ClientRequest; done: Promise<SockResponse | Error> } {
  const payload = o.body === undefined ? undefined : typeof o.body === "string" ? o.body : JSON.stringify(o.body);
  let req!: http.ClientRequest;
  const done = new Promise<SockResponse | Error>((resolve) => {
    req = http.request(
      {
        socketPath,
        path,
        method: o.method ?? (payload === undefined ? "GET" : "POST"),
        headers: {
          ...(payload !== undefined ? { "content-type": "application/json", "content-length": String(Buffer.byteLength(payload)) } : {}),
          ...(o.headers ?? {}),
        },
      },
      (res) => {
        const chunks: Buffer[] = [];
        res.on("data", (c: Buffer) => chunks.push(c));
        res.on("end", () => {
          const text = Buffer.concat(chunks).toString("utf8");
          resolve({ status: res.statusCode ?? 0, headers: res.headers, text, json: () => JSON.parse(text) });
        });
        res.on("error", (e) => resolve(e));
      },
    );
    req.on("error", (e) => resolve(e));
    if (payload !== undefined) req.write(payload);
    req.end();
  });
  return { req, done };
}

// ---------------------------------------------------------------------------
// Small async helpers
// ---------------------------------------------------------------------------

export const sleep = (ms: number): Promise<void> => new Promise((r) => setTimeout(r, ms));

export function deferred<T = void>(): { promise: Promise<T>; resolve: (v: T) => void } {
  let resolve!: (v: T) => void;
  const promise = new Promise<T>((r) => {
    resolve = r;
  });
  return { promise, resolve };
}

export async function waitFor(fn: () => boolean | Promise<boolean>, ms = 8000, what = "condition"): Promise<void> {
  const end = Date.now() + ms;
  for (;;) {
    try {
      if (await fn()) return;
    } catch {
      /* retry */
    }
    if (Date.now() > end) throw new Error(`timed out waiting for ${what}`);
    await sleep(25);
  }
}

// ---------------------------------------------------------------------------
// Full stack (policy file + callers file + ledger + signer + proxy + socket server)
// ---------------------------------------------------------------------------

export const ALLOW_ALL_PATHS = undefined;

export function policyJson(
  domains: Record<string, Record<string, unknown>>,
  over: Record<string, unknown> = {},
): Record<string, unknown> {
  return {
    paused: false,
    defaultPerCallCapUsd: 0.5,
    dailyCapUsd: 4.0,
    maxTtlSeconds: 600,
    allowedDomains: domains,
    ...over,
  };
}

export interface StackOptions {
  policy: Record<string, unknown>;
  callers?: { token: string; name: string; dailyCapUsd?: number }[];
  /** Plain-HTTP origins the proxy may talk to (the mocks). */
  insecureOrigins: string[];
  blockrunBaseUrl?: string;
  alertCooldownMs?: number;
  alertNow?: () => number;
  alertFetch?: typeof fetch;
  alertTimeoutMs?: number;
  jsonl?: boolean;
  requestTimeoutMs?: number;
  streamIdleTimeoutMs?: number;
  maxResponseBytes?: number;
  streamWriteTimeoutMs?: number;
  /** Optional loopback TCP listener alongside the Unix socket (port 0 = ephemeral). */
  listen?: ListenAddress;
  signer?: Eip3009Signer;
}

export interface Stack {
  dir: string;
  sock: string;
  dbPath: string;
  policyPath: string;
  callersPath: string;
  jsonlPath: string;
  signer: Eip3009Signer;
  wallet: string;
  ledger: Ledger;
  alerts: Alerter;
  alertFetch: ReturnType<typeof vi.fn>;
  policy: PolicyManager;
  callers: CallerRegistry;
  server: RunningServer;
  /** The PaymentProxy instance (for drain()). */
  paymentProxy: PaymentProxy;
  call(path: string, o?: { token?: string; method?: string; body?: unknown; headers?: Record<string, string> }): Promise<SockResponse>;
  /** POST /proxy convenience. */
  proxy(token: string, req: { method?: string; url: string; headers?: Record<string, string>; body?: unknown }): Promise<SockResponse>;
  close(): Promise<void>;
}

export async function startStack(o: StackOptions): Promise<Stack> {
  const dir = tmpDir();
  const policyPath = join(dir, "policy.json");
  const callersPath = join(dir, "callers.json");
  const dbPath = join(dir, "ledger.db");
  const jsonlPath = join(dir, "ledger.jsonl");
  const sock = join(dir, "p.sock");
  const callerList = o.callers ?? [{ token: "t-agent-a", name: "agent-a" }];
  writeFileSync(policyPath, JSON.stringify(o.policy));
  writeFileSync(
    callersPath,
    JSON.stringify(
      Object.fromEntries(
        callerList.map((c) => [
          sha256Hex(c.token),
          c.dailyCapUsd === undefined ? c.name : { name: c.name, dailyCapUsd: c.dailyCapUsd },
        ]),
      ),
    ),
    { mode: 0o600 }, // callers.json must not be world-readable
  );

  const signer = o.signer ?? newSigner();
  const policy = new PolicyManager(policyPath);
  const callers = new CallerRegistry(callersPath);
  const ledger = new Ledger(dbPath, { jsonlPath: o.jsonl ? jsonlPath : undefined });
  const alertFetch = vi.fn(async () => new Response("{}", { status: 200 }));
  const alerts = new Alerter({
    botToken: "test-bot-token",
    chatId: "test-chat",
    cooldownMs: o.alertCooldownMs ?? 15 * 60 * 1000,
    now: o.alertNow,
    timeoutMs: o.alertTimeoutMs,
    fetch: (o.alertFetch ?? alertFetch) as unknown as typeof fetch,
  });
  const proxy = new PaymentProxy({
    policy,
    callers,
    ledger,
    signer,
    alerts,
    allowInsecureTestOrigins: o.insecureOrigins,
    requestTimeoutMs: o.requestTimeoutMs ?? 5000,
    streamIdleTimeoutMs: o.streamIdleTimeoutMs,
    maxResponseBytes: o.maxResponseBytes,
  });
  const server = await startServer({
    socketPath: sock,
    proxy,
    callers,
    policy,
    ledger,
    walletAddress: signer.address,
    blockrunBaseUrl: o.blockrunBaseUrl,
    listen: o.listen,
    streamWriteTimeoutMs: o.streamWriteTimeoutMs,
  });

  const defaultToken = callerList[0]!.token;
  const call: Stack["call"] = (path, c = {}) =>
    sockRequest(sock, path, {
      method: c.method,
      body: c.body,
      headers: { authorization: `Bearer ${c.token ?? defaultToken}`, ...(c.headers ?? {}) },
    });
  return {
    dir,
    sock,
    dbPath,
    policyPath,
    callersPath,
    jsonlPath,
    signer,
    wallet: signer.address,
    ledger,
    alerts,
    alertFetch,
    policy,
    callers,
    server,
    paymentProxy: proxy,
    call,
    proxy: (token, req) => call("/proxy", { token, body: { method: "GET", ...req } }),
    async close() {
      await server.close();
      await alerts.idle();
      ledger.close();
      rmDir(dir);
    },
  };
}

/** Every `decision` row currently in the ledger. */
export const allRows = (l: Ledger) => l.recent(10_000);
