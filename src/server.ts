/**
 * Unix-domain-socket HTTP server (plus an optional loopback-only TCP listener sharing the same request
 * handler): /health, /proxy, /v1/blockrun/*.
 * Filesystem permissions on the socket are the outer gate; bearer tokens identify the caller.
 */
import { chmodSync, lstatSync, unlinkSync } from "node:fs";
import http from "node:http";
import net from "node:net";
import { z } from "zod";
import {
  formatUsdc,
  silentLogger,
  DEFAULT_BLOCKRUN_BASE_URL,
  type Caller,
  type ListenAddress,
  type Logger,
  type Policy,
} from "./config.js";
import type { Ledger } from "./ledger.js";
import { jsonResponse, type PaymentProxy, type ProxyResponse } from "./proxy.js";

export const MAX_REQUEST_BODY_BYTES = 2 * 1024 * 1024;
/** Time allowed for a client to deliver a full request (not a response-lifetime limit). */
export const DEFAULT_SERVER_REQUEST_TIMEOUT_MS = 310_000;
export const DEFAULT_STREAM_WRITE_TIMEOUT_MS = 60_000;

export interface PolicyHandle {
  get(): Policy;
  readonly loadedAt: Date;
}

export interface CallerAuthenticator {
  authenticate(token: string | undefined): Caller | null;
}

export interface ServerOptions {
  socketPath: string;
  /** Default 0o660 */
  socketMode?: number;
  proxy: Pick<PaymentProxy, "handle">;
  callers: CallerAuthenticator;
  policy: PolicyHandle;
  ledger: Ledger;
  walletAddress: string;
  /** Override for local mock testing; defaults to https://blockrun.ai */
  blockrunBaseUrl?: string;
  maxBodyBytes?: number;
  logger?: Logger;
  /** Optional loopback-only TCP listener (port 0 = ephemeral, programmatic/test use only). */
  listen?: ListenAddress;
  /** http.Server requestTimeout for both listeners. Default 310_000. */
  requestTimeoutMs?: number;
  /** Max time a streamed response may sit blocked on a stalled downstream writer (no 'drain'). Default 60_000. */
  streamWriteTimeoutMs?: number;
}

export interface RunningServer {
  server: http.Server;
  socketPath: string;
  /** Present when `listen` was configured. */
  tcpServer?: http.Server;
  /** The loopback address actually bound (with the real port). */
  listenAddress?: ListenAddress;
  close(): Promise<void>;
}

class PayloadTooLargeError extends Error {}

function readRequestBody(req: http.IncomingMessage, max: number): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    const declared = Number(req.headers["content-length"]);
    if (Number.isFinite(declared) && declared > max) {
      reject(new PayloadTooLargeError());
      return;
    }
    const chunks: Buffer[] = [];
    let total = 0;
    req.on("data", (c: Buffer) => {
      total += c.length;
      if (total > max) {
        chunks.length = 0;
        reject(new PayloadTooLargeError());
        return;
      }
      chunks.push(c);
    });
    req.on("end", () => resolve(Buffer.concat(chunks)));
    req.on("error", reject);
    req.on("aborted", () => reject(new Error("request aborted")));
  });
}

function extractToken(req: http.IncomingMessage): string | undefined {
  const auth = req.headers.authorization;
  if (typeof auth === "string") {
    const m = /^Bearer[ \t]+(\S+)$/i.exec(auth.trim());
    if (m) return m[1];
  }
  const alt = req.headers["x-proxy-caller-token"];
  return typeof alt === "string" && alt.length > 0 ? alt.trim() : undefined;
}

const ProxyBodySchema = z
  .object({
    method: z.string().min(1).max(10),
    url: z.string().min(1).max(8192),
    headers: z
      .record(z.string(), z.string())
      .refine((h) => Object.keys(h).length <= 100, { message: "too many headers" })
      .optional(),
    body: z.union([z.string(), z.record(z.string(), z.unknown()), z.array(z.unknown()), z.number(), z.boolean(), z.null()]).optional(),
  })
  .strict();

const IDEMPOTENCY_KEY_RE = /^[\x21-\x7e]{1,128}$/;

/** Returns the key, undefined if absent, or null if present but invalid. */
function extractIdempotencyKey(req: http.IncomingMessage): string | undefined | null {
  // rawHeaders keeps duplicate lines separate (req.headers would join them as "K, K")
  const vals: string[] = [];
  const seen = new Set<string>();
  for (let i = 0; i + 1 < req.rawHeaders.length; i += 2) {
    const n = req.rawHeaders[i]!.toLowerCase();
    if (n === "idempotency-key" || n === "x-idempotency-key") {
      if (seen.has(n)) return null; // duplicate header lines are never accepted
      seen.add(n);
      vals.push(req.rawHeaders[i + 1]!);
    }
  }
  if (vals.length === 0) return undefined;
  if (vals.some((v) => !IDEMPOTENCY_KEY_RE.test(v) || v !== vals[0])) return null;
  return vals[0];
}

function send(
  res: http.ServerResponse,
  r: ProxyResponse,
  extra: Record<string, string> = {},
  downstream?: AbortSignal,
  writeTimeoutMs = DEFAULT_STREAM_WRITE_TIMEOUT_MS,
): void | Promise<void> {
  if (r.stream) return sendStream(res, r, r.stream, extra, downstream, writeTimeoutMs);
  if (res.headersSent || res.destroyed) return;
  res.writeHead(r.status, { ...r.headers, ...extra, "content-length": String(r.body.length) });
  res.end(r.body);
}

/**
 * Resolves true when the socket drains, or when the response closes / errors (so a dead client never hangs
 * us); resolves false if neither happens within `timeoutMs` (stalled downstream writer).
 */
function waitForDrain(res: http.ServerResponse, timeoutMs: number): Promise<boolean> {
  return new Promise((resolve) => {
    const finish = (ok: boolean): void => {
      clearTimeout(timer);
      res.off("drain", onDone);
      res.off("close", onDone);
      res.off("error", onDone);
      resolve(ok);
    };
    const onDone = (): void => finish(true);
    const timer = setTimeout(() => finish(false), timeoutMs);
    res.once("drain", onDone);
    res.once("close", onDone);
    res.once("error", onDone);
  });
}

/** Relay a live (SSE) body with backpressure. Never rejects. */
async function sendStream(
  res: http.ServerResponse,
  r: ProxyResponse,
  stream: ReadableStream<Uint8Array>,
  extra: Record<string, string>,
  downstream?: AbortSignal,
  writeTimeoutMs = DEFAULT_STREAM_WRITE_TIMEOUT_MS,
): Promise<void> {
  if (res.headersSent || res.destroyed || res.writableEnded || downstream?.aborted) {
    await stream.cancel().catch(() => undefined);
    return;
  }
  const headers: Record<string, string> = {};
  for (const [k, v] of Object.entries({ ...r.headers, ...extra })) {
    const lk = k.toLowerCase();
    if (lk === "content-length" || lk === "transfer-encoding") continue;
    headers[lk] = v;
  }
  headers["cache-control"] ??= "no-cache";
  headers["x-accel-buffering"] = "no";

  res.socket?.setNoDelay(true);
  res.setTimeout(0);
  const reader = stream.getReader();
  const cancelUpstream = (): void => void reader.cancel().catch(() => undefined);
  downstream?.addEventListener("abort", cancelUpstream, { once: true });
  res.once("close", cancelUpstream);
  try {
    res.writeHead(r.status, headers);
    res.flushHeaders();
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      if (res.destroyed) break;
      if (!res.write(value) && !(await waitForDrain(res, writeTimeoutMs))) {
        // Downstream writer is stalled: drop the connection; the ledger decision was committed before streaming.
        res.destroy();
        break;
      }
    }
    if (!res.destroyed) res.end();
  } catch {
    // Upstream failed mid-stream: cut the connection so the client sees a truncated stream, not a clean end.
    res.destroy();
  } finally {
    downstream?.removeEventListener("abort", cancelUpstream);
    res.off("close", cancelUpstream);
    await reader.cancel().catch(() => undefined);
  }
}

export function createRequestListener(opts: ServerOptions): http.RequestListener {
  const logger = opts.logger ?? silentLogger;
  const maxBody = opts.maxBodyBytes ?? MAX_REQUEST_BODY_BYTES;
  const writeTimeoutMs = opts.streamWriteTimeoutMs ?? DEFAULT_STREAM_WRITE_TIMEOUT_MS;
  const blockrunBase = (opts.blockrunBaseUrl ?? DEFAULT_BLOCKRUN_BASE_URL).replace(/\/+$/, "");

  const health = (): ProxyResponse => {
    const policy = opts.policy.get();
    const spent = opts.ledger.dailySpentAtomic();
    return {
      status: 200,
      headers: { "content-type": "application/json" },
      body: Buffer.from(
        JSON.stringify({
          ok: true,
          paused: policy.paused,
          walletAddress: opts.walletAddress,
          dailySpentUsd: formatUsdc(spent),
          dailyCapUsd: formatUsdc(policy.dailyCapAtomic),
          dailySpentAtomic: spent.toString(),
          dailyCapAtomic: policy.dailyCapAtomic.toString(),
          policyLoadedAt: opts.policy.loadedAt.toISOString(),
        }),
      ),
    };
  };

  return async (req, res) => {
    try {
      const { pathname } = new URL(req.url ?? "/", "http://localhost");
      const method = req.method ?? "GET";

      if (pathname === "/health") {
        if (method !== "GET") return send(res, jsonResponse(405, "method_not_allowed"), { allow: "GET" });
        return await send(res, health());
      }

      const isProxy = pathname === "/proxy";
      const isChat = pathname === "/v1/blockrun/chat/completions";
      const isModels = pathname === "/v1/blockrun/models";
      if (!isProxy && !isChat && !isModels) return send(res, jsonResponse(404, "not_found"));

      const allowed = isModels ? "GET" : "POST";
      if (method !== allowed) return send(res, jsonResponse(405, "method_not_allowed"), { allow: allowed });

      // Authenticate before reading any body.
      const caller = opts.callers.authenticate(extractToken(req));
      if (!caller) {
        return await send(res, jsonResponse(401, "unauthorized"), { "www-authenticate": "Bearer" });
      }

      let idempotencyKey = extractIdempotencyKey(req);
      if (idempotencyKey === null) {
        return await send(res, jsonResponse(400, "invalid_idempotency_key", "Idempotency-Key must be 1-128 printable ASCII characters"));
      }

      // Downstream disconnect (socket closed before the response finished). The proxy honours this only
      // during the unpaid probe; after a signed retry is dispatched it is ignored on purpose.
      const downstream = new AbortController();
      res.on("close", () => {
        if (!res.writableFinished) downstream.abort();
      });

      let raw: Buffer;
      try {
        raw = await readRequestBody(req, maxBody);
      } catch (e) {
        if (e instanceof PayloadTooLargeError) {
          res.once("finish", () => req.destroy());
          return await send(res, jsonResponse(413, "payload_too_large"), { connection: "close" });
        }
        return await send(res, jsonResponse(400, "bad_request"));
      }

      if (isModels && raw.length > 0) {
        return await send(res, jsonResponse(400, "invalid_request", "GET /v1/blockrun/models must not carry a body"));
      }

      if (isProxy) {
        let parsed: z.infer<typeof ProxyBodySchema>;
        try {
          parsed = ProxyBodySchema.parse(JSON.parse(raw.toString("utf8")));
        } catch {
          return await send(res, jsonResponse(400, "invalid_request", "body must be JSON {method,url,headers?,body?}"));
        }
        const headers: Record<string, string> = {};
        const inner: string[] = [];
        for (const [k, v] of Object.entries(parsed.headers ?? {})) {
          const lk = k.toLowerCase();
          if (lk === "idempotency-key" || lk === "x-idempotency-key") inner.push(v);
          else headers[k] = v;
        }
        // The key may also ride in the JSON envelope; every copy must be valid and identical.
        const all = [...inner, ...(idempotencyKey ? [idempotencyKey] : [])];
        if (all.some((v) => !IDEMPOTENCY_KEY_RE.test(v) || v !== all[0])) {
          return await send(res, jsonResponse(400, "invalid_idempotency_key", "conflicting or invalid Idempotency-Key values"));
        }
        idempotencyKey = all[0];
        let body: Buffer | string | undefined;
        if (typeof parsed.body === "string") body = parsed.body;
        else if (parsed.body !== undefined && parsed.body !== null) {
          body = JSON.stringify(parsed.body);
          if (!Object.keys(headers).some((k) => k.toLowerCase() === "content-type")) {
            headers["content-type"] = "application/json";
          }
        }
        const out = await opts.proxy.handle({
          caller,
          method: parsed.method,
          url: parsed.url,
          headers,
          body,
          signal: downstream.signal,
          idempotencyKey,
        });
        return await send(res, out, {}, downstream.signal, writeTimeoutMs);
      }

      // OpenAI-compatible BlockRun pass-through. The caller's bearer token is consumed here and
      // is NEVER forwarded: only content-type/accept are copied from the inbound request.
      const fwd: Record<string, string> = {};
      for (const h of ["content-type", "accept"] as const) {
        const v = req.headers[h];
        if (typeof v === "string") fwd[h] = v;
      }
      const out = await opts.proxy.handle({
        caller,
        method: isChat ? "POST" : "GET",
        url: `${blockrunBase}/api/v1/${isChat ? "chat/completions" : "models"}`,
        headers: fwd,
        body: isChat ? raw : undefined,
        signal: downstream.signal,
        idempotencyKey,
        forceChatGuard: isChat,
      });
      return await send(res, out, {}, downstream.signal, writeTimeoutMs);
    } catch (e) {
      logger.error("request handler error", { error: (e as Error).message });
      await send(res, jsonResponse(500, "internal_error"));
    }
  };
}

async function prepareSocketPath(path: string): Promise<void> {
  let st;
  try {
    st = lstatSync(path);
  } catch (e) {
    if ((e as NodeJS.ErrnoException).code === "ENOENT") return;
    throw e;
  }
  if (!st.isSocket()) throw new Error(`${path} exists and is not a socket; refusing to remove it`);
  const probe = await new Promise<{ alive: true } | { alive: false; code: string | undefined }>((resolve) => {
    const s = net.connect(path);
    s.once("connect", () => {
      s.destroy();
      resolve({ alive: true });
    });
    s.once("error", (err: NodeJS.ErrnoException) => resolve({ alive: false, code: err.code }));
  });
  if (probe.alive) throw new Error(`another process is already listening on ${path}`);
  // Only a definite "nobody is listening" proves the socket is stale; timeouts/EACCES etc. do not.
  if (probe.code !== "ECONNREFUSED") {
    throw new Error(`cannot confirm ${path} is stale (connect failed with ${probe.code ?? "unknown error"}); refusing to remove it`);
  }
  // Re-check that the path is still the same socket we inspected before unlinking it.
  const again = lstatSync(path);
  if (!again.isSocket() || again.dev !== st.dev || again.ino !== st.ino) {
    throw new Error(`${path} changed while being checked; refusing to remove it`);
  }
  unlinkSync(path);
}

function validateListen(listen: ListenAddress | undefined): void {
  if (listen === undefined) return;
  const ok =
    typeof listen === "object" &&
    listen !== null &&
    (listen.host === "127.0.0.1" || listen.host === "::1") &&
    Number.isInteger(listen.port) &&
    listen.port >= 0 &&
    listen.port <= 65535;
  if (!ok) throw new Error("listen must be a loopback address (127.0.0.1 or ::1) with an integer port 0-65535");
}

function configureServer(server: http.Server, requestTimeoutMs: number): void {
  server.requestTimeout = requestTimeoutMs;
  server.headersTimeout = 15_000;
  server.maxHeadersCount = 100;
}

function closeServer(server: http.Server): Promise<void> {
  return new Promise<void>((resolve) => {
    if (!server.listening) {
      server.closeAllConnections();
      return resolve();
    }
    server.close(() => resolve());
    server.closeAllConnections();
  });
}

export async function startServer(opts: ServerOptions): Promise<RunningServer> {
  validateListen(opts.listen);
  const requestTimeoutMs = opts.requestTimeoutMs ?? DEFAULT_SERVER_REQUEST_TIMEOUT_MS;
  if (!Number.isSafeInteger(requestTimeoutMs) || requestTimeoutMs <= 0) {
    throw new Error("requestTimeoutMs must be a positive integer");
  }
  await prepareSocketPath(opts.socketPath);
  // One listener instance: both transports share auth, policy, caps, ledger and /health.
  const listener = createRequestListener(opts);
  const server = http.createServer(listener);
  configureServer(server, requestTimeoutMs);

  // Create the socket owner-only, then widen to the configured mode.
  const prevUmask = process.umask(0o077);
  try {
    await new Promise<void>((resolve, reject) => {
      server.once("error", reject);
      server.listen(opts.socketPath, () => {
        server.off("error", reject);
        resolve();
      });
    });
  } finally {
    process.umask(prevUmask);
  }
  chmodSync(opts.socketPath, opts.socketMode ?? 0o660);

  let tcpServer: http.Server | undefined;
  let listenAddress: ListenAddress | undefined;
  if (opts.listen) {
    const listen = opts.listen;
    const tcp = http.createServer(listener);
    configureServer(tcp, requestTimeoutMs);
    try {
      await new Promise<void>((resolve, reject) => {
        tcp.once("error", reject);
        tcp.listen({ host: listen.host, port: listen.port, ipv6Only: listen.host === "::1" }, () => {
          tcp.off("error", reject);
          resolve();
        });
      });
    } catch (e) {
      // Roll back: don't leave a half-started daemon holding the Unix socket.
      await closeServer(server);
      try {
        unlinkSync(opts.socketPath);
      } catch {
        /* already removed by close() */
      }
      throw e;
    }
    tcpServer = tcp;
    listenAddress = { host: listen.host, port: (tcp.address() as net.AddressInfo).port };
  }

  return {
    server,
    socketPath: opts.socketPath,
    tcpServer,
    listenAddress,
    close: async () => {
      await Promise.all([closeServer(server), tcpServer ? closeServer(tcpServer) : undefined]);
    },
  };
}
