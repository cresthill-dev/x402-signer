import { existsSync, writeFileSync } from "node:fs";
import http from "node:http";
import net from "node:net";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import {
  DaemonConfigSchema,
  parseListenAddress,
  resolveDaemonConfig,
  type ListenAddress,
} from "../src/config.js";
import type { Ledger } from "../src/ledger.js";
import { applyChatGuard, DEFAULT_REQUEST_TIMEOUT_MS } from "../src/proxy.js";
import { startServer } from "../src/server.js";
import { b64 } from "./helpers/exa-fixture.js";
import {
  allRows,
  deferred,
  paidHandler,
  policyJson,
  rmDir,
  sleep,
  startMock,
  startStack,
  tmpDir,
  waitFor,
  type Mock,
  type MockHandler,
  type PaidPayload,
  type Stack,
} from "./helpers/harness.js";

const TOKEN = "t-agent-a";
const CHAT_PATH = "/api/v1/chat/completions";
const BLOCKRUN_PAYEE = "0xe9030014F5DAe217d0A152f02A043567b16c1aBf";
const REQUIRED = {
  x402Version: 2,
  error: "Payment required",
  resource: { url: "<mock>", description: "BlockRun AI Gateway - Chat Completions", mimeType: "application/json" },
  accepts: [
    {
      scheme: "exact",
      network: "eip155:8453",
      amount: "2000",
      asset: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
      payTo: BLOCKRUN_PAYEE,
      maxTimeoutSeconds: 300,
      extra: { name: "USD Coin", version: "2" },
    },
  ],
};

const cleanups: (() => Promise<void> | void)[] = [];
afterEach(async () => {
  for (const c of cleanups.splice(0).reverse()) await c();
});
async function mock(host: string, handler: MockHandler): Promise<Mock> {
  const m = await startMock(host, handler);
  cleanups.push(() => m.close());
  return m;
}
async function stack(o: Parameters<typeof startStack>[0]): Promise<Stack> {
  const s = await startStack(o);
  cleanups.push(() => s.close());
  return s;
}

const ipv6Available = await new Promise<boolean>((resolve) => {
  const s = net.createServer();
  s.once("error", () => resolve(false));
  s.listen({ host: "::1", port: 0, ipv6Only: true }, () => s.close(() => resolve(true)));
});

// ===========================================================================
// 1. Loopback-only address parsing / config
// ===========================================================================

describe("parseListenAddress", () => {
  it.each([
    ["127.0.0.1:8080", { host: "127.0.0.1", port: 8080 }],
    ["127.0.0.1:1", { host: "127.0.0.1", port: 1 }],
    ["127.0.0.1:65535", { host: "127.0.0.1", port: 65535 }],
    ["[::1]:8080", { host: "::1", port: 8080 }],
    ["[::1]:65535", { host: "::1", port: 65535 }],
  ])("accepts %s", (raw, expected) => {
    expect(parseListenAddress(raw)).toEqual(expected);
  });

  it.each([
    ["wildcard v4", "0.0.0.0:8080"],
    ["wildcard v6", "[::]:8080"],
    ["localhost", "localhost:8080"],
    ["other 127/8 address", "127.0.0.2:8080"],
    ["zero-padded loopback", "127.000.000.001:8080"],
    ["IPv4-mapped IPv6 (bracketed)", "[::ffff:127.0.0.1]:8080"],
    ["IPv4-mapped IPv6 (hex)", "[::ffff:7f00:1]:8080"],
    ["long-form IPv6 loopback", "[0:0:0:0:0:0:0:1]:8080"],
    ["unbracketed IPv6", "::1:8080"],
    ["unbracketed IPv6 w/ colon", "::1"],
    ["bracketed v6, no port", "[::1]"],
    ["LAN address", "192.168.1.10:8080"],
    ["http scheme", "http://127.0.0.1:8080"],
    ["tcp scheme", "tcp://127.0.0.1:8080"],
    ["trailing path", "127.0.0.1:8080/"],
    ["leading space", " 127.0.0.1:8080"],
    ["trailing space", "127.0.0.1:8080 "],
    ["trailing newline", "127.0.0.1:8080\n"],
    ["embedded tab", "127.0.0.1:\t8080"],
    ["port 0", "127.0.0.1:0"],
    ["v6 port 0", "[::1]:0"],
    ["leading-zero port", "127.0.0.1:08080"],
    ["all-zero port", "127.0.0.1:000"],
    ["port 65536", "127.0.0.1:65536"],
    ["port 99999", "127.0.0.1:99999"],
    ["port 123456", "127.0.0.1:123456"],
    ["negative port", "127.0.0.1:-1"],
    ["plus-signed port", "127.0.0.1:+80"],
    ["hex port", "127.0.0.1:0x50"],
    ["exponent port", "127.0.0.1:8e1"],
    ["fractional port", "127.0.0.1:80.5"],
    ["fullwidth digit port", "127.0.0.1:８０"],
    ["empty port", "127.0.0.1:"],
    ["no port", "127.0.0.1"],
    ["no host", ":8080"],
    ["bare port", "8080"],
    ["empty string", ""],
    ["userinfo", "user@127.0.0.1:8080"],
    ["uppercase-bracket garbage", "[::1]]:8080"],
    ["two ports", "127.0.0.1:80:80"],
  ])("rejects %s", (_name, raw) => {
    expect(() => parseListenAddress(raw)).toThrow(/loopback|listen/i);
  });

  it("rejects non-string input", () => {
    expect(() => parseListenAddress(8080 as unknown as string)).toThrow();
    expect(() => parseListenAddress(undefined as unknown as string)).toThrow();
  });
});

describe("resolveDaemonConfig: listen + requestTimeoutMs", () => {
  const base = { policyPath: "/p", callersPath: "/c", keyFile: "/k", dbPath: "/d" };

  it("listen is optional and absent by default; timeout defaults to 250s", () => {
    const cfg = resolveDaemonConfig(base, {}, {});
    expect(cfg.listen).toBeUndefined();
    expect(cfg.requestTimeoutMs).toBe(250_000);
    expect(DEFAULT_REQUEST_TIMEOUT_MS).toBe(250_000);
  });

  it("precedence: CLI flag > env > config file", () => {
    const file = { listen: "127.0.0.1:1111" };
    expect(resolveDaemonConfig(base, {}, file).listen).toEqual({ host: "127.0.0.1", port: 1111 });
    expect(resolveDaemonConfig(base, { X402_SIGNER_LISTEN: "[::1]:2222" }, file).listen).toEqual({ host: "::1", port: 2222 });
    expect(resolveDaemonConfig({ ...base, listen: "127.0.0.1:3333" }, { X402_SIGNER_LISTEN: "[::1]:2222" }, file).listen).toEqual({
      host: "127.0.0.1",
      port: 3333,
    });
  });

  it.each([
    ["flag", (v: string) => resolveDaemonConfig({ ...base, listen: v }, {}, {})],
    ["env", (v: string) => resolveDaemonConfig(base, { X402_SIGNER_LISTEN: v }, {})],
    ["config file", (v: string) => resolveDaemonConfig(base, {}, { listen: v })],
  ])("every non-loopback / malformed value is refused via %s", (_src, resolve) => {
    for (const bad of ["0.0.0.0:80", "[::]:80", "localhost:80", "127.0.0.2:80", "[::ffff:127.0.0.1]:80", "http://127.0.0.1:80", " 127.0.0.1:80", "127.0.0.1:0", "127.0.0.1:080", "127.0.0.1:65536", ""]) {
      expect(() => resolve(bad), bad).toThrow();
    }
  });

  it("a non-string listen in the config file is refused", () => {
    expect(() => resolveDaemonConfig(base, {}, { listen: 8080 })).toThrow();
    expect(() => resolveDaemonConfig(base, {}, { listen: { host: "0.0.0.0", port: 80 } })).toThrow();
  });

  it("the schema itself rejects wildcard listen", () => {
    expect(() => DaemonConfigSchema.parse({ ...base, listen: "0.0.0.0:8080" })).toThrow();
  });

  it("requestTimeoutMs: flag > env > file; strings and numbers; bounds 1000..300000", () => {
    expect(resolveDaemonConfig(base, {}, { requestTimeoutMs: 40_000 }).requestTimeoutMs).toBe(40_000);
    expect(resolveDaemonConfig(base, { X402_SIGNER_REQUEST_TIMEOUT_MS: "50000" }, { requestTimeoutMs: 40_000 }).requestTimeoutMs).toBe(50_000);
    expect(resolveDaemonConfig({ ...base, requestTimeoutMs: "60000" }, { X402_SIGNER_REQUEST_TIMEOUT_MS: "50000" }, {}).requestTimeoutMs).toBe(60_000);
    expect(resolveDaemonConfig({ ...base, requestTimeoutMs: "300000" }, {}, {}).requestTimeoutMs).toBe(300_000);
    expect(resolveDaemonConfig({ ...base, requestTimeoutMs: "1000" }, {}, {}).requestTimeoutMs).toBe(1000);
    for (const bad of ["300001", "600000", "999", "0", "-5", "abc", "1e5", "25.5", "", " 5000", "5000ms"]) {
      expect(() => resolveDaemonConfig({ ...base, requestTimeoutMs: bad }, {}, {}), bad).toThrow();
    }
    expect(() => resolveDaemonConfig(base, {}, { requestTimeoutMs: 300_001 })).toThrow();
  });
});

describe("applyChatGuard: stream", () => {
  const json = (o: unknown) => Buffer.from(JSON.stringify(o));
  it("allows stream:true, reports it, and preserves every other field", () => {
    const body = {
      model: "m",
      messages: [{ role: "user", content: "x" }],
      stream: true,
      stream_options: { include_usage: true },
      tools: [{ type: "function", function: { name: "f", parameters: { type: "object" } } }],
      tool_choice: "auto",
    };
    const g = applyChatGuard(json(body), "application/json", 777);
    expect(g.ok).toBe(true);
    if (!g.ok) return;
    expect(g.stream).toBe(true);
    expect(JSON.parse(g.body.toString())).toEqual({ ...body, max_tokens: 777 });
  });
  it.each([[false, false], [null, false], [undefined, false]])("stream %s -> stream flag %s", (v, expected) => {
    const g = applyChatGuard(json({ model: "m", ...(v === undefined ? {} : { stream: v }) }), "application/json", 5);
    expect(g).toMatchObject({ ok: true, stream: expected });
  });
  it.each(["yes", 1, 0, "true", [], {}])("stream %j -> 400 invalid_request", (v) => {
    expect(applyChatGuard(json({ model: "m", stream: v }), "application/json", 5)).toMatchObject({
      ok: false,
      status: 400,
      reason: "invalid_request",
    });
  });
  it("max_tokens validation still applies to streaming requests", () => {
    expect(applyChatGuard(json({ stream: true, max_tokens: 0 }), "application/json", 5)).toMatchObject({ ok: false, reason: "invalid_max_tokens" });
    expect(applyChatGuard(json({ stream: true, max_tokens: null, max_completion_tokens: 9 }), "application/json", 5)).toMatchObject({
      ok: true,
      stream: true,
    });
  });
});

// ===========================================================================
// 2. startServer: programmatic listen validation, dual listeners, rollback
// ===========================================================================

const fakeOpts = (socketPath: string) => ({
  socketPath,
  proxy: { handle: async () => ({ status: 204, headers: {}, body: Buffer.alloc(0) }) },
  callers: { authenticate: () => null },
  policy: { get: () => ({}) as never, loadedAt: new Date() },
  ledger: {} as Ledger,
  walletAddress: "0x0000000000000000000000000000000000000000",
});

describe("startServer listen validation", () => {
  it.each([
    ["0.0.0.0", { host: "0.0.0.0", port: 8080 }],
    ["::", { host: "::", port: 8080 }],
    ["localhost", { host: "localhost", port: 8080 }],
    ["127.0.0.2", { host: "127.0.0.2", port: 8080 }],
    ["IPv4-mapped IPv6", { host: "::ffff:127.0.0.1", port: 8080 }],
    ["host with scheme", { host: "http://127.0.0.1", port: 8080 }],
    ["host with whitespace", { host: " 127.0.0.1", port: 8080 }],
    ["port -1", { host: "127.0.0.1", port: -1 }],
    ["port 65536", { host: "127.0.0.1", port: 65536 }],
    ["fractional port", { host: "127.0.0.1", port: 80.5 }],
    ["NaN port", { host: "127.0.0.1", port: NaN }],
    ["string port", { host: "127.0.0.1", port: "8080" }],
    ["missing port", { host: "127.0.0.1" }],
    ["missing host", { port: 8080 }],
    ["a string", "127.0.0.1:8080"],
  ])("rejects %s BEFORE touching the socket path", async (_n, listen) => {
    const dir = tmpDir();
    cleanups.push(() => rmDir(dir));
    const sock = join(dir, "p.sock");
    // A regular file at the socket path makes prepareSocketPath throw a *different* error if it ever runs first.
    writeFileSync(sock, "not a socket");
    await expect(startServer({ ...fakeOpts(sock), listen: listen as unknown as ListenAddress })).rejects.toThrow(/listen must be a loopback/);
    expect(existsSync(sock)).toBe(true); // untouched
  });

  it("rejects an invalid requestTimeoutMs", async () => {
    const dir = tmpDir();
    cleanups.push(() => rmDir(dir));
    await expect(startServer({ ...fakeOpts(join(dir, "p.sock")), requestTimeoutMs: 0 })).rejects.toThrow(/requestTimeoutMs/);
  });

  it("accepts port 0 (ephemeral) programmatically and reports the real bound port", async () => {
    const s = await stack({ policy: policyJson({}), insecureOrigins: [], listen: { host: "127.0.0.1", port: 0 } });
    expect(s.server.listenAddress?.host).toBe("127.0.0.1");
    expect(s.server.listenAddress!.port).toBeGreaterThan(0);
    expect(s.server.tcpServer).toBeDefined();
    expect(s.server.tcpServer!.address()).toMatchObject({ address: "127.0.0.1", family: "IPv4", port: s.server.listenAddress!.port });
  });

  it("without `listen` there is no TCP server at all", async () => {
    const s = await stack({ policy: policyJson({}), insecureOrigins: [] });
    expect(s.server.tcpServer).toBeUndefined();
    expect(s.server.listenAddress).toBeUndefined();
  });

  it("both servers get requestTimeout 310s (default), headersTimeout 15s, maxHeadersCount 100", async () => {
    const s = await stack({ policy: policyJson({}), insecureOrigins: [], listen: { host: "127.0.0.1", port: 0 } });
    for (const srv of [s.server.server, s.server.tcpServer!]) {
      expect(srv.requestTimeout).toBe(310_000);
      expect(srv.headersTimeout).toBe(15_000);
      expect(srv.maxHeadersCount).toBe(100);
    }
  });

  it("opts.requestTimeoutMs overrides the 310s default on both servers", async () => {
    const dir = tmpDir();
    cleanups.push(() => rmDir(dir));
    const r = await startServer({ ...fakeOpts(join(dir, "p.sock")), listen: { host: "127.0.0.1", port: 0 }, requestTimeoutMs: 123_456 });
    cleanups.push(() => r.close());
    expect(r.server.requestTimeout).toBe(123_456);
    expect(r.tcpServer!.requestTimeout).toBe(123_456);
  });

  it("EADDRINUSE on the TCP port closes the already-started Unix server, unlinks the socket, and rethrows", async () => {
    const blocker = net.createServer();
    await new Promise<void>((r) => blocker.listen(0, "127.0.0.1", r));
    cleanups.push(() => new Promise<void>((r) => blocker.close(() => r())));
    const port = (blocker.address() as net.AddressInfo).port;

    const dir = tmpDir();
    cleanups.push(() => rmDir(dir));
    const sock = join(dir, "p.sock");
    await expect(startServer({ ...fakeOpts(sock), listen: { host: "127.0.0.1", port } })).rejects.toMatchObject({ code: "EADDRINUSE" });
    expect(existsSync(sock)).toBe(false);
    await expect(new Promise((res, rej) => net.connect(sock).once("connect", res).once("error", rej))).rejects.toBeDefined();

    // ...and nothing is left behind: the same socket path starts cleanly afterwards.
    const again = await startServer({ ...fakeOpts(sock), listen: { host: "127.0.0.1", port: 0 } });
    expect(existsSync(sock)).toBe(true);
    await again.close();
    expect(existsSync(sock)).toBe(false);
  });
});

/** Minimal HTTP client over TCP or a Unix socket. */
type Target = { socketPath: string } | { host: string; port: number };
function request(
  target: Target,
  path: string,
  o: { method?: string; headers?: Record<string, string>; body?: unknown } = {},
): Promise<{ status: number; headers: http.IncomingHttpHeaders; text: string; json: () => any }> {
  return new Promise((resolve, reject) => {
    const payload = o.body === undefined ? undefined : typeof o.body === "string" ? o.body : JSON.stringify(o.body);
    const req = http.request(
      {
        ...("socketPath" in target ? { socketPath: target.socketPath } : { host: target.host, port: target.port }),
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
        res.on("error", reject);
      },
    );
    req.on("error", reject);
    if (payload !== undefined) req.write(payload);
    req.end();
  });
}
const auth = (token = TOKEN) => ({ authorization: `Bearer ${token}` });

/** A live streaming client: collects chunks as they arrive and exposes the raw response. */
interface LiveStream {
  req: http.ClientRequest;
  head: Promise<http.IncomingMessage>;
  chunks: string[];
  text(): string;
  /** Resolves when the response ended (`complete`) or the connection died (`complete: false`). */
  finished: Promise<{ complete: boolean; error?: Error }>;
  destroy(): void;
}
function liveRequest(target: Target, path: string, body: unknown, headers: Record<string, string> = auth()): LiveStream {
  const payload = typeof body === "string" ? body : JSON.stringify(body);
  const chunks: string[] = [];
  const head = deferred<http.IncomingMessage>();
  const finished = deferred<{ complete: boolean; error?: Error }>();
  const req = http.request(
    {
      ...("socketPath" in target ? { socketPath: target.socketPath } : { host: target.host, port: target.port }),
      path,
      method: "POST",
      headers: { "content-type": "application/json", "content-length": String(Buffer.byteLength(payload)), ...headers },
    },
    (res) => {
      head.resolve(res);
      res.setEncoding("utf8");
      res.on("data", (c: string) => chunks.push(c));
      res.on("end", () => finished.resolve({ complete: res.complete }));
      res.on("error", (e) => finished.resolve({ complete: false, error: e }));
      res.on("close", () => finished.resolve({ complete: res.complete }));
    },
  );
  req.on("error", (e) => finished.resolve({ complete: false, error: e }));
  req.end(payload);
  return { req, head: head.promise, chunks, text: () => chunks.join(""), finished: finished.promise, destroy: () => req.destroy() };
}

const sock = (s: Stack): Target => ({ socketPath: s.sock });
const tcp = (s: Stack): Target => ({ host: s.server.listenAddress!.host, port: s.server.listenAddress!.port });

// ===========================================================================
// 3. Dual listener behaviour
// ===========================================================================

describe("dual listeners (Unix socket + loopback TCP) share one request handler", () => {
  const setup = async (listen: ListenAddress = { host: "127.0.0.1", port: 0 }) => {
    const paid = paidHandler({ required: REQUIRED, okBody: () => ({ id: "c1", choices: [{ message: { role: "assistant", content: "hi" } }] }) });
    const up = await mock("127.0.0.2", paid.handler);
    const s = await stack({
      policy: policyJson({ "127.0.0.2": { allowedPathPrefixes: [CHAT_PATH], defaultMaxTokens: 64 } }),
      insecureOrigins: [up.origin],
      blockrunBaseUrl: up.origin,
      listen,
    });
    return { paid, up, s };
  };
  const chat = (t: Target, token = TOKEN) =>
    request(t, "/v1/blockrun/chat/completions", { headers: auth(token), body: { model: "m", messages: [] } });

  it("/health is unauthenticated and identical on both transports", async () => {
    const { s } = await setup();
    const [a, b] = await Promise.all([request(sock(s), "/health"), request(tcp(s), "/health")]);
    expect([a.status, b.status]).toEqual([200, 200]);
    expect(b.json()).toEqual(a.json());
    expect(a.json()).toMatchObject({ ok: true, walletAddress: s.wallet, dailySpentAtomic: "0" });
  });

  it("auth is enforced on TCP exactly as on the socket (401 without / with a bad token; 404/405 unchanged)", async () => {
    const { s, up } = await setup();
    for (const t of [sock(s), tcp(s)]) {
      expect((await request(t, "/v1/blockrun/chat/completions", { body: { model: "m", messages: [] } })).status).toBe(401);
      expect((await chat(t, "wrong")).status).toBe(401);
      expect((await request(t, "/v1/blockrun/models", { method: "POST", headers: auth() })).status).toBe(405);
      expect((await request(t, "/nope", { headers: auth() })).status).toBe(404);
    }
    expect(up.requests).toHaveLength(0);
  });

  it("one ledger / daily cap across both: a paid call over TCP is visible on the socket, and counts against the same cap", async () => {
    const { s, paid } = await setup();
    const viaTcp = await chat(tcp(s));
    expect(viaTcp.status).toBe(200);
    expect(JSON.parse(viaTcp.headers["x-x402-receipt"] as string)).toMatchObject({ decision: "settled", amountAtomic: "2000" });
    const viaSock = await chat(sock(s));
    expect(viaSock.status).toBe(200);
    expect(paid.state.signed).toBe(2);
    expect(s.ledger.dailySpentAtomic()).toBe(4000n);
    for (const t of [sock(s), tcp(s)]) expect((await request(t, "/health")).json().dailySpentAtomic).toBe("4000");
  });

  it("the policy kill switch and the daily cap apply to both transports", async () => {
    const { s, paid } = await setup();
    s.policy.forcePause();
    for (const t of [sock(s), tcp(s)]) {
      const r = await chat(t);
      expect([r.status, r.json().error]).toEqual([403, "policy_paused"]);
    }
    expect(paid.state.signed).toBe(0);
    expect((await request(tcp(s), "/health")).json().paused).toBe(true);
  });

  it("per-caller cap is shared: spend over TCP exhausts it for the socket", async () => {
    const paid = paidHandler({ required: REQUIRED });
    const up = await mock("127.0.0.2", paid.handler);
    const s = await stack({
      policy: policyJson({ "127.0.0.2": { allowedPathPrefixes: [CHAT_PATH], defaultMaxTokens: 1024 } }),
      callers: [{ token: TOKEN, name: "agent-a", dailyCapUsd: 0.003 }],
      insecureOrigins: [up.origin],
      blockrunBaseUrl: up.origin,
      listen: { host: "127.0.0.1", port: 0 },
    });
    expect((await chat(tcp(s))).status).toBe(200);
    const second = await chat(sock(s));
    expect([second.status, second.json().error]).toEqual([403, "daily_cap_exceeded"]);
    expect(paid.state.signed).toBe(1);
  });

  it.skipIf(!ipv6Available)("[::1] listener works, is IPv6-only, and shares everything", async () => {
    const { s } = await setup({ host: "::1", port: 0 });
    expect(s.server.listenAddress?.host).toBe("::1");
    expect(s.server.tcpServer!.address()).toMatchObject({ address: "::1", family: "IPv6" });
    const r = await chat({ host: "::1", port: s.server.listenAddress!.port });
    expect(r.status).toBe(200);
    expect((await request(sock(s), "/health")).json().dailySpentAtomic).toBe("2000");
    // not reachable via IPv4 loopback on that port (ipv6Only, no wildcard)
    await expect(request({ host: "127.0.0.1", port: s.server.listenAddress!.port }, "/health")).rejects.toBeDefined();
  });

  it("the TCP listener is not reachable on a non-loopback interface address", async () => {
    const { s } = await setup();
    const nonLoopback = Object.values((await import("node:os")).networkInterfaces())
      .flat()
      .find((i) => i && i.family === "IPv4" && !i.internal);
    if (!nonLoopback) return; // no external interface in this sandbox: nothing to probe
    await expect(request({ host: nonLoopback.address, port: s.server.listenAddress!.port }, "/health")).rejects.toBeDefined();
  });

  it("graceful close() stops BOTH listeners, drops open connections, and removes the socket", async () => {
    const { s } = await setup();
    const { port } = s.server.listenAddress!;
    const idle = net.connect({ host: "127.0.0.1", port }); // a lingering keep-alive-style connection
    await new Promise<void>((r) => idle.once("connect", () => r()));
    const idleClosed = new Promise<void>((r) => idle.once("close", () => r()));
    const live = liveRequest(tcp(s), "/v1/blockrun/chat/completions", { model: "m", messages: [] });
    await live.head;
    await s.server.close();
    await idleClosed;
    await expect(request({ host: "127.0.0.1", port }, "/health")).rejects.toBeDefined();
    await expect(request(sock(s), "/health")).rejects.toBeDefined();
    expect(existsSync(s.sock)).toBe(false);
  });

  it("close() is a no-op-safe when called with an in-flight stream on the TCP side (closeAllConnections)", async () => {
    const gate = deferred();
    const up = await mock("127.0.0.2", async (_q, res) => {
      res.writeHead(200, { "content-type": "text/event-stream" });
      res.write("data: 1\n\n");
      await gate.promise;
      res.end();
    });
    const s = await stack({
      policy: policyJson({ "127.0.0.2": { allowedPathPrefixes: [CHAT_PATH], defaultMaxTokens: 1024 } }),
      insecureOrigins: [up.origin],
      blockrunBaseUrl: up.origin,
      listen: { host: "127.0.0.1", port: 0 },
    });
    const live = liveRequest(tcp(s), "/v1/blockrun/chat/completions", { model: "m", messages: [], stream: true });
    await waitFor(() => live.text().includes("data: 1"));
    await s.server.close();
    expect((await live.finished).complete).toBe(false);
    gate.resolve();
  });
});

// ===========================================================================
// 4. Native SSE streaming
// ===========================================================================

/** Valid PAYMENT-RESPONSE for a verified payload. */
const settlementHeader = (p: PaidPayload, over: Record<string, unknown> = {}) =>
  b64({ success: true, transaction: "0x" + "cd".repeat(32), network: "eip155:8453", payer: p.payload.authorization.from, ...over });

/** Per-request handle on the upstream response, so tests can observe cancellation. */
interface UpstreamStreams {
  closed: Promise<void>;
  wasClosed(): boolean;
}
function trackClose(res: http.ServerResponse): UpstreamStreams {
  let closed = false;
  const d = deferred();
  res.on("close", () => {
    closed = true;
    d.resolve();
  });
  return { closed: d.promise, wasClosed: () => closed };
}

describe("paid SSE streaming (stream: true)", () => {
  /**
   * BlockRun mock whose paid response is an SSE stream driven by the test:
   * `script(res, p)` is called after the signature verified and the SSE head was written.
   */
  const sseHarness = async (
    script: (res: http.ServerResponse, p: PaidPayload, up: UpstreamStreams) => Promise<void> | void,
    o: { head?: (p: PaidPayload) => Record<string, string>; stack?: Partial<Parameters<typeof startStack>[0]>; beforeHead?: Promise<void> } = {},
  ) => {
    const upstreams: UpstreamStreams[] = [];
    const paid = paidHandler({
      required: REQUIRED,
      onVerified: async (_q, res, p) => {
        const tracked = trackClose(res);
        upstreams.push(tracked);
        await o.beforeHead;
        res.writeHead(200, {
          "content-type": "text/event-stream; charset=utf-8",
          "payment-response": settlementHeader(p),
          ...(o.head?.(p) ?? {}),
        });
        res.flushHeaders();
        await script(res, p, tracked);
        return true;
      },
    });
    const up = await mock("127.0.0.2", paid.handler);
    const s = await stack({
      policy: policyJson({ "127.0.0.2": { allowedPathPrefixes: [CHAT_PATH], defaultMaxTokens: 1024 } }),
      insecureOrigins: [up.origin],
      blockrunBaseUrl: up.origin,
      listen: { host: "127.0.0.1", port: 0 },
      ...o.stack,
    });
    return { paid, up, s, upstreams };
  };
  const chatBody = (extra: Record<string, unknown> = {}) => ({ model: "m", messages: [{ role: "user", content: "hi" }], stream: true, ...extra });
  const CHAT = "/v1/blockrun/chat/completions";
  const settledRows = (s: Stack) => allRows(s.ledger).filter((r) => r.decision === "settled");

  it.each(["socket", "tcp"] as const)(
    "delivers chunks INCREMENTALLY (upstream still open), settles + receipts BEFORE the first chunk, over the %s",
    async (via) => {
      const g1 = deferred();
      const g2 = deferred();
      const { s, paid, up } = await sseHarness(async (res) => {
        res.write('data: {"n":1}\n\n');
        await g1.promise;
        res.write('data: {"n":2}\n\n');
        await g2.promise;
        res.write("data: [DONE]\n\n");
        res.end();
      });
      const t = via === "socket" ? sock(s) : tcp(s);
      const live = liveRequest(t, CHAT, chatBody());
      const head = await live.head;

      // Headers: status, SSE content type, streaming-friendly framing, receipt.
      expect(head.statusCode).toBe(200);
      expect(head.headers["content-type"]).toMatch(/^text\/event-stream/);
      expect(head.headers["content-length"]).toBeUndefined();
      expect(head.headers["transfer-encoding"]).toBe("chunked");
      expect(head.headers["cache-control"]).toBe("no-cache");
      expect(head.headers["x-accel-buffering"]).toBe("no");
      expect(head.headers["x-should-retry"]).toBeUndefined(); // clean settled 2xx
      expect(JSON.parse(head.headers["x-x402-receipt"] as string)).toMatchObject({ decision: "settled", amountAtomic: "2000", chain: "eip155:8453" });
      expect(head.headers["payment-response"]).toBeDefined();

      // Chunk 1 arrives while upstream is still gated => truly incremental.
      await waitFor(() => live.text().includes('{"n":1}'));
      expect(live.text()).not.toContain('{"n":2}');
      // Ledger already settled while the stream is still open.
      expect(settledRows(s)).toHaveLength(1);
      expect(s.ledger.dailySpentAtomic()).toBe(2000n);
      expect(settledRows(s)[0]).toMatchObject({ http_status: 200, amount_atomic: "2000" });
      expect(settledRows(s)[0]!.tx_hash).toMatch(/^0x[0-9a-f]{64}$/);

      g1.resolve();
      await waitFor(() => live.text().includes('{"n":2}'));
      expect(live.text()).not.toContain("[DONE]");
      g2.resolve();
      const end = await live.finished;
      expect(end.complete).toBe(true);
      expect(live.text()).toBe('data: {"n":1}\n\ndata: {"n":2}\n\ndata: [DONE]\n\n');
      expect(paid.state.signed).toBe(1);
      expect(up.requests.filter((q) => q.method === "POST")).toHaveLength(2); // exactly one probe + one paid retry
      expect(s.ledger.dailySpentAtomic()).toBe(2000n);
    },
  );

  it("injects defaultMaxTokens and preserves tools / tool_choice / stream_options on BOTH upstream requests; no Idempotency-Key needed", async () => {
    const { s, up } = await sseHarness((res) => {
      res.write("data: [DONE]\n\n");
      res.end();
    });
    const tools = [{ type: "function", function: { name: "get_weather", parameters: { type: "object", properties: { c: { type: "string" } } } } }];
    const live = liveRequest(sock(s), CHAT, chatBody({ tools, tool_choice: { type: "function", function: { name: "get_weather" } }, stream_options: { include_usage: true }, temperature: 0.2 }));
    expect((await live.finished).complete).toBe(true);
    expect(live.text()).toBe("data: [DONE]\n\n");
    const sent = up.requests.filter((q) => q.method === "POST");
    expect(sent).toHaveLength(2);
    for (const q of sent) {
      expect(q.headers["idempotency-key"]).toBeUndefined();
      expect(JSON.parse(q.body)).toEqual({
        model: "m",
        messages: [{ role: "user", content: "hi" }],
        stream: true,
        tools,
        tool_choice: { type: "function", function: { name: "get_weather" } },
        stream_options: { include_usage: true },
        temperature: 0.2,
        max_tokens: 1024,
      });
    }
    expect(settledRows(s)).toHaveLength(1);
  });

  it("max_completion_tokens is preserved verbatim and suppresses the max_tokens default", async () => {
    const { s, up } = await sseHarness((res) => res.end());
    const live = liveRequest(sock(s), CHAT, chatBody({ max_completion_tokens: 77 }));
    await live.finished;
    for (const q of up.requests.filter((x) => x.method === "POST")) {
      const b = JSON.parse(q.body);
      expect(b.max_completion_tokens).toBe(77);
      expect("max_tokens" in b).toBe(false);
    }
  });

  it("stream:true works through POST /proxy too, with the same guarantees", async () => {
    const g = deferred();
    const { s, up } = await sseHarness(async (res) => {
      res.write("data: a\n\n");
      await g.promise;
      res.end("data: b\n\n");
    });
    const live = liveRequest(sock(s), "/proxy", { method: "POST", url: `${up.origin}${CHAT_PATH}`, headers: { "content-type": "application/json" }, body: chatBody() });
    const head = await live.head;
    expect(head.headers["x-x402-receipt"]).toBeDefined();
    await waitFor(() => live.text().includes("data: a"));
    expect(settledRows(s)).toHaveLength(1);
    g.resolve();
    expect((await live.finished).complete).toBe(true);
    expect(live.text()).toBe("data: a\n\ndata: b\n\n");
  });

  it("an upstream cache-control is kept (only defaulted when absent)", async () => {
    const { s } = await sseHarness((res) => res.end(), { head: () => ({ "cache-control": "no-store" }) });
    const live = liveRequest(sock(s), CHAT, chatBody());
    expect((await live.head).headers["cache-control"]).toBe("no-store");
    await live.finished;
  });

  it("upstream 2xx SSE with NO PAYMENT-RESPONSE is a clean (unconfirmed) settle, streamed", async () => {
    const paid = paidHandler({
      required: REQUIRED,
      onVerified: (_q, res) => {
        res.writeHead(200, { "content-type": "text/event-stream" });
        res.end("data: ok\n\n");
        return true;
      },
    });
    const up = await mock("127.0.0.2", paid.handler);
    const s = await stack({ policy: policyJson({ "127.0.0.2": { allowedPathPrefixes: [CHAT_PATH], defaultMaxTokens: 1024 } }), insecureOrigins: [up.origin], blockrunBaseUrl: up.origin });
    const live = liveRequest(sock(s), CHAT, chatBody());
    const head = await live.head;
    expect(head.headers["x-should-retry"]).toBeUndefined();
    expect(JSON.parse(head.headers["x-x402-receipt"] as string).decision).toBe("settled");
    await live.finished;
    expect(live.text()).toBe("data: ok\n\n");
  });

  describe("failure modes keep the conservative accounting", () => {
    const failing = async (respond: (res: http.ServerResponse, p: PaidPayload) => void) => {
      const paid = paidHandler({
        required: REQUIRED,
        onVerified: (_q, res, p) => {
          respond(res, p);
          return true;
        },
      });
      const up = await mock("127.0.0.2", paid.handler);
      const s = await stack({ policy: policyJson({ "127.0.0.2": { allowedPathPrefixes: [CHAT_PATH], defaultMaxTokens: 1024 } }), insecureOrigins: [up.origin], blockrunBaseUrl: up.origin, listen: { host: "127.0.0.1", port: 0 } });
      return { s, up };
    };

    it.each([500, 429])("paid stream:true answered %i -> buffered error, X-Should-Retry: false, unsettled_timeout, still counted", async (status) => {
      const { s } = await failing((res) => {
        res.writeHead(status, { "content-type": "application/json" });
        res.end('{"error":"boom"}');
      });
      const r = await request(tcp(s), CHAT, { headers: auth(), body: chatBody() });
      expect(r.status).toBe(status);
      expect(r.json()).toEqual({ error: "boom" });
      expect(r.headers["x-should-retry"]).toBe("false");
      expect(JSON.parse(r.headers["x-x402-receipt"] as string)).toMatchObject({ decision: "unsettled_timeout" });
      expect(r.headers["content-length"]).toBe(String(Buffer.byteLength(r.text)));
      expect(allRows(s.ledger)[0]).toMatchObject({ decision: "unsettled_timeout", reason: `upstream_${status === 500 ? "5xx" : status}`, http_status: status });
      expect(s.ledger.dailySpentAtomic()).toBe(2000n);
    });

    it("a non-2xx SSE content-type is still buffered (never streamed), unsettled", async () => {
      const { s } = await failing((res) => {
        res.writeHead(503, { "content-type": "text/event-stream" });
        res.end("data: nope\n\n");
      });
      const r = await request(sock(s), CHAT, { headers: auth(), body: chatBody() });
      expect(r.status).toBe(503);
      expect(r.text).toBe("data: nope\n\n");
      expect(r.headers["x-should-retry"]).toBe("false");
      expect(r.headers["content-length"]).toBeDefined();
      expect(allRows(s.ledger)[0]).toMatchObject({ decision: "unsettled_timeout" });
    });

    it.each([
      ["a garbage PAYMENT-RESPONSE", () => "!!!not-base64", "settlement_evidence_invalid"],
      ["a payer mismatch", (p: PaidPayload) => settlementHeader(p, { payer: "0x" + "11".repeat(20) }), "settlement_evidence_invalid"],
      ["a wrong network", (p: PaidPayload) => settlementHeader(p, { network: "eip155:1" }), "settlement_evidence_invalid"],
      ["success:false", (p: PaidPayload) => settlementHeader(p, { success: false, transaction: "" }), "settlement_reported_failure"],
    ])("200 SSE with %s -> unsettled_timeout + X-Should-Retry: false (still streamed, still counted)", async (_n, header, reason) => {
      const { s } = await failing((res, p) => {
        res.writeHead(200, { "content-type": "text/event-stream", "payment-response": header(p) });
        res.end("data: x\n\n");
      });
      const live = liveRequest(sock(s), CHAT, chatBody());
      const head = await live.head;
      expect(head.statusCode).toBe(200);
      expect(head.headers["x-should-retry"]).toBe("false");
      expect(JSON.parse(head.headers["x-x402-receipt"] as string)).toMatchObject({ decision: "unsettled_timeout" });
      expect((await live.finished).complete).toBe(true);
      expect(live.text()).toBe("data: x\n\n");
      expect(allRows(s.ledger)[0]).toMatchObject({ decision: "unsettled_timeout", reason, http_status: 200 });
      expect(s.ledger.dailySpentAtomic()).toBe(2000n);
    });

    it("a 3xx on the signed retry is still blocked (never followed) even for stream:true", async () => {
      const { s, up } = await failing((res) => {
        res.writeHead(302, { location: "http://127.0.0.1:1/evil", "content-type": "text/event-stream" });
        res.end();
      });
      const r = await request(sock(s), CHAT, { headers: auth(), body: chatBody() });
      expect([r.status, r.json().error]).toEqual([502, "redirect_blocked"]);
      expect(r.headers["x-should-retry"]).toBe("false");
      expect(up.requests.every((q) => !q.url.includes("evil"))).toBe(true);
      expect(allRows(s.ledger)[0]).toMatchObject({ decision: "unsettled_timeout", reason: "redirect_blocked" });
    });
  });

  describe("downstream disconnects", () => {
    it("BEFORE res2 headers: the signed retry still completes and settles; the orphaned upstream stream is cleaned up", async () => {
      const gate = deferred();
      const { s, paid, upstreams } = await sseHarness(
        async (res, _p, up) => {
          res.write("data: late\n\n");
          await up.closed; // upstream stays open until the proxy tears it down
        },
        { beforeHead: gate.promise },
      );
      const live = liveRequest(sock(s), CHAT, chatBody());
      await waitFor(() => paid.state.signed === 1, 8000, "signed retry to reach upstream");
      expect(settledRows(s)).toHaveLength(0); // still waiting on res2 headers
      live.destroy(); // client leaves while the signed retry is in flight
      await sleep(50);
      gate.resolve(); // upstream now answers 200 + PAYMENT-RESPONSE
      await waitFor(() => settledRows(s).length === 1, 8000, "settlement after disconnect");
      expect(s.ledger.dailySpentAtomic()).toBe(2000n);
      expect(settledRows(s)[0]!.tx_hash).toMatch(/^0x[0-9a-f]{64}$/);
      await Promise.race([upstreams[0]!.closed, sleep(5000).then(() => Promise.reject(new Error("upstream stream was not cleaned up")))]);
      expect(paid.state.signed).toBe(1); // never re-signed / retried
    });

    it("BEFORE res2 headers over TCP behaves the same", async () => {
      const gate = deferred();
      const { s, paid, upstreams } = await sseHarness(async (_res, _p, up) => void (await up.closed), { beforeHead: gate.promise });
      const live = liveRequest(tcp(s), CHAT, chatBody());
      await waitFor(() => paid.state.signed === 1);
      live.destroy();
      await sleep(50);
      gate.resolve();
      await waitFor(() => settledRows(s).length === 1);
      await upstreams[0]!.closed;
    });

    it("MID-stream: ledger stays settled and the upstream stream is cancelled promptly", async () => {
      const { s, upstreams } = await sseHarness(async (res, _p, up) => {
        res.write("data: first\n\n");
        await up.closed; // would hang forever unless the proxy cancels us
      });
      const live = liveRequest(tcp(s), CHAT, chatBody());
      await live.head;
      await waitFor(() => live.text().includes("data: first"));
      expect(settledRows(s)).toHaveLength(1);
      live.destroy();
      await Promise.race([upstreams[0]!.closed, sleep(5000).then(() => Promise.reject(new Error("upstream not cancelled")))]);
      expect(settledRows(s)).toHaveLength(1);
      expect(allRows(s.ledger).filter((r) => r.decision !== "settled")).toHaveLength(0);
      expect(s.ledger.dailySpentAtomic()).toBe(2000n);
    });
  });

  describe("timeouts", () => {
    it("a stream that outlives requestTimeoutMs keeps flowing while chunks arrive within the idle timeout", async () => {
      const N = 7;
      const { s } = await sseHarness(
        async (res) => {
          for (let i = 0; i < N; i++) {
            res.write(`data: ${i}\n\n`);
            await sleep(150);
          }
          res.end("data: [DONE]\n\n");
        },
        { stack: { requestTimeoutMs: 500, streamIdleTimeoutMs: 500 } },
      );
      const started = Date.now();
      const live = liveRequest(sock(s), CHAT, chatBody());
      const end = await live.finished;
      expect(Date.now() - started).toBeGreaterThan(900); // longer than requestTimeoutMs (500)
      expect(end.complete).toBe(true);
      expect(live.text()).toBe(Array.from({ length: N }, (_, i) => `data: ${i}\n\n`).join("") + "data: [DONE]\n\n");
      expect(settledRows(s)).toHaveLength(1);
    });

    it("the same holds for an unpaid (free) stream", async () => {
      const up = await mock("127.0.0.2", async (_q, res) => {
        res.writeHead(200, { "content-type": "text/event-stream" });
        for (let i = 0; i < 6; i++) {
          res.write(`data: ${i}\n\n`);
          await sleep(150);
        }
        res.end();
      });
      const s = await stack({
        policy: policyJson({ "127.0.0.2": { allowedPathPrefixes: [CHAT_PATH], defaultMaxTokens: 1024 } }),
        insecureOrigins: [up.origin],
        blockrunBaseUrl: up.origin,
        requestTimeoutMs: 500,
      });
      const live = liveRequest(sock(s), CHAT, chatBody());
      const end = await live.finished;
      expect(end.complete).toBe(true);
      expect(live.text().match(/data: \d/g)).toHaveLength(6);
    });

    it("a mid-stream stall past streamIdleTimeoutMs aborts cleanly: client sees a truncated stream, upstream is cancelled, ledger stays settled", async () => {
      const { s, upstreams } = await sseHarness(
        async (res, _p, up) => {
          res.write("data: before-stall\n\n");
          await up.closed;
        },
        { stack: { requestTimeoutMs: 5000, streamIdleTimeoutMs: 300 } },
      );
      const live = liveRequest(sock(s), CHAT, chatBody());
      await waitFor(() => live.text().includes("before-stall"));
      const t0 = Date.now();
      const end = await live.finished;
      expect(end.complete).toBe(false); // destroyed, NOT a clean chunked terminator
      expect(Date.now() - t0).toBeLessThan(3000);
      await Promise.race([upstreams[0]!.closed, sleep(5000).then(() => Promise.reject(new Error("upstream not cancelled")))]);
      expect(settledRows(s)).toHaveLength(1);
      expect(s.ledger.dailySpentAtomic()).toBe(2000n);
    });

    it("idle time is measured only while WAITING on upstream: a slow reader does not trip it", async () => {
      const big = "x".repeat(16 * 1024);
      const { s } = await sseHarness(
        async (res) => {
          for (let i = 0; i < 40; i++) res.write(`data: ${big}\n\n`);
          res.end("data: [DONE]\n\n");
        },
        { stack: { requestTimeoutMs: 5000, streamIdleTimeoutMs: 200 } },
      );
      const live = liveRequest(sock(s), CHAT, chatBody());
      const res = await live.head;
      res.pause(); // downstream applies backpressure for longer than the idle timeout
      await sleep(600);
      res.resume();
      expect((await live.finished).complete).toBe(true);
      expect(live.text().endsWith("data: [DONE]\n\n")).toBe(true);
    });

    it("the header timeout still bounds a signed retry that never answers (unsettled_timeout, 504)", async () => {
      const { s } = await sseHarness(() => undefined, { beforeHead: new Promise(() => undefined), stack: { requestTimeoutMs: 400 } });
      const r = await request(sock(s), CHAT, { headers: auth(), body: chatBody() });
      expect([r.status, r.json().error]).toEqual([504, "upstream_timeout"]);
      expect(r.headers["x-should-retry"]).toBe("false");
      expect(allRows(s.ledger)[0]).toMatchObject({ decision: "unsettled_timeout", reason: "timeout" });
    });
  });
});

describe("unpaid (free) SSE streaming", () => {
  const freeHarness = async (script: (res: http.ServerResponse, tr: UpstreamStreams) => Promise<void> | void) => {
    const upstreams: UpstreamStreams[] = [];
    const up = await mock("127.0.0.2", async (_q, res) => {
      const tr = trackClose(res);
      upstreams.push(tr);
      res.writeHead(200, { "content-type": "text/event-stream" });
      res.flushHeaders();
      await script(res, tr);
    });
    const s = await stack({
      policy: policyJson({ "127.0.0.2": { allowedPathPrefixes: [CHAT_PATH], defaultMaxTokens: 1024 } }),
      insecureOrigins: [up.origin],
      blockrunBaseUrl: up.origin,
      listen: { host: "127.0.0.1", port: 0 },
    });
    return { up, s, upstreams };
  };
  const body = { model: "free/model", messages: [], stream: true };

  it("200 text/event-stream on the first request streams incrementally; $0 spent, one upstream hit, no receipt", async () => {
    const g = deferred();
    const { s, up } = await freeHarness(async (res) => {
      res.write("data: one\n\n");
      await g.promise;
      res.end("data: two\n\n");
    });
    const live = liveRequest(tcp(s), "/v1/blockrun/chat/completions", body);
    const head = await live.head;
    expect(head.statusCode).toBe(200);
    expect(head.headers["x-x402-receipt"]).toBeUndefined();
    expect(head.headers["x-accel-buffering"]).toBe("no");
    expect(head.headers["cache-control"]).toBe("no-cache");
    expect(head.headers["content-length"]).toBeUndefined();
    await waitFor(() => live.text().includes("data: one"));
    expect(live.text()).not.toContain("two");
    g.resolve();
    expect((await live.finished).complete).toBe(true);
    expect(live.text()).toBe("data: one\n\ndata: two\n\n");
    expect(up.requests).toHaveLength(1);
    expect(up.requests[0]!.headers["payment-signature"]).toBeUndefined();
    expect(JSON.parse(up.requests[0]!.body)).toMatchObject({ stream: true, max_tokens: 1024 });
    expect(s.ledger.dailySpentAtomic()).toBe(0n);
    expect(allRows(s.ledger)).toHaveLength(0);
  });

  it("downstream disconnect cancels the upstream stream", async () => {
    const { s, upstreams } = await freeHarness(async (res, tr) => {
      res.write("data: one\n\n");
      await tr.closed;
    });
    const live = liveRequest(sock(s), "/v1/blockrun/chat/completions", body);
    await waitFor(() => live.text().includes("data: one"));
    live.destroy();
    await Promise.race([upstreams[0]!.closed, sleep(5000).then(() => Promise.reject(new Error("upstream not cancelled")))]);
    expect(s.ledger.dailySpentAtomic()).toBe(0n);
  });

  it("a mid-stream upstream stall past the idle timeout truncates the response", async () => {
    const up = await mock("127.0.0.2", async (_q, res) => {
      res.writeHead(200, { "content-type": "text/event-stream" });
      res.write("data: one\n\n");
      await new Promise((r) => res.on("close", r));
    });
    const s = await stack({
      policy: policyJson({ "127.0.0.2": { allowedPathPrefixes: [CHAT_PATH], defaultMaxTokens: 1024 } }),
      insecureOrigins: [up.origin],
      blockrunBaseUrl: up.origin,
      requestTimeoutMs: 5000,
      streamIdleTimeoutMs: 250,
    });
    const live = liveRequest(sock(s), "/v1/blockrun/chat/completions", body);
    const end = await live.finished;
    expect(end.complete).toBe(false);
    expect(live.text()).toBe("data: one\n\n");
  });

  it("stream:true but a non-completion JSON reply is a 502 upstream_unexpected_content_type", async () => {
    const up = await mock("127.0.0.2", (_q, res) => {
      res.writeHead(200, { "content-type": "application/json" });
      res.end('{"ok":true}');
    });
    const s = await stack({
      policy: policyJson({ "127.0.0.2": { allowedPathPrefixes: [CHAT_PATH], defaultMaxTokens: 1024 } }),
      insecureOrigins: [up.origin],
      blockrunBaseUrl: up.origin,
    });
    const r = await request(sock(s), "/v1/blockrun/chat/completions", { headers: auth(), body });
    expect([r.status, r.json().error]).toEqual([502, "upstream_unexpected_content_type"]);
    expect(r.headers["x-accel-buffering"]).toBeUndefined();
    expect(r.headers["content-type"]).toBe("application/json");
  });
});

describe("buffered cap still applies to non-streaming requests", () => {
  const sseBlob = "data: " + "y".repeat(4096) + "\n\n";

  it("free: a request WITHOUT stream:true that gets text/event-stream is buffered and rejected over maxResponseBytes", async () => {
    const up = await mock("127.0.0.2", (_q, res) => {
      res.writeHead(200, { "content-type": "text/event-stream" });
      res.end(sseBlob);
    });
    const s = await stack({
      policy: policyJson({ "127.0.0.2": { allowedPathPrefixes: [CHAT_PATH], defaultMaxTokens: 1024 } }),
      insecureOrigins: [up.origin],
      blockrunBaseUrl: up.origin,
      maxResponseBytes: 1024,
    });
    for (const stream of [undefined, false, null]) {
      const r = await request(sock(s), "/v1/blockrun/chat/completions", {
        headers: auth(),
        body: { model: "m", messages: [], ...(stream === undefined ? {} : { stream }) },
      });
      expect([r.status, r.json().error]).toEqual([502, "upstream_too_large"]);
      expect(r.headers["x-accel-buffering"]).toBeUndefined();
    }
  });

  it("paid: a non-streaming request receiving an oversize SSE is rejected by the cap (502 upstream_body_error, X-Should-Retry: false), payment stays counted", async () => {
    const paid = paidHandler({
      required: REQUIRED,
      onVerified: (_q, res, p) => {
        res.writeHead(200, { "content-type": "text/event-stream", "payment-response": settlementHeader(p) });
        res.end(sseBlob);
        return true;
      },
    });
    const up = await mock("127.0.0.2", paid.handler);
    const s = await stack({
      policy: policyJson({ "127.0.0.2": { allowedPathPrefixes: [CHAT_PATH], defaultMaxTokens: 1024 } }),
      insecureOrigins: [up.origin],
      blockrunBaseUrl: up.origin,
      maxResponseBytes: 1024,
    });
    const r = await request(sock(s), "/v1/blockrun/chat/completions", { headers: auth(), body: { model: "m", messages: [] } });
    expect([r.status, r.json().error]).toEqual([502, "upstream_body_error"]);
    expect(r.headers["x-should-retry"]).toBe("false");
    expect(s.ledger.dailySpentAtomic()).toBe(2000n);
  });

  it("a streaming request's SSE is NOT subject to the buffered cap (it is relayed, not held in memory)", async () => {
    const up = await mock("127.0.0.2", (_q, res) => {
      res.writeHead(200, { "content-type": "text/event-stream" });
      res.end(sseBlob);
    });
    const s = await stack({
      policy: policyJson({ "127.0.0.2": { allowedPathPrefixes: [CHAT_PATH], defaultMaxTokens: 1024 } }),
      insecureOrigins: [up.origin],
      blockrunBaseUrl: up.origin,
      maxResponseBytes: 1024,
    });
    const r = await request(sock(s), "/v1/blockrun/chat/completions", { headers: auth(), body: { model: "m", messages: [], stream: true } });
    expect(r.status).toBe(200);
    expect(r.text).toBe(sseBlob);
  });
});


// ===========================================================================
// 5. Audit Round 1 follow-ups
// ===========================================================================

describe("audit round 1", () => {
  const CHAT = "/v1/blockrun/chat/completions";
  const body = (extra: Record<string, unknown> = {}) => ({ model: "m", messages: [{ role: "user", content: "hi" }], stream: true, ...extra });
  const pol = (extra: Record<string, unknown> = { defaultMaxTokens: 1024 }) => policyJson({ "127.0.0.2": { allowedPathPrefixes: [CHAT_PATH], ...extra } });
  const events = (text: string): string[] => text.split("\n\n").filter((e) => e !== "");
  const settledCount = (s: Stack) => allRows(s.ledger).filter((r) => r.decision === "settled").length;

  it("M1: stream:true + 200 valid chat.completion JSON -> synthesized SSE + [DONE] + receipt, ledger settled", async () => {
    const completion = {
      id: "chatcmpl-9",
      object: "chat.completion",
      created: 1700000000,
      model: "m",
      choices: [
        {
          index: 0,
          finish_reason: "tool_calls",
          message: {
            role: "assistant",
            content: "hello",
            reasoning_content: "thinking",
            tool_calls: [{ id: "call_1", type: "function", function: { name: "f", arguments: "{}" } }],
          },
        },
      ],
      usage: { prompt_tokens: 1, completion_tokens: 2, total_tokens: 3 },
    };
    const paid = paidHandler({ required: REQUIRED, okBody: () => completion });
    const up = await mock("127.0.0.2", paid.handler);
    const s = await stack({ policy: pol(), insecureOrigins: [up.origin], blockrunBaseUrl: up.origin });
    const r = await request(sock(s), CHAT, { headers: auth(), body: body({ stream_options: { include_usage: true } }) });
    expect(r.status).toBe(200);
    expect(r.headers["content-type"]).toBe("text/event-stream");
    expect(r.headers["cache-control"]).toBe("no-cache");
    expect(r.headers["x-should-retry"]).toBeUndefined();
    expect(JSON.parse(r.headers["x-x402-receipt"] as string)).toMatchObject({ decision: "settled", amountAtomic: "2000" });
    const evs = events(r.text);
    expect(evs.at(-1)).toBe("data: [DONE]");
    const chunks = evs.slice(0, -1).map((e) => {
      expect(e.startsWith("data: ")).toBe(true);
      return JSON.parse(e.slice(6));
    });
    expect(chunks.every((c) => c.object === "chat.completion.chunk" && c.id === "chatcmpl-9")).toBe(true);
    const deltas = chunks.filter((c) => c.choices.length > 0).map((c) => c.choices[0]);
    expect(deltas[0].delta.role).toBe("assistant");
    expect(deltas.some((d) => d.delta.content === "hello")).toBe(true);
    expect(deltas.some((d) => d.delta.reasoning_content === "thinking")).toBe(true);
    expect(deltas.find((d) => d.delta.tool_calls)?.delta.tool_calls[0]).toMatchObject({ index: 0, id: "call_1" });
    expect(deltas.at(-1)).toMatchObject({ delta: {}, finish_reason: "tool_calls" });
    expect(chunks.at(-1)).toMatchObject({ choices: [], usage: completion.usage });
    expect(settledCount(s)).toBe(1);
    expect(s.ledger.dailySpentAtomic()).toBe(2000n);
  });

  it.each([
    ["a non-completion JSON object", '{"ok":true}', "application/json"],
    ["an empty choices array", '{"choices":[]}', "application/json"],
    ["non-JSON text", "plain text", "text/plain"],
  ])("M1: stream:true + 200 %s -> 502 upstream_unexpected_content_type, X-Should-Retry: false, receipt kept", async (_n, payload, ct) => {
    const paid = paidHandler({
      required: REQUIRED,
      onVerified: (_q, res, p) => {
        res.writeHead(200, { "content-type": ct, "payment-response": settlementHeader(p) });
        res.end(payload);
        return true;
      },
    });
    const up = await mock("127.0.0.2", paid.handler);
    const s = await stack({ policy: pol(), insecureOrigins: [up.origin], blockrunBaseUrl: up.origin });
    const r = await request(sock(s), CHAT, { headers: auth(), body: body() });
    expect([r.status, r.json().error]).toEqual([502, "upstream_unexpected_content_type"]);
    expect(r.headers["x-should-retry"]).toBe("false");
    expect(JSON.parse(r.headers["x-x402-receipt"] as string)).toMatchObject({ decision: "settled", amountAtomic: "2000" });
    expect(settledCount(s)).toBe(1);
    expect(s.ledger.dailySpentAtomic()).toBe(2000n);
  });

  it("M1: a free (unpaid) valid chat.completion JSON is synthesized as SSE too", async () => {
    const up = await mock("127.0.0.2", (_q, res) => {
      res.writeHead(200, { "content-type": "application/json; charset=utf-8" });
      res.end(JSON.stringify({ id: "c", choices: [{ message: { role: "assistant", content: "free" }, finish_reason: "stop" }] }));
    });
    const s = await stack({ policy: pol(), insecureOrigins: [up.origin], blockrunBaseUrl: up.origin });
    const r = await request(sock(s), CHAT, { headers: auth(), body: body() });
    expect(r.headers["content-type"]).toBe("text/event-stream");
    expect(r.text).toContain('"content":"free"');
    expect(r.text.endsWith("data: [DONE]\n\n")).toBe(true);
    expect(allRows(s.ledger)).toHaveLength(0);
  });

  it("M2: a permanently stalled downstream writer hits streamWriteTimeoutMs -> response destroyed, upstream cancelled, ledger stays settled", async () => {
    const upstreams: UpstreamStreams[] = [];
    const chunk = "data: " + "z".repeat(64 * 1024) + "\n\n";
    const paid = paidHandler({
      required: REQUIRED,
      onVerified: async (_q, res, p) => {
        const tr = trackClose(res);
        upstreams.push(tr);
        res.writeHead(200, { "content-type": "text/event-stream", "payment-response": settlementHeader(p) });
        res.flushHeaders();
        res.setMaxListeners(0); // the write loop re-arms a close listener per drain
        while (!tr.wasClosed()) {
          if (!res.write(chunk)) await new Promise((r) => res.once("drain", r).once("close", r));
        }
        return true;
      },
    });
    const up = await mock("127.0.0.2", paid.handler);
    const s = await stack({
      policy: pol(),
      insecureOrigins: [up.origin],
      blockrunBaseUrl: up.origin,
      streamWriteTimeoutMs: 400,
      requestTimeoutMs: 30_000,
    });
    const live = liveRequest(sock(s), CHAT, body());
    const head = await live.head;
    head.pause(); // the client never reads: the server's writes back up
    await Promise.race([upstreams[0]!.closed, sleep(15_000).then(() => Promise.reject(new Error("upstream reader was not cancelled")))]);
    head.resume();
    expect((await live.finished).complete).toBe(false); // destroyed, not a clean terminator
    expect(settledCount(s)).toBe(1);
    expect(allRows(s.ledger).filter((r) => r.decision !== "settled")).toHaveLength(0);
    expect(s.ledger.dailySpentAtomic()).toBe(2000n);
  }, 30_000);

  it("M4: proxy.drain() waits for an in-flight signed retry to finalize, and respects its timeout", async () => {
    const gate = deferred();
    const paid = paidHandler({
      required: REQUIRED,
      onVerified: async () => {
        await gate.promise;
        return false; // fall through to the default 200 JSON
      },
    });
    const up = await mock("127.0.0.2", paid.handler);
    const s = await stack({ policy: pol(), insecureOrigins: [up.origin], blockrunBaseUrl: up.origin });
    expect(await s.paymentProxy.drain(50)).toBe(true); // nothing in flight

    const pending = request(sock(s), CHAT, { headers: auth(), body: { model: "m", messages: [] } });
    await waitFor(() => paid.state.signed === 1, 8000, "signed retry dispatched");
    expect(settledCount(s)).toBe(0);

    const t0 = Date.now();
    expect(await s.paymentProxy.drain(150)).toBe(false); // times out, never throws
    expect(Date.now() - t0).toBeLessThan(2000);

    let drained: boolean | undefined;
    const waiting = s.paymentProxy.drain(10_000).then((v) => (drained = v));
    await sleep(100);
    expect(drained).toBeUndefined(); // still waiting
    gate.resolve();
    expect(await waiting).toBe(true);
    expect(settledCount(s)).toBe(1); // finalized before drain resolved
    expect((await pending).status).toBe(200);
  });

  it("L1: custom blockrunBaseUrl WITHOUT domain.defaultMaxTokens still injects max_tokens 1024 and streams SSE", async () => {
    const up = await mock("127.0.0.2", (_q, res) => {
      res.writeHead(200, { "content-type": "text/event-stream" });
      res.end("data: [DONE]\n\n");
    });
    const s = await stack({ policy: pol({}), insecureOrigins: [up.origin], blockrunBaseUrl: up.origin });
    const live = liveRequest(sock(s), CHAT, { model: "m", messages: [], stream: true });
    const head = await live.head;
    expect(head.headers["content-type"]).toMatch(/^text\/event-stream/);
    expect(head.headers["x-accel-buffering"]).toBe("no");
    expect((await live.finished).complete).toBe(true);
    expect(live.text()).toBe("data: [DONE]\n\n");
    expect(JSON.parse(up.requests[0]!.body)).toMatchObject({ stream: true, max_tokens: 1024 });
  });

  it("M3: requestTimeoutMs above 300_000 is rejected", () => {
    const base = { policyPath: "/p", callersPath: "/c", keyFile: "/k", dbPath: "/d" };
    expect(() => resolveDaemonConfig({ ...base, requestTimeoutMs: "300001" }, {}, {})).toThrow();
    expect(() => resolveDaemonConfig(base, {}, { requestTimeoutMs: 600_000 })).toThrow();
    expect(resolveDaemonConfig(base, {}, { requestTimeoutMs: 300_000 }).requestTimeoutMs).toBe(300_000);
  });

  describe("audit round 2", () => {
    const mk = async (completion: unknown, extra: Record<string, unknown> = {}) => {
      const up = await mock("127.0.0.2", (_q, res) => {
        res.writeHead(200, { "content-type": "application/json" });
        res.end(JSON.stringify(completion));
      });
      const s = await stack({ policy: pol(), insecureOrigins: [up.origin], blockrunBaseUrl: up.origin });
      const r = await request(sock(s), CHAT, { headers: auth(), body: body(extra) });
      const chunks = r.text.split("\n\n").filter((e) => e.startsWith("data: {")).map((e) => JSON.parse(e.slice(6)));
      return { r, chunks };
    };
    const msg = { role: "assistant", content: "hi" };

    it.each([
      ["empty choice", { choices: [{}] }],
      ["legacy text_completion", { object: "text_completion", choices: [{ index: 0, text: "hi" }] }],
      ["empty role", { choices: [{ message: { role: "", content: "x" } }] }],
      ["invalid role", { choices: [{ message: { role: "invalid", content: "x" } }] }],
      ["non-string content", { choices: [{ message: { role: "assistant", content: { text: "x" } } }] }],
      ["array logprobs", { choices: [{ logprobs: [], message: msg }] }],
      ["duplicate indices", { choices: [{ index: 0, message: msg }, { index: 0, message: msg }] }],
      ["gapped indices", { choices: [{ index: 0, message: msg }, { index: 2, message: msg }] }],
      ["negative index", { choices: [{ index: -1, message: msg }] }],
      ["fractional index", { choices: [{ index: 0.5, message: msg }] }],
    ])("M1/M3: %s -> 502 upstream_unexpected_content_type", async (_n, completion) => {
      const { r } = await mk(completion);
      expect([r.status, r.json().error]).toEqual([502, "upstream_unexpected_content_type"]);
    });

    it("M1/R3: tool_calls re-indexed sequentially even when upstream sets out-of-range index", async () => {
      const { chunks } = await mk({
        choices: [{ index: 0, finish_reason: "tool_calls", message: { role: "assistant", content: null, tool_calls: [{ index: 5, id: "call_1", type: "function", function: { name: "f", arguments: "{}" } }] } }],
      });
      const tc = chunks.flatMap((c) => c.choices).find((c) => c.delta.tool_calls)?.delta.tool_calls;
      expect(tc).toHaveLength(1);
      expect(tc[0].index).toBe(0);
    });

    it("M2: preserves refusal, function_call and logprobs", async () => {
      const logprobs = { content: [{ token: "hi", logprob: -0.1 }] };
      const fc = { name: "f", arguments: "{}" };
      const { chunks } = await mk({ choices: [{ index: 0, finish_reason: "stop", logprobs, message: { role: "assistant", content: "hi", refusal: "no", function_call: fc } }] });
      const cs = chunks.filter((c) => c.choices.length > 0).map((c) => c.choices[0]);
      expect(cs.some((c) => c.delta.refusal === "no")).toBe(true);
      expect(cs.some((c) => JSON.stringify(c.delta.function_call) === JSON.stringify(fc))).toBe(true);
      expect(cs.filter((c) => c.logprobs !== undefined).map((c) => c.logprobs)).toEqual([logprobs]);
    });

    it("M3: out-of-order choices are emitted in ascending index order", async () => {
      const { chunks } = await mk({ choices: [{ index: 1, message: { role: "assistant", content: "b" } }, { index: 0, message: { role: "assistant", content: "a" } }] });
      const idx = chunks.filter((c) => c.choices.length > 0).map((c) => c.choices[0].index);
      expect(idx).toEqual([...idx].sort((a, b) => a - b));
      expect(new Set(idx)).toEqual(new Set([0, 1]));
    });

    it("L1: usage chunk only when stream_options.include_usage === true", async () => {
      const completion = { choices: [{ message: msg }], usage: { total_tokens: 3 } };
      const off = await mk(completion);
      expect(off.chunks.some((c) => c.usage !== undefined)).toBe(false);
      const off2 = await mk(completion, { stream_options: { include_usage: false } });
      expect(off2.chunks.some((c) => c.usage !== undefined)).toBe(false);
      const on = await mk(completion, { stream_options: { include_usage: true } });
      expect(on.chunks.at(-1)).toMatchObject({ choices: [], usage: { total_tokens: 3 } });
    });
  });
});
