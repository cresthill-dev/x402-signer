import { execFile, spawn, type ChildProcess } from "node:child_process";
import { chmodSync, existsSync, mkdirSync, readFileSync, statSync, symlinkSync, unlinkSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it } from "vitest";
import {
  CallerRegistry,
  PolicyManager,
  formatConfigError,
  parseCallers,
  readJsonFile,
  reloadConfigs,
  validateCallersFile,
  validatePolicyFile,
  type Logger,
} from "../src/config.js";
import { Ledger } from "../src/ledger.js";
import { SignerError, readPrivateKeyFile } from "../src/signer.js";
import { entry, paymentRequired } from "./helpers/exa-fixture.js";
import {
  allRows,
  deferred,
  newKey,
  newToken,
  paidHandler,
  policyJson,
  rmDir,
  sha256Hex,
  sleep,
  sockRequest,
  startMock,
  startStack,
  tmpDir,
  waitFor,
  type Mock,
  type Stack,
} from "./helpers/harness.js";

const DIST_INDEX = join(process.cwd(), "dist", "index.js");
const NODE_ARGS = ["--disable-warning=ExperimentalWarning", DIST_INDEX];
const TOKEN = "t-agent-a";

beforeAll(() => {
  if (!existsSync(DIST_INDEX)) throw new Error("dist/index.js missing: run `npm run build` (npm test does this via pretest)");
});

const cleanups: (() => Promise<void> | void)[] = [];
afterEach(async () => {
  for (const c of cleanups.splice(0).reverse()) await c();
});
async function mock(host: string, handler: Parameters<typeof startMock>[1]): Promise<Mock> {
  const m = await startMock(host, handler);
  cleanups.push(() => m.close());
  return m;
}
async function stack(o: Parameters<typeof startStack>[0]): Promise<Stack> {
  const s = await startStack(o);
  cleanups.push(() => s.close());
  return s;
}

/** Spawn the built CLI with a minimal environment (no TELEGRAM_*, no ambient secrets). */
function runCli(
  args: string[],
  env: Record<string, string> = {},
  opts: { cwd?: string } = {},
): Promise<{ code: number; stdout: string; stderr: string }> {
  return new Promise((resolve) => {
    execFile(
      process.execPath,
      [...NODE_ARGS, ...args],
      { env: { PATH: process.env.PATH ?? "", ...env }, timeout: 20_000, cwd: opts.cwd },
      (err, stdout, stderr) => {
        const code = err ? (typeof (err as any).code === "number" ? (err as any).code : 1) : 0;
        resolve({ code, stdout, stderr });
      },
    );
  });
}

/** Like runCli but stdout/stderr are raw Buffers (no UTF-8 decoding). */
function runCliRaw(args: string[], env: Record<string, string> = {}): Promise<{ code: number; stdout: Buffer; stderr: Buffer }> {
  return new Promise((resolve) => {
    execFile(
      process.execPath,
      [...NODE_ARGS, ...args],
      { env: { PATH: process.env.PATH ?? "", ...env }, timeout: 20_000, encoding: "buffer" },
      (err, stdout, stderr) => {
        const code = err ? (typeof (err as any).code === "number" ? (err as any).code : 1) : 0;
        resolve({ code, stdout, stderr });
      },
    );
  });
}

const ok200 = (_q: any, res: any) => {
  res.writeHead(200, { "content-type": "application/json" });
  res.end('{"ok":true}');
};

// ---------------------------------------------------------------------------
describe("caller authentication", () => {
  async function setup() {
    const exa = await mock("127.0.0.1", ok200);
    const br = await mock("127.0.0.2", ok200);
    const s = await stack({
      policy: policyJson({
        "127.0.0.1": {},
        "127.0.0.2": { allowedPathPrefixes: ["/api/v1/chat/completions", "/api/v1/models"], defaultMaxTokens: 1024 },
      }),
      insecureOrigins: [exa.origin, br.origin],
      blockrunBaseUrl: br.origin,
    });
    const routes = [
      { name: "/proxy", path: "/proxy", method: "POST", body: { method: "GET", url: `${exa.origin}/search` } },
      { name: "/v1/blockrun/chat/completions", path: "/v1/blockrun/chat/completions", method: "POST", body: { model: "m", messages: [] } },
      { name: "/v1/blockrun/models", path: "/v1/blockrun/models", method: "GET", body: undefined },
    ] as const;
    return { exa, br, s, routes };
  }

  const BAD_HEADER_SETS: [string, Record<string, string>][] = [
    ["no credentials", {}],
    ["empty bearer", { authorization: "Bearer " }],
    ["bearer without token", { authorization: "Bearer" }],
    ["basic scheme", { authorization: "Basic dDphbGZyZWQ=" }],
    ["raw token without scheme", { authorization: TOKEN }],
    ["wrong token", { authorization: "Bearer not-the-token" }],
    ["token with trailing junk", { authorization: `Bearer ${TOKEN} extra` }],
    ["token prefix", { authorization: `Bearer ${TOKEN.slice(0, -1)}` }],
    ["token case-changed", { authorization: `Bearer ${TOKEN.toUpperCase()}` }],
    ["wrong X-Proxy-Caller-Token", { "x-proxy-caller-token": "nope" }],
    ["empty X-Proxy-Caller-Token", { "x-proxy-caller-token": "" }],
    ["the stored sha256 hash used as a token", { authorization: `Bearer ${sha256Hex(TOKEN)}` }],
    ["giant token", { authorization: `Bearer ${"a".repeat(10_000)}` }],
    ["valid token in the wrong scheme", { authorization: `Token ${TOKEN}` }],
  ];

  it("missing / malformed / invalid tokens -> 401 on /proxy and /v1/blockrun/*; upstream never contacted", async () => {
    const { exa, br, s, routes } = await setup();
    for (const r of routes) {
      for (const [label, headers] of BAD_HEADER_SETS) {
        const res = await sockRequest(s.sock, r.path, { method: r.method, body: r.body, headers });
        expect([r.name, label, res.status]).toEqual([r.name, label, 401]);
        expect(res.json().error).toBe("unauthorized");
        expect(res.headers["www-authenticate"]).toBe("Bearer");
      }
    }
    expect(exa.requests).toHaveLength(0);
    expect(br.requests).toHaveLength(0);
    expect(s.ledger.recent(10)).toHaveLength(0);
  });

  it("both `Authorization: Bearer <token>` and `X-Proxy-Caller-Token` work on every route", async () => {
    const { s, routes } = await setup();
    for (const r of routes) {
      for (const headers of [
        { authorization: `Bearer ${TOKEN}` },
        { authorization: `bearer   ${TOKEN}` },
        { "x-proxy-caller-token": TOKEN },
      ]) {
        const res = await sockRequest(s.sock, r.path, { method: r.method, body: r.body, headers });
        expect([r.name, JSON.stringify(headers), res.status]).toEqual([r.name, JSON.stringify(headers), 200]);
      }
    }
  });

  it("each caller is attributed to its own name in the ledger", async () => {
    const up = await mock("127.0.0.1", paidHandler({ required: paymentRequired([entry(0)]) }).handler);
    const s = await stack({
      policy: policyJson({ "127.0.0.1": {} }),
      insecureOrigins: [up.origin],
      callers: [
        { token: "tok-a", name: "agent-a" },
        { token: "tok-o", name: "agent-b" },
      ],
    });
    await s.proxy("tok-a", { method: "POST", url: `${up.origin}/search`, body: {} });
    await s.proxy("tok-o", { method: "POST", url: `${up.origin}/search`, body: {} });
    expect(s.ledger.recent(10).map((r) => r.caller).sort()).toEqual(["agent-a", "agent-b"]);
  });

  it("authenticated requests with bad bodies / methods / routes get 4xx, not 5xx", async () => {
    const { s } = await setup();
    const h = { authorization: `Bearer ${TOKEN}` };
    expect((await sockRequest(s.sock, "/proxy", { method: "POST", body: "not json", headers: h })).status).toBe(400);
    expect((await sockRequest(s.sock, "/proxy", { method: "POST", body: { url: "x" }, headers: h })).status).toBe(400);
    expect((await sockRequest(s.sock, "/proxy", { method: "POST", body: { method: "GET", url: "http://x", extra: 1 }, headers: h })).status).toBe(400);
    expect((await sockRequest(s.sock, "/proxy", { method: "GET", headers: h })).status).toBe(405);
    expect((await sockRequest(s.sock, "/nope", { headers: h })).status).toBe(404);
  });
});

// ---------------------------------------------------------------------------
describe("GET /health", () => {
  it("works unauthenticated and reports accurate state", async () => {
    const exa = await mock("127.0.0.1", paidHandler({ required: paymentRequired([entry(0)]) }).handler);
    const s = await stack({ policy: policyJson({ "127.0.0.1": {} }), insecureOrigins: [exa.origin] });

    const h0 = await sockRequest(s.sock, "/health");
    expect(h0.status).toBe(200);
    expect(h0.json()).toEqual({
      ok: true,
      paused: false,
      walletAddress: s.wallet,
      dailySpentUsd: "0.00",
      dailyCapUsd: "4.00",
      dailySpentAtomic: "0",
      dailyCapAtomic: "4000000",
      policyLoadedAt: s.policy.loadedAt.toISOString(),
    });
    expect(h0.text).not.toContain(sha256Hex(TOKEN));

    await s.proxy(TOKEN, { method: "POST", url: `${exa.origin}/search`, body: {} });
    expect((await sockRequest(s.sock, "/health")).json()).toMatchObject({ dailySpentUsd: "0.007", dailySpentAtomic: "7000" });

    writeFileSync(s.policyPath, JSON.stringify(policyJson({ "127.0.0.1": {} }, { paused: true, dailyCapUsd: 5.5 })));
    await new Promise((r) => setTimeout(r, 10));
    const loadedBefore = s.policy.loadedAt.getTime();
    expect(s.policy.reload()).toEqual({ ok: true });
    const h1 = (await sockRequest(s.sock, "/health")).json();
    expect(h1).toMatchObject({ paused: true, dailyCapUsd: "5.50", dailyCapAtomic: "5500000", walletAddress: s.wallet });
    expect(new Date(h1.policyLoadedAt).getTime()).toBeGreaterThan(loadedBefore);
    expect(h1.policyLoadedAt).toBe(s.policy.loadedAt.toISOString());
  });

  it("only allows GET", async () => {
    const s = await stack({ policy: policyJson({ "127.0.0.1": {} }), insecureOrigins: [] });
    const r = await sockRequest(s.sock, "/health", { method: "POST", body: "{}" });
    expect(r.status).toBe(405);
  });
});

// ---------------------------------------------------------------------------
describe("kill switch (paused: true)", () => {
  it("-> 403 policy_paused on every route, $0 spent, upstream untouched, alert fired; resumes when unpaused", async () => {
    const paid = paidHandler({ required: paymentRequired([entry(0)]) });
    const exa = await mock("127.0.0.1", paid.handler);
    const br = await mock("127.0.0.2", paid.handler);
    const s = await stack({
      policy: policyJson({ "127.0.0.1": {}, "127.0.0.2": {} }, { paused: true }),
      insecureOrigins: [exa.origin, br.origin],
      blockrunBaseUrl: br.origin,
    });
    const proxied = await s.proxy(TOKEN, { method: "POST", url: `${exa.origin}/search`, body: {} });
    const chat = await s.call("/v1/blockrun/chat/completions", { body: { model: "m", messages: [] } });
    const models = await s.call("/v1/blockrun/models");
    for (const r of [proxied, chat, models]) {
      expect(r.status).toBe(403);
      expect(r.json().error).toBe("policy_paused");
    }
    expect(exa.requests).toHaveLength(0);
    expect(br.requests).toHaveLength(0);
    expect(paid.state.signed).toBe(0);
    expect(s.ledger.dailySpentAtomic()).toBe(0n);
    await s.alerts.idle();
    expect(s.alertFetch).toHaveBeenCalledTimes(2); // rate-limited per (caller, domain, reason): one per upstream domain
    expect(String((s.alertFetch.mock.calls[0] as any)[1].body)).toContain("policy_paused");
    expect((await sockRequest(s.sock, "/health")).json().paused).toBe(true);

    writeFileSync(s.policyPath, JSON.stringify(policyJson({ "127.0.0.1": {}, "127.0.0.2": {} })));
    expect(s.policy.reload().ok).toBe(true);
    const resumed = await s.proxy(TOKEN, { method: "POST", url: `${exa.origin}/search`, body: {} });
    expect(resumed.status).toBe(200);
    expect(s.ledger.dailySpentAtomic()).toBe(7000n);
  });

  it("pausing live takes effect on the very next request", async () => {
    const exa = await mock("127.0.0.1", ok200);
    const s = await stack({ policy: policyJson({ "127.0.0.1": {} }), insecureOrigins: [exa.origin] });
    expect((await s.proxy(TOKEN, { url: `${exa.origin}/search` })).status).toBe(200);
    writeFileSync(s.policyPath, JSON.stringify(policyJson({ "127.0.0.1": {} }, { paused: true })));
    s.policy.reload();
    expect((await s.proxy(TOKEN, { url: `${exa.origin}/search` })).status).toBe(403);
    expect(exa.requests).toHaveLength(1);
  });
});

// ---------------------------------------------------------------------------
describe("PolicyManager.reload()", () => {
  it("a valid change takes effect immediately (caps, domains)", async () => {
    const paid = paidHandler({ required: paymentRequired([entry(0)]) });
    const exa = await mock("127.0.0.1", paid.handler);
    const s = await stack({ policy: policyJson({ "127.0.0.1": {} }), insecureOrigins: [exa.origin] });
    const go = () => s.proxy(TOKEN, { method: "POST", url: `${exa.origin}/search`, body: {} });
    expect((await go()).status).toBe(200);

    writeFileSync(s.policyPath, JSON.stringify(policyJson({ "127.0.0.1": {} }, { defaultPerCallCapUsd: 0.001 })));
    expect(s.policy.reload()).toEqual({ ok: true });
    expect(s.policy.get().defaultPerCallCapAtomic).toBe(1000n);
    const r = await go();
    expect([r.status, r.json().error]).toEqual([403, "per_call_cap_exceeded"]);

    writeFileSync(s.policyPath, JSON.stringify(policyJson({ "127.0.0.1": {} }, { dailyCapUsd: 0.007 })));
    s.policy.reload();
    expect((await go()).json().error).toBe("daily_cap_exceeded"); // $0.007 already spent

    writeFileSync(s.policyPath, JSON.stringify(policyJson({})));
    s.policy.reload();
    expect((await go()).json().error).toBe("unlisted_domain");
  });

  const INVALID: [string, string][] = [
    ["malformed JSON", "{ not json"],
    ["truncated JSON", '{"paused": false, "defaultPerCallCapUsd": 0.5,'],
    ["empty file", ""],
    ["array root", "[]"],
    ["null root", "null"],
    ["maxTtlSeconds above the 600 ceiling", JSON.stringify(policyJson({}, { maxTtlSeconds: 601 }))],
    ["maxTtlSeconds zero", JSON.stringify(policyJson({}, { maxTtlSeconds: 0 }))],
    ["negative daily cap", JSON.stringify(policyJson({}, { dailyCapUsd: -1 }))],
    ["zero daily cap", JSON.stringify(policyJson({}, { dailyCapUsd: 0 }))],
    ["non-numeric cap", JSON.stringify(policyJson({}, { dailyCapUsd: "lots" }))],
    ["sub-atomic precision", JSON.stringify(policyJson({}, { dailyCapUsd: "1.0000001" }))],
    ["scientific notation cap", JSON.stringify(policyJson({}, { dailyCapUsd: 1e-7 }))],
    ["paused not boolean", JSON.stringify(policyJson({}, { paused: "yes" }))],
    ["unknown top-level key", JSON.stringify(policyJson({}, { surprise: true }))],
    ["missing allowedDomains", JSON.stringify({ defaultPerCallCapUsd: 0.5, dailyCapUsd: 4 })],
    ["domain with scheme", JSON.stringify(policyJson({ "https://api.exa.ai": {} }))],
    ["domain with uppercase", JSON.stringify(policyJson({ "API.EXA.AI": {} }))],
    ["domain with port", JSON.stringify(policyJson({ "api.exa.ai:443": {} }))],
    ["path prefix with dot segments", JSON.stringify(policyJson({ "127.0.0.1": { allowedPathPrefixes: ["/a/../b"] } }))],
    ["path prefix not absolute", JSON.stringify(policyJson({ "127.0.0.1": { allowedPathPrefixes: ["search"] } }))],
    ["invalid payee", JSON.stringify(policyJson({ "127.0.0.1": { allowedPayees: ["0x123"] } }))],
    ["empty payee list", JSON.stringify(policyJson({ "127.0.0.1": { allowedPayees: [] } }))],
    ["unknown domain key", JSON.stringify(policyJson({ "127.0.0.1": { sneaky: 1 } }))],
    ["defaultMaxTokens zero", JSON.stringify(policyJson({ "127.0.0.1": { defaultMaxTokens: 0 } }))],
  ];

  it.each(INVALID)("%s -> reload fails and the previous valid policy stays intact", async (_name, content) => {
    const exa = await mock("127.0.0.1", ok200);
    const s = await stack({
      policy: policyJson({ "127.0.0.1": {} }, { dailyCapUsd: 3 }),
      insecureOrigins: [exa.origin],
    });
    const prev = s.policy.get();
    const prevLoaded = s.policy.loadedAt.getTime();
    writeFileSync(s.policyPath, content);
    const r = s.policy.reload();
    expect(r.ok).toBe(false);
    expect(!r.ok && r.error.length).toBeGreaterThan(0);
    expect(s.policy.get()).toBe(prev);
    expect(s.policy.loadedAt.getTime()).toBe(prevLoaded);
    expect((await s.proxy(TOKEN, { url: `${exa.origin}/search` })).status).toBe(200);
    expect((await sockRequest(s.sock, "/health")).json()).toMatchObject({ paused: false, dailyCapUsd: "3.00" });
  });

  it("a deleted or oversized policy file also keeps the previous policy", async () => {
    const dir = tmpDir();
    cleanups.push(() => rmDir(dir));
    const p = join(dir, "policy.json");
    writeFileSync(p, JSON.stringify(policyJson({ "127.0.0.1": {} })));
    const pm = new PolicyManager(p);
    const prev = pm.get();
    writeFileSync(p, " ".repeat(1024 * 1024 + 1));
    expect(pm.reload().ok).toBe(false);
    rmDir(p);
    expect(pm.reload().ok).toBe(false);
    expect(pm.get()).toBe(prev);
  });

  it("the daemon refuses to start from an invalid initial policy", () => {
    const dir = tmpDir();
    cleanups.push(() => rmDir(dir));
    const p = join(dir, "policy.json");
    writeFileSync(p, "{ nope");
    expect(() => new PolicyManager(p)).toThrow();
  });
});

// ---------------------------------------------------------------------------
describe("live SIGHUP reload on a spawned `dist/index.js serve` daemon", () => {
  let dir: string;
  let child: ChildProcess;
  let logs: string[];
  let sock: string;
  let policyPath: string;
  let callersPath: string;
  let pidFile: string;
  let dbPath: string;
  let wallet: string;
  const aliceToken = newToken();
  const bobToken = newToken();

  const health = async () => (await sockRequest(sock, "/health")).json();
  const count = (needle: string) => logs.filter((l) => l.includes(needle)).length;
  const writePolicy = (over: Record<string, unknown> = {}, domains: Record<string, any> = { "api.exa.ai": { allowedPathPrefixes: ["/search"] } }) =>
    writeFileSync(policyPath, JSON.stringify(policyJson(domains, over)));
  const writeCallers = (obj: Record<string, unknown>) => writeFileSync(callersPath, JSON.stringify(obj), { mode: 0o600 });

  beforeAll(async () => {
    dir = tmpDir("x402d-");
    sock = join(dir, "d.sock");
    policyPath = join(dir, "policy.json");
    callersPath = join(dir, "callers.json");
    pidFile = join(dir, "daemon.pid");
    dbPath = join(dir, "ledger.db");
    const keyFile = join(dir, "wallet.key");
    writeFileSync(keyFile, newKey(), { mode: 0o400 });
    writePolicy();
    writeCallers({ [sha256Hex(aliceToken)]: "alice" });

    logs = [];
    child = spawn(
      process.execPath,
      [...NODE_ARGS, "serve", "--policy", policyPath, "--callers", callersPath, "--key-file", keyFile, "--db", dbPath, "--socket", sock, "--pid-file", pidFile],
      { env: { PATH: process.env.PATH ?? "" }, stdio: ["ignore", "ignore", "pipe"] },
    );
    let buf = "";
    child.stderr!.on("data", (c: Buffer) => {
      buf += c.toString();
      const lines = buf.split("\n");
      buf = lines.pop() ?? "";
      logs.push(...lines);
    });
    await waitFor(async () => (await health()).ok === true, 15_000, "daemon /health");
    wallet = (await health()).walletAddress;
  }, 30_000);

  afterAll(async () => {
    if (child && child.exitCode === null) {
      const exited = new Promise((r) => child.once("exit", r));
      child.kill("SIGTERM");
      await exited;
    }
    rmDir(dir);
  });

  it("starts with the expected state, a 0600 DB, a 0660 socket and a pid file", async () => {
    expect(await health()).toMatchObject({ ok: true, paused: false, dailyCapUsd: "4.00", dailySpentUsd: "0.00" });
    expect(wallet).toMatch(/^0x[0-9a-fA-F]{40}$/);
    expect(statSync(sock).mode & 0o777).toBe(0o660);
    expect(statSync(dbPath).mode & 0o777).toBe(0o600);
    expect(Number(readFileSync(pidFile, "utf8"))).toBe(child.pid);
    expect(logs.join("\n")).not.toMatch(/[0-9a-f]{64}/); // no key/hash material in logs
  });

  it("SIGHUP applies a valid policy change immediately (via `x402-signer reload`)", async () => {
    const loaded0 = (await health()).policyLoadedAt;
    const hup0 = count("SIGHUP handled");
    writePolicy({ paused: true, dailyCapUsd: 7 });
    const r = await runCli(["reload", "--policy", policyPath, "--callers", callersPath, "--pid-file", pidFile]);
    expect(r.code).toBe(0);
    expect(r.stdout).toContain("SIGHUP sent");
    await waitFor(async () => (await health()).paused === true, 5000, "paused=true");
    const h = await health();
    expect(h).toMatchObject({ paused: true, dailyCapUsd: "7.00" });
    expect(h.policyLoadedAt).not.toBe(loaded0);
    expect(count("SIGHUP handled")).toBe(hup0 + 1);

    // and the kill switch really blocks authenticated traffic on the live daemon
    const blocked = await sockRequest(sock, "/proxy", { method: "POST", body: { method: "GET", url: "https://api.exa.ai/search" }, headers: { authorization: `Bearer ${aliceToken}` } });
    expect([blocked.status, blocked.json().error]).toEqual([403, "policy_paused"]);

    writePolicy();
    expect((await runCli(["reload", "--policy", policyPath, "--pid-file", pidFile])).code).toBe(0);
    await waitFor(async () => (await health()).paused === false, 5000, "paused=false");
    expect((await health()).dailyCapUsd).toBe("4.00");
  });

  it("a raw SIGHUP with a malformed policy.json keeps the previous valid policy and the daemon stays up", async () => {
    writePolicy({ dailyCapUsd: 6 });
    process.kill(child.pid!, "SIGHUP");
    await waitFor(async () => (await health()).dailyCapUsd === "6.00", 5000, "cap=6");
    const good = await health();

    const failed0 = count("policy reload failed");
    const hup0 = count("SIGHUP handled");
    writeFileSync(policyPath, "{ this is not json");
    process.kill(child.pid!, "SIGHUP");
    await waitFor(() => count("policy reload failed") > failed0 && count("SIGHUP handled") > hup0, 5000, "failed-reload log");
    expect(await health()).toEqual(good); // identical, including policyLoadedAt

    writePolicy({ maxTtlSeconds: 9999, dailyCapUsd: 99 }); // schema-invalid
    process.kill(child.pid!, "SIGHUP");
    await waitFor(() => count("policy reload failed") > failed0 + 1, 5000, "second failed-reload log");
    expect(await health()).toEqual(good);
    expect(child.exitCode).toBeNull();
  });

  it("`x402-signer reload` rejects an invalid policy.json non-zero WITHOUT sending SIGHUP", async () => {
    writePolicy({ dailyCapUsd: 4 });
    process.kill(child.pid!, "SIGHUP");
    await waitFor(async () => (await health()).dailyCapUsd === "4.00", 5000, "cap=4");
    const before = await health();
    const hup0 = count("SIGHUP handled");

    for (const bad of ["{ nope", JSON.stringify(policyJson({}, { maxTtlSeconds: 601 })), JSON.stringify(policyJson({}, { dailyCapUsd: -3 }))]) {
      writeFileSync(policyPath, bad);
      const r = await runCli(["reload", "--policy", policyPath, "--pid-file", pidFile]);
      expect(r.code).not.toBe(0);
      expect(r.stderr).toMatch(/validation failed, SIGHUP not sent/);
    }
    await new Promise((r) => setTimeout(r, 400)); // give a (wrongly) sent signal time to land
    expect(count("SIGHUP handled")).toBe(hup0);
    expect(await health()).toEqual(before);

    // an invalid callers file is also rejected before signalling
    writePolicy({ dailyCapUsd: 4 });
    writeFileSync(callersPath, "{ nope");
    const rc = await runCli(["reload", "--policy", policyPath, "--callers", callersPath, "--pid-file", pidFile]);
    expect(rc.code).not.toBe(0);
    await new Promise((r) => setTimeout(r, 200));
    expect(count("SIGHUP handled")).toBe(hup0);
    writeCallers({ [sha256Hex(aliceToken)]: "alice" });
  });

  it("SIGHUP also hot-reloads callers.json (new token accepted, malformed file keeps the old table)", async () => {
    const probe = (t: string) =>
      sockRequest(sock, "/proxy", { method: "POST", body: { method: "GET", url: "https://not-allowlisted.example/x" }, headers: { authorization: `Bearer ${t}` } });
    expect((await probe(bobToken)).status).toBe(401);
    expect((await probe(aliceToken)).status).toBe(403); // authenticated, then refused by the allowlist

    writeCallers({ [sha256Hex(aliceToken)]: "alice", [sha256Hex(bobToken)]: { name: "bob", dailyCapUsd: 1 } });
    process.kill(child.pid!, "SIGHUP");
    await waitFor(async () => (await probe(bobToken)).status === 403, 5000, "bob accepted");

    writeFileSync(callersPath, "garbage");
    const failed0 = count("callers reload failed");
    process.kill(child.pid!, "SIGHUP");
    await waitFor(() => count("callers reload failed") > failed0, 5000, "callers failure log");
    expect((await probe(bobToken)).status).toBe(403);
    expect((await probe(aliceToken)).status).toBe(403);

    writeCallers({ [sha256Hex(aliceToken)]: "alice" });
    process.kill(child.pid!, "SIGHUP");
    await waitFor(async () => (await probe(bobToken)).status === 401, 5000, "bob revoked");
  });

  it("CLI smoke: `status` and `call` against the live daemon", async () => {
    const st = await runCli(["status", "--socket", sock, "--db", dbPath, "--policy", policyPath]);
    expect(st.code).toBe(0);
    expect(st.stdout).toContain("x402-signer status");
    expect(st.stdout).toContain(`up (${sock})`);
    expect(st.stdout).toContain(wallet);
    expect(st.stdout).toMatch(/paused:\s+no/);
    expect(st.stdout).toMatch(/UTC spend:\s+\$0\.00 \/ \$4\.00/);
    expect(st.stdout).toContain("last 10 ledger entries:");

    const call = await runCli(["call", "--socket", sock, "--token-env", "T", "--url", "https://not-allowlisted.example/x"], { T: aliceToken });
    expect(call.code).toBe(1);
    expect(call.stderr).toContain("HTTP 403");
    expect(call.stdout).toContain("unlisted_domain");

    const unauth = await runCli(["call", "--socket", sock, "--token-env", "T", "--url", "https://api.exa.ai/search"], { T: "wrong" });
    expect(unauth.code).toBe(1);
    expect(unauth.stderr).toContain("HTTP 401");

    // the denial landed in the ledger and `status` shows it
    const st2 = await runCli(["status", "--socket", sock, "--db", dbPath]);
    expect(st2.stdout).toContain("unlisted_domain");
  });

  it("SIGTERM shuts down cleanly and removes the pid file", async () => {
    const exited = new Promise<number | null>((r) => child.once("exit", (c) => r(c)));
    child.kill("SIGTERM");
    expect(await exited).toBe(0);
    expect(existsSync(pidFile)).toBe(false);
  });
});

// ---------------------------------------------------------------------------
describe("CLI smoke against an in-process server (paid call path)", () => {
  it("`call` pays through the proxy and prints body + receipt; `status` reads the ledger", async () => {
    const exa = paidHandler({ required: paymentRequired([entry(0)]), okBody: () => ({ results: ["r1"] }) });
    const up = await mock("127.0.0.1", exa.handler);
    const s = await stack({ policy: policyJson({ "127.0.0.1": {} }), insecureOrigins: [up.origin] });

    const r = await runCli(
      ["call", "--socket", s.sock, "--token-env", "X402_TEST_TOKEN", "--url", `${up.origin}/search`, "--data", '{"query":"hi"}'],
      { X402_TEST_TOKEN: TOKEN },
    );
    expect(r.code).toBe(0);
    expect(JSON.parse(r.stdout)).toEqual({ results: ["r1"] });
    expect(r.stderr).toContain("HTTP 200");
    expect(r.stderr).toContain('"decision":"settled"');
    expect(JSON.parse(up.requests[1]!.body)).toEqual({ query: "hi" }); // --data became the JSON body
    expect(up.requests[1]!.headers["content-type"]).toBe("application/json");

    const st = await runCli(["status", "--socket", s.sock, "--db", s.dbPath, "--policy", s.policyPath]);
    expect(st.code).toBe(0);
    expect(st.stdout).toContain(s.wallet);
    expect(st.stdout).toMatch(/UTC spend:\s+\$0\.007 \/ \$4\.00/);
    expect(st.stdout).toMatch(/agent-a\s+\$0\.007\s+\(1 call\)/);
    expect(st.stdout).toMatch(/settled\s+agent-a 127\.0\.0\.1\/search \$0\.007/);

    // usage errors exit 2 and never touch the network
    expect((await runCli(["call", "--socket", s.sock, "--url", "https://x.test/"])).code).toBe(2);
    expect((await runCli(["call", "--socket", s.sock, "--token-env", "NOPE", "--url", "https://x.test/"])).code).toBe(2);
    expect((await runCli(["bogus"])).code).toBe(2);
  });

  it("`status` falls back to policy file + db when the daemon is down", async () => {
    const s = await stack({ policy: policyJson({ "127.0.0.1": {} }, { paused: true }), insecureOrigins: [] });
    await s.server.close();
    const st = await runCli(["status", "--socket", join(s.dir, "gone.sock"), "--db", s.dbPath, "--policy", s.policyPath]);
    expect(st.code).toBe(0);
    expect(st.stdout).toContain("unreachable");
    expect(st.stdout).toMatch(/paused:\s+YES/);
  });
});


// ===========================================================================
// Audit round 1 regression tests
// ===========================================================================

const putPolicy = (s: Stack, domains: Record<string, any>, over: Record<string, unknown> = {}) =>
  writeFileSync(s.policyPath, JSON.stringify(policyJson(domains, over)));
const putCallers = (s: Stack, obj: Record<string, unknown>) => writeFileSync(s.callersPath, JSON.stringify(obj)); // keeps the existing 0600 mode

describe("in-flight config races (the unpaid 402 probe is held open while config changes)", () => {
  async function inFlight(opts: { callers?: { token: string; name: string; dailyCapUsd?: number }[] } = {}) {
    const paid = paidHandler({ required: paymentRequired([entry(0)]) });
    const arrived = deferred();
    const gate = deferred();
    const up = await mock("127.0.0.1", async (req, res, rec) => {
      if (typeof req.headers["payment-signature"] !== "string") {
        arrived.resolve();
        await gate.promise; // hold the 402 probe open
      }
      return paid.handler(req, res, rec);
    });
    const s = await stack({
      policy: policyJson({ "127.0.0.1": {} }),
      insecureOrigins: [up.origin],
      callers: opts.callers ?? [
        { token: TOKEN, name: "agent-a" },
        { token: "t-bystander", name: "bystander" },
      ],
    });
    const pending = s.proxy(TOKEN, { method: "POST", url: `${up.origin}/search`, body: {} });
    await arrived.promise; // the probe is now in flight
    const release = async () => {
      gate.resolve();
      return pending;
    };
    return { s, up, paid, release };
  }
  /** Nothing signed, nothing counted, one request (the probe) reached upstream. */
  const expectNothingPaid = (h: Awaited<ReturnType<typeof inFlight>>) => {
    expect(h.paid.state.signed).toBe(0);
    expect(h.up.requests).toHaveLength(1);
    expect(h.s.ledger.dailySpentAtomic()).toBe(0n);
    expect(allRows(h.s.ledger).filter((r) => r.decision !== "denied")).toHaveLength(0);
  };

  it("control: with NO config change the held-open probe proceeds and pays", async () => {
    const h = await inFlight();
    const r = await h.release();
    expect(r.status).toBe(200);
    expect(h.paid.state.signed).toBe(1);
    expect(h.s.ledger.dailySpentAtomic()).toBe(7000n);
  });

  it("policy.json reloaded with paused:true mid-flight -> 403 policy_paused, nothing signed, $0", async () => {
    const h = await inFlight();
    putPolicy(h.s, { "127.0.0.1": {} }, { paused: true });
    expect(h.s.policy.reload().ok).toBe(true);
    const r = await h.release();
    expect([r.status, r.json().error]).toEqual([403, "policy_paused"]);
    expectNothingPaid(h);
    await h.s.alerts.idle();
    expect(h.s.alertFetch.mock.calls.some((c) => String((c as any)[1].body).includes("policy_paused"))).toBe(true);
  });

  it("caller removed from callers.json mid-flight -> 403 caller_revoked, nothing signed, $0", async () => {
    const h = await inFlight();
    putCallers(h.s, { [sha256Hex("t-bystander")]: "bystander" }); // agent-a is gone
    expect(h.s.callers.reload().ok).toBe(true);
    const r = await h.release();
    expect([r.status, r.json().error]).toEqual([403, "caller_revoked"]);
    expectNothingPaid(h);
    expect(allRows(h.s.ledger)[0]).toMatchObject({ decision: "denied", reason: "caller_revoked", caller: "agent-a" });
    await h.s.alerts.idle();
    expect(h.s.alertFetch.mock.calls.some((c) => String((c as any)[1].body).includes("caller_revoked"))).toBe(true);
    // and the revoked token is refused outright from now on
    expect((await h.s.proxy(TOKEN, { url: `${h.up.origin}/search` })).status).toBe(401);
  });

  it("a caller whose token hash was re-pointed to ANOTHER name keeps working under the new identity (hash is the identity)", async () => {
    const h = await inFlight();
    putCallers(h.s, { [sha256Hex(TOKEN)]: "agent-a-renamed" });
    h.s.callers.reload();
    const r = await h.release();
    expect(r.status).toBe(200);
    expect(allRows(h.s.ledger)[0]).toMatchObject({ caller: "agent-a-renamed" });
  });

  it.each([
    ["defaultPerCallCapUsd lowered below the $0.007 quote", "policy", { over: { defaultPerCallCapUsd: 0.001 } }, "per_call_cap_exceeded"],
    ["the domain's maxPerCallUsd lowered below the quote", "policy", { domain: { maxPerCallUsd: 0.001 } }, "per_call_cap_exceeded"],
    ["dailyCapUsd lowered below the quote", "policy", { over: { dailyCapUsd: 0.005 } }, "daily_cap_exceeded"],
    ["the caller's own dailyCapUsd lowered below the quote", "callers", {}, "daily_cap_exceeded"],
    ["payee pinned to someone else", "policy", { domain: { allowedPayees: ["0x1111111111111111111111111111111111111111"] } }, "payee_mismatch"],
    ["the domain removed from the allowlist", "policy", { noDomain: true }, "unlisted_domain"],
  ] as const)("%s mid-flight -> rejected (%s), $0 spent, nothing signed", async (_n, kind, change, reason) => {
    const h = await inFlight();
    if (kind === "policy") {
      const c = change as { over?: Record<string, unknown>; domain?: Record<string, unknown>; noDomain?: boolean };
      putPolicy(h.s, c.noDomain ? {} : { "127.0.0.1": c.domain ?? {} }, c.over ?? {});
      expect(h.s.policy.reload().ok).toBe(true);
    } else {
      putCallers(h.s, { [sha256Hex(TOKEN)]: { name: "agent-a", dailyCapUsd: 0.005 }, [sha256Hex("t-bystander")]: "bystander" });
      expect(h.s.callers.reload().ok).toBe(true);
    }
    const r = await h.release();
    expect([r.status, r.json().error]).toEqual([403, reason]);
    expectNothingPaid(h);
  });

  it("a tightening that still admits the quote does NOT block it (no false positives)", async () => {
    const h = await inFlight();
    putPolicy(h.s, { "127.0.0.1": {} }, { defaultPerCallCapUsd: 0.007, dailyCapUsd: 0.007 }); // exactly the quote
    h.s.policy.reload();
    const r = await h.release();
    expect(r.status).toBe(200);
    expect(h.s.ledger.dailySpentAtomic()).toBe(7000n);
  });

  it("an INVALID reload mid-flight keeps the old policy, so the payment still goes through", async () => {
    const h = await inFlight();
    writeFileSync(h.s.policyPath, "{ broken");
    expect(h.s.policy.reload().ok).toBe(false);
    expect((await h.release()).status).toBe(200);
  });
});

describe("atomic dual-config reload (reloadConfigs)", () => {
  async function pair(policyOver: Record<string, unknown> = {}) {
    const up = await mock("127.0.0.1", ok200);
    const s = await stack({
      policy: policyJson({ "127.0.0.1": {} }, policyOver),
      insecureOrigins: [up.origin],
      callers: [{ token: TOKEN, name: "agent-a" }],
    });
    const gens = () => [s.policy.generation, s.callers.generation];
    return { up, s, gens, hit: () => s.proxy(TOKEN, { url: `${up.origin}/search` }) };
  }
  const BROKEN = "{ this is not json";

  it("valid policy.json (UNPAUSE) + malformed callers.json -> NOTHING applied: still paused, previous callers intact", async () => {
    const { s, gens, hit } = await pair({ paused: true, dailyCapUsd: 4 });
    const prevP = s.policy.get();
    const prevC = s.callers.get();
    const g0 = gens();
    putPolicy(s, { "127.0.0.1": {} }, { paused: false, dailyCapUsd: 9 });
    writeFileSync(s.callersPath, BROKEN);

    const r = reloadConfigs(s.policy, s.callers);
    expect(r.applied).toBe("none");
    expect(r.callers.ok).toBe(false);
    expect(s.policy.get()).toBe(prevP); // not even the cap change slipped in
    expect(s.policy.get().paused).toBe(true);
    expect(s.callers.get()).toBe(prevC);
    expect(gens()).toEqual(g0);
    // live behaviour agrees: agent-a still authenticates (403, not 401) and is still blocked by the pause
    const res = await hit();
    expect([res.status, res.json().error]).toEqual([403, "policy_paused"]);
    expect((await sockRequest(s.sock, "/health")).json()).toMatchObject({ paused: true, dailyCapAtomic: "4000000" });
  });

  it("emergency paused:true in a valid policy.json + malformed callers.json -> pause IS applied (fail closed), previous callers kept", async () => {
    const { s, gens, hit } = await pair({ dailyCapUsd: 4 });
    const prevC = s.callers.get();
    const [pg0, cg0] = gens();
    putPolicy(s, { "evil.example": {} }, { paused: true, dailyCapUsd: 9 }); // everything else in the new file is IGNORED
    writeFileSync(s.callersPath, BROKEN);

    const r = reloadConfigs(s.policy, s.callers);
    expect(r.applied).toBe("pause_only");
    expect(r.callers.ok).toBe(false);
    expect(s.policy.get().paused).toBe(true);
    expect(s.policy.get().dailyCapAtomic).toBe(4_000_000n); // previous policy + pause only
    expect([...s.policy.get().domains.keys()]).toEqual(["127.0.0.1"]);
    expect(s.callers.get()).toBe(prevC);
    expect([s.policy.generation, s.callers.generation]).toEqual([pg0 + 1, cg0]);
    const res = await hit();
    expect([res.status, res.json().error]).toEqual([403, "policy_paused"]); // authenticated, then paused
    expect((await sockRequest(s.sock, "/health")).json().paused).toBe(true);
  });

  it("invalid policy.json + VALID callers.json (revoking agent-a) -> nothing applied either (no half-applied revocation)", async () => {
    const { s, gens, hit } = await pair();
    const prevP = s.policy.get();
    const prevC = s.callers.get();
    const g0 = gens();
    writeFileSync(s.policyPath, BROKEN);
    putCallers(s, { [sha256Hex("someone-else")]: "else" });

    const r = reloadConfigs(s.policy, s.callers);
    expect(r.applied).toBe("none");
    expect(r.policy.ok).toBe(false);
    expect(s.policy.get()).toBe(prevP);
    expect(s.callers.get()).toBe(prevC);
    expect(gens()).toEqual(g0);
    expect((await hit()).status).toBe(200); // agent-a still works
  });

  it("both invalid -> nothing applied; both valid -> both applied together", async () => {
    const { s, gens, hit } = await pair();
    writeFileSync(s.policyPath, BROKEN);
    writeFileSync(s.callersPath, BROKEN);
    const g0 = gens();
    expect(reloadConfigs(s.policy, s.callers).applied).toBe("none");
    expect(gens()).toEqual(g0);

    putPolicy(s, { "127.0.0.1": {} }, { dailyCapUsd: 7 });
    putCallers(s, { [sha256Hex(TOKEN)]: "agent-a", [sha256Hex("t-new")]: "newbie" });
    const ok = reloadConfigs(s.policy, s.callers);
    expect(ok).toMatchObject({ applied: "both", policy: { ok: true }, callers: { ok: true } });
    expect(gens()).toEqual([g0[0]! + 1, g0[1]! + 1]);
    expect(s.policy.get().dailyCapAtomic).toBe(7_000_000n);
    expect(s.callers.authenticate("t-new")?.name).toBe("newbie");
    expect((await hit()).status).toBe(200);
  });

  it("after a pause-only emergency reload, fixing callers.json and unpausing resumes traffic", async () => {
    const { s, hit } = await pair();
    putPolicy(s, { "127.0.0.1": {} }, { paused: true });
    writeFileSync(s.callersPath, BROKEN);
    expect(reloadConfigs(s.policy, s.callers).applied).toBe("pause_only");
    expect((await hit()).status).toBe(403);
    putPolicy(s, { "127.0.0.1": {} });
    putCallers(s, { [sha256Hex(TOKEN)]: "agent-a" });
    expect(reloadConfigs(s.policy, s.callers).applied).toBe("both");
    expect((await hit()).status).toBe(200);
  });

  it("failures are logged (error level) with the reason, and never include the file contents", () => {
    const dir = tmpDir();
    cleanups.push(() => rmDir(dir));
    const pp = join(dir, "policy.json");
    const cp = join(dir, "callers.json");
    writeFileSync(pp, JSON.stringify(policyJson({ "127.0.0.1": {} })));
    writeFileSync(cp, JSON.stringify({ [sha256Hex("a")]: "a" }), { mode: 0o600 });
    const lines: string[] = [];
    const logger: Logger = { info: () => {}, warn: (m) => lines.push(`W ${m}`), error: (m, f) => lines.push(`E ${m} ${JSON.stringify(f)}`) };
    const policy = new PolicyManager(pp, logger);
    const callers = new CallerRegistry(cp, logger);
    writeFileSync(cp, '{"super-secret-material": "x"}');
    reloadConfigs(policy, callers, logger);
    expect(lines.some((l) => l.startsWith("E callers reload failed"))).toBe(true);
    expect(lines.join("\n")).not.toContain("super-secret-material");
  });
});

describe("caller validation errors never echo a (mistakenly pasted) plaintext token", () => {
  const SECRET = "sk-secret-plaintext-token-12345";
  const mkCallers = (obj: unknown, mode = 0o600) => {
    const dir = tmpDir();
    cleanups.push(() => rmDir(dir));
    const p = join(dir, "callers.json");
    writeFileSync(p, typeof obj === "string" ? obj : JSON.stringify(obj));
    chmodSync(p, mode);
    return p;
  };
  const errOf = (fn: () => unknown): Error => {
    try {
      fn();
    } catch (e) {
      return e as Error;
    }
    throw new Error("expected a throw");
  };

  it.each([
    ["plaintext token as the only key", { [SECRET]: "agent-a" }],
    ["plaintext token as the 2nd key", { [sha256Hex("ok")]: "ok", [SECRET]: "agent-a" }],
    ["plaintext token with an invalid value object", { [SECRET]: { name: "bad name!", extra: 1 } }],
    ["plaintext token with a non-string name", { [SECRET]: 12345 }],
    ["plaintext token as a name VALUE under a valid hash", { [sha256Hex("ok")]: SECRET + "!" }],
  ])("validateCallersFile / formatConfigError: %s", (_n, content) => {
    const path = mkCallers(content);
    const e = errOf(() => validateCallersFile(path));
    expect(e.message).not.toContain(SECRET);
    expect(formatConfigError(e)).not.toContain(SECRET);
    expect(e.message).toMatch(/callers\[\d\]|callers\[\?\]/);
    expect(e.message).not.toMatch(/[0-9a-f]{64}/); // not even a valid hash is echoed back
  });

  it("parseCallers directly, and non-object roots", () => {
    expect(errOf(() => parseCallers({ [SECRET]: "agent-a" })).message).not.toContain(SECRET);
    expect(errOf(() => parseCallers([SECRET])).message).not.toContain(SECRET);
    expect(errOf(() => parseCallers(SECRET)).message).not.toContain(SECRET);
  });

  it("the daemon's initial load, reload() result and logger output are all clean too", () => {
    const good = mkCallers({ [sha256Hex("ok")]: "ok" });
    const lines: string[] = [];
    const logger: Logger = {
      info: (m, f) => lines.push(m + JSON.stringify(f ?? {})),
      warn: (m, f) => lines.push(m + JSON.stringify(f ?? {})),
      error: (m, f) => lines.push(m + JSON.stringify(f ?? {})),
    };
    const reg = new CallerRegistry(good, logger);
    writeFileSync(good, JSON.stringify({ [SECRET]: "agent-a" }));
    const r = reg.reload();
    expect(r.ok).toBe(false);
    expect(JSON.stringify(r)).not.toContain(SECRET);
    expect(lines.join("\n")).not.toContain(SECRET);
    expect(errOf(() => new CallerRegistry(mkCallers({ [SECRET]: "agent-a" }))).message).not.toContain(SECRET);
  });

  it("`x402-signer reload --callers` fails validation WITHOUT signalling and without printing the token", async () => {
    const dir = tmpDir();
    cleanups.push(() => rmDir(dir));
    const pp = join(dir, "policy.json");
    writeFileSync(pp, JSON.stringify(policyJson({ "api.exa.ai": {} })));
    const cp = mkCallers({ [SECRET]: "agent-a" });
    const r = await runCli(["reload", "--policy", pp, "--callers", cp, "--pid", "999999"]);
    expect(r.code).not.toBe(0);
    expect(r.stderr).toMatch(/validation failed, SIGHUP not sent/);
    expect(r.stderr + r.stdout).not.toContain(SECRET);
  });
});

describe("file trust boundary (O_NOFOLLOW + permissions)", () => {
  let dir: string;
  let n = 0;
  const KEY = newKey();
  const goodPolicy = JSON.stringify(policyJson({ "127.0.0.1": {} }));
  const goodCallers = JSON.stringify({ [sha256Hex(TOKEN)]: "agent-a" });
  beforeAll(() => {
    dir = tmpDir("x402tb-");
  });
  afterAll(() => rmDir(dir));
  const file = (content: string, mode: number): string => {
    const p = join(dir, `f${n++}`);
    writeFileSync(p, content);
    chmodSync(p, mode); // exact, not subject to umask
    return p;
  };
  const link = (target: string): string => {
    const l = join(dir, `l${n++}`);
    symlinkSync(target, l);
    return l;
  };

  describe("symlinks are refused (never followed)", () => {
    it("policy.json: read, validate, construct, and a live swap to a symlink on reload", () => {
      const real = file(goodPolicy, 0o644);
      const l = link(real);
      expect(() => readJsonFile(l)).toThrow(/symlink/);
      expect(() => validatePolicyFile(l)).toThrow(/symlink/);
      expect(() => new PolicyManager(l)).toThrow(/symlink/);

      const live = file(goodPolicy, 0o644);
      const pm = new PolicyManager(live);
      const prev = pm.get();
      unlinkSync(live);
      symlinkSync(real, live); // attacker swaps the file for a link to otherwise-valid content
      const r = pm.reload();
      expect(r.ok).toBe(false);
      expect(!r.ok && r.error).toMatch(/symlink/);
      expect(pm.get()).toBe(prev);
    });

    it("callers.json: validate, construct, and a live swap on reload", () => {
      const real = file(goodCallers, 0o600);
      const l = link(real);
      expect(() => validateCallersFile(l)).toThrow(/symlink/);
      expect(() => new CallerRegistry(l)).toThrow(/symlink/);

      const live = file(goodCallers, 0o600);
      const reg = new CallerRegistry(live);
      const prev = reg.get();
      unlinkSync(live);
      symlinkSync(real, live);
      expect(reg.reload().ok).toBe(false);
      expect(reg.get()).toBe(prev);
    });

    it("the key file", () => {
      const real = file(KEY, 0o400);
      expect(readPrivateKeyFile(real)).toBe(KEY.toLowerCase()); // control: the target itself is fine
      const l = link(real);
      expect(() => readPrivateKeyFile(l)).toThrow(SignerError);
      expect(() => readPrivateKeyFile(l)).toThrow(/symlink/);
    });

    it("dangling symlinks and links to directories are refused too", () => {
      const dangling = link(join(dir, "does-not-exist"));
      expect(() => readJsonFile(dangling)).toThrow();
      expect(() => readPrivateKeyFile(dangling)).toThrow();
      expect(() => readJsonFile(link(dir))).toThrow();
    });

    it("a directory (not a regular file) is refused", () => {
      const d = join(dir, `d${n++}`);
      mkdirSync(d);
      expect(() => readJsonFile(d)).toThrow();
    });
  });

  describe("policy.json permissions", () => {
    it.each([0o660, 0o662, 0o666, 0o620, 0o602, 0o664, 0o772])("mode %o (group/world-writable) is rejected", (mode) => {
      const p = file(goodPolicy, mode);
      expect(() => validatePolicyFile(p)).toThrow(/group- or world-writable/);
      expect(() => new PolicyManager(p)).toThrow(/group- or world-writable/);
    });

    it.each([0o600, 0o640, 0o644, 0o400, 0o444])("mode %o is accepted (the policy is not secret)", (mode) => {
      expect(validatePolicyFile(file(goodPolicy, mode)).domains.has("127.0.0.1")).toBe(true);
    });

    it("loosening the mode AFTER startup makes the next reload fail and keeps the previous policy", () => {
      const p = file(goodPolicy, 0o644);
      const pm = new PolicyManager(p);
      const prev = pm.get();
      chmodSync(p, 0o660);
      const r = pm.reload();
      expect(r.ok).toBe(false);
      expect(!r.ok && r.error).toMatch(/group- or world-writable/);
      expect(pm.get()).toBe(prev);
      chmodSync(p, 0o644);
      expect(pm.reload().ok).toBe(true);
    });
  });

  describe("callers.json permissions", () => {
    it.each([0o644, 0o604, 0o606, 0o666, 0o664, 0o444])("mode %o (world-readable) is rejected", (mode) => {
      const p = file(goodCallers, mode);
      expect(() => validateCallersFile(p)).toThrow(/world-readable|writable/);
      expect(() => new CallerRegistry(p)).toThrow(/world-readable|writable/);
    });

    it.each([0o660, 0o620, 0o662])("mode %o (group-writable) is rejected", (mode) => {
      expect(() => validateCallersFile(file(goodCallers, mode))).toThrow(/group- or world-writable/);
    });

    it.each([0o600, 0o640, 0o400])("mode %o is accepted", (mode) => {
      expect(validateCallersFile(file(goodCallers, mode)).entries).toHaveLength(1);
    });

    it("the exact world-readable message is explicit", () => {
      expect(() => validateCallersFile(file(goodCallers, 0o644))).toThrow(/must not be world-readable/);
    });
  });

  describe("key file permissions", () => {
    it("0600 (owner-writable) is REJECTED; 0400 is accepted", () => {
      expect(() => readPrivateKeyFile(file(KEY, 0o600))).toThrow(SignerError);
      expect(() => readPrivateKeyFile(file(KEY, 0o600))).toThrow(/chmod 0400/);
      expect(readPrivateKeyFile(file(KEY, 0o400))).toBe(KEY.toLowerCase());
    });

    it.each([0o440, 0o404, 0o444, 0o640])("mode %o (group/other-readable) is rejected", (mode) => {
      expect(() => readPrivateKeyFile(file(KEY, mode))).toThrow(/group\/other/);
    });

    it("`serve` refuses a symlinked key file: non-zero exit, clear error, no socket", async () => {
      const real = file(KEY, 0o400);
      const sock = join(dir, `s${n++}.sock`);
      const r = await runCli([
        "serve",
        "--policy", file(goodPolicy, 0o644),
        "--callers", file(goodCallers, 0o600),
        "--key-file", link(real),
        "--db", join(dir, `serve${n++}.db`),
        "--socket", sock,
      ]);
      expect(r.code).not.toBe(0);
      expect(r.stderr).toMatch(/symlink/);
      expect(r.stderr).not.toContain(KEY.slice(2));
      expect(existsSync(sock)).toBe(false);
    });
  });
});

describe("SQLite file permissions (.db, .db-wal and .db-shm)", () => {
  let dir: string;
  beforeEach(() => {
    dir = tmpDir("x402db-");
    cleanups.push(() => rmDir(dir));
  });
  const row = {
    caller: "agent-a", domain: "api.exa.ai", path: "/search", payee: "0x0", chain: "eip155:8453", asset: "0x0",
    amountAtomic: 1n, nonce: "n", validBefore: 1n, dailyCapAtomic: 10n,
  };
  /** Run `fn` under a given umask. process.umask() is unavailable in worker threads; then we just run `fn`. */
  function withUmask<T>(mask: number, fn: () => T): T {
    let prev: number | undefined;
    try {
      prev = process.umask(mask);
    } catch {
      /* worker thread: inherit whatever umask there is */
    }
    try {
      return fn();
    } finally {
      if (prev !== undefined) process.umask(prev);
    }
  }
  const mode = (f: string) => statSync(f).mode & 0o777;

  it.each([0o000, 0o022])("all three files exist after a write and are exactly 0600 (ambient umask %o)", (umask) => {
    const db = join(dir, "l.db");
    withUmask(umask, () => {
      const l = new Ledger(db);
      try {
        expect(l.reserveAtomic(row).ok).toBe(true); // a real write -> WAL + SHM materialise
        l.recordDenied({ caller: "a", domain: "d", path: "/", reason: "x" });
        for (const f of [db, `${db}-wal`, `${db}-shm`]) {
          expect(existsSync(f), f).toBe(true);
          expect(mode(f) & 0o077, f).toBe(0);
          expect(mode(f), f).toBe(0o600);
        }
      } finally {
        l.close();
      }
    });
  });

  it("the ledger restores the process umask afterwards (success AND failure)", () => {
    let prev: number;
    try {
      prev = process.umask(0o027);
    } catch {
      return; // worker thread
    }
    try {
      const l = new Ledger(join(dir, "ok.db"));
      l.close();
      expect(process.umask(0o027)).toBe(0o027);
      const loose = join(dir, "loose.db");
      writeFileSync(loose, "");
      chmodSync(loose, 0o644);
      expect(() => new Ledger(loose)).toThrow();
      expect(process.umask(0o027)).toBe(0o027);
    } finally {
      process.umask(prev);
    }
  });

  it("refuses a pre-existing group/world-accessible DB, -wal or -shm (and a symlinked DB)", () => {
    for (const suffix of ["", "-wal", "-shm"]) {
      const db = join(dir, `pre${suffix.replace("-", "")}.db`);
      writeFileSync(db + suffix, "");
      chmodSync(db + suffix, 0o644);
      expect(() => new Ledger(db), `loose ${suffix || "db"}`).toThrow(/chmod 0600/);
    }
    const real = join(dir, "real.db");
    new Ledger(real).close();
    const l = join(dir, "link.db");
    symlinkSync(real, l);
    expect(() => new Ledger(l)).toThrow(/regular file/);
    // 0600 pre-existing is fine
    const ok = join(dir, "fine.db");
    writeFileSync(ok, "");
    chmodSync(ok, 0o600);
    expect(() => new Ledger(ok).close()).not.toThrow();
  });
});

describe("`serve` refuses a non-persistent database", () => {
  async function serveWith(db: string, viaEnv = false) {
    const dir = tmpDir("x402srv-");
    cleanups.push(() => rmDir(dir));
    const policy = join(dir, "policy.json");
    const callers = join(dir, "callers.json");
    const key = join(dir, "wallet.key");
    const sock = join(dir, "s.sock");
    writeFileSync(policy, JSON.stringify(policyJson({ "api.exa.ai": {} })));
    writeFileSync(callers, JSON.stringify({ [sha256Hex(TOKEN)]: "agent-a" }), { mode: 0o600 });
    writeFileSync(key, newKey(), { mode: 0o400 });
    const args = ["serve", "--policy", policy, "--callers", callers, "--key-file", key, "--socket", sock, ...(viaEnv ? [] : ["--db", db])];
    const r = await runCli(args, viaEnv ? { X402_SIGNER_DB: db } : {}, { cwd: dir });
    return { r, dir, sock };
  }

  it.each([":memory:", "  :memory:  ", "file:ledger.db?mode=memory", "FILE:x.db", " "])("--db %j -> exits non-zero with a clear error, no socket, no stray file", async (db) => {
    const { r, dir, sock } = await serveWith(db);
    expect(r.code).not.toBe(0);
    expect(r.code).toBe(2);
    expect(r.stderr).toMatch(/--db must be a filesystem path/);
    expect(r.stderr).toMatch(/in-memory/);
    expect(existsSync(sock)).toBe(false);
    expect(existsSync(join(dir, ":memory:"))).toBe(false);
    expect(existsSync(join(dir, "x.db"))).toBe(false);
    expect(existsSync(join(dir, "ledger.db"))).toBe(false);
  });

  it("also when the value comes from X402_SIGNER_DB", async () => {
    const { r, sock } = await serveWith(":memory:", true);
    expect([r.code, existsSync(sock)]).toEqual([2, false]);
    expect(r.stderr).toMatch(/--db must be a filesystem path/);
  });

  it("control: the same invocation with a real path starts (and is then stopped)", async () => {
    const dir = tmpDir("x402srv-");
    cleanups.push(() => rmDir(dir));
    const key = join(dir, "wallet.key");
    writeFileSync(join(dir, "policy.json"), JSON.stringify(policyJson({ "api.exa.ai": {} })));
    writeFileSync(join(dir, "callers.json"), JSON.stringify({ [sha256Hex(TOKEN)]: "agent-a" }), { mode: 0o600 });
    writeFileSync(key, newKey(), { mode: 0o400 });
    const sock = join(dir, "s.sock");
    const child = spawn(
      process.execPath,
      [...NODE_ARGS, "serve", "--policy", join(dir, "policy.json"), "--callers", join(dir, "callers.json"), "--key-file", key, "--db", join(dir, "l.db"), "--socket", sock],
      { env: { PATH: process.env.PATH ?? "" }, stdio: "ignore" },
    );
    const exited = new Promise((r) => child.once("exit", r));
    try {
      await waitFor(async () => (await sockRequest(sock, "/health")).status === 200, 15_000, "daemon up");
    } finally {
      child.kill("SIGTERM");
      await exited;
    }
  }, 30_000);
});

describe("`call` writes the response body byte-for-byte", () => {
  const BINARY = Buffer.from([0x00, 0xff, 0xfe, 0x80, 0x0d, 0x0a, 0x7f, 0x41, 0xc3, 0x28]); // NUL, invalid UTF-8, CRLF
  it.each([
    ["JSON with no trailing newline", Buffer.from('{"a":1}'), "application/json"],
    ["JSON with ONE trailing newline", Buffer.from('{"a":1}\n'), "application/json"],
    ["text with two trailing newlines", Buffer.from("hi\n\n"), "text/plain"],
    ["raw binary (NUL, 0xff, invalid UTF-8, CRLF)", BINARY, "application/octet-stream"],
    ["a single byte", Buffer.from("x"), "text/plain"],
    ["an empty body", Buffer.alloc(0), "text/plain"],
  ])("%s", async (_n, body, contentType) => {
    const up = await mock("127.0.0.1", (_q, res) => {
      res.writeHead(200, { "content-type": contentType });
      res.end(body);
    });
    const s = await stack({ policy: policyJson({ "127.0.0.1": {} }), insecureOrigins: [up.origin] });
    const r = await runCliRaw(["call", "--socket", s.sock, "--token-env", "T", "--url", `${up.origin}/blob`], { T: TOKEN });
    expect(r.code).toBe(0);
    expect(r.stderr.toString("utf8")).toContain("HTTP 200");
    expect(r.stdout.length).toBe(body.length);
    expect(r.stdout.equals(body)).toBe(true); // no added "\n", no re-encoding
  });

  it("the paid path preserves bytes too, and the receipt goes to stderr only", async () => {
    const payload = Buffer.from('{"results":[]}'); // no trailing newline
    const paid = paidHandler({ required: paymentRequired([entry(0)]), okBody: () => JSON.parse(payload.toString()) });
    const up = await mock("127.0.0.1", paid.handler);
    const s = await stack({ policy: policyJson({ "127.0.0.1": {} }), insecureOrigins: [up.origin] });
    const r = await runCliRaw(["call", "--socket", s.sock, "--token-env", "T", "--url", `${up.origin}/search`, "--data", "{}"], { T: TOKEN });
    expect(r.code).toBe(0);
    expect(r.stdout.equals(payload)).toBe(true);
    expect(r.stderr.toString("utf8")).toContain('"decision":"settled"');
  });

  it("an error response body is also written verbatim (and the exit code is non-zero)", async () => {
    const up = await mock("127.0.0.1", (_q, res) => {
      res.writeHead(404, { "content-type": "text/plain" });
      res.end("nope"); // no newline
    });
    const s = await stack({ policy: policyJson({ "127.0.0.1": {} }), insecureOrigins: [up.origin] });
    const r = await runCliRaw(["call", "--socket", s.sock, "--token-env", "T", "--url", `${up.origin}/x`], { T: TOKEN });
    expect(r.code).toBe(1);
    expect(r.stdout.toString("utf8")).toBe("nope");
  });
});
