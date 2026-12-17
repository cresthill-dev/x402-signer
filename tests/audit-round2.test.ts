import { execFile, execFileSync, spawn } from "node:child_process";
import net from "node:net";
import { DatabaseSync } from "node:sqlite";
import { chmodSync, existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import { validateCallersFile } from "../src/config.js";
import { Ledger } from "../src/ledger.js";
import { PaymentProxy, applyChatGuard, chatGuardLimit } from "../src/proxy.js";
import { readFileNoFollow } from "../src/safe-file.js";
import { SignerError, readPrivateKeyFile, type Eip3009Signer } from "../src/signer.js";
import { interpretPaymentResponse, parsePaymentRequired } from "../src/x402.js";
import { b64, entry, paymentRequired } from "./helpers/exa-fixture.js";
import {
  deferred,
  newKey,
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

const TOKEN = "t-agent-a";
const DIST_INDEX = join(process.cwd(), "dist", "index.js");
const cleanups: (() => Promise<void> | void)[] = [];
afterEach(async () => {
  vi.restoreAllMocks();
  for (const c of cleanups.splice(0).reverse()) await c();
});
async function mock(handler: Parameters<typeof startMock>[1]): Promise<Mock> {
  const m = await startMock("127.0.0.1", handler);
  cleanups.push(() => m.close());
  return m;
}
async function stack(o: Parameters<typeof startStack>[0]): Promise<Stack> {
  const s = await startStack(o);
  cleanups.push(() => s.close());
  return s;
}
const receipt = (r: { headers: Record<string, any> }) => JSON.parse(r.headers["x-x402-receipt"] as string);
const runCli = (args: string[], env: Record<string, string> = {}) =>
  new Promise<{ code: number; stdout: string; stderr: string }>((resolve) =>
    execFile(
      process.execPath,
      ["--disable-warning=ExperimentalWarning", DIST_INDEX, ...args],
      { env: { PATH: process.env.PATH ?? "", ...env }, timeout: 20_000 },
      (err, stdout, stderr) => resolve({ code: err ? (typeof (err as any).code === "number" ? (err as any).code : 1) : 0, stdout, stderr }),
    ),
  );

const basic = async (over: Parameters<typeof startStack>[0]["policy"] = {}, paidOpts: Partial<Parameters<typeof paidHandler>[0]> = {}) => {
  const paid = paidHandler({ required: paymentRequired([entry(0)]), ...paidOpts });
  const up = await mock(paid.handler);
  const s = await stack({ policy: policyJson({ "127.0.0.1": {} }, over), insecureOrigins: [up.origin] });
  return { paid, up, s };
};

/** A PaymentProxy whose signer runs `hook` mid-sign (i.e. after reservation, before the final gate). */
function proxyWithHook(s: Stack, up: Mock, hook: () => void | Promise<void>): PaymentProxy {
  const signer: Eip3009Signer = {
    address: s.signer.address,
    signTransferWithAuthorization: async (a) => {
      const sig = await s.signer.signTransferWithAuthorization(a);
      await hook();
      return sig;
    },
  } as Eip3009Signer;
  return new PaymentProxy({
    policy: s.policy,
    callers: s.callers,
    ledger: s.ledger,
    signer,
    alerts: s.alerts,
    allowInsecureTestOrigins: [up.origin],
  });
}
const agentA = (s: Stack) => s.callers.get().entries[0]!.caller;

describe("idempotency key across interfaces", () => {
  it("is honoured on GET /v1/blockrun/models (invalid key rejected) and body on models is rejected", async () => {
    const { s } = await basic();
    const bad = await s.call("/v1/blockrun/models", { method: "GET", headers: { "idempotency-key": "x".repeat(129) } });
    expect(bad.status).toBe(400);
    expect(bad.json().error).toBe("invalid_idempotency_key");
    const withBody = await sockRequest(s.sock, "/v1/blockrun/models", {
      method: "GET",
      body: "x",
      headers: { authorization: `Bearer ${TOKEN}` },
    });
    expect(withBody.status).toBe(400);
    expect(withBody.json().error).toBe("invalid_request");
  });

  it("/proxy accepts the key from the JSON envelope headers, strips it upstream, and conflicts are rejected pre-probe", async () => {
    const { s, up, paid } = await basic();
    const send = (headers: Record<string, string>, outer: Record<string, string> = {}) =>
      s.call("/proxy", { headers: outer, body: { method: "POST", url: `${up.origin}/search`, body: { q: 1 }, headers } });
    expect((await send({ "Idempotency-Key": "env-1" })).status).toBe(200);
    const replay = await send({ "x-idempotency-key": "env-1" });
    expect(replay.status).toBe(409);
    expect(replay.json().error).toBe("idempotency_conflict_already_settled");
    for (const q of up.requests) {
      expect(q.headers["idempotency-key"]).toBeUndefined();
      expect(q.headers["x-idempotency-key"]).toBeUndefined();
    }
    const before = up.requests.length;
    const conflict = await send({ "Idempotency-Key": "inner" }, { "idempotency-key": "outer" });
    expect(conflict.status).toBe(400);
    expect(conflict.json().error).toBe("invalid_idempotency_key");
    expect((await send({ "Idempotency-Key": "bad\u0001" })).status).toBe(400);
    expect(up.requests).toHaveLength(before); // rejected before probing
    expect(paid.state.signed).toBe(1);
  });

  it("CLI call lifts --header Idempotency-Key and --idempotency-key onto the outer request", async () => {
    const { s, up, paid } = await basic();
    const base = ["call", "--socket", s.sock, "--token-env", "T", "--url", `${up.origin}/search`, "--data", '{"q":1}'];
    const env = { T: TOKEN };
    expect((await runCli([...base, "--header", "Idempotency-Key: cli-1"], env)).code).toBe(0);
    const again = await runCli([...base, "--idempotency-key", "cli-1"], env);
    expect(again.code).toBe(1);
    expect(again.stdout).toContain("idempotency_conflict_already_settled");
    const clash = await runCli([...base, "--idempotency-key", "a", "--header", "X-Idempotency-Key: b"], env);
    expect(clash.code).toBe(2);
    expect(paid.state.signed).toBe(1);
    for (const q of up.requests) expect(q.headers["idempotency-key"]).toBeUndefined();
  });
});

describe("stable caller identity + final dispatch gate", () => {
  it("renaming a caller between calls does not break replay protection", async () => {
    const { s, up, paid } = await basic();
    const call = () =>
      s.call("/proxy", { headers: { "idempotency-key": "k" }, body: { method: "POST", url: `${up.origin}/search`, body: { q: 1 } } });
    expect((await call()).status).toBe(200);
    writeFileSync(s.callersPath, JSON.stringify({ [sha256Hex(TOKEN)]: "agent-a-renamed" }), { mode: 0o600 });
    expect(s.callers.reload().ok).toBe(true);
    expect((await call()).status).toBe(409);
    expect(paid.state.signed).toBe(1);
  });

  it("caller renamed between reserve and dispatch -> released + 403 caller_config_changed, nothing sent", async () => {
    const { s, up, paid } = await basic();
    const proxy = proxyWithHook(s, up, () => {
      writeFileSync(s.callersPath, JSON.stringify({ [sha256Hex(TOKEN)]: "renamed" }), { mode: 0o600 });
      s.callers.reload();
    });
    const r = await proxy.handle({ caller: agentA(s), method: "POST", url: `${up.origin}/search`, body: "{}", idempotencyKey: "k" });
    expect(r.status).toBe(403);
    expect(JSON.parse(r.body.toString()).error).toBe("caller_config_changed");
    expect(paid.state.signed).toBe(0);
    expect(s.ledger.dailySpentAtomic()).toBe(0n);
    expect(s.ledger.recent(1)[0]!.decision).toBe("denied");
  });

  it("downstream abort mid-sign releases the reservation and sends nothing (499)", async () => {
    const { s, up, paid } = await basic();
    const ac = new AbortController();
    const proxy = proxyWithHook(s, up, () => ac.abort());
    const r = await proxy.handle({ caller: agentA(s), method: "POST", url: `${up.origin}/search`, body: "{}", signal: ac.signal });
    expect(r.status).toBe(499);
    expect(JSON.parse(r.body.toString()).error).toBe("client_aborted");
    expect(paid.state.signed).toBe(0);
    expect(s.ledger.dailySpentAtomic()).toBe(0n);
  });

  it("max TTL shortened mid-sign releases the reservation (403 ttl_exceeded)", async () => {
    const { s, up, paid } = await basic();
    const proxy = proxyWithHook(s, up, () => {
      writeFileSync(s.policyPath, JSON.stringify(policyJson({ "127.0.0.1": {} }, { maxTtlSeconds: 10 })));
      s.policy.reload();
    });
    const r = await proxy.handle({ caller: agentA(s), method: "POST", url: `${up.origin}/search`, body: "{}" });
    expect(r.status).toBe(403);
    expect(JSON.parse(r.body.toString()).error).toBe("ttl_exceeded");
    expect(paid.state.signed).toBe(0);
    expect(s.ledger.dailySpentAtomic()).toBe(0n);
  });

  it("cap check uses the reservation's UTC day across midnight", () => {
    let now = new Date("2030-01-01T23:59:59Z");
    const ledger = new Ledger(":memory:", { now: () => now });
    const r = ledger.reserveAtomic({
      caller: "a", domain: "d", path: "/", payee: "p", chain: "c", asset: "x",
      amountAtomic: 5000n, nonce: "n", validBefore: 1n, dailyCapAtomic: 10_000n,
    });
    if (!r.ok) throw new Error("expected reservation");
    expect(r.utcDay).toBe("2030-01-01");
    now = new Date("2030-01-02T00:00:01Z");
    expect(ledger.withinCaps("a", 4000n)).toBe(true); // wrong day: reserved row invisible
    expect(ledger.withinCaps("a", 4000n, undefined, r.utcDay)).toBe(false); // reserved day: counted
    ledger.close();
  });
});

describe("releaseReservation + conflict codes", () => {
  it("release is all-or-nothing: row denied and idempotency key freed; no dangling transaction", () => {
    const ledger = new Ledger(":memory:");
    const req = {
      caller: "a", domain: "d", path: "/", payee: "p", chain: "c", asset: "x", amountAtomic: 1n, nonce: "n",
      validBefore: 1n, dailyCapAtomic: 10n, idempotency: { key: "k", fingerprint: "f" },
    };
    const r = ledger.reserveAtomic(req);
    if (!r.ok) throw new Error("expected reservation");
    expect(ledger.releaseReservation(r.id, "x")).toBe(true);
    expect(ledger.releaseReservation(r.id, "x")).toBe(false); // already denied
    expect((ledger as any).db.isTransaction).toBe(false);
    expect(ledger.getRow(r.id)!.decision).toBe("denied");
    expect(ledger.reserveAtomic({ ...req, nonce: "n2" }).ok).toBe(true); // key reusable
    ledger.close();
  });

  it("in-flight duplicate -> idempotency_conflict_in_flight", async () => {
    const gate = deferred();
    const { s, up } = await basic({}, { onVerified: async () => (await gate.promise, false) });
    const call = () =>
      s.call("/proxy", { headers: { "idempotency-key": "k" }, body: { method: "POST", url: `${up.origin}/search`, body: { q: 1 } } });
    const first = call();
    await waitFor(() => s.ledger.recent(1)[0]?.decision === "reserved");
    const dup = await call();
    expect(dup.status).toBe(409);
    expect(dup.json().error).toBe("idempotency_conflict_in_flight");
    gate.resolve();
    expect((await first).status).toBe(200);
  });
});

describe("settlement classification + bookkeeping honesty", () => {
  const settle = (over: Record<string, unknown>, from: string) =>
    b64({ success: true, transaction: "0x" + "ab".repeat(32), network: "eip155:8453", payer: from, ...over });
  const run = async (onVerified: NonNullable<Parameters<typeof paidHandler>[0]["onVerified"]>) => {
    const ctx = await basic({}, { onVerified });
    const r = await ctx.s.call("/proxy", { body: { method: "POST", url: `${ctx.up.origin}/search`, body: { q: 1 } } });
    return { ...ctx, r };
  };

  it("empty PAYMENT-RESPONSE is invalid -> unsettled_timeout + X-Should-Retry: false", async () => {
    const { r } = await run((_q, res) => {
      res.writeHead(200, { "payment-response": "" });
      res.end("{}");
      return true;
    });
    expect(receipt(r).decision).toBe("unsettled_timeout");
    expect(r.headers["x-should-retry"]).toBe("false");
  });

  it("absent header on 2xx -> settled with txHash null; success:true with empty tx -> unsettled", async () => {
    const a = await run((_q, res) => (res.writeHead(200), res.end("{}"), true));
    expect(receipt(a.r)).toMatchObject({ decision: "settled", txHash: null });
    const b = await run((q, res, p) => {
      res.writeHead(200, { "payment-response": settle({ transaction: "" }, p.payload.authorization.from) });
      res.end("{}");
      return true;
    });
    expect(receipt(b.r).decision).toBe("unsettled_timeout");
  });

  it("signed 3xx with a confirmed receipt is recorded settled but still returns 502 redirect_blocked", async () => {
    const { r, s } = await run((_q, res, p) => {
      res.writeHead(302, { location: "http://elsewhere.invalid/", "payment-response": settle({}, p.payload.authorization.from) });
      res.end();
      return true;
    });
    expect(r.status).toBe(502);
    expect(r.json().error).toBe("redirect_blocked");
    expect(r.headers["x-should-retry"]).toBe("false");
    expect(receipt(r).decision).toBe("settled");
    expect(s.ledger.recent(1)[0]).toMatchObject({ decision: "settled", tx_hash: "0x" + "ab".repeat(32) });
  });

  it("failed ledger update -> X-Should-Retry: false and the receipt reports the durable decision", async () => {
    const ctx = await basic();
    vi.spyOn(ctx.s.ledger, "markSettled").mockImplementation(() => {
      throw new Error("disk full");
    });
    const r = await ctx.s.call("/proxy", { body: { method: "POST", url: `${ctx.up.origin}/search`, body: { q: 1 } } });
    expect(r.status).toBe(200);
    expect(r.headers["x-should-retry"]).toBe("false");
    expect(receipt(r).decision).toBe("reserved"); // what the DB really says

    const ctx2 = await basic();
    vi.spyOn(ctx2.s.ledger, "markSettled").mockReturnValue(false);
    vi.spyOn(ctx2.s.ledger, "getRow").mockImplementation(() => {
      throw new Error("unreadable");
    });
    const r2 = await ctx2.s.call("/proxy", { body: { method: "POST", url: `${ctx2.up.origin}/search`, body: { q: 1 } } });
    expect(r2.headers["x-should-retry"]).toBe("false");
    expect(receipt(r2).decision).toBe("bookkeeping_error_unknown");
  });

  it("interpretPaymentResponse: absent vs invalid vs confirmed (+payerVerified)", () => {
    const exp = { network: "eip155:8453", payer: "0x" + "11".repeat(20) };
    const tx = "0x" + "cd".repeat(32);
    expect(interpretPaymentResponse(null, exp)).toMatchObject({ present: false, valid: false });
    for (const bad of ["", "   ", "%%%", b64({ success: true, transaction: "", network: exp.network }), b64({ success: true, transaction: tx, network: "eip155:1" }), b64({ success: true, transaction: tx, network: exp.network, payer: "0x" + "22".repeat(20) })]) {
      expect(interpretPaymentResponse(bad, exp)).toMatchObject({ present: true, valid: false, confirmed: false });
    }
    expect(interpretPaymentResponse(b64({ success: true, transaction: tx, network: exp.network, payer: exp.payer }), exp)).toMatchObject({
      confirmed: true,
      payerVerified: true,
      txHash: tx,
    });
    expect(interpretPaymentResponse(b64({ success: true, transaction: tx, network: exp.network }), exp)).toMatchObject({ confirmed: true, payerVerified: false });
  });
});

describe("CLI reload emergency pause + secret-safe parse errors", () => {
  const child = async (marker: string) => {
    const p = spawn(process.execPath, ["-e", "process.on('SIGHUP',()=>require('fs').writeFileSync(process.argv[1],'1'));setInterval(()=>{},1000)", marker]);
    cleanups.push(() => void p.kill("SIGKILL"));
    await sleep(400);
    return p;
  };
  const reload = async (paused: boolean) => {
    const dir = tmpDir();
    cleanups.push(() => rmDir(dir));
    const marker = join(dir, "hup");
    const policy = join(dir, "policy.json");
    const callers = join(dir, "callers.json");
    writeFileSync(policy, JSON.stringify(policyJson({ "127.0.0.1": {} }, { paused })));
    writeFileSync(callers, '{"not-a-hash":"x"}', { mode: 0o600 });
    const p = await child(marker);
    const r = await runCli(["reload", "--policy", policy, "--callers", callers, "--pid", String(p.pid)]);
    await sleep(300);
    return { r, signalled: existsSync(marker) };
  };

  it("paused policy + broken callers: SIGHUP still sent, warning printed, exit 1", async () => {
    const { r, signalled } = await reload(true);
    expect(signalled).toBe(true);
    expect(r.code).toBe(1);
    expect(r.stderr).toMatch(/warning: callers file invalid/);
  });

  it("unpaused policy + broken callers: no SIGHUP, exit 1", async () => {
    const { r, signalled } = await reload(false);
    expect(signalled).toBe(false);
    expect(r.code).toBe(1);
  });

  it("malformed callers.json never echoes its contents", () => {
    const dir = tmpDir();
    cleanups.push(() => rmDir(dir));
    const f = join(dir, "callers.json");
    writeFileSync(f, "tok_SUPERSECRET_value {", { mode: 0o600 });
    let msg = "";
    try {
      validateCallersFile(f);
    } catch (e) {
      msg = (e as Error).message;
    }
    expect(msg).toMatch(/invalid JSON syntax/);
    expect(msg).not.toContain("SUPERSECRET");
  });
});

describe("file trust boundary + low fixes", () => {
  it.each([0o000, 0o4400, 0o1400, 0o440])("key file mode %o is rejected (exactly 0400 required)", (mode) => {
    const dir = tmpDir();
    cleanups.push(() => rmDir(dir));
    const f = join(dir, "k.key");
    writeFileSync(f, newKey());
    chmodSync(f, mode);
    expect(() => readPrivateKeyFile(f)).toThrow(SignerError);
  });

  it("a FIFO is rejected immediately instead of blocking on open", () => {
    const dir = tmpDir();
    cleanups.push(() => rmDir(dir));
    const f = join(dir, "fifo");
    mkdirSync(dir, { recursive: true });
    execFileSync("mkfifo", [f]);
    expect(() => readFileNoFollow(f, { maxBytes: 100 })).toThrow(/not a regular file/);
  });

  it("max_tokens must be a safe integer", () => {
    const body = (n: number) => Buffer.from(JSON.stringify({ max_tokens: n }));
    const g = applyChatGuard(body(9007199254740992), "application/json", 10);
    expect(g.ok).toBe(false);
    expect(applyChatGuard(body(9007199254740991), "application/json", 10).ok).toBe(true);
  });

  it("chat guard scope: exact paths only", () => {
    const dom = { host: "x", defaultMaxTokens: 5 } as any;
    const u = (h: string, p: string) => new URL(`https://${h}${p}`);
    expect(chatGuardLimit(u("blockrun.ai", "/api/v1/chat/completions"), dom)).toBe(5);
    expect(chatGuardLimit(u("blockrun.ai", "/api/v1/chat/completions/"), dom)).toBe(5);
    expect(chatGuardLimit(u("blockrun.ai", "/v1/chat/completions"), dom)).toBeUndefined();
    expect(chatGuardLimit(u("other.test", "/v1/chat/completions"), dom)).toBe(5);
    expect(chatGuardLimit(u("other.test", "/evil/chat/completions"), dom)).toBeUndefined();
  });

  it("an own __proto__ extension declaring required:true is rejected", () => {
    const base = JSON.stringify(paymentRequired([entry(0)]));
    const text = base.slice(0, -1) + ',"extensions":{"__proto__":{"required":true}}}';
    const r = parsePaymentRequired(b64(text));
    expect(r).toMatchObject({ ok: false, reason: "unsupported_extension" });
  });
});

describe("audit round 3", () => {
  const rawCall = (sock: string, extraHeaders: string[], body: unknown) =>
    new Promise<string>((resolve, reject) => {
      const payload = JSON.stringify(body);
      const c = net.connect(sock);
      let out = "";
      c.on("data", (d) => (out += d));
      c.on("end", () => resolve(out));
      c.on("error", reject);
      c.write(
        [
          "POST /proxy HTTP/1.1",
          "Host: x",
          `Authorization: Bearer ${TOKEN}`,
          "Content-Type: application/json",
          `Content-Length: ${Buffer.byteLength(payload)}`,
          "Connection: close",
          ...extraHeaders,
          "",
          payload,
        ].join("\r\n"),
      );
    });

  it("duplicate outer Idempotency-Key lines are rejected 400", async () => {
    const { s, up } = await basic();
    const out = await rawCall(s.sock, ["Idempotency-Key: K", "Idempotency-Key: K"], { method: "POST", url: `${up.origin}/search`, body: { q: 1 } });
    expect(out).toMatch(/^HTTP\/1\.1 400/);
    expect(out).toContain("invalid_idempotency_key");
    expect(up.requests).toHaveLength(0);
  });

  it("whitespace-padded JSON Idempotency-Key is rejected 400", async () => {
    const { s, up } = await basic();
    const r = await s.call("/proxy", { body: { method: "POST", url: `${up.origin}/search`, body: { q: 1 }, headers: { "Idempotency-Key": " k " } } });
    expect(r.status).toBe(400);
    expect(r.json().error).toBe("invalid_idempotency_key");
  });

  it("incompatible legacy idempotency_keys schema throws loudly", () => {
    const dir = tmpDir();
    cleanups.push(() => rmDir(dir));
    const p = join(dir, "l.db");
    const db = new DatabaseSync(p);
    db.exec("CREATE TABLE idempotency_keys (caller TEXT, idem_key TEXT, fingerprint TEXT, ledger_id INTEGER, created_at TEXT)");
    db.close();
    chmodSync(p, 0o600);
    expect(() => new Ledger(p)).toThrow(/incompatible idempotency_keys schema: expected caller_key column/);
  });

  it("releaseReservation mirrors to JSONL only after a successful COMMIT", () => {
    const dir = tmpDir();
    cleanups.push(() => rmDir(dir));
    const jsonlPath = join(dir, "ledger.jsonl");
    const ledger = new Ledger(join(dir, "l.db"), { jsonlPath });
    cleanups.push(() => ledger.close());
    const req = {
      caller: "a", domain: "d", path: "/", payee: "p", chain: "c", asset: "x", amountAtomic: 1n, nonce: "n",
      validBefore: 1n, dailyCapAtomic: 10n, idempotency: { key: "k", fingerprint: "f" },
    };
    const mk = (nonce: string, key: string) => {
      const r = ledger.reserveAtomic({ ...req, nonce, idempotency: { key, fingerprint: "f" } });
      if (!r.ok) throw new Error("expected reservation");
      return r.id;
    };
    const countDenied = () => (existsSync(jsonlPath) ? readFileSync(jsonlPath, "utf8").split("\n").filter((l) => l.includes('"event":"denied"')).length : 0);
    const id1 = mk("n1", "k1");
    const db = (ledger as any).db;
    const realExec = db.exec.bind(db);
    const spy = vi.spyOn(db, "exec").mockImplementation((sql: string) => {
      if (sql === "COMMIT") throw new Error("commit failed");
      return realExec(sql);
    });
    expect(() => ledger.releaseReservation(id1, "x")).toThrow(/commit failed/);
    expect(countDenied()).toBe(0);
    spy.mockRestore();
    expect(ledger.getRow(id1)!.decision).toBe("reserved");
    expect(ledger.releaseReservation(id1, "x")).toBe(true);
    expect(countDenied()).toBe(1);
  });

  it("bookkeeping-failure receipt txHash matches the durable row (null), not the unpersisted tx", async () => {
    const ctx = await basic();
    vi.spyOn(ctx.s.ledger, "markSettled").mockReturnValue(false);
    const r = await ctx.s.call("/proxy", { body: { method: "POST", url: `${ctx.up.origin}/search`, body: { q: 1 } } });
    expect(receipt(r).txHash).toBeNull();
    expect(receipt(r).decision).toBe("reserved");
  });

  it("CLI reload warning does not claim the pause was already applied", async () => {
    const { r } = await (async () => {
      const dir = tmpDir();
      cleanups.push(() => rmDir(dir));
      const policy = join(dir, "policy.json");
      const callers = join(dir, "callers.json");
      writeFileSync(policy, JSON.stringify(policyJson({ "127.0.0.1": {} }, { paused: true })));
      writeFileSync(callers, '{"not-a-hash":"x"}', { mode: 0o600 });
      const p = spawn(process.execPath, ["-e", "process.on('SIGHUP',()=>{});setInterval(()=>{},1000)"]);
      cleanups.push(() => void p.kill("SIGKILL"));
      await sleep(300);
      return { r: await runCli(["reload", "--policy", policy, "--callers", callers, "--pid", String(p.pid)]) };
    })();
    expect(r.stderr).toContain("SIGHUP sent for emergency pause");
    expect(r.stderr).toContain("verify paused=YES");
    expect(r.stderr).not.toContain("only the pause was applied");
  });
});
