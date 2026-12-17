import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { Worker } from "node:worker_threads";
import { afterAll, afterEach, beforeEach, describe, expect, it } from "vitest";
import { DatabaseSync } from "node:sqlite";
import { Ledger, isBusyError, type ReservationRequest, type ReserveResult } from "../src/ledger.js";
import { BASE_USDC, EXA_PAYEE_LEGACY, entry, paymentRequired } from "./helpers/exa-fixture.js";
import { deferred, paidHandler, policyJson, rmDir, sockRequest, startMock, startStack, tmpDir, type Mock, type Stack } from "./helpers/harness.js";

const FOUR_TENTHS = 400_000n; // $0.40
const TWO_USD = 2_000_000n; // $2.00
const FIXED_NOW = () => new Date("2026-06-15T12:00:00.000Z");

const base = (over: Partial<ReservationRequest> = {}): ReservationRequest => ({
  caller: "agent-a",
  domain: "api.exa.ai",
  path: "/search",
  payee: EXA_PAYEE_LEGACY,
  chain: "eip155:8453",
  asset: BASE_USDC,
  amountAtomic: FOUR_TENTHS,
  nonce: "0x" + "ab".repeat(32),
  validBefore: 1_800_000_600n,
  dailyCapAtomic: TWO_USD,
  ...over,
});

let dir: string;
let dbPath: string;
let ledger: Ledger;
beforeEach(() => {
  dir = tmpDir("x402led-");
  dbPath = join(dir, "l.db");
  ledger = new Ledger(dbPath, { now: FIXED_NOW });
});
afterEach(() => {
  ledger.close();
  rmDir(dir);
});

const counts = (l: Ledger) => {
  const rows = l.recent(10_000);
  const by = (d: string) => rows.filter((r) => r.decision === d);
  return { rows, reserved: by("reserved"), settled: by("settled"), unsettled: by("unsettled_timeout"), denied: by("denied") };
};

describe("daily cap race (direct Ledger)", () => {
  it("20 simultaneous $0.40 reservations vs $2.00 cap -> exactly 5 ok, 15 daily_cap_exceeded", async () => {
    const results = await Promise.all(
      Array.from({ length: 20 }, (_, i) => Promise.resolve().then(() => ledger.reserveAtomic(base({ nonce: "0x" + String(i).padStart(64, "0") })))),
    );
    const ok = results.filter((r) => r.ok);
    const bad = results.filter((r): r is Extract<ReserveResult, { ok: false }> => !r.ok);
    expect(ok).toHaveLength(5);
    expect(bad).toHaveLength(15);
    for (const b of bad) {
      expect(b.reason).toBe("daily_cap_exceeded");
      expect(b.scope).toBe("global");
      expect(b.capAtomic).toBe(TWO_USD);
    }
    expect(ledger.dailySpentAtomic()).toBe(TWO_USD);
    const c = counts(ledger);
    expect(c.reserved).toHaveLength(5);
    expect(c.denied).toHaveLength(15);
    expect(c.denied.every((r) => r.reason === "daily_cap_exceeded:global")).toBe(true);
    expect(c.rows.reduce((s, r) => (r.decision === "reserved" ? s + BigInt(r.amount_atomic) : s), 0n)).toBe(TWO_USD);
  });

  it("one atomic unit over the cap is denied; exactly at the cap is allowed", () => {
    expect(ledger.reserveAtomic(base({ amountAtomic: TWO_USD - 1n })).ok).toBe(true);
    expect(ledger.reserveAtomic(base({ amountAtomic: 2n })).ok).toBe(false);
    expect(ledger.reserveAtomic(base({ amountAtomic: 1n })).ok).toBe(true);
    expect(ledger.dailySpentAtomic()).toBe(TWO_USD);
  });

  it("uses BigInt math: amounts beyond 2^53 / int64 neither wrap nor lose precision", () => {
    const huge = (1n << 200n) + 1n;
    const r = ledger.reserveAtomic(base({ amountAtomic: huge, dailyCapAtomic: huge }));
    expect(r.ok).toBe(true);
    expect(ledger.reserveAtomic(base({ amountAtomic: 1n, dailyCapAtomic: huge })).ok).toBe(false);
    expect(ledger.dailySpentAtomic()).toBe(huge);
  });

  it("rejects non-positive amounts", () => {
    expect(() => ledger.reserveAtomic(base({ amountAtomic: 0n }))).toThrow();
    expect(() => ledger.reserveAtomic(base({ amountAtomic: -5n }))).toThrow();
  });

  it("cap is per UTC day", () => {
    ledger.reserveAtomic(base({ amountAtomic: TWO_USD }));
    expect(ledger.reserveAtomic(base()).ok).toBe(false);
    ledger.close();
    ledger = new Ledger(dbPath, { now: () => new Date("2026-06-16T00:00:00.000Z") });
    expect(ledger.reserveAtomic(base()).ok).toBe(true);
    expect(ledger.dailySpentAtomic("2026-06-15")).toBe(TWO_USD);
    expect(ledger.dailySpentAtomic()).toBe(FOUR_TENTHS);
  });
});

describe("daily cap race (separate SQLite connections, real parallel threads)", () => {
  const ledgerJs = join(process.cwd(), "dist", "ledger.js");

  it("4 workers x 5 reservations on one DB file -> exactly 5 reserved, 15 denied, sum == $2.00", async () => {
    if (!existsSync(ledgerJs)) throw new Error("dist/ledger.js missing: run `npm run build` (npm test does this via pretest)");
    const code = `
      const { parentPort, workerData } = require("node:worker_threads");
      (async () => {
        const { Ledger } = await import(workerData.ledgerUrl);
        const l = new Ledger(workerData.db, { now: () => new Date(workerData.now) });
        await new Promise((r) => parentPort.once("message", r)); // start barrier
        let ok = 0, denied = 0;
        for (let i = 0; i < 5; i++) {
          const r = l.reserveAtomic({
            caller: "w" + workerData.id, domain: "api.exa.ai", path: "/search", payee: "0x0", chain: "eip155:8453",
            asset: "0x0", amountAtomic: 400000n, nonce: "n" + workerData.id + "-" + i, validBefore: 1n, dailyCapAtomic: 2000000n,
          });
          r.ok ? ok++ : denied++;
        }
        l.close();
        parentPort.postMessage({ ok, denied });
      })().catch((e) => parentPort.postMessage({ error: String(e && e.stack || e) }));
    `;
    const workers = Array.from(
      { length: 4 },
      (_, id) =>
        new Worker(code, {
          eval: true,
          workerData: { id, db: dbPath, now: FIXED_NOW().toISOString(), ledgerUrl: pathToFileURL(ledgerJs).href },
          execArgv: ["--disable-warning=ExperimentalWarning"],
        }),
    );
    const done = workers.map(
      (w) =>
        new Promise<{ ok: number; denied: number; error?: string }>((resolve, reject) => {
          w.once("message", resolve);
          w.once("error", reject);
        }),
    );
    await new Promise((r) => setTimeout(r, 300)); // let every worker open its connection
    for (const w of workers) w.postMessage("go");
    const res = await Promise.all(done);
    for (const w of workers) await w.terminate();
    expect(res.filter((r) => r.error)).toEqual([]);
    expect(res.reduce((s, r) => s + r.ok, 0)).toBe(5);
    expect(res.reduce((s, r) => s + r.denied, 0)).toBe(15);
    expect(ledger.dailySpentAtomic()).toBe(TWO_USD);
    const c = counts(ledger);
    expect(c.reserved).toHaveLength(5);
    expect(c.denied).toHaveLength(15);
  }, 30_000);
});

describe("per-caller sub-cap alongside the global cap", () => {
  const A = (over: Partial<ReservationRequest> = {}) => base({ caller: "agent-a", callerDailyCapAtomic: 1_000_000n, ...over });
  const B = (over: Partial<ReservationRequest> = {}) => base({ caller: "agent-b", ...over });

  it("sub-cap $1.00 admits exactly 2 x $0.40 for the capped caller (scope=caller)", async () => {
    const rs = await Promise.all(Array.from({ length: 10 }, () => Promise.resolve().then(() => ledger.reserveAtomic(A()))));
    expect(rs.filter((r) => r.ok)).toHaveLength(2);
    const bad = rs.filter((r) => !r.ok) as Extract<ReserveResult, { ok: false }>[];
    expect(bad).toHaveLength(8);
    expect(bad.every((b) => b.scope === "caller" && b.capAtomic === 1_000_000n && b.spentAtomic === 800_000n)).toBe(true);
    expect(ledger.dailySummary().byCaller).toEqual([{ caller: "agent-a", spentAtomic: 800_000n, count: 2 }]);
  });

  it("the uncapped caller is bounded only by the global cap, which already counts the capped caller", async () => {
    for (let i = 0; i < 2; i++) expect(ledger.reserveAtomic(A()).ok).toBe(true); // $0.80
    const rs = await Promise.all(Array.from({ length: 10 }, () => Promise.resolve().then(() => ledger.reserveAtomic(B()))));
    expect(rs.filter((r) => r.ok)).toHaveLength(3); // $2.00 - $0.80 = $1.20
    expect((rs.filter((r) => !r.ok) as any[]).every((b) => b.scope === "global")).toBe(true);
    expect(ledger.dailySpentAtomic()).toBe(TWO_USD);
  });

  it("interleaved 10 + 10 never breaches either cap", async () => {
    const jobs = Array.from({ length: 20 }, (_, i) => () => ledger.reserveAtomic(i % 2 === 0 ? A() : B()));
    await Promise.all(jobs.map((j) => Promise.resolve().then(j)));
    const sum = ledger.dailySummary();
    const agentA = sum.byCaller.find((c) => c.caller === "agent-a")?.spentAtomic ?? 0n;
    expect(agentA <= 1_000_000n).toBe(true);
    expect(sum.spentAtomic).toBe(TWO_USD); // demand (20 x $0.40) far exceeds the cap, so it fills exactly
  });

  it("the global cap wins when it is the tighter limit", () => {
    const r = ledger.reserveAtomic(A({ amountAtomic: 600_000n, dailyCapAtomic: 500_000n, callerDailyCapAtomic: 10_000_000n }));
    expect(r.ok).toBe(false);
    expect(!r.ok && r.scope).toBe("global");
  });
});

describe("conservative timeout accounting", () => {
  it("reserved -> unsettled_timeout stays counted against the daily cap", () => {
    const r = ledger.reserveAtomic(base({ amountAtomic: TWO_USD }));
    if (!r.ok) throw new Error("reserve failed");
    expect(ledger.markUnsettledTimeout(r.id, "timeout", 504)).toBe(true);
    expect(ledger.getRow(r.id)).toMatchObject({ decision: "unsettled_timeout", reason: "timeout", http_status: 504 });
    expect(ledger.dailySpentAtomic()).toBe(TWO_USD);
    const next = ledger.reserveAtomic(base({ amountAtomic: 1n }));
    expect(next.ok).toBe(false);
  });

  it("an unsettled row can later be confirmed settled, without double counting", () => {
    const r = ledger.reserveAtomic(base());
    if (!r.ok) throw new Error();
    ledger.markUnsettledTimeout(r.id, "network_error");
    expect(ledger.markSettled(r.id, 200, "0xabc")).toBe(true);
    expect(ledger.getRow(r.id)).toMatchObject({ decision: "settled", tx_hash: "0xabc" });
    expect(ledger.dailySpentAtomic()).toBe(FOUR_TENTHS);
  });

  it("illegal transitions are refused (settled/denied are terminal)", () => {
    const r = ledger.reserveAtomic(base());
    if (!r.ok) throw new Error();
    ledger.markSettled(r.id, 200, "0x1");
    expect(ledger.markUnsettledTimeout(r.id, "late")).toBe(false);
    expect(ledger.releaseReservation(r.id, "late")).toBe(false);
    expect(ledger.getRow(r.id)?.decision).toBe("settled");
    expect(ledger.markSettled(999_999, 200, null)).toBe(false);
  });

  it("releaseReservation (signing failed, nothing sent) frees the budget", () => {
    const r = ledger.reserveAtomic(base({ amountAtomic: TWO_USD }));
    if (!r.ok) throw new Error();
    expect(ledger.releaseReservation(r.id, "signing_failed")).toBe(true);
    expect(ledger.dailySpentAtomic()).toBe(0n);
    expect(ledger.reserveAtomic(base({ amountAtomic: TWO_USD })).ok).toBe(true);
  });
});

describe("unsigned denied rows are not counted", () => {
  it("recordDenied (even with a large amount) adds $0 to the daily spend", () => {
    ledger.recordDenied({ caller: "agent-a", domain: "evil.test", path: "/", reason: "spoofed_contract", amountAtomic: 999_000_000n, httpStatus: 403 });
    ledger.recordDenied({ caller: "agent-a", domain: "api.exa.ai", path: "/x", reason: "unlisted_domain" });
    expect(ledger.dailySpentAtomic()).toBe(0n);
    expect(counts(ledger).denied).toHaveLength(2);
    expect(ledger.reserveAtomic(base({ amountAtomic: TWO_USD })).ok).toBe(true);
  });

  it("cap-denied rows do not consume budget either", () => {
    ledger.reserveAtomic(base({ amountAtomic: TWO_USD }));
    for (let i = 0; i < 10; i++) ledger.reserveAtomic(base());
    expect(ledger.dailySpentAtomic()).toBe(TWO_USD);
  });

  it("the schema refuses non-numeric amounts", () => {
    expect(() => ledger.recordDenied({ caller: "a", domain: "d", path: "/", reason: "x", amountAtomic: -1n })).toThrow();
  });
});

describe("ledger.jsonl mirror parity", () => {
  it("every state change is mirrored and the final state per id equals SQLite", () => {
    ledger.close();
    const jsonlPath = join(dir, "ledger.jsonl");
    ledger = new Ledger(join(dir, "m.db"), { now: FIXED_NOW, jsonlPath });
    const a = ledger.reserveAtomic(base());
    const b = ledger.reserveAtomic(base());
    const c = ledger.reserveAtomic(base());
    if (!a.ok || !b.ok || !c.ok) throw new Error();
    ledger.markSettled(a.id, 200, "0xaaa");
    ledger.markUnsettledTimeout(b.id, "timeout", 504);
    ledger.releaseReservation(c.id, "signing_failed");
    for (let i = 0; i < 4; i++) ledger.reserveAtomic(base()); // 2 more ok (cap), 2 denied
    ledger.recordDenied({ caller: "agent-a", domain: "x", path: "/", reason: "unlisted_domain" });

    const lines = readFileSync(jsonlPath, "utf8").trim().split("\n").map((l) => JSON.parse(l));
    // 3 reserved + 3 transitions + 4 reserve attempts + 1 denied
    expect(lines).toHaveLength(11);
    const last = new Map<number, any>();
    for (const l of lines) last.set(l.id, l);
    const rows = ledger.recent(1000);
    expect(last.size).toBe(rows.length);
    for (const r of rows) {
      const m = last.get(r.id);
      expect(m, `row ${r.id}`).toBeDefined();
      expect(m).toMatchObject({ decision: r.decision, amount_atomic: r.amount_atomic, caller: r.caller, reason: r.reason, tx_hash: r.tx_hash, http_status: r.http_status });
    }
    const mirroredSpend = [...last.values()]
      .filter((m) => ["reserved", "settled", "unsettled_timeout"].includes(m.decision))
      .reduce((s, m) => s + BigInt(m.amount_atomic), 0n);
    expect(mirroredSpend).toBe(ledger.dailySpentAtomic());
  });

  it("a failing mirror never breaks the ledger", () => {
    ledger.close();
    ledger = new Ledger(join(dir, "m2.db"), { now: FIXED_NOW, jsonlPath: join(dir, "no-such-dir", "x.jsonl") });
    expect(ledger.reserveAtomic(base()).ok).toBe(true);
    expect(ledger.dailySpentAtomic()).toBe(FOUR_TENTHS);
  });
});

// ---------------------------------------------------------------------------
// End to end: 20 simultaneous HTTP calls over the Unix socket against a mock 402 server
// ---------------------------------------------------------------------------

describe("daily cap race (end-to-end over Unix socket)", () => {
  let mock: Mock;
  let stack: Stack;
  let state: ReturnType<typeof paidHandler>["state"];

  afterAll(async () => {
    await stack?.close();
    await mock?.close();
  });

  it("20 concurrent $0.40 calls vs $2.00 cap -> exactly 5 signed/settled, 15 daily_cap_exceeded, ledger == $2.00", async () => {
    const e = entry(0);
    e.amount = FOUR_TENTHS.toString();
    const paid = paidHandler({ required: paymentRequired([e]) });
    state = paid.state;
    mock = await startMock("127.0.0.1", paid.handler);
    stack = await startStack({
      policy: policyJson({ "127.0.0.1": { allowedPathPrefixes: ["/search"] } }, { dailyCapUsd: 2.0 }),
      callers: [{ token: "t-agent-a", name: "agent-a" }],
      insecureOrigins: [mock.origin],
    });

    const responses = await Promise.all(
      Array.from({ length: 20 }, () => stack.proxy("t-agent-a", { method: "POST", url: `${mock.origin}/search`, body: { q: "x" } })),
    );
    const ok = responses.filter((r) => r.status === 200);
    const denied = responses.filter((r) => r.status === 403);
    expect(ok).toHaveLength(5);
    expect(denied).toHaveLength(15);
    expect(denied.every((r) => r.json().error === "daily_cap_exceeded")).toBe(true);
    expect(ok.every((r) => JSON.parse(r.headers["x-x402-receipt"] as string).decision === "settled")).toBe(true);

    expect(state.signed).toBe(5); // zero race leakage: no 6th signature ever left the process
    expect(state.verified).toHaveLength(5);
    expect(state.invalid).toEqual([]);
    const nonces = new Set(state.verified.map((p) => p.payload.authorization.nonce));
    expect(nonces.size).toBe(5);

    const c = counts(stack.ledger);
    expect(c.settled).toHaveLength(5);
    expect(c.denied).toHaveLength(15);
    expect(c.reserved).toHaveLength(0);
    expect(stack.ledger.dailySpentAtomic()).toBe(TWO_USD);
    expect(c.settled.reduce((s, r) => s + BigInt(r.amount_atomic), 0n)).toBe(TWO_USD);

    // a further call is still refused, and /health agrees with the ledger
    const again = await stack.proxy("t-agent-a", { method: "POST", url: `${mock.origin}/search`, body: {} });
    expect(again.status).toBe(403);
    const health = await sockRequest(stack.sock, "/health");
    expect(health.json()).toMatchObject({ dailySpentUsd: "2.00", dailyCapUsd: "2.00", dailySpentAtomic: "2000000" });
    expect(state.signed).toBe(5);
  }, 30_000);
});

describe("per-caller sub-cap (end-to-end)", () => {
  let mock: Mock;
  let stack: Stack;
  afterAll(async () => {
    await stack?.close();
    await mock?.close();
  });

  it("sub-capped caller is limited to $1.00 while another caller continues up to the global cap", async () => {
    const e = entry(0);
    e.amount = FOUR_TENTHS.toString();
    const paid = paidHandler({ required: paymentRequired([e]) });
    mock = await startMock("127.0.0.1", paid.handler);
    stack = await startStack({
      policy: policyJson({ "127.0.0.1": {} }, { dailyCapUsd: 2.0 }),
      callers: [
        { token: "t-a", name: "agent-a", dailyCapUsd: 1.0 },
        { token: "t-o", name: "agent-b" },
      ],
      insecureOrigins: [mock.origin],
    });
    const hit = (t: string) => stack.proxy(t, { method: "POST", url: `${mock.origin}/search`, body: {} });
    const a = await Promise.all(Array.from({ length: 6 }, () => hit("t-a")));
    expect(a.filter((r) => r.status === 200)).toHaveLength(2);
    expect(a.filter((r) => r.status === 403 && r.json().message === "caller daily cap exceeded")).toHaveLength(4);
    const o = await Promise.all(Array.from({ length: 6 }, () => hit("t-o")));
    expect(o.filter((r) => r.status === 200)).toHaveLength(3);
    expect(stack.ledger.dailySpentAtomic()).toBe(TWO_USD);
    expect(paid.state.signed).toBe(5);
  }, 30_000);
});

// ---------------------------------------------------------------------------
// Audit round 1: idempotency_keys (direct on Ledger)
// ---------------------------------------------------------------------------

describe("idempotency_keys (direct on Ledger)", () => {
  const idem = (key: string, fingerprint = "fp-A") => ({ idempotency: { key, fingerprint } });
  const conflictOf = (r: ReserveResult) => {
    if (r.ok || r.reason !== "idempotency_conflict") throw new Error(`expected idempotency_conflict, got ${JSON.stringify(r, (_k, v) => (typeof v === "bigint" ? v.toString() : v))}`);
    return r;
  };
  const okId = (r: ReserveResult): number => {
    if (!r.ok) throw new Error(`reserve failed: ${r.reason}`);
    return r.id;
  };

  it("first use reserves; same key + same fingerprint replays as sameRequest and mints NO second row", () => {
    const first = ledger.reserveAtomic(base({ ...idem("req-1") }));
    const id = okId(first);
    const again = conflictOf(ledger.reserveAtomic(base({ nonce: "0x" + "cd".repeat(32), ...idem("req-1") })));
    expect(again.sameRequest).toBe(true);
    expect(again.existing?.id).toBe(id);
    expect(again.existing).toMatchObject({ decision: "reserved", amount_atomic: FOUR_TENTHS.toString(), caller: "agent-a" });
    expect(counts(ledger).rows).toHaveLength(1); // not even a denied row
    expect(ledger.dailySpentAtomic()).toBe(FOUR_TENTHS); // exactly one debit
  });

  it("same key + DIFFERENT fingerprint is a conflict with sameRequest=false (still no new row)", () => {
    const id = okId(ledger.reserveAtomic(base({ ...idem("req-1", "fp-A") })));
    const r = conflictOf(ledger.reserveAtomic(base({ ...idem("req-1", "fp-B") })));
    expect(r.sameRequest).toBe(false);
    expect(r.existing?.id).toBe(id);
    expect(counts(ledger).rows).toHaveLength(1);
    expect(ledger.dailySpentAtomic()).toBe(FOUR_TENTHS);
  });

  it("keys are scoped per caller: another caller may use the same key independently", () => {
    okId(ledger.reserveAtomic(base({ caller: "agent-a", ...idem("req-1") })));
    okId(ledger.reserveAtomic(base({ caller: "agent-b", ...idem("req-1") })));
    expect(ledger.dailySpentAtomic()).toBe(2n * FOUR_TENTHS);
    expect(conflictOf(ledger.reserveAtomic(base({ caller: "agent-b", ...idem("req-1") }))).existing?.caller).toBe("agent-b");
  });

  it("distinct keys never collide", () => {
    okId(ledger.reserveAtomic(base({ ...idem("req-1") })));
    okId(ledger.reserveAtomic(base({ ...idem("req-2") })));
    okId(ledger.reserveAtomic(base({}))); // no key at all
    expect(ledger.dailySpentAtomic()).toBe(3n * FOUR_TENTHS);
  });

  it("the replay reflects the row's CURRENT state, and the key survives settled / unsettled_timeout", () => {
    const a = okId(ledger.reserveAtomic(base({ ...idem("k-settled") })));
    const b = okId(ledger.reserveAtomic(base({ ...idem("k-unsettled") })));
    ledger.markSettled(a, 200, "0x" + "11".repeat(32));
    ledger.markUnsettledTimeout(b, "upstream_5xx", 504);
    const ra = conflictOf(ledger.reserveAtomic(base({ ...idem("k-settled") })));
    const rb = conflictOf(ledger.reserveAtomic(base({ ...idem("k-unsettled") })));
    expect(ra.existing).toMatchObject({ decision: "settled", tx_hash: "0x" + "11".repeat(32), http_status: 200 });
    expect(rb.existing).toMatchObject({ decision: "unsettled_timeout", reason: "upstream_5xx", http_status: 504 });
    expect(ledger.dailySpentAtomic()).toBe(2n * FOUR_TENTHS);
  });

  it("releaseReservation (nothing was sent) frees the key so the caller can safely retry", () => {
    const id = okId(ledger.reserveAtomic(base({ ...idem("req-1") })));
    expect(ledger.releaseReservation(id, "policy_changed:policy_paused")).toBe(true);
    expect(ledger.dailySpentAtomic()).toBe(0n);
    const retry = ledger.reserveAtomic(base({ nonce: "0x" + "ee".repeat(32), ...idem("req-1") }));
    expect(retry.ok).toBe(true);
    expect(ledger.dailySpentAtomic()).toBe(FOUR_TENTHS);
  });

  it("a release of one reservation does not free a DIFFERENT row's key", () => {
    const a = okId(ledger.reserveAtomic(base({ ...idem("keep") })));
    const b = okId(ledger.reserveAtomic(base({ ...idem("drop") })));
    ledger.releaseReservation(b, "signing_failed");
    expect(conflictOf(ledger.reserveAtomic(base({ ...idem("keep") }))).existing?.id).toBe(a);
  });

  it("a settled row can no longer be released, so its key can never be freed", () => {
    const id = okId(ledger.reserveAtomic(base({ ...idem("req-1") })));
    ledger.markSettled(id, 200, null);
    expect(ledger.releaseReservation(id, "late")).toBe(false);
    expect(conflictOf(ledger.reserveAtomic(base({ ...idem("req-1") }))).sameRequest).toBe(true);
  });

  it("a cap-denied attempt does NOT bind the key (the caller may retry once budget frees up)", () => {
    const hog = okId(ledger.reserveAtomic(base({ amountAtomic: TWO_USD })));
    const denied = ledger.reserveAtomic(base({ ...idem("req-1") }));
    expect(!denied.ok && denied.reason).toBe("daily_cap_exceeded");
    expect(ledger.releaseReservation(hog, "signing_failed")).toBe(true);
    expect(ledger.reserveAtomic(base({ ...idem("req-1") })).ok).toBe(true);
  });

  it("an existing key short-circuits BEFORE the cap check (a replay is never reported as cap-exceeded)", () => {
    okId(ledger.reserveAtomic(base({ amountAtomic: TWO_USD - FOUR_TENTHS, ...idem("req-1") })));
    okId(ledger.reserveAtomic(base({ amountAtomic: FOUR_TENTHS }))); // cap now exactly full
    const replay = ledger.reserveAtomic(base({ ...idem("req-1") }));
    expect(!replay.ok && replay.reason).toBe("idempotency_conflict");
    expect(counts(ledger).denied).toHaveLength(0);
  });

  it("20 simultaneous attempts with the same key -> exactly one reservation, 19 same-request conflicts", async () => {
    const rs = await Promise.all(
      Array.from({ length: 20 }, (_, i) => Promise.resolve().then(() => ledger.reserveAtomic(base({ nonce: "0x" + String(i).padStart(64, "0"), ...idem("req-1") })))),
    );
    expect(rs.filter((r) => r.ok)).toHaveLength(1);
    const conflicts = rs.filter((r) => !r.ok).map(conflictOf);
    expect(conflicts).toHaveLength(19);
    expect(conflicts.every((c) => c.sameRequest)).toBe(true);
    expect(ledger.dailySpentAtomic()).toBe(FOUR_TENTHS);
  });

  it("two SEPARATE connections to the same DB file also see exactly one winner", () => {
    const other = new Ledger(dbPath, { now: FIXED_NOW });
    try {
      const a = ledger.reserveAtomic(base({ ...idem("req-1") }));
      const b = other.reserveAtomic(base({ nonce: "0x" + "99".repeat(32), ...idem("req-1") }));
      expect([a.ok, b.ok]).toEqual([true, false]);
      expect(conflictOf(b).sameRequest).toBe(true);
      expect(other.dailySpentAtomic()).toBe(FOUR_TENTHS);
    } finally {
      other.close();
    }
  });

  it("keys persist across a restart (re-opening the DB)", () => {
    const id = okId(ledger.reserveAtomic(base({ ...idem("req-1") })));
    ledger.close();
    ledger = new Ledger(dbPath, { now: FIXED_NOW });
    expect(conflictOf(ledger.reserveAtomic(base({ ...idem("req-1") }))).existing?.id).toBe(id);
  });
});

// ---------------------------------------------------------------------------
// Audit round 1: SQLITE_BUSY / lock handling
// ---------------------------------------------------------------------------

describe("SQLITE_BUSY handling", () => {
  /** A raw second connection with NO busy timeout, so lock contention fails immediately. */
  const rawNoWait = () => {
    const db = new DatabaseSync(dbPath);
    db.exec("PRAGMA busy_timeout = 0;");
    return db;
  };

  it("isBusyError recognises a REAL SQLITE_BUSY from node:sqlite and nothing else", () => {
    const holder = rawNoWait();
    const contender = rawNoWait();
    try {
      holder.exec("BEGIN IMMEDIATE");
      let err: unknown;
      try {
        contender.exec("BEGIN IMMEDIATE");
      } catch (e) {
        err = e;
      }
      expect(err).toBeInstanceOf(Error);
      expect(isBusyError(err)).toBe(true);
    } finally {
      holder.exec("ROLLBACK");
      holder.close();
      contender.close();
    }
    for (const e of [new Error("boom"), new TypeError("x"), { errcode: 1 }, { message: "UNIQUE constraint failed" }, null, undefined, "database is locked?"]) {
      expect(isBusyError(e), String(e)).toBe(false);
    }
    expect(isBusyError(Object.assign(new Error("x"), { errcode: 5 }))).toBe(true);
    expect(isBusyError(Object.assign(new Error("x"), { errcode: 6 }))).toBe(true);
    expect(isBusyError(new Error("database is locked"))).toBe(true);
    expect(isBusyError(new Error("SQLITE_BUSY: database is locked"))).toBe(true);
  });

  it("a writer that holds the lock briefly is waited out (busy_timeout), and the reservation succeeds", async () => {
    const ready = deferred();
    const worker = new Worker(
      `
      const { parentPort, workerData } = require("node:worker_threads");
      const { DatabaseSync } = require("node:sqlite");
      const db = new DatabaseSync(workerData.db);
      db.exec("PRAGMA busy_timeout = 5000;");
      db.exec("BEGIN IMMEDIATE");
      parentPort.postMessage("locked");
      Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 400); // hold the write lock ~400ms
      db.exec("COMMIT");
      db.close();
      parentPort.postMessage("released");
      `,
      { eval: true, workerData: { db: dbPath }, execArgv: ["--disable-warning=ExperimentalWarning"] },
    );
    const released = new Promise<void>((r) => worker.on("message", (m) => m === "released" && r()));
    worker.on("message", (m) => m === "locked" && ready.resolve());
    await ready.promise;
    const t0 = Date.now();
    const r = ledger.reserveAtomic(base()); // synchronous: blocks inside SQLite until the worker commits
    const waited = Date.now() - t0;
    await released;
    await worker.terminate();
    expect(r.ok).toBe(true);
    expect(waited).toBeGreaterThanOrEqual(150); // it really did wait for the lock
    expect(ledger.dailySpentAtomic()).toBe(FOUR_TENTHS);
    expect(counts(ledger).rows).toHaveLength(1);
  }, 15_000);

  it("a busy failure leaves no half-written state and the ledger keeps working afterwards", () => {
    const blocked = new Ledger(join(dir, "busy.db"), { now: FIXED_NOW });
    // Force the busy condition without waiting 5s: drop the ledger's busy_timeout to 0 (reaching into its
    // private connection; test-only) and hold the write lock from a second raw connection.
    const holder = new DatabaseSync(join(dir, "busy.db"));
    try {
      holder.exec("PRAGMA busy_timeout = 0;");
      (blocked as unknown as { db: DatabaseSync }).db.exec("PRAGMA busy_timeout = 0;");
      holder.exec("BEGIN IMMEDIATE");
      let err: unknown;
      try {
        blocked.reserveAtomic(base({ ...{ idempotency: { key: "req-1", fingerprint: "fp" } } }));
      } catch (e) {
        err = e;
      }
      expect(isBusyError(err)).toBe(true);
      holder.exec("ROLLBACK");
      // nothing leaked: no row, no spend, and the same idempotency key is still free
      expect(counts(blocked).rows).toHaveLength(0);
      expect(blocked.dailySpentAtomic()).toBe(0n);
      expect(blocked.reserveAtomic(base({ idempotency: { key: "req-1", fingerprint: "fp" } })).ok).toBe(true);
    } finally {
      holder.close();
      blocked.close();
    }
  });
});
