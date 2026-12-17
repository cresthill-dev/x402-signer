/**
 * Opt-in per-domain flags (`allowedResourceOrigins`, `allowZeroAmount`) and their mandatory hardening.
 * 100% offline: ephemeral keys, loopback mock upstreams that *claim* a PaySponge `resource.url`.
 */
import { execFile } from "node:child_process";
import { readFileSync, writeFileSync } from "node:fs";
import type http from "node:http";
import { join } from "node:path";
import { getAddress, verifyTypedData } from "viem";
import { privateKeyToAccount } from "viem/accounts";
import { afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import { PolicyManager, parsePolicy, type Logger } from "../src/config.js";
import { Ledger, type ReservationRequest } from "../src/ledger.js";
import {
  TRANSFER_WITH_AUTHORIZATION_TYPES,
  createEip3009Signer,
  generateNonce,
  type Eip3009Signer,
  type TransferAuthorizationRequest,
} from "../src/signer.js";
import {
  interpretPaymentResponse,
  parsePaymentRequired,
  selectPaymentOption,
  type PaymentRequired,
  type SelectionContext,
} from "../src/x402.js";
import { BASE_USDC, b64 } from "./helpers/exa-fixture.js";
import {
  allRows,
  deferred,
  newKey,
  newSigner,
  paidHandler,
  policyJson,
  rmDir,
  startMock,
  startStack,
  tmpDir,
  type Mock,
  type PaidPayload,
  type Stack,
} from "./helpers/harness.js";

const PAYSPONGE_ORIGIN = "https://api.paysponge.com";
const PAYSPONGE_URL = "https://api.paysponge.com/v0/inboxes";
const PAYTO = "0x6e3184C204e596dED89E8A5693B602097F4Ab687";
const OTHER_PAYTO = "0x1111111111111111111111111111111111111111";
const TOKEN = "t-agent-a";
const NETWORK = "eip155:8453";
const TX = "0x" + "ab".repeat(32);

const DIST_INDEX = join(process.cwd(), "dist", "index.js");
beforeAll(() => {
  // `npm test` builds first (pretest); the CLI tests below spawn the built binary.
  readFileSync(DIST_INDEX);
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
function runCli(args: string[]): Promise<{ code: number; stdout: string; stderr: string }> {
  return new Promise((resolve) => {
    execFile(
      process.execPath,
      ["--disable-warning=ExperimentalWarning", DIST_INDEX, ...args],
      { env: { PATH: process.env.PATH ?? "" }, timeout: 20_000 },
      (err, stdout, stderr) => {
        const code = err ? (typeof (err as any).code === "number" ? (err as any).code : 1) : 0;
        resolve({ code, stdout, stderr });
      },
    );
  });
}

// ---------------------------------------------------------------------------
// fixtures
// ---------------------------------------------------------------------------

const agentEntry = (over: Record<string, unknown> = {}) => ({
  scheme: "exact",
  network: NETWORK,
  amount: "2000000",
  payTo: PAYTO,
  maxTimeoutSeconds: 300,
  asset: BASE_USDC,
  extra: { name: "USD Coin", version: "2" },
  ...over,
});
const challenge = (amount: string, over: Record<string, unknown> = {}, resourceUrl = PAYSPONGE_URL) => ({
  x402Version: 2,
  resource: { url: resourceUrl, description: "AgentMail inboxes", mimeType: "application/json" },
  accepts: [agentEntry({ amount, ...over })],
});

const NOW = 1_800_000_000;
const sctx = (over: Partial<SelectionContext> = {}): SelectionContext => ({
  nowSec: NOW,
  perCallCapAtomic: 5_000_000n,
  maxTtlSeconds: 600,
  allowedPayees: [PAYTO.toLowerCase()],
  allowZeroAmount: true,
  ...over,
});
const parseOk = (obj: unknown, origins?: readonly string[]): PaymentRequired => {
  const r = parsePaymentRequired(b64(obj), origins);
  if (!r.ok) throw new Error(`parse failed: ${r.reason} ${r.detail}`);
  return r.value;
};
const selectZero = (over: Partial<SelectionContext> = {}, entryOver: Record<string, unknown> = {}) =>
  selectPaymentOption(parseOk(challenge("0", entryOver)), sctx(over));
const rejectionOf = (r: ReturnType<typeof selectPaymentOption>) => {
  if (r.ok) throw new Error("expected rejection");
  return r.reason;
};

const domainPolicy = (over: Record<string, unknown> = {}) => ({
  allowedPayees: [PAYTO],
  allowedResourceOrigins: [PAYSPONGE_ORIGIN],
  maxPerCallUsd: 2.0,
  allowZeroAmount: true,
  ...over,
});
const parseDomain = (d: Record<string, unknown>) => parsePolicy(policyJson({ "api.paysponge.com": d }));

// ---------------------------------------------------------------------------
describe("policy schema (parsePolicy)", () => {
  it("accepts exact canonical https origins paired with allowedPayees", () => {
    const p = parseDomain({ allowedPayees: [PAYTO], allowedResourceOrigins: [PAYSPONGE_ORIGIN, "https://api.example.com:8443"] });
    expect(p.domains.get("api.paysponge.com")).toMatchObject({
      allowedResourceOrigins: [PAYSPONGE_ORIGIN, "https://api.example.com:8443"],
      allowedPayees: [PAYTO.toLowerCase()],
    });
  });

  it.each([
    ["wildcard subdomain", "https://*.paysponge.com"],
    ["bare wildcard", "https://*"],
    ["http scheme", "http://api.paysponge.com"],
    ["trailing slash", "https://api.paysponge.com/"],
    ["path", "https://api.paysponge.com/v0"],
    ["query", "https://api.paysponge.com?x=1"],
    ["fragment", "https://api.paysponge.com#x"],
    ["userinfo", "https://u@api.paysponge.com"],
    ["uppercase host", "https://API.PAYSPONGE.COM"],
    ["redundant default port", "https://api.paysponge.com:443"],
    ["leading whitespace", " https://api.paysponge.com"],
    ["trailing whitespace", "https://api.paysponge.com "],
    ["embedded whitespace", "https://api.pay sponge.com"],
    ["empty string", ""],
  ])("rejects %s", (_n, origin) => {
    expect(() => parseDomain({ allowedPayees: [PAYTO], allowedResourceOrigins: [origin] })).toThrow();
  });

  it("rejects an empty allowedResourceOrigins array", () => {
    expect(() => parseDomain({ allowedPayees: [PAYTO], allowedResourceOrigins: [] })).toThrow();
  });

  it("rejects allowedResourceOrigins without allowedPayees (error mentions allowedPayees)", () => {
    expect(() => parseDomain({ allowedResourceOrigins: [PAYSPONGE_ORIGIN] })).toThrow(/allowedPayees/);
  });

  it("rejects allowZeroAmount:true without allowedPayees (error mentions allowedPayees)", () => {
    expect(() => parseDomain({ allowZeroAmount: true })).toThrow(/allowedPayees/);
  });

  it("rejects both flags enabled without allowedPayees", () => {
    expect(() => parseDomain({ allowZeroAmount: true, allowedResourceOrigins: [PAYSPONGE_ORIGIN] })).toThrow(/allowedPayees/);
  });

  it("accepts allowZeroAmount:false or omitted without allowedPayees", () => {
    expect(parseDomain({ allowZeroAmount: false }).domains.get("api.paysponge.com")?.allowZeroAmount).toBe(false);
    expect(parseDomain({}).domains.get("api.paysponge.com")?.allowZeroAmount).toBeUndefined();
  });

  it("accepts a per-domain maxPerCallUsd:2.0 override above defaultPerCallCapUsd:1.0", () => {
    const p = parsePolicy(policyJson({ "api.paysponge.com": domainPolicy() }, { defaultPerCallCapUsd: 1.0 }));
    expect(p.defaultPerCallCapAtomic).toBe(1_000_000n);
    expect(p.domains.get("api.paysponge.com")?.maxPerCallAtomic).toBe(2_000_000n);
  });

  it("PolicyManager.reload() rejects an invalid opt-in config and keeps the previous valid policy", () => {
    const dir = tmpDir();
    try {
      const path = join(dir, "policy.json");
      writeFileSync(path, JSON.stringify(policyJson({ "api.paysponge.com": domainPolicy() })));
      const pm = new PolicyManager(path);
      const before = pm.get();
      const gen = pm.generation;
      writeFileSync(path, JSON.stringify(policyJson({ "api.paysponge.com": { allowZeroAmount: true, allowedResourceOrigins: [PAYSPONGE_ORIGIN] } })));
      const r = pm.reload();
      expect(r.ok).toBe(false);
      expect(!r.ok && r.error).toMatch(/allowedPayees/);
      expect(pm.get()).toBe(before);
      expect(pm.generation).toBe(gen);
      expect(pm.get().domains.get("api.paysponge.com")?.allowZeroAmount).toBe(true);
    } finally {
      rmDir(dir);
    }
  });
});

// ---------------------------------------------------------------------------
describe("x402 parsing and option selection", () => {
  it("accepts a resource.url on an allowedResourceOrigins entry", () => {
    const r = parsePaymentRequired(b64(challenge("2000000")), ["http://127.0.0.1:1", PAYSPONGE_ORIGIN]);
    expect(r.ok).toBe(true);
  });

  it("rejects unlisted origins as origin_mismatch", () => {
    const r = parsePaymentRequired(b64(challenge("2000000", {}, "https://evil.example/v0/inboxes")), ["http://127.0.0.1:1", PAYSPONGE_ORIGIN]);
    expect(r).toMatchObject({ ok: false, reason: "origin_mismatch" });
  });

  it("rejects the requested origin alone when the challenge names an unlisted one", () => {
    const r = parsePaymentRequired(b64(challenge("2000000")), ["http://127.0.0.1:1"]);
    expect(r).toMatchObject({ ok: false, reason: "origin_mismatch" });
  });

  it("rejects opaque origins (data:)", () => {
    const r = parsePaymentRequired(b64(challenge("2000000", {}, "data:text/plain,x")), [PAYSPONGE_ORIGIN, "null"]);
    expect(r.ok).toBe(false);
    if (!r.ok) expect(["origin_mismatch", "malformed_payment_required"]).toContain(r.reason);
    // an explicit "null" entry must never legitimise an opaque origin
    expect(parsePaymentRequired(b64(challenge("2000000", {}, "data:text/plain,x")), ["null"]).ok).toBe(false);
  });

  it("selects amount 0 when allowZeroAmount and allowedPayees are set", () => {
    const r = selectZero();
    expect(r.ok && r.selected.amount).toBe(0n);
  });

  it.each([[false], [undefined]])("rejects amount 0 as invalid_amount when allowZeroAmount is %s", (flag) => {
    expect(rejectionOf(selectZero({ allowZeroAmount: flag }))).toBe("invalid_amount");
  });

  it.each([[undefined], [[]]])("defense in depth: amount 0 with allowZeroAmount but allowedPayees=%j -> payee_mismatch", (payees) => {
    expect(rejectionOf(selectZero({ allowedPayees: payees as string[] | undefined }))).toBe("payee_mismatch");
  });

  it("still rejects a zero amount whose payee is not allowlisted", () => {
    expect(rejectionOf(selectZero({}, { payTo: OTHER_PAYTO }))).toBe("payee_mismatch");
  });

  describe("$0 TTL clamping", () => {
    const pick = (over: Partial<SelectionContext>, entryOver: Record<string, unknown> = {}) => {
      const r = selectZero(over, entryOver);
      if (!r.ok) throw new Error(`rejected: ${r.reason}`);
      return r.selected;
    };
    it("maxTimeoutSeconds 300 + maxTtlSeconds 600 -> 60s window, expiry <= now+60 and >= now+6", () => {
      const s = pick({ maxTtlSeconds: 600 });
      expect(s.validBefore - s.validAfter).toBe(60n);
      expect(s.validBefore - BigInt(NOW) <= 60n).toBe(true);
      expect(s.validBefore - BigInt(NOW) >= 6n).toBe(true);
    });
    it("maxTtlSeconds 30 -> 30s window", () => {
      const s = pick({ maxTtlSeconds: 30 });
      expect(s.validBefore - s.validAfter).toBe(30n);
      expect(s.validBefore - BigInt(NOW) >= 6n).toBe(true);
    });
    it("maxTtlSeconds 6 -> 6s window and exactly now+6", () => {
      const s = pick({ maxTtlSeconds: 6 });
      expect(s.validBefore - s.validAfter).toBe(6n);
      expect(s.validBefore - BigInt(NOW)).toBe(6n);
    });
    it("maxTtlSeconds 5 -> invalid_timeout", () => {
      expect(rejectionOf(selectZero({ maxTtlSeconds: 5 }))).toBe("invalid_timeout");
    });
    it("maxTimeoutSeconds 5 -> invalid_timeout", () => {
      expect(rejectionOf(selectZero({}, { maxTimeoutSeconds: 5 }))).toBe("invalid_timeout");
    });
    it("paid selections keep the legacy window (validAfter = now-60, validBefore = now+ttl)", () => {
      const r = selectPaymentOption(parseOk(challenge("2000000")), sctx());
      if (!r.ok) throw new Error(r.reason);
      expect(r.selected.validAfter).toBe(BigInt(NOW - 60));
      expect(r.selected.validBefore).toBe(BigInt(NOW + 300));
    });
  });
});

// ---------------------------------------------------------------------------
describe("interpretPaymentResponse", () => {
  const payer = "0x2222222222222222222222222222222222222222";
  const hdr = (o: Record<string, unknown>) => b64({ success: true, network: NETWORK, payer, ...o });
  const paid = { network: NETWORK, payer };
  const zero = { network: NETWORK, payer, allowEmptyTransaction: true };

  it.each([
    ["missing", {}],
    ["null", { transaction: null }],
    ["empty", { transaction: "" }],
  ])("paid calls still reject a %s transaction when success:true", (_n, o) => {
    for (const expected of [paid, { ...paid, allowEmptyTransaction: false }]) {
      expect(interpretPaymentResponse(hdr(o), expected).valid).toBe(false);
    }
  });

  it.each([
    ["empty string", { transaction: "" }],
    ["null", { transaction: null }],
    ["omitted", {}],
  ])("$0 calls accept %s transaction with success:true", (_n, o) => {
    expect(interpretPaymentResponse(hdr(o), zero)).toMatchObject({ valid: true, success: true, txHash: null, confirmed: false });
  });

  it("$0 calls still accept (and confirm) a valid 32-byte tx hash", () => {
    expect(interpretPaymentResponse(hdr({ transaction: TX }), zero)).toMatchObject({ valid: true, success: true, txHash: TX, confirmed: true });
  });

  it("$0 calls still reject a malformed non-empty transaction, wrong network and wrong payer", () => {
    expect(interpretPaymentResponse(hdr({ transaction: "not-a-hash" }), zero).valid).toBe(false);
    expect(interpretPaymentResponse(hdr({ transaction: "" , network: "eip155:1" }), zero).valid).toBe(false);
    expect(interpretPaymentResponse(hdr({ transaction: "", payer: OTHER_PAYTO }), zero).valid).toBe(false);
  });
});

// ---------------------------------------------------------------------------
describe("signer zero-value defense in depth", () => {
  const key = newKey();
  const account = privateKeyToAccount(key);
  const signer = createEip3009Signer(key, { nowSec: () => NOW });
  const DOMAIN = { name: "USD Coin", version: "2", chainId: 8453, verifyingContract: BASE_USDC } as const;
  const req = (message: Partial<TransferAuthorizationRequest["message"]> = {}, allowZeroValue?: boolean): TransferAuthorizationRequest => ({
    domain: { ...DOMAIN },
    message: {
      from: account.address,
      to: getAddress(PAYTO),
      value: 0n,
      validAfter: BigInt(NOW - 10),
      validBefore: BigInt(NOW + 50),
      nonce: generateNonce(),
      ...message,
    },
    maxValueAtomic: 1_000_000n,
    ...(allowZeroValue === undefined ? {} : { allowZeroValue }),
  });

  it("rejects value 0 by default and with allowZeroValue:false", async () => {
    await expect(signer.signTransferWithAuthorization(req())).rejects.toThrow(/invalid value/);
    await expect(signer.signTransferWithAuthorization(req({}, false))).rejects.toThrow(/invalid value/);
  });

  it("signs value 0 with allowZeroValue:true inside the 60s bounds, verifiable with viem", async () => {
    const r = req({}, true);
    const signature = await signer.signTransferWithAuthorization(r);
    expect(
      await verifyTypedData({
        address: account.address,
        domain: DOMAIN,
        types: TRANSFER_WITH_AUTHORIZATION_TYPES,
        primaryType: "TransferWithAuthorization",
        message: r.message,
        signature,
      }),
    ).toBe(true);
  });

  it("rejects value 0 when validBefore - now > 60", async () => {
    await expect(signer.signTransferWithAuthorization(req({ validAfter: BigInt(NOW + 1), validBefore: BigInt(NOW + 61) }, true))).rejects.toThrow(/zero-value/);
  });

  it("rejects value 0 when validBefore - validAfter > 60 even though validBefore - now <= 60", async () => {
    await expect(signer.signTransferWithAuthorization(req({ validAfter: BigInt(NOW - 60), validBefore: BigInt(NOW + 50) }, true))).rejects.toThrow(/zero-value/);
  });

  it("allowZeroValue never lifts the ceiling/sanity checks (negative value still rejected)", async () => {
    await expect(signer.signTransferWithAuthorization(req({ value: -1n }, true))).rejects.toThrow(/invalid value/);
  });
});

// ---------------------------------------------------------------------------
describe("ledger and status separation of $0 auths", () => {
  const FIXED = () => new Date("2027-01-15T12:00:00.000Z");
  const resv = (over: Partial<ReservationRequest> = {}): ReservationRequest => ({
    caller: "agent-a",
    domain: "api.paysponge.com",
    path: "/v0/inboxes",
    payee: PAYTO.toLowerCase(),
    chain: NETWORK,
    asset: BASE_USDC,
    amountAtomic: 2_000_000n,
    nonce: generateNonce(),
    validBefore: 1_800_000_050n,
    dailyCapAtomic: 2_000_000n,
    ...over,
  });
  let dir: string;
  let ledger: Ledger;
  let dbPath: string;
  let jsonlPath: string;
  const setup = () => {
    dir = tmpDir("x402zero-");
    dbPath = join(dir, "l.db");
    jsonlPath = join(dir, "l.jsonl");
    ledger = new Ledger(dbPath, { jsonlPath, now: FIXED });
    cleanups.push(() => {
      ledger.close();
      rmDir(dir);
    });
  };

  it("reserveAtomic rejects 0n unless allowZeroAmount:true, and always rejects negatives", () => {
    setup();
    expect(() => ledger.reserveAtomic(resv({ amountAtomic: 0n }))).toThrow();
    expect(() => ledger.reserveAtomic(resv({ amountAtomic: 0n, allowZeroAmount: false }))).toThrow();
    expect(() => ledger.reserveAtomic(resv({ amountAtomic: -1n }))).toThrow();
    expect(() => ledger.reserveAtomic(resv({ amountAtomic: -1n, allowZeroAmount: true }))).toThrow();
    expect(allRows(ledger)).toHaveLength(0);
    expect(ledger.reserveAtomic(resv({ amountAtomic: 0n, allowZeroAmount: true })).ok).toBe(true);
  });

  it("$0 rows are audited (ledger + JSONL), survive a 100%-exhausted daily cap, and don't inflate paid totals", () => {
    setup();
    const paid = ledger.reserveAtomic(resv());
    if (!paid.ok) throw new Error("paid reserve failed");
    ledger.markSettled(paid.id, 200, TX);
    // cap is now exactly exhausted: another paid atomic unit is denied...
    expect(ledger.reserveAtomic(resv({ amountAtomic: 1n })).ok).toBe(false);
    // ...but $0 auths still go through
    const nonce = generateNonce();
    const z = ledger.reserveAtomic(resv({ amountAtomic: 0n, allowZeroAmount: true, nonce, caller: "agent-b" }));
    if (!z.ok) throw new Error("zero reserve failed");
    ledger.markSettled(z.id, 200, null);

    const row = ledger.getRow(z.id)!;
    expect(row).toMatchObject({
      caller: "agent-b",
      payee: PAYTO.toLowerCase(),
      amount_atomic: "0",
      nonce,
      valid_before: 1_800_000_050,
      decision: "settled",
    });
    const mirrored = readFileSync(jsonlPath, "utf8")
      .trim()
      .split("\n")
      .map((l) => JSON.parse(l))
      .filter((l) => l.id === z.id);
    expect(mirrored.map((m) => m.event)).toEqual(["reserved", "settled"]);
    expect(mirrored[1]).toMatchObject({ nonce, payee: PAYTO.toLowerCase(), valid_before: 1_800_000_050, decision: "settled", amount_atomic: "0" });

    const sum = ledger.dailySummary();
    expect(sum.spentAtomic).toBe(2_000_000n);
    expect(sum.byCaller).toEqual([{ caller: "agent-a", spentAtomic: 2_000_000n, count: 1 }]);
    expect(sum.zeroAuthCount).toBe(1);
    expect(sum.zeroAuthByCaller).toEqual([{ caller: "agent-b", count: 1 }]);
    expect(ledger.dailySpentAtomic()).toBe(2_000_000n);
  });

  it("dailySummary tracks zeroAuthCount / zeroAuthByCaller separately per caller", () => {
    setup();
    for (const c of ["agent-a", "agent-a", "agent-b"]) {
      expect(ledger.reserveAtomic(resv({ caller: c, amountAtomic: 0n, allowZeroAmount: true, nonce: generateNonce() })).ok).toBe(true);
    }
    const sum = ledger.dailySummary();
    expect(sum.byCaller).toEqual([]);
    expect(sum.spentAtomic).toBe(0n);
    expect(sum.zeroAuthCount).toBe(3);
    expect(sum.zeroAuthByCaller).toEqual([
      { caller: "agent-a", count: 2 },
      { caller: "agent-b", count: 1 },
    ]);
  });

  it("CLI `status` prints paid counts and '$0 auths today' separately, and still lists $0 entries", async () => {
    dir = tmpDir("x402zero-");
    cleanups.push(() => rmDir(dir));
    const path = join(dir, "l.db");
    const day = new Date();
    const l = new Ledger(path, { now: () => day });
    const p = l.reserveAtomic(resv({ dailyCapAtomic: 10_000_000n }));
    const z1 = l.reserveAtomic(resv({ amountAtomic: 0n, allowZeroAmount: true, caller: "agent-b", dailyCapAtomic: 10_000_000n }));
    const z2 = l.reserveAtomic(resv({ amountAtomic: 0n, allowZeroAmount: true, caller: "agent-b", dailyCapAtomic: 10_000_000n }));
    if (!p.ok || !z1.ok || !z2.ok) throw new Error("setup");
    l.markSettled(p.id, 200, TX);
    l.markSettled(z1.id, 200, null);
    l.markSettled(z2.id, 200, null);
    l.close();

    const r = await runCli(["status", "--socket", join(dir, "gone.sock"), "--db", path]);
    expect(r.code).toBe(0);
    expect(r.stdout).toMatch(/UTC spend:\s+\$2\.00/);
    expect(r.stdout).toMatch(/agent-a\s+\$2\.00\s+\(1 call\)/);
    expect(r.stdout).not.toMatch(/agent-b\s+\$0\.00\s+\(/); // $0 callers never appear in the paid list
    expect(r.stdout).toContain("$0 auths today: 2");
    expect(r.stdout).toMatch(/agent-b\s+2 auths/);
    const tail = r.stdout.slice(r.stdout.indexOf("last 10 ledger entries:"));
    expect(tail.match(/\$0\.00/g)).toHaveLength(2);
    expect(tail).toContain("agent-b");
  });
});

// ---------------------------------------------------------------------------
// End-to-end: loopback mock that claims resource.url = https://api.paysponge.com/v0/inboxes
// ---------------------------------------------------------------------------

type SettlementMode = "empty" | "null" | "omitted" | "absent" | "malformed" | "valid";

function paySpongeMock(o: {
  amount: string;
  payTo?: string;
  mode?: SettlementMode;
  status?: number;
  /** Send headers (incl. PAYMENT-RESPONSE) with a promised body, then kill the socket mid-body. */
  bodyFail?: boolean;
  /** Held open on the unpaid probe (mid-flight reload races). */
  gate?: { arrived: () => void; wait: Promise<void> };
}) {
  const paid = paidHandler({
    required: b64(challenge(o.amount, { payTo: o.payTo ?? PAYTO })), // string => sent verbatim (resource.url stays on paysponge)
    onVerified: (_req: http.IncomingMessage, res: http.ServerResponse, p: PaidPayload) => {
      const base = { success: true, network: NETWORK, payer: p.payload.authorization.from };
      const body: Record<SettlementMode, Record<string, unknown> | undefined> = {
        empty: { ...base, transaction: "" },
        null: { ...base, transaction: null },
        omitted: base,
        absent: undefined,
        malformed: { ...base, transaction: "not-a-hash" },
        valid: { ...base, transaction: TX },
      };
      const b = body[o.mode ?? "valid"];
      res.writeHead(o.status ?? 200, {
        "content-type": "application/json",
        ...(o.bodyFail ? { "content-length": "100" } : {}),
        ...(b ? { "payment-response": b64(b) } : {}),
      });
      if (o.bodyFail) {
        res.write("{");
        setTimeout(() => res.socket?.destroy(), 20);
        return true;
      }
      res.end('{"ok":true}');
      return true;
    },
  });
  const handler: Parameters<typeof startMock>[1] = async (req, res, rec) => {
    if (o.gate && typeof req.headers["payment-signature"] !== "string") {
      o.gate.arrived();
      await o.gate.wait;
    }
    return paid.handler(req, res, rec);
  };
  return { handler, state: paid.state };
}

const receiptOf = (r: { headers: http.IncomingHttpHeaders }) => JSON.parse(String(r.headers["x-x402-receipt"]));
const E2E_OVER = { defaultPerCallCapUsd: 1.0, dailyCapUsd: 10.0 };
async function e2e(
  m: ReturnType<typeof paySpongeMock>,
  domain: Record<string, unknown>,
  extra: { signer?: Eip3009Signer; policyOver?: Record<string, unknown> } = {},
) {
  const up = await mock("127.0.0.1", m.handler);
  const s = await stack({
    policy: policyJson({ "127.0.0.1": domain }, { ...E2E_OVER, ...(extra.policyOver ?? {}) }),
    insecureOrigins: [up.origin],
    callers: [{ token: TOKEN, name: "agent-a" }],
    signer: extra.signer,
  });
  return { up, s };
}

describe("e2e: POST /v0/inboxes ($2.00)", () => {
  it("succeeds with maxPerCallUsd 2.0 + allowedResourceOrigins + allowedPayees; signature verifies; $2.00 settled", async () => {
    const m = paySpongeMock({ amount: "2000000" });
    const { up, s } = await e2e(m, domainPolicy({ allowZeroAmount: undefined }));
    const r = await s.proxy(TOKEN, { method: "POST", url: `${up.origin}/v0/inboxes`, body: { username: "agent" } });
    expect(r.status).toBe(200);
    expect(receiptOf(r)).toMatchObject({ decision: "settled", amountAtomic: "2000000", amountUsd: "2.00", txHash: TX });
    expect(m.state.signed).toBe(1);
    expect(m.state.invalid).toEqual([]);
    const a = m.state.verified[0]!.payload.authorization;
    expect(a.value).toBe("2000000");
    expect(a.to.toLowerCase()).toBe(PAYTO.toLowerCase());
    expect(a.from).toBe(s.signer.address);
    expect(s.ledger.recent(1)[0]).toMatchObject({ decision: "settled", amount_atomic: "2000000", caller: "agent-a" });
    expect(s.ledger.dailySpentAtomic()).toBe(2_000_000n);
  });

  it("without the maxPerCallUsd override -> 403 per_call_cap_exceeded, nothing signed", async () => {
    const m = paySpongeMock({ amount: "2000000" });
    const { up, s } = await e2e(m, domainPolicy({ maxPerCallUsd: undefined, allowZeroAmount: undefined }));
    const r = await s.proxy(TOKEN, { method: "POST", url: `${up.origin}/v0/inboxes`, body: {} });
    expect([r.status, r.json().error]).toEqual([403, "per_call_cap_exceeded"]);
    expect(m.state.signed).toBe(0);
    expect(s.ledger.dailySpentAtomic()).toBe(0n);
  });

  it("without allowedResourceOrigins -> 403 origin_mismatch, nothing signed", async () => {
    const m = paySpongeMock({ amount: "2000000" });
    const { up, s } = await e2e(m, { maxPerCallUsd: 2.0 });
    const r = await s.proxy(TOKEN, { method: "POST", url: `${up.origin}/v0/inboxes`, body: {} });
    expect([r.status, r.json().error]).toEqual([403, "origin_mismatch"]);
    expect(m.state.signed).toBe(0);
    expect(s.ledger.dailySpentAtomic()).toBe(0n);
  });

  it("with the wrong payTo on PaySponge -> 403 payee_mismatch, nothing signed", async () => {
    const m = paySpongeMock({ amount: "2000000", payTo: OTHER_PAYTO });
    const { up, s } = await e2e(m, domainPolicy());
    const r = await s.proxy(TOKEN, { method: "POST", url: `${up.origin}/v0/inboxes`, body: {} });
    expect([r.status, r.json().error]).toEqual([403, "payee_mismatch"]);
    expect(m.state.signed).toBe(0);
    expect(s.ledger.dailySpentAtomic()).toBe(0n);
  });
});

describe("e2e: GET /v0/inboxes ($0)", () => {
  it.each<[string, SettlementMode]>([
    ["transaction: \"\"", "empty"],
    ["transaction: null", "null"],
    ["omitted transaction", "omitted"],
    ["no PAYMENT-RESPONSE header", "absent"],
  ])("settles at $0.00 with %s", async (_n, mode) => {
    const m = paySpongeMock({ amount: "0", mode });
    const { up, s } = await e2e(m, domainPolicy());
    const before = Math.floor(Date.now() / 1000);
    const r = await s.proxy(TOKEN, { url: `${up.origin}/v0/inboxes` });
    expect(r.status).toBe(200);
    expect(receiptOf(r)).toMatchObject({ decision: "settled", amountUsd: "0.00", amountAtomic: "0", txHash: null });
    expect(m.state.signed).toBe(1);
    expect(m.state.invalid).toEqual([]);
    const a = m.state.verified[0]!.payload.authorization;
    expect(a.value).toBe("0");
    expect(BigInt(a.validBefore) - BigInt(a.validAfter) <= 60n).toBe(true);
    expect(BigInt(a.validBefore) - BigInt(before) <= 61n).toBe(true);
    expect(s.ledger.recent(1)[0]).toMatchObject({ decision: "settled", amount_atomic: "0", tx_hash: null });
    expect(s.ledger.dailySpentAtomic()).toBe(0n);
    const sum = s.ledger.dailySummary();
    expect([sum.byCaller, sum.zeroAuthCount]).toEqual([[], 1]);
  });

  it("200 with a malformed non-empty PAYMENT-RESPONSE transaction -> unsettled_timeout (settlement_evidence_invalid)", async () => {
    const m = paySpongeMock({ amount: "0", mode: "malformed" });
    const { up, s } = await e2e(m, domainPolicy());
    const r = await s.proxy(TOKEN, { url: `${up.origin}/v0/inboxes` });
    expect(receiptOf(r).decision).toBe("unsettled_timeout");
    expect(s.ledger.recent(1)[0]).toMatchObject({ decision: "unsettled_timeout", reason: "settlement_evidence_invalid" });
  });

  it("500 with an empty-tx PAYMENT-RESPONSE -> unsettled_timeout, never falsely confirmed", async () => {
    const m = paySpongeMock({ amount: "0", mode: "empty", status: 500 });
    const { up, s } = await e2e(m, domainPolicy());
    const r = await s.proxy(TOKEN, { url: `${up.origin}/v0/inboxes` });
    expect(r.status).toBe(500);
    expect(receiptOf(r).decision).toBe("unsettled_timeout");
    expect(s.ledger.recent(1)[0]).toMatchObject({ decision: "unsettled_timeout", tx_hash: null });
  });

  it("is denied (invalid_amount) when allowZeroAmount is not set, nothing signed", async () => {
    const m = paySpongeMock({ amount: "0" });
    const { up, s } = await e2e(m, domainPolicy({ allowZeroAmount: undefined }));
    const r = await s.proxy(TOKEN, { url: `${up.origin}/v0/inboxes` });
    expect([r.status, r.json().error]).toEqual([403, "invalid_amount"]);
    expect(m.state.signed).toBe(0);
  });

  it("succeeds even when the daily cap is 100% exhausted, without touching paid totals", async () => {
    const m = paySpongeMock({ amount: "0" });
    const { up, s } = await e2e(m, domainPolicy(), { policyOver: { dailyCapUsd: 2.0 } });
    const seed = s.ledger.reserveAtomic({
      caller: "agent-a",
      domain: "seed.example",
      path: "/",
      payee: PAYTO.toLowerCase(),
      chain: NETWORK,
      asset: BASE_USDC,
      amountAtomic: 2_000_000n,
      nonce: generateNonce(),
      validBefore: BigInt(Math.floor(Date.now() / 1000) + 60),
      dailyCapAtomic: 2_000_000n,
    });
    if (!seed.ok) throw new Error("seed failed");
    s.ledger.markSettled(seed.id, 200, TX);
    const r = await s.proxy(TOKEN, { url: `${up.origin}/v0/inboxes` });
    expect(r.status).toBe(200);
    expect(receiptOf(r).decision).toBe("settled");
    expect(s.ledger.dailySpentAtomic()).toBe(2_000_000n);
  });
});

describe("e2e: live-reload races while the 402 probe is held open", () => {
  async function held(domain: Record<string, unknown>, signer?: Eip3009Signer) {
    const arrived = deferred();
    const gate = deferred();
    const m = paySpongeMock({ amount: "0", gate: { arrived: arrived.resolve, wait: gate.promise } });
    const { up, s } = await e2e(m, domain, { signer });
    const pending = s.proxy(TOKEN, { url: `${up.origin}/v0/inboxes` });
    await arrived.promise;
    const release = () => {
      gate.resolve();
      return pending;
    };
    return { m, up, s, release };
  }
  const setPolicy = (s: Stack, domain: Record<string, unknown>, over: Record<string, unknown> = {}) => {
    writeFileSync(s.policyPath, JSON.stringify(policyJson({ "127.0.0.1": domain }, { ...E2E_OVER, ...over })));
    expect(s.policy.reload().ok).toBe(true);
  };

  it("control: no change -> the held probe proceeds and settles", async () => {
    const h = await held(domainPolicy());
    const r = await h.release();
    expect(r.status).toBe(200);
    expect(h.m.state.signed).toBe(1);
  });

  it("removing allowedResourceOrigins mid-flight -> 403 origin_mismatch, nothing signed", async () => {
    const h = await held(domainPolicy());
    setPolicy(h.s, { allowedPayees: [PAYTO], maxPerCallUsd: 2.0 });
    const r = await h.release();
    expect([r.status, r.json().error]).toEqual([403, "origin_mismatch"]);
    expect(h.m.state.signed).toBe(0);
    expect(h.up.requests).toHaveLength(1);
    expect(allRows(h.s.ledger).filter((x) => x.decision !== "denied")).toHaveLength(0);
  });

  it("disabling allowZeroAmount mid-flight -> 403 invalid_amount, nothing signed", async () => {
    const h = await held(domainPolicy());
    setPolicy(h.s, domainPolicy({ allowZeroAmount: false }));
    const r = await h.release();
    expect([r.status, r.json().error]).toEqual([403, "invalid_amount"]);
    expect(h.m.state.signed).toBe(0);
    expect(h.up.requests).toHaveLength(1);
    expect(allRows(h.s.ledger).filter((x) => x.decision !== "denied")).toHaveLength(0);
  });

  it("shortening maxTtlSeconds after signing, before the retry -> reservation released, 403 ttl_exceeded, retry never sent", async () => {
    const real = newSigner();
    let stackRef: Stack | undefined;
    const signer: Eip3009Signer = {
      address: real.address,
      signTransferWithAuthorization: async (req) => {
        const sig = await real.signTransferWithAuthorization(req);
        // policy tightens exactly between signing and the pre-dispatch gate
        writeFileSync(stackRef!.policyPath, JSON.stringify(policyJson({ "127.0.0.1": domainPolicy() }, { ...E2E_OVER, maxTtlSeconds: 30 })));
        expect(stackRef!.policy.reload().ok).toBe(true);
        return sig;
      },
    };
    const m = paySpongeMock({ amount: "0" });
    const { up, s } = await e2e(m, domainPolicy(), { signer });
    stackRef = s;
    const r = await s.proxy(TOKEN, { url: `${up.origin}/v0/inboxes` });
    expect([r.status, r.json().error]).toEqual([403, "ttl_exceeded"]);
    expect(m.state.signed).toBe(0); // the signed retry was never dispatched
    expect(up.requests).toHaveLength(1);
    const rows = allRows(s.ledger);
    expect(rows.filter((x) => x.decision === "reserved" || x.decision === "settled" || x.decision === "unsettled_timeout")).toHaveLength(0);
    expect(rows.some((x) => x.decision === "denied")).toBe(true);
    expect(s.ledger.dailySummary().zeroAuthCount).toBe(0);
    expect(s.ledger.dailySpentAtomic()).toBe(0n);
  });
});

// ---------------------------------------------------------------------------
// Audit Round 1 regressions (F1 / F2 / F3)
// ---------------------------------------------------------------------------

describe("F1: unconfirmed $0 settlement + body read failure", () => {
  const zeroGet = (s: Stack, up: Mock, idem?: string) =>
    s.call("/proxy", {
      token: TOKEN,
      body: { method: "GET", url: `${up.origin}/v0/inboxes` },
      ...(idem ? { headers: { "idempotency-key": idem } } : {}),
    });

  it.each<[string, SettlementMode]>([
    ['transaction: ""', "empty"],
    ["transaction: null", "null"],
    ["omitted transaction", "omitted"],
  ])("200 + %s + body failure -> 502, unsettled_timeout, replay is idempotency_conflict_unsettled", async (_n, mode) => {
    const m = paySpongeMock({ amount: "0", mode, bodyFail: true });
    const { up, s } = await e2e(m, domainPolicy());
    const r = await zeroGet(s, up, "f1-key");
    expect(r.status).toBe(502);
    expect(receiptOf(r)).toMatchObject({ decision: "unsettled_timeout", txHash: null });
    expect(s.ledger.recent(1)[0]).toMatchObject({ decision: "unsettled_timeout", amount_atomic: "0", tx_hash: null });
    const replay = await zeroGet(s, up, "f1-key");
    expect([replay.status, replay.json().error]).toEqual([409, "idempotency_conflict_unsettled"]);
    expect(m.state.signed).toBe(1);
  });

  it("200 + valid 32-byte tx hash + body failure stays settled", async () => {
    const m = paySpongeMock({ amount: "0", mode: "valid", bodyFail: true });
    const { up, s } = await e2e(m, domainPolicy());
    const r = await zeroGet(s, up, "f1-valid");
    expect(r.status).toBe(502);
    expect(receiptOf(r)).toMatchObject({ decision: "settled", txHash: TX });
    expect(s.ledger.recent(1)[0]).toMatchObject({ decision: "settled", tx_hash: TX });
    const replay = await zeroGet(s, up, "f1-valid");
    expect([replay.status, replay.json().error]).toEqual([409, "idempotency_conflict_already_settled"]);
  });
});

describe("F2: short-lived $0 TTL headroom and pre-dispatch minimum validity", () => {
  it.each<[number, number, number]>([
    [6, 0, 6],
    [7, 0, 7],
    [10, 2, 8],
    [16, 5, 11],
    [60, 10, 50],
  ])("maxTtlSeconds %i -> skew %i, %i s remaining", (ttl, skew, remaining) => {
    const r = selectZero({ maxTtlSeconds: ttl });
    if (!r.ok) throw new Error(r.reason);
    expect(r.selected.validAfter).toBe(BigInt(NOW - skew));
    expect(r.selected.validBefore - BigInt(NOW)).toBe(BigInt(remaining));
    expect(r.selected.validBefore - r.selected.validAfter).toBe(BigInt(ttl));
  });

  it("clock advancing between selection and dispatch below 6s remaining -> released, 403 ttl_expired, retry never sent; replay then succeeds", async () => {
    const realNow = Date.now.bind(Date);
    let offsetMs = 0;
    const spy = vi.spyOn(Date, "now").mockImplementation(() => realNow() + offsetMs);
    cleanups.push(() => spy.mockRestore());
    const real = newSigner();
    const signer: Eip3009Signer = {
      address: real.address,
      signTransferWithAuthorization: async (req) => {
        const sig = await real.signTransferWithAuthorization(req);
        offsetMs = 55_000; // ttl 60 -> remaining 50s at selection; 55s later it is expired
        return sig;
      },
    };
    const m = paySpongeMock({ amount: "0" });
    const { up, s } = await e2e(m, domainPolicy(), { signer });
    const call = () =>
      s.call("/proxy", { token: TOKEN, body: { method: "GET", url: `${up.origin}/v0/inboxes` }, headers: { "idempotency-key": "f2-key" } });
    const r = await call();
    expect([r.status, r.json().error]).toEqual([403, "ttl_expired"]);
    expect(m.state.signed).toBe(0);
    const rows = allRows(s.ledger);
    expect(rows.filter((x) => ["reserved", "settled", "unsettled_timeout"].includes(x.decision))).toHaveLength(0);
    expect(rows.some((x) => x.decision === "denied")).toBe(true);
    expect(s.ledger.dailySummary().zeroAuthCount).toBe(0);

    // the released reservation freed the idempotency key; with a sane clock the same request settles
    offsetMs = 0;
    (signer as { signTransferWithAuthorization: typeof real.signTransferWithAuthorization }).signTransferWithAuthorization = (req) =>
      real.signTransferWithAuthorization(req);
    const again = await call();
    expect(again.status).toBe(200);
    expect(m.state.signed).toBe(1);
  });
});

describe("F3: releaseReservation does not log a spurious transition error", () => {
  it("succeeds without calling logger.error, and still logs a genuinely rejected transition", () => {
    const dir = tmpDir("x402f3-");
    const logger: Logger = { info: vi.fn(), warn: vi.fn(), error: vi.fn() };
    const ledger = new Ledger(join(dir, "l.db"), { logger });
    cleanups.push(() => {
      ledger.close();
      rmDir(dir);
    });
    const r = ledger.reserveAtomic({
      caller: "agent-a",
      domain: "api.paysponge.com",
      path: "/v0/inboxes",
      payee: PAYTO.toLowerCase(),
      chain: NETWORK,
      asset: BASE_USDC,
      amountAtomic: 2_000_000n,
      nonce: generateNonce(),
      validBefore: BigInt(Math.floor(Date.now() / 1000) + 60),
      dailyCapAtomic: 10_000_000n,
    });
    if (!r.ok) throw new Error("reserve failed");
    expect(ledger.releaseReservation(r.id, "test_release")).toBe(true);
    expect(logger.error).not.toHaveBeenCalled();
    expect(ledger.releaseReservation(r.id, "again")).toBe(false); // no longer `reserved`
    expect(logger.error).toHaveBeenCalledTimes(1);
  });
});

describe("mixed paid + $0 accounting, lowered caps, $0 idempotency replay", () => {
  const FIXED = () => new Date("2027-01-15T12:00:00.000Z");
  let dir: string;
  let ledger: Ledger;
  const setup = () => {
    dir = tmpDir("x402mix-");
    ledger = new Ledger(join(dir, "l.db"), { now: FIXED });
    cleanups.push(() => {
      ledger.close();
      rmDir(dir);
    });
  };
  const resv = (over: Partial<ReservationRequest> = {}): ReservationRequest => ({
    caller: "agent-a",
    domain: "api.paysponge.com",
    path: "/v0/inboxes",
    payee: PAYTO.toLowerCase(),
    chain: NETWORK,
    asset: BASE_USDC,
    amountAtomic: 1_000_000n,
    nonce: generateNonce(),
    validBefore: 1_800_000_050n,
    dailyCapAtomic: 10_000_000n,
    ...over,
  });

  it("mixed paid + $0 rows for one caller: paid totals and $0 counts stay separate", () => {
    setup();
    const p1 = ledger.reserveAtomic(resv());
    const z1 = ledger.reserveAtomic(resv({ amountAtomic: 0n, allowZeroAmount: true }));
    const p2 = ledger.reserveAtomic(resv({ amountAtomic: 500_000n }));
    const z2 = ledger.reserveAtomic(resv({ amountAtomic: 0n, allowZeroAmount: true }));
    if (!p1.ok || !z1.ok || !p2.ok || !z2.ok) throw new Error("setup");
    ledger.markSettled(p1.id, 200, TX);
    ledger.markSettled(z1.id, 200, null);
    ledger.markSettled(p2.id, 200, TX);
    ledger.markSettled(z2.id, 200, null);
    const sum = ledger.dailySummary();
    expect(sum.spentAtomic).toBe(1_500_000n);
    expect(sum.byCaller).toEqual([{ caller: "agent-a", spentAtomic: 1_500_000n, count: 2 }]);
    expect(sum.zeroAuthCount).toBe(2);
    expect(sum.zeroAuthByCaller).toEqual([{ caller: "agent-a", count: 2 }]);
  });

  it("a lowered global cap below prior spend rejects $0 (scope global); at-cap still admits $0", () => {
    setup();
    const p = ledger.reserveAtomic(resv({ amountAtomic: 2_000_000n }));
    if (!p.ok) throw new Error("setup");
    ledger.markSettled(p.id, 200, TX);
    expect(ledger.reserveAtomic(resv({ amountAtomic: 0n, allowZeroAmount: true, dailyCapAtomic: 2_000_000n })).ok).toBe(true);
    const z = ledger.reserveAtomic(resv({ amountAtomic: 0n, allowZeroAmount: true, dailyCapAtomic: 1_000_000n }));
    expect(z).toMatchObject({ ok: false, reason: "daily_cap_exceeded", scope: "global" });
  });

  it("a lowered caller cap below that caller's prior spend rejects $0 (scope caller) without affecting other callers", () => {
    setup();
    const p = ledger.reserveAtomic(resv({ amountAtomic: 2_000_000n }));
    if (!p.ok) throw new Error("setup");
    ledger.markSettled(p.id, 200, TX);
    const z = ledger.reserveAtomic(
      resv({ amountAtomic: 0n, allowZeroAmount: true, callerDailyCapAtomic: 1_000_000n }),
    );
    expect(z).toMatchObject({ ok: false, reason: "daily_cap_exceeded", scope: "caller" });
    const other = ledger.reserveAtomic(
      resv({ caller: "agent-b", amountAtomic: 0n, allowZeroAmount: true, callerDailyCapAtomic: 1_000_000n }),
    );
    expect(other.ok).toBe(true);
  });

  describe("$0 idempotency replay", () => {
    const idem = { key: "k-1", fingerprint: "fp-1" };
    const reserveZero = () => ledger.reserveAtomic(resv({ amountAtomic: 0n, allowZeroAmount: true, idempotency: idem }));
    const replay = () => {
      const r = ledger.reserveAtomic(resv({ amountAtomic: 0n, allowZeroAmount: true, idempotency: idem }));
      if (r.ok || r.reason !== "idempotency_conflict") throw new Error("expected idempotency conflict");
      return r;
    };

    it("settled: replay reports the settled row", () => {
      setup();
      const z = reserveZero();
      if (!z.ok) throw new Error("setup");
      ledger.markSettled(z.id, 200, null);
      expect(replay()).toMatchObject({ sameRequest: true, existing: { id: z.id, decision: "settled", amount_atomic: "0" } });
    });

    it("unsettled: replay reports the unsettled row", () => {
      setup();
      const z = reserveZero();
      if (!z.ok) throw new Error("setup");
      ledger.markUnsettledTimeout(z.id, "settlement_evidence_invalid", 502, null);
      expect(replay()).toMatchObject({ sameRequest: true, existing: { id: z.id, decision: "unsettled_timeout" } });
    });

    it("released: the key is freed and a replay reserves anew", () => {
      setup();
      const z = reserveZero();
      if (!z.ok) throw new Error("setup");
      expect(ledger.releaseReservation(z.id, "ttl_expired")).toBe(true);
      const again = reserveZero();
      expect(again.ok).toBe(true);
      if (again.ok) expect(again.id).not.toBe(z.id);
    });
  });
});
