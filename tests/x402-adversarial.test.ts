import { describe, expect, it } from "vitest";
import {
  MAX_HEADER_BYTES,
  encodePaymentSignature,
  parsePaymentRequired,
  parsePaymentResponse,
  selectPaymentOption,
  type PaymentRequired,
  type SelectionContext,
} from "../src/x402.js";
import { MAX_UINT256 } from "../src/config.js";
import { BASE_USDC, EXA_FIXTURE, EXA_PAYEE_CIRCLE, EXA_PAYEE_LEGACY, GATEWAY_CONTRACT, b64, entry, paymentRequired } from "./helpers/exa-fixture.js";

const NOW = 1_800_000_000;
const ctx = (over: Partial<SelectionContext> = {}): SelectionContext => ({
  nowSec: NOW,
  perCallCapAtomic: 500_000n,
  maxTtlSeconds: 600,
  ...over,
});
const pr = (accepts: unknown[]): PaymentRequired => ({ x402Version: 2, accepts });
const parseOk = (obj: unknown): PaymentRequired => {
  const r = parsePaymentRequired(b64(obj));
  if (!r.ok) throw new Error(`parse failed: ${r.detail}`);
  return r.value;
};
function rejected(accepts: unknown[], over: Partial<SelectionContext> = {}) {
  const r = selectPaymentOption(pr(accepts), ctx(over));
  if (r.ok) throw new Error(`expected rejection, selected index ${r.selected.index}`);
  return r;
}

describe("Exa 7-option fixture", () => {
  const sel = () => {
    const r = selectPaymentOption(parseOk(EXA_FIXTURE), ctx());
    if (!r.ok) throw new Error(`rejected: ${r.reason} ${r.detail}`);
    return r;
  };

  it("selects ONLY canonical Base USDC EIP-3009", () => {
    const { selected } = sel();
    expect([0, 6]).toContain(selected.index);
    expect(selected.network).toBe("eip155:8453");
    expect(selected.chainId).toBe(8453);
    expect(selected.asset).toBe(BASE_USDC);
    expect(selected.amount).toBe(7000n);
    expect(selected.domain).toEqual({ name: "USD Coin", version: "2", chainId: 8453, verifyingContract: BASE_USDC });
    const acceptId = (selected.accepted as any).extra.acceptId;
    expect(["legacy", "base-usdc-circle"]).toContain(acceptId);
  });

  it("rejects each non-canonical entry individually with the right reason", () => {
    const { rejections } = rejectedFixtureEntries();
    const byIndex = Object.fromEntries(rejections.map((r) => [r.index, r.reason]));
    expect(byIndex[1]).toBe("wrong_chain"); // Solana
    expect(byIndex[2]).toBe("spoofed_contract"); // Circle Gateway on Base (0x7777…00ee, 604900s)
    expect(byIndex[3]).toBe("wrong_chain"); // Worldchain
    expect(byIndex[4]).toBe("wrong_chain"); // Arc gateway
    expect(byIndex[5]).toBe("wrong_chain"); // Arc circle
  });

  it("never selects the Circle Gateway entry even when it is the cheapest", () => {
    const accepts = structuredClone(EXA_FIXTURE.accepts) as any[];
    accepts[2].amount = "1"; // make the gateway entry the cheapest
    const r = selectPaymentOption(pr(accepts), ctx());
    expect(r.ok && r.selected.index).not.toBe(2);
    expect(r.ok && (r.selected.accepted as any).extra.acceptId).not.toBe("base-usdc-gateway");
  });

  it("clamps validBefore <= now + 600 and sets validAfter = now - 60", () => {
    const { selected } = sel();
    expect(selected.validAfter).toBe(BigInt(NOW - 60));
    expect(selected.validBefore <= BigInt(NOW + 600)).toBe(true);
    expect(selected.validBefore).toBe(BigInt(NOW + selected.ttlSeconds));
  });

  it("clamps to <= now + 600 when ONLY entry #6 (maxTimeoutSeconds 3600) is present", () => {
    const r = selectPaymentOption(pr([entry(6)]), ctx());
    if (!r.ok) throw new Error(r.detail);
    expect(r.selected.index).toBe(0);
    expect((r.selected.accepted as any).extra.acceptId).toBe("base-usdc-circle");
    expect(r.selected.ttlSeconds).toBe(600);
    expect(r.selected.validBefore).toBe(BigInt(NOW + 600));
  });

  it("honours a stricter policy.maxTtlSeconds and a shorter upstream timeout", () => {
    const strict = selectPaymentOption(pr([entry(6)]), ctx({ maxTtlSeconds: 120 }));
    expect(strict.ok && strict.selected.validBefore).toBe(BigInt(NOW + 120));
    const short = selectPaymentOption(pr([entry(0)]), ctx());
    expect(short.ok && short.selected.validBefore).toBe(BigInt(NOW + 60));
  });

  it("never echoes the agentkit/SIWX extension in PAYMENT-SIGNATURE", () => {
    const parsed = parseOk(EXA_FIXTURE);
    const { selected } = sel();
    const header = encodePaymentSignature({
      resource: parsed.resource,
      accepted: selected.accepted,
      signature: `0x${"ab".repeat(65)}`,
      authorization: {
        from: "0x1111111111111111111111111111111111111111",
        to: selected.payTo,
        value: selected.amount,
        validAfter: selected.validAfter,
        validBefore: selected.validBefore,
        nonce: `0x${"cd".repeat(32)}`,
      },
    });
    const text = Buffer.from(header, "base64").toString("utf8");
    expect(text).not.toMatch(/agentkit|extensions|siwx|5cda89cf42e8aa47e0a5035c6af37d43/i);
    const decoded = JSON.parse(text);
    expect(decoded.x402Version).toBe(2);
    expect(Object.keys(decoded).sort()).toEqual(["accepted", "payload", "resource", "x402Version"]);
    expect(decoded.payload.authorization.value).toBe("7000");
  });
});

function rejectedFixtureEntries() {
  // Evaluate every entry in isolation to read per-entry reasons.
  const rejections: { index: number; reason: string }[] = [];
  EXA_FIXTURE.accepts.forEach((e, index) => {
    const r = selectPaymentOption(pr([structuredClone(e)]), ctx());
    if (!r.ok) rejections.push({ index, reason: r.reason });
  });
  return { rejections };
}

describe("spoofed verifyingContract / asset", () => {
  it.each([
    ["Circle Gateway 0x7777…00ee", GATEWAY_CONTRACT],
    ["arbitrary attacker contract", "0xdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef"],
    ["zero address", "0x0000000000000000000000000000000000000000"],
    ["non-string", 12345],
    ["empty string", ""],
  ])("extra.verifyingContract = %s -> spoofed_contract", (_n, vc) => {
    const e = entry(0);
    e.extra.verifyingContract = vc;
    expect(rejected([e]).reason).toBe("spoofed_contract");
  });

  it("only the Gateway entry offered (Exa entry #2) -> spoofed_contract", () => {
    expect(rejected([entry(2)]).reason).toBe("spoofed_contract");
  });

  it("non-canonical asset address on Base -> spoofed_contract", () => {
    const e = entry(0);
    e.asset = "0x4200000000000000000000000000000000000006";
    expect(rejected([e]).reason).toBe("spoofed_contract");
  });

  it("explicit canonical verifyingContract (any case) is still accepted", () => {
    const e = entry(0);
    e.extra.verifyingContract = BASE_USDC.toLowerCase();
    const r = selectPaymentOption(pr([e]), ctx());
    expect(r.ok).toBe(true);
  });

  it("spoofed reason outranks every other failure reason", () => {
    const wrongChain = entry(0);
    wrongChain.network = "eip155:1";
    const spoof = entry(2);
    expect(rejected([wrongChain, spoof]).reason).toBe("spoofed_contract");
  });
});

describe("wrong chain", () => {
  it.each(["eip155:1", "eip155:480", "eip155:84532", "eip155:5042", "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp", "eip155:08453", "eip155:8453 ", "8453", "", "__proto__", "constructor"])(
    "network %j -> wrong_chain",
    (network) => {
      const e = entry(0);
      e.network = network;
      expect(rejected([e]).reason).toBe("wrong_chain");
    },
  );
});

describe("scheme / transfer method / domain", () => {
  it.each(["upto", "batch-settlement", "EXACT", "", "exact "])("scheme %j -> rejected", (scheme) => {
    const e = entry(0);
    e.scheme = scheme;
    expect(rejected([e]).reason).toBe("no_supported_option");
  });

  it.each(["permit2", "erc7710", "eip2612", "", null])("assetTransferMethod %j -> non_eip3009", (m) => {
    const e = entry(6);
    e.extra.assetTransferMethod = m;
    expect(rejected([e]).reason).toBe("non_eip3009");
  });

  it.each(["permit", "approval", "gateway", "", null])("unknown paymentFlow %j -> non_eip3009", (f) => {
    const e = entry(0);
    e.extra.paymentFlow = f;
    expect(rejected([e]).reason).toBe("non_eip3009");
  });

  it("paymentFlow 'authorization' is allowed", () => {
    const e = entry(0);
    e.extra.paymentFlow = "authorization";
    expect(selectPaymentOption(pr([e]), ctx()).ok).toBe(true);
  });

  it.each([
    ["missing name", (x: any) => delete x.name],
    ["wrong name", (x: any) => (x.name = "USDC")],
    ["name casing", (x: any) => (x.name = "usd coin")],
    ["missing version", (x: any) => delete x.version],
    ["wrong version", (x: any) => (x.version = "1")],
    ["numeric version", (x: any) => (x.version = 2)],
  ])("extra %s -> domain_mismatch", (_n, mutate) => {
    const e = entry(0);
    mutate(e.extra);
    expect(rejected([e]).reason).toBe("domain_mismatch");
  });

  it.each([["missing", undefined], ["null", null], ["array", []], ["string", "USD Coin"]])(
    "extra %s -> domain_mismatch",
    (_n, extra) => {
      const e = entry(0);
      if (extra === undefined) delete e.extra;
      else e.extra = extra;
      expect(rejected([e]).reason).toBe("domain_mismatch");
    },
  );

  it("entries lacking required fields are malformed", () => {
    const e = entry(0);
    delete e.payTo;
    expect(rejected([e]).reason).toBe("malformed_payment_required");
    expect(rejected(["nope", 42, null]).reason).toBe("malformed_payment_required");
  });

  it("invalid payTo is malformed", () => {
    const e = entry(0);
    e.payTo = "not-an-address";
    expect(rejected([e]).reason).toBe("malformed_payment_required");
  });
});

describe("amount / per-call cap", () => {
  const withAmount = (amount: unknown) => {
    const e = entry(0);
    e.amount = amount;
    return e;
  };

  it("amount > per_call_cap -> per_call_cap_exceeded", () => {
    expect(rejected([withAmount("500001")]).reason).toBe("per_call_cap_exceeded");
    expect(rejected([withAmount("7000")], { perCallCapAtomic: 6999n }).reason).toBe("per_call_cap_exceeded");
  });

  it("amount == per_call_cap is allowed", () => {
    expect(selectPaymentOption(pr([withAmount("500000")]), ctx()).ok).toBe(true);
  });

  it.each([
    "0",
    "-100",
    "-0",
    "1.5",
    "1e6",
    "0x100",
    " 7000",
    "7000 ",
    "+7000",
    "7_000",
    "abc",
    "NaN",
    "Infinity",
    "",
    (MAX_UINT256 + 1n).toString(),
    "9".repeat(78),
    "9".repeat(79),
    "1".repeat(5000),
    "٧٠٠٠", // non-ASCII digits
  ])("amount %j -> invalid_amount (or cap)", (amount) => {
    const r = rejected([withAmount(amount)], { perCallCapAtomic: MAX_UINT256 });
    expect(r.reason).toBe("invalid_amount");
  });

  it.each([7000, 0, -1, 1.5, null, undefined, {}, [], true])(
    "non-string amount %j -> invalid_amount",
    (amount) => {
      expect(rejected([withAmount(amount)]).reason).toBe("invalid_amount");
    },
  );

  it("uint256 max itself is within range but over any sane per-call cap", () => {
    expect(rejected([withAmount(MAX_UINT256.toString())]).reason).toBe("per_call_cap_exceeded");
  });

  it("uses exact BigInt comparison above 2^53", () => {
    const cap = 9_007_199_254_740_993n;
    expect(selectPaymentOption(pr([withAmount((cap).toString())]), ctx({ perCallCapAtomic: cap })).ok).toBe(true);
    expect(rejected([withAmount((cap + 1n).toString())], { perCallCapAtomic: cap }).reason).toBe("per_call_cap_exceeded");
  });
});

describe("maxTimeoutSeconds", () => {
  it.each([0, -10, Number.NaN, Number.POSITIVE_INFINITY, 1.5, "60", null, undefined, {}, 2 ** 60])(
    "maxTimeoutSeconds %j -> invalid_timeout",
    (t) => {
      const e = entry(0);
      e.maxTimeoutSeconds = t;
      expect(rejected([e]).reason).toBe("invalid_timeout");
    },
  );

  it("is rejected the same way after a JSON round trip (NaN becomes null)", () => {
    const e = entry(0);
    e.maxTimeoutSeconds = Number.NaN;
    const roundTripped = parseOk({ ...EXA_FIXTURE, accepts: [e] });
    const r = selectPaymentOption(roundTripped, ctx());
    expect(!r.ok && r.reason).toBe("invalid_timeout");
  });
});

describe("payee pinning", () => {
  it("matches allowedPayees case-insensitively", () => {
    for (const p of [EXA_PAYEE_LEGACY.toLowerCase(), EXA_PAYEE_LEGACY.toUpperCase().replace("0X", "0x"), EXA_PAYEE_LEGACY]) {
      const r = selectPaymentOption(pr([entry(0)]), ctx({ allowedPayees: [p] }));
      expect(r.ok).toBe(true);
    }
  });

  it("mismatch -> payee_mismatch", () => {
    const r = rejected([entry(0)], { allowedPayees: ["0x1111111111111111111111111111111111111111"] });
    expect(r.reason).toBe("payee_mismatch");
  });

  it("pinning picks the matching entry from the full fixture", () => {
    const circle = selectPaymentOption(parseOk(EXA_FIXTURE), ctx({ allowedPayees: [EXA_PAYEE_CIRCLE.toLowerCase()] }));
    expect(circle.ok && circle.selected.index).toBe(6);
    const legacy = selectPaymentOption(parseOk(EXA_FIXTURE), ctx({ allowedPayees: [EXA_PAYEE_LEGACY.toLowerCase()] }));
    expect(legacy.ok && legacy.selected.index).toBe(0);
  });

  it("an empty allowedPayees list matches nothing", () => {
    expect(rejected([entry(0)], { allowedPayees: [] }).reason).toBe("payee_mismatch");
  });
});

describe("malformed PAYMENT-REQUIRED header", () => {
  const bad = (h: string | null | undefined) => {
    const r = parsePaymentRequired(h);
    expect(r.ok).toBe(false);
    return r as Extract<typeof r, { ok: false }>;
  };

  it("missing / empty", () => {
    expect(bad(null).reason).toBe("malformed_payment_required");
    expect(bad(undefined).reason).toBe("malformed_payment_required");
    expect(bad("").reason).toBe("malformed_payment_required");
  });

  it.each(["!!!not base64!!!", "abc", "ab=c", "YQ", "YQ=", "====", "a b c d", "YWJj\nZGVm", "YQ==YQ=="])(
    "non-base64 %j",
    (h) => {
      expect(bad(h).reason).toBe("malformed_payment_required");
    },
  );

  it("base64url alphabet is not accepted", () => {
    expect(bad(b64({ x402Version: 2, accepts: [{ a: "???>>>" }] }).replace(/\+/g, "-").replace(/\//g, "_") + "").reason).toBe(
      "malformed_payment_required",
    );
  });

  it("valid base64 of invalid JSON / non-JSON / invalid UTF-8", () => {
    expect(bad(b64("{not json")).detail).toMatch(/JSON/);
    expect(bad(b64("plain text")).detail).toMatch(/JSON/);
    expect(bad(Buffer.from([0xff, 0xfe, 0xfd, 0xfc]).toString("base64")).detail).toMatch(/UTF-8/);
  });

  it.each([1, 3, 0, "2", null, 2.5])("x402Version %j", (v) => {
    expect(bad(b64({ ...EXA_FIXTURE, x402Version: v })).reason).toBe("malformed_payment_required");
  });

  it("missing x402Version", () => {
    const { x402Version: _v, ...rest } = EXA_FIXTURE;
    expect(bad(b64(rest)).reason).toBe("malformed_payment_required");
  });

  it("empty / missing / non-array accepts", () => {
    expect(bad(b64({ ...EXA_FIXTURE, accepts: [] })).reason).toBe("malformed_payment_required");
    const { accepts: _a, ...rest } = EXA_FIXTURE;
    expect(bad(b64(rest)).reason).toBe("malformed_payment_required");
    expect(bad(b64({ ...EXA_FIXTURE, accepts: {} })).reason).toBe("malformed_payment_required");
    expect(bad(b64({ ...EXA_FIXTURE, accepts: "x" })).reason).toBe("malformed_payment_required");
  });

  it("too many accepts entries", () => {
    expect(bad(b64({ ...EXA_FIXTURE, accepts: Array.from({ length: 65 }, () => entry(0)) })).reason).toBe(
      "malformed_payment_required",
    );
  });

  it.each([null, [], 7, "x", true])("non-object root %j", (root) => {
    expect(bad(b64(root)).reason).toBe("malformed_payment_required");
  });

  it("oversized (> 64 KiB) header is rejected even when it is valid base64 of valid JSON", () => {
    const padded = paymentRequired([entry(0)], { filler: "x".repeat(MAX_HEADER_BYTES) });
    const header = b64(padded);
    expect(header.length).toBeGreaterThan(MAX_HEADER_BYTES);
    expect(bad(header).detail).toMatch(/oversized/);
    expect(bad("A".repeat(MAX_HEADER_BYTES + 4)).reason).toBe("malformed_payment_required");
  });

  it("a header just under the limit still parses", () => {
    const base = b64(paymentRequired([entry(0)], { filler: "" })).length;
    // base64 grows by 4/3; stay safely below 65536 chars
    const n = Math.floor(((MAX_HEADER_BYTES - 64 - base) * 3) / 4);
    const header = b64(paymentRequired([entry(0)], { filler: "x".repeat(n) }));
    expect(header.length).toBeLessThanOrEqual(MAX_HEADER_BYTES);
    expect(parsePaymentRequired(header).ok).toBe(true);
  });

  it("the full Exa fixture parses and keeps all 7 entries", () => {
    const r = parsePaymentRequired(b64(EXA_FIXTURE));
    expect(r.ok && r.value.accepts.length).toBe(7);
  });

  it("prototype-pollution style keys do not leak into results", () => {
    const hostile = '{"x402Version":2,"__proto__":{"polluted":true},"accepts":[{"__proto__":{"scheme":"exact"}}]}';
    const r = parsePaymentRequired(b64(hostile));
    expect(({} as any).polluted).toBeUndefined();
    if (r.ok) expect(selectPaymentOption(r.value, ctx()).ok).toBe(false);
  });
});

describe("PAYMENT-RESPONSE parsing never throws", () => {
  it("accepts a valid settlement and ignores garbage", () => {
    const ok = parsePaymentResponse(b64({ success: true, transaction: "0xabc", network: "eip155:8453" }));
    expect(ok?.success).toBe(true);
    for (const h of [null, undefined, "", "!!!", b64("nope"), b64({ success: "yes" }), b64([])]) {
      expect(parsePaymentResponse(h as any)).toBeNull();
    }
  });
});

// ---------------------------------------------------------------------------
// Audit round 1: resource binding, mandatory extensions, minimum signable TTL
// ---------------------------------------------------------------------------

describe("resource binding (resource.url must be on the origin we requested)", () => {
  const ORIGIN = "https://api.exa.ai";
  const parse = (obj: unknown, origin: string | undefined = ORIGIN) => parsePaymentRequired(b64(obj), origin);
  const failed = (obj: unknown, origin?: string) => {
    const r = parse(obj, origin);
    if (r.ok) throw new Error("expected rejection");
    return r;
  };

  it("the unmodified fixture (resource on https://api.exa.ai) is accepted for that origin", () => {
    expect(parse(EXA_FIXTURE).ok).toBe(true);
  });

  it.each([
    ["missing", undefined],
    ["null", null],
    ["a string", "https://api.exa.ai/search"],
    ["an empty object (no url)", {}],
    ["url not a string", { url: 42 }],
    ["url not absolute", { url: "/search" }],
    ["url unparseable", { url: "not a url" }],
  ])("resource %s -> rejected as malformed, nothing selectable", (_n, resource) => {
    const { resource: _drop, ...rest } = EXA_FIXTURE;
    const obj = resource === undefined ? rest : { ...rest, resource };
    expect(failed(obj).reason).toBe("malformed_payment_required");
    // ...and the origin check does not rescue it when no origin is supplied either
    expect(failed(obj, undefined).reason).toBe("malformed_payment_required");
  });

  it.each([
    ["different host", "https://evil.example/search"],
    ["sub-domain of the origin", "https://sub.api.exa.ai/search"],
    ["parent domain", "https://exa.ai/search"],
    ["scheme downgrade", "http://api.exa.ai/search"],
    ["other port", "https://api.exa.ai:8443/search"],
    ["userinfo trick (real host is evil.example)", "https://api.exa.ai@evil.example/search"],
    ["look-alike suffix", "https://api.exa.ai.evil.example/search"],
  ])("resource.url on %s -> origin_mismatch", (_n, url) => {
    const r = failed({ ...EXA_FIXTURE, resource: { ...EXA_FIXTURE.resource, url } });
    expect(r.reason).toBe("origin_mismatch");
  });

  it("same origin, any path / query is fine", () => {
    for (const url of ["https://api.exa.ai/", "https://api.exa.ai/contents?x=1#f", "https://API.EXA.AI/search"]) {
      expect(parse({ ...EXA_FIXTURE, resource: { ...EXA_FIXTURE.resource, url } }).ok, url).toBe(true);
    }
  });

  it("an explicit default port is the same origin", () => {
    const url = "https://api.exa.ai:443/search";
    expect(parse({ ...EXA_FIXTURE, resource: { ...EXA_FIXTURE.resource, url } }).ok).toBe(true);
  });
});

describe("mandatory extensions", () => {
  const withExt = (extensions: unknown) => ({ ...EXA_FIXTURE, extensions });
  const parse = (obj: unknown) => parsePaymentRequired(b64(obj), "https://api.exa.ai");

  it.each([
    ["info.required", { "payment-identifier": { info: { required: true } } }],
    ["top-level required", { "payment-identifier": { required: true } }],
    ["mandatory one among optional ones", { bazaar: { info: {} }, agentkit: { info: { version: "1" } }, "payment-identifier": { info: { required: true } } }],
  ])("%s -> unsupported_extension", (_n, extensions) => {
    const r = parse(withExt(extensions));
    expect(r.ok).toBe(false);
    expect(!r.ok && r.reason).toBe("unsupported_extension");
    expect(!r.ok && r.detail).toContain("payment-identifier");
  });

  it("the extension name in the detail is clipped and control characters are neutralised", () => {
    const r = parse(withExt({ ["x\n".repeat(100)]: { required: true } }));
    expect(!r.ok && r.reason).toBe("unsupported_extension");
    expect(!r.ok && r.detail).not.toMatch(/[\u0000-\u001f]/);
    expect(!r.ok && r.detail.length).toBeLessThan(120);
  });

  it.each([
    ["bazaar", { bazaar: { info: { input: { type: "http" } }, schema: {} } }],
    ["the Exa agentkit/SIWX challenge (as sent by the real server)", EXA_FIXTURE.extensions],
    ["agentkit explicitly optional", { agentkit: { info: { required: false } } }],
    ["required: false", { "payment-identifier": { required: false, info: { required: false } } }],
    ["non-object values", { weird: null, other: 7, list: [] }],
    ["empty map", {}],
  ])("optional extension(s) %s are ignored: parses and a payment option is still selectable", (_n, extensions) => {
    const r = parse(withExt(extensions));
    expect(r.ok).toBe(true);
    if (!r.ok) return;
    expect(selectPaymentOption(r.value, ctx()).ok).toBe(true);
  });

  it("an ignored extension is never echoed into PAYMENT-SIGNATURE", () => {
    const r = parse(withExt({ bazaar: { info: { secretish: "do-not-echo" } }, agentkit: { info: { nonce: "n0nce" } } }));
    if (!r.ok) throw new Error(r.detail);
    const sel = selectPaymentOption(r.value, ctx());
    if (!sel.ok) throw new Error(sel.detail);
    const text = Buffer.from(
      encodePaymentSignature({
        resource: r.value.resource,
        accepted: sel.selected.accepted,
        signature: `0x${"ab".repeat(65)}`,
        authorization: {
          from: "0x1111111111111111111111111111111111111111",
          to: sel.selected.payTo,
          value: sel.selected.amount,
          validAfter: sel.selected.validAfter,
          validBefore: sel.selected.validBefore,
          nonce: `0x${"cd".repeat(32)}`,
        },
      }),
      "base64",
    ).toString("utf8");
    expect(text).not.toMatch(/do-not-echo|n0nce|bazaar|agentkit|extensions/);
  });
});

describe("minimum effective TTL (the facilitator refuses < 6s of validity)", () => {
  const only = (maxTimeoutSeconds: unknown) => {
    const e = entry(0);
    e.maxTimeoutSeconds = maxTimeoutSeconds;
    return [e];
  };

  it.each([1, 2, 5])("maxTimeoutSeconds %i -> invalid_timeout (never signed)", (t) => {
    const r = rejected(only(t));
    expect(r.reason).toBe("invalid_timeout");
    expect(r.detail).toMatch(/below the 6s minimum/);
  });

  it("6 seconds is the smallest accepted value, and validBefore = now + 6", () => {
    const r = selectPaymentOption(pr(only(6)), ctx());
    if (!r.ok) throw new Error(r.detail);
    expect(r.selected.ttlSeconds).toBe(6);
    expect(r.selected.validBefore).toBe(BigInt(NOW + 6));
  });

  it("the minimum applies to the EFFECTIVE ttl: a policy.maxTtlSeconds below 6 rejects a generous upstream", () => {
    expect(rejected(only(60), { maxTtlSeconds: 5 }).reason).toBe("invalid_timeout");
    expect(rejected(only(3600), { maxTtlSeconds: 1 }).reason).toBe("invalid_timeout");
    const ok = selectPaymentOption(pr(only(60)), ctx({ maxTtlSeconds: 6 }));
    expect(ok.ok && ok.selected.ttlSeconds).toBe(6);
  });

  it("a too-short entry is skipped when a signable one is offered alongside it", () => {
    const short = entry(0);
    short.maxTimeoutSeconds = 5;
    short.amount = "1"; // cheapest, but not signable
    const r = selectPaymentOption(pr([short, entry(6)]), ctx());
    if (!r.ok) throw new Error(r.detail);
    expect(r.selected.index).toBe(1);
    expect(r.selected.amount).toBe(7000n);
  });
});
