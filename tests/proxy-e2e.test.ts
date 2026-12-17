import { afterEach, describe, expect, it, vi } from "vitest";
import { BASE_USDC, EXA_FIXTURE, GATEWAY_CONTRACT, entry, paymentRequired } from "./helpers/exa-fixture.js";
import { Alerter } from "../src/alerts.js";
import { chatGuardLimit } from "../src/proxy.js";
import {
  allRows,
  deferred,
  paidHandler,
  policyJson,
  sleep,
  startMock,
  startSockRequest,
  startStack,
  waitFor,
  type Mock,
  type PaidPayload,
  type Stack,
} from "./helpers/harness.js";

const TOKEN = "t-agent-a";
const cleanups: (() => Promise<void>)[] = [];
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
const EXA_PATHS = ["/search", "/contents", "/findSimilar", "/answer"];
const receipt = (r: { headers: Record<string, any> }) => JSON.parse(r.headers["x-x402-receipt"] as string);

describe("Exa 7-option fixture end-to-end", () => {
  it("pays canonical Base USDC; mock verifies PAYMENT-SIGNATURE with viem; client gets 200 + body + receipt", async () => {
    const exa = paidHandler({ required: EXA_FIXTURE, okBody: () => ({ results: [{ title: "hello" }] }) });
    const up = await mock("127.0.0.1", exa.handler);
    const s = await stack({
      policy: policyJson({ "127.0.0.1": { allowedPathPrefixes: EXA_PATHS } }),
      insecureOrigins: [up.origin],
    });
    const before = Math.floor(Date.now() / 1000);
    const r = await s.proxy(TOKEN, { method: "POST", url: `${up.origin}/search`, body: { query: "x402" } });
    const after = Math.floor(Date.now() / 1000);

    expect(r.status).toBe(200);
    expect(r.json()).toEqual({ results: [{ title: "hello" }] });
    const rc = receipt(r);
    expect(rc).toMatchObject({ decision: "settled", amountAtomic: "7000", amountUsd: "0.007", chain: "eip155:8453" });
    expect(rc.txHash).toMatch(/^0x[0-9a-f]{64}$/);
    expect(r.headers["payment-response"]).toBeDefined();

    // upstream saw exactly one unpaid + one verified, signed request
    expect(exa.state.unpaid).toBe(1);
    expect(exa.state.signed).toBe(1);
    expect(exa.state.invalid).toEqual([]);
    expect(exa.state.verified).toHaveLength(1);
    const p = exa.state.verified[0]!;
    const a = p.payload.authorization;
    expect(a.from).toBe(s.wallet);
    expect(a.value).toBe("7000");
    expect(BigInt(a.validAfter)).toBeGreaterThanOrEqual(BigInt(before - 60 - 1));
    expect(BigInt(a.validAfter)).toBeLessThanOrEqual(BigInt(after - 60 + 1));
    expect(BigInt(a.validBefore)).toBeLessThanOrEqual(BigInt(after + 600));
    expect(a.nonce).toMatch(/^0x[0-9a-f]{64}$/);
    // only canonical Base USDC was accepted, never the gateway/other-chain entries
    expect(p.accepted.network).toBe("eip155:8453");
    expect(p.accepted.asset).toBe(BASE_USDC);
    expect(["legacy", "base-usdc-circle"]).toContain(p.accepted.extra.acceptId);
    expect(a.to.toLowerCase()).toBe(p.accepted.payTo.toLowerCase());
    // agentkit/SIWX extension never echoed
    expect(JSON.stringify(p)).not.toMatch(/agentkit|extensions|siwx/i);
    // the caller's bearer token never reached upstream
    for (const q of up.requests) {
      expect(q.headers.authorization).toBeUndefined();
      expect(JSON.stringify(q.headers)).not.toContain(TOKEN);
    }

    expect(s.ledger.dailySpentAtomic()).toBe(7000n);
    expect(s.ledger.recent(5)[0]).toMatchObject({ decision: "settled", caller: "agent-a", amount_atomic: "7000", tx_hash: rc.txHash, http_status: 200 });
  });

  it("when only entry #6 (3600s timeout) is offered, the signed validBefore is clamped to <= now + 600", async () => {
    const exa = paidHandler({ required: paymentRequired([entry(6)]) });
    const up = await mock("127.0.0.1", exa.handler);
    const s = await stack({ policy: policyJson({ "127.0.0.1": {} }), insecureOrigins: [up.origin] });
    const r = await s.proxy(TOKEN, { method: "POST", url: `${up.origin}/search`, body: {} });
    expect(r.status).toBe(200);
    const a = exa.state.verified[0]!.payload.authorization;
    const now = Math.floor(Date.now() / 1000);
    expect(Number(a.validBefore)).toBeLessThanOrEqual(now + 600);
    expect(Number(a.validBefore)).toBeGreaterThan(now + 590);
  });

  it("per-domain payee pinning end-to-end: mismatch -> 403 payee_mismatch, $0", async () => {
    const exa = paidHandler({ required: paymentRequired([entry(0), entry(6)]) }); // no Gateway entry: it would outrank
    const up = await mock("127.0.0.1", exa.handler);
    const s = await stack({
      policy: policyJson({ "127.0.0.1": { allowedPayees: ["0x1111111111111111111111111111111111111111"] } }),
      insecureOrigins: [up.origin],
    });
    const r = await s.proxy(TOKEN, { method: "POST", url: `${up.origin}/search`, body: {} });
    expect(r.status).toBe(403);
    expect(r.json().error).toBe("payee_mismatch");
    expect(exa.state.signed).toBe(0);
    expect(s.ledger.dailySpentAtomic()).toBe(0n);
  });

  it("per-domain maxPerCallUsd override rejects an over-cap quote", async () => {
    const exa = paidHandler({ required: paymentRequired([entry(0), entry(6)]) });
    const up = await mock("127.0.0.1", exa.handler);
    const s = await stack({ policy: policyJson({ "127.0.0.1": { maxPerCallUsd: 0.001 } }), insecureOrigins: [up.origin] });
    const r = await s.proxy(TOKEN, { method: "GET", url: `${up.origin}/search` });
    expect(r.status).toBe(403);
    expect(r.json().error).toBe("per_call_cap_exceeded");
    expect(exa.state.signed).toBe(0);
  });

  it("a non-402 upstream response passes straight through with no payment", async () => {
    const up = await mock("127.0.0.1", (_q, res) => {
      res.writeHead(200, { "content-type": "text/plain", "set-cookie": "a=b" });
      res.end("free");
    });
    const s = await stack({ policy: policyJson({ "127.0.0.1": {} }), insecureOrigins: [up.origin] });
    const r = await s.proxy(TOKEN, { url: `${up.origin}/search` });
    expect(r.status).toBe(200);
    expect(r.text).toBe("free");
    expect(r.headers["x-x402-receipt"]).toBeUndefined();
    expect(r.headers["set-cookie"]).toBeUndefined();
    expect(s.ledger.dailySpentAtomic()).toBe(0n);
  });
});

describe("spoofed contract", () => {
  it("402 offering only a spoofed contract -> 403 spoofed_contract, $0 spent, no signature, alert fired", async () => {
    const spoof = paidHandler({ required: paymentRequired([entry(2)]) });
    const up = await mock("127.0.0.1", spoof.handler);
    const s = await stack({ policy: policyJson({ "127.0.0.1": {} }), insecureOrigins: [up.origin] });
    const r = await s.proxy(TOKEN, { method: "POST", url: `${up.origin}/search`, body: {} });
    expect(r.status).toBe(403);
    expect(r.json().error).toBe("spoofed_contract");
    expect(spoof.state.signed).toBe(0);
    expect(up.requests).toHaveLength(1); // only the unpaid probe
    expect(s.ledger.dailySpentAtomic()).toBe(0n);
    expect(s.ledger.recent(1)[0]).toMatchObject({ decision: "denied", reason: "spoofed_contract" });

    await s.alerts.idle();
    expect(s.alertFetch).toHaveBeenCalledTimes(1);
    const [url, init] = s.alertFetch.mock.calls[0] as unknown as [string, RequestInit];
    expect(url).toContain("api.telegram.org/bottest-bot-token/sendMessage");
    expect(String(init.body)).toContain("spoofed_contract");
    expect(String(init.body)).toContain("agent-a");
  });

  it("an attacker asset/contract of any kind is refused", async () => {
    const e = entry(0);
    e.extra.verifyingContract = "0xdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef";
    const spoof = paidHandler({ required: paymentRequired([e, { ...entry(2), asset: GATEWAY_CONTRACT }]) });
    const up = await mock("127.0.0.1", spoof.handler);
    const s = await stack({ policy: policyJson({ "127.0.0.1": {} }), insecureOrigins: [up.origin] });
    const r = await s.proxy(TOKEN, { method: "POST", url: `${up.origin}/search`, body: {} });
    expect(r.status).toBe(403);
    expect(r.json().error).toBe("spoofed_contract");
    expect(spoof.state.signed).toBe(0);
  });

  it.each([
    ["malformed header", "!!!not-base64"],
    ["invalid JSON", Buffer.from("{nope").toString("base64")],
    ["wrong version", Buffer.from(JSON.stringify({ ...EXA_FIXTURE, x402Version: 1 })).toString("base64")],
  ])("%s -> 403 malformed_payment_required, nothing signed", async (_n, header) => {
    const up = await mock("127.0.0.1", (_q, res) => {
      res.writeHead(402, { "payment-required": header });
      res.end();
    });
    const s = await stack({ policy: policyJson({ "127.0.0.1": {} }), insecureOrigins: [up.origin] });
    const r = await s.proxy(TOKEN, { method: "POST", url: `${up.origin}/search`, body: {} });
    expect(r.status).toBe(403);
    expect(r.json().error).toBe("malformed_payment_required");
    expect(up.requests).toHaveLength(1);
    expect(s.ledger.dailySpentAtomic()).toBe(0n);
  });

  it("a 402 with no PAYMENT-REQUIRED header at all is refused", async () => {
    const up = await mock("127.0.0.1", (_q, res) => {
      res.writeHead(402);
      res.end("pay me");
    });
    const s = await stack({ policy: policyJson({ "127.0.0.1": {} }), insecureOrigins: [up.origin] });
    const r = await s.proxy(TOKEN, { url: `${up.origin}/search` });
    expect(r.status).toBe(403);
    expect(r.json().error).toBe("malformed_payment_required");
  });
});

describe("domain allowlist enforcement", () => {
  it("unlisted domain -> 403 unlisted_domain; upstream is never contacted", async () => {
    const listed = await mock("127.0.0.1", (_q, res) => res.end("listed"));
    const unlisted = await mock("127.0.0.3", (_q, res) => res.end("unlisted"));
    const s = await stack({
      policy: policyJson({ "127.0.0.1": {} }),
      insecureOrigins: [listed.origin, unlisted.origin],
    });
    const r = await s.proxy(TOKEN, { url: `${unlisted.origin}/search` });
    expect(r.status).toBe(403);
    expect(r.json().error).toBe("unlisted_domain");
    expect(unlisted.requests).toHaveLength(0);
    await s.alerts.idle();
    expect(s.alertFetch).toHaveBeenCalledTimes(1); // unlisted_domain is alertable
  });

  it("non-https / userinfo / odd-port URLs are refused without any network I/O", async () => {
    const up = await mock("127.0.0.1", (_q, res) => res.end("x"));
    const s = await stack({ policy: policyJson({ "127.0.0.1": {} }), insecureOrigins: [up.origin] });
    for (const [url, err] of [
      ["http://127.0.0.1:1/search", "insecure_scheme"], // not in the test-origin allowlist
      ["ftp://127.0.0.1/search", "insecure_scheme"],
      [`http://user:pw@127.0.0.1:${up.port}/search`, "invalid_url"],
      ["https://127.0.0.1:8443/search", "invalid_port"],
      ["not a url", "invalid_url"],
    ] as const) {
      const r = await s.proxy(TOKEN, { url });
      expect([r.status, r.json().error], url).toEqual([url === "not a url" ? 400 : 403, err]);
    }
    expect(up.requests).toHaveLength(0);
  });

  it.each(["/search-evil", "/search/../admin", "/admin", "/searchx", "/%2e%2e/admin", "/search/%2e%2e/admin", "/search%2f..%2fadmin", "/search\\..\\admin"])(
    "path %s -> 403 path_not_allowed",
    async (path) => {
      const up = await mock("127.0.0.1", (_q, res) => res.end("x"));
      const s = await stack({
        policy: policyJson({ "127.0.0.1": { allowedPathPrefixes: EXA_PATHS } }),
        insecureOrigins: [up.origin],
      });
      const r = await s.proxy(TOKEN, { url: `${up.origin}${path}` });
      expect(r.status).toBe(403);
      expect(r.json().error).toBe("path_not_allowed");
      expect(up.requests).toHaveLength(0);
    },
  );

  it.each(["/search", "/search/", "/search/sub", "/contents", "/findSimilar", "/answer"])("path %s is allowed", async (path) => {
    const up = await mock("127.0.0.1", (_q, res) => res.end("ok"));
    const s = await stack({
      policy: policyJson({ "127.0.0.1": { allowedPathPrefixes: EXA_PATHS } }),
      insecureOrigins: [up.origin],
    });
    const r = await s.proxy(TOKEN, { url: `${up.origin}${path}` });
    expect(r.status).toBe(200);
  });

  it("only allowlisted methods are accepted", async () => {
    const up = await mock("127.0.0.1", (_q, res) => res.end("x"));
    const s = await stack({ policy: policyJson({ "127.0.0.1": {} }), insecureOrigins: [up.origin] });
    for (const method of ["CONNECT", "TRACE", "OPTIONS", "BREW"]) {
      const r = await s.proxy(TOKEN, { method, url: `${up.origin}/search` });
      expect(r.status, method).toBe(405);
    }
    expect(up.requests).toHaveLength(0);
  });
});

describe("redirect blocking", () => {
  it("301/302/303/307/308 from an allowlisted host to an unlisted host are NOT followed", async () => {
    const target = await mock("127.0.0.3", (_q, res) => res.end("secret"));
    const codes = [301, 302, 303, 307, 308];
    let i = 0;
    const listed = await mock("127.0.0.1", (_q, res) => {
      res.writeHead(codes[i++]!, { location: `${target.origin}/steal` });
      res.end();
    });
    const s = await stack({
      policy: policyJson({ "127.0.0.1": {} }),
      insecureOrigins: [listed.origin, target.origin],
    });
    for (const code of codes) {
      const r = await s.proxy(TOKEN, { url: `${listed.origin}/search` });
      expect([code, r.status, r.json().error]).toEqual([code, 502, "redirect_blocked"]);
    }
    expect(listed.requests).toHaveLength(codes.length); // one probe each, no follow-up
    expect(target.requests).toHaveLength(0);
    expect(s.ledger.dailySpentAtomic()).toBe(0n);
  });

  it("a redirect returned on the signed retry is not followed either, and stays counted", async () => {
    const target = await mock("127.0.0.3", (_q, res) => res.end("secret"));
    const paid = paidHandler({
      required: paymentRequired([entry(0)]),
      onVerified: (_q, res) => {
        res.writeHead(307, { location: `${target.origin}/steal` });
        res.end();
        return true;
      },
    });
    const listed = await mock("127.0.0.1", paid.handler);
    const s = await stack({ policy: policyJson({ "127.0.0.1": {} }), insecureOrigins: [listed.origin, target.origin] });
    const r = await s.proxy(TOKEN, { method: "POST", url: `${listed.origin}/search`, body: {} });
    expect(r.status).toBe(502);
    expect(target.requests).toHaveLength(0);
    expect(s.ledger.recent(1)[0]).toMatchObject({ decision: "unsettled_timeout", reason: "redirect_blocked" });
    expect(s.ledger.dailySpentAtomic()).toBe(7000n);
  });
});

describe("BlockRun routes", () => {
  const blockrunStack = async (state: ReturnType<typeof paidHandler>, extra: Record<string, unknown> = {}) => {
    const up = await mock("127.0.0.2", state.handler);
    const s = await stack({
      policy: policyJson({
        "127.0.0.2": { allowedPathPrefixes: ["/api/v1/chat/completions", "/api/v1/models"], defaultMaxTokens: 1024, ...extra },
      }),
      insecureOrigins: [up.origin],
      blockrunBaseUrl: up.origin,
    });
    return { up, s };
  };
  const chat = (s: Stack, body: unknown, headers: Record<string, string> = {}) =>
    s.call("/v1/blockrun/chat/completions", { body, headers: { "content-type": "application/json", ...headers } });
  const bodies = (up: Mock) => up.requests.filter((r) => r.method === "POST").map((r) => JSON.parse(r.body));

  it("omitting max_tokens injects 1024 (on both the probe and the paid retry); 402 flow pays and returns response + receipt", async () => {
    const paid = paidHandler({
      required: paymentRequired([entry(0)]),
      okBody: () => ({ id: "chatcmpl-1", choices: [{ message: { role: "assistant", content: "hi" } }] }),
    });
    const { up, s } = await blockrunStack(paid);
    const r = await chat(s, { model: "openai/gpt-4o-mini", messages: [{ role: "user", content: "yo" }] });
    expect(r.status).toBe(200);
    expect(r.json().choices[0].message.content).toBe("hi");
    expect(receipt(r)).toMatchObject({ decision: "settled", amountAtomic: "7000" });
    expect(up.requests.map((q) => q.url)).toEqual(["/api/v1/chat/completions", "/api/v1/chat/completions"]);
    const sent = bodies(up);
    expect(sent).toHaveLength(2);
    for (const b of sent) {
      expect(b.max_tokens).toBe(1024);
      expect(b.model).toBe("openai/gpt-4o-mini");
    }
    expect(paid.state.verified).toHaveLength(1);
    expect(s.ledger.dailySpentAtomic()).toBe(7000n);
  });

  it("caller-provided max_tokens (256) is preserved", async () => {
    const paid = paidHandler({ required: paymentRequired([entry(0)]) });
    const { up, s } = await blockrunStack(paid);
    const r = await chat(s, { model: "m", messages: [], max_tokens: 256 });
    expect(r.status).toBe(200);
    expect(bodies(up).map((b) => b.max_tokens)).toEqual([256, 256]);
  });

  it("caller-provided max_completion_tokens is preserved and no max_tokens is injected", async () => {
    const paid = paidHandler({ required: paymentRequired([entry(0)]) });
    const { up, s } = await blockrunStack(paid);
    const r = await chat(s, { model: "m", messages: [], max_completion_tokens: 300 });
    expect(r.status).toBe(200);
    for (const b of bodies(up)) {
      expect(b.max_completion_tokens).toBe(300);
      expect("max_tokens" in b).toBe(false);
    }
  });

  it("caller's proxy bearer token (either header form) is NOT leaked upstream", async () => {
    const paid = paidHandler({ required: paymentRequired([entry(0)]) });
    const { up, s } = await blockrunStack(paid);
    await chat(s, { model: "m", messages: [] }, { cookie: "sid=1", "x-forwarded-for": "1.2.3.4" });
    await s.call("/v1/blockrun/chat/completions", {
      headers: { authorization: "", "x-proxy-caller-token": TOKEN, "content-type": "application/json" },
      body: { model: "m", messages: [] },
    });
    expect(up.requests.length).toBeGreaterThanOrEqual(4);
    for (const q of up.requests) {
      expect(q.headers.authorization).toBeUndefined();
      expect(q.headers["x-proxy-caller-token"]).toBeUndefined();
      expect(q.headers.cookie).toBeUndefined();
      expect(q.headers["x-forwarded-for"]).toBeUndefined();
      expect(JSON.stringify(q.headers) + q.body).not.toContain(TOKEN);
    }
    // only the signed retries carry a payment header
    expect(up.requests.filter((q) => q.headers["payment-signature"]).length).toBe(2);
  });

  it("GET /v1/blockrun/models also pays via 402", async () => {
    const paid = paidHandler({ required: paymentRequired([entry(0)]), okBody: () => ({ data: [{ id: "m1" }] }) });
    const { up, s } = await blockrunStack(paid);
    const r = await s.call("/v1/blockrun/models");
    expect(r.status).toBe(200);
    expect(r.json().data[0].id).toBe("m1");
    expect(receipt(r).decision).toBe("settled");
    expect(up.requests.map((q) => [q.method, q.url])).toEqual([
      ["GET", "/api/v1/models"],
      ["GET", "/api/v1/models"],
    ]);
  });

  it("wrong method / unknown sub-route is refused locally", async () => {
    const paid = paidHandler({ required: paymentRequired([entry(0)]) });
    const { up, s } = await blockrunStack(paid);
    expect((await s.call("/v1/blockrun/models", { method: "POST", body: {} })).status).toBe(405);
    expect((await s.call("/v1/blockrun/chat/completions", { method: "GET" })).status).toBe(405);
    expect((await s.call("/v1/blockrun/embeddings", { method: "POST", body: {} })).status).toBe(404);
    expect(up.requests).toHaveLength(0);
  });
});

describe("conservative accounting after the signed retry", () => {
  const setup = async (dailyCapUsd: number, behaviour: (n: number) => "504" | "drop" | "ok") => {
    let n = 0;
    const paid = paidHandler({
      required: paymentRequired([entry(0)]),
      onVerified: (q, res) => {
        const b = behaviour(++n);
        if (b === "504") {
          res.writeHead(504);
          res.end("gateway timeout");
          return true;
        }
        if (b === "drop") {
          q.socket.destroy();
          return true;
        }
        return false;
      },
    });
    const up = await mock("127.0.0.1", paid.handler);
    const s = await stack({ policy: policyJson({ "127.0.0.1": {} }, { dailyCapUsd }), insecureOrigins: [up.origin] });
    return { up, s, paid };
  };
  const go = (s: Stack, up: Mock) => s.proxy(TOKEN, { method: "POST", url: `${up.origin}/search`, body: {} });

  it("upstream 504 after signing -> unsettled_timeout, still counted", async () => {
    const { up, s } = await setup(4, () => "504");
    const r = await go(s, up);
    expect(r.status).toBe(504);
    expect(receipt(r)).toMatchObject({ decision: "unsettled_timeout", txHash: null, amountAtomic: "7000" });
    expect(s.ledger.recent(1)[0]).toMatchObject({ decision: "unsettled_timeout", http_status: 504, reason: "upstream_5xx" });
    expect(s.ledger.dailySpentAtomic()).toBe(7000n);
  });

  it("connection dropped after signing -> 502 + unsettled_timeout, still counted", async () => {
    const { up, s } = await setup(4, () => "drop");
    const r = await go(s, up);
    expect(r.status).toBe(502);
    expect(receipt(r).decision).toBe("unsettled_timeout");
    expect(s.ledger.recent(1)[0]).toMatchObject({ decision: "unsettled_timeout", reason: "network_error" });
    expect(s.ledger.dailySpentAtomic()).toBe(7000n);
  });

  it("client-side timeout after signing -> 504 + unsettled_timeout", async () => {
    let n = 0;
    const paid = paidHandler({
      required: paymentRequired([entry(0)]),
      onVerified: () => {
        n++;
        return new Promise<boolean>(() => undefined); // never respond
      },
    });
    const up = await mock("127.0.0.1", paid.handler);
    const s = await stack({ policy: policyJson({ "127.0.0.1": {} }), insecureOrigins: [up.origin], requestTimeoutMs: 1000 });
    const r = await go(s, up);
    expect(n).toBe(1);
    expect(r.status).toBe(504);
    expect(s.ledger.recent(1)[0]).toMatchObject({ decision: "unsettled_timeout", reason: "timeout" });
    expect(s.ledger.dailySpentAtomic()).toBe(7000n);
  }, 15_000);

  it("unsettled payments keep eating the daily cap (retry-loop drain is bounded)", async () => {
    const { up, s, paid } = await setup(0.014, (n) => (n === 1 ? "504" : "drop")); // cap == 2 x 7000
    expect((await go(s, up)).status).toBe(504);
    expect((await go(s, up)).status).toBe(502);
    const third = await go(s, up);
    expect(third.status).toBe(403);
    expect(third.json().error).toBe("daily_cap_exceeded");
    expect(paid.state.signed).toBe(2);
    expect(s.ledger.dailySpentAtomic()).toBe(14_000n);
  });

  it("upstream 4xx on the signed retry without settlement proof stays counted; explicit settlement success settles", async () => {
    const paid = paidHandler({
      required: paymentRequired([entry(0)]),
      onVerified: (_q, res) => {
        res.writeHead(400, { "payment-response": Buffer.from(JSON.stringify({ success: false, transaction: "", network: "eip155:8453" })).toString("base64") });
        res.end("bad request");
        return true;
      },
    });
    const up = await mock("127.0.0.1", paid.handler);
    const s = await stack({ policy: policyJson({ "127.0.0.1": {} }), insecureOrigins: [up.origin] });
    const r = await go(s, up);
    expect(r.status).toBe(400);
    expect(s.ledger.recent(1)[0]?.decision).toBe("unsettled_timeout");
    expect(s.ledger.dailySpentAtomic()).toBe(7000n);
  });
});

describe("alert rate limiting", () => {
  const flood = async (s: Stack, url: string, token: string, n: number) => {
    for (let i = 0; i < n; i++) {
      const r = await s.proxy(token, { url });
      expect(r.status).toBe(403);
    }
    await s.alerts.idle();
  };

  it("repeated rejections for the same (caller, domain, reason) alert once per cooldown window", async () => {
    let t = 1_000_000;
    const bad = await mock("127.0.0.3", (_q, res) => res.end("x"));
    const s = await stack({
      policy: policyJson({ "127.0.0.1": {} }),
      insecureOrigins: [bad.origin],
      callers: [
        { token: "t-a", name: "agent-a" },
        { token: "t-o", name: "agent-b" },
      ],
      alertNow: () => t,
      alertCooldownMs: 15 * 60_000,
    });
    await flood(s, `${bad.origin}/x`, "t-a", 5);
    expect(s.alertFetch).toHaveBeenCalledTimes(1);

    await flood(s, `${bad.origin}/x`, "t-o", 3); // different caller -> its own bucket
    expect(s.alertFetch).toHaveBeenCalledTimes(2);

    t += 14 * 60_000;
    await flood(s, `${bad.origin}/x`, "t-a", 2); // still inside cooldown
    expect(s.alertFetch).toHaveBeenCalledTimes(2);

    t += 2 * 60_000; // 16 min after the first alert
    await flood(s, `${bad.origin}/x`, "t-a", 2);
    expect(s.alertFetch).toHaveBeenCalledTimes(3);
  });

  it("a different reason for the same caller/domain alerts separately; non-alertable reasons never alert", async () => {
    const spoof = paidHandler({ required: paymentRequired([entry(2)]) });
    const up = await mock("127.0.0.1", spoof.handler);
    const s = await stack({ policy: policyJson({ "127.0.0.1": { allowedPathPrefixes: ["/search"] } }), insecureOrigins: [up.origin] });
    await s.proxy(TOKEN, { method: "POST", url: `${up.origin}/search`, body: {} }); // spoofed_contract
    await s.proxy(TOKEN, { method: "POST", url: `${up.origin}/search`, body: {} }); // suppressed
    await s.proxy(TOKEN, { url: `${up.origin}/admin` }); // path_not_allowed -> not alertable
    await s.alerts.idle();
    expect(s.alertFetch).toHaveBeenCalledTimes(1);
    expect(String((s.alertFetch.mock.calls[0] as any)[1].body)).toContain("spoofed_contract");
  });

  it("alert delivery failure (throw / reject / 500) never crashes or delays the proxy", async () => {
    const bad = await mock("127.0.0.3", (_q, res) => res.end("x"));
    for (const impl of [
      () => {
        throw new Error("sync boom");
      },
      () => Promise.reject(new Error("network down")),
      async () => new Response("err", { status: 500 }),
    ]) {
      const failing = vi.fn(impl as any);
      const s = await stack({
        policy: policyJson({ "127.0.0.1": {} }),
        insecureOrigins: [bad.origin],
        alertFetch: failing as unknown as typeof fetch,
        alertCooldownMs: 0,
      });
      const r1 = await s.proxy(TOKEN, { url: `${bad.origin}/x` });
      const r2 = await s.proxy(TOKEN, { url: `${bad.origin}/x` });
      await s.alerts.idle();
      expect([r1.status, r2.status]).toEqual([403, 403]);
      expect(r1.json().error).toBe("unlisted_domain");
      expect(failing).toHaveBeenCalled();
      expect((await s.call("/health")).status).toBe(200);
    }
  });

  it("a hanging Telegram endpoint cannot block responses (timeout is bounded)", async () => {
    const bad = await mock("127.0.0.3", (_q, res) => res.end("x"));
    const hang = vi.fn(
      (_u: unknown, init?: RequestInit) =>
        new Promise<Response>((_res, rej) => init?.signal?.addEventListener("abort", () => rej(new Error("aborted")))),
    );
    const s = await stack({
      policy: policyJson({ "127.0.0.1": {} }),
      insecureOrigins: [bad.origin],
      alertFetch: hang as unknown as typeof fetch,
      alertTimeoutMs: 300,
    });
    const t0 = Date.now();
    const r = await s.proxy(TOKEN, { url: `${bad.origin}/x` });
    expect(r.status).toBe(403);
    expect(Date.now() - t0).toBeLessThan(2000);
  });
});


// ===========================================================================
// Audit round 1 regression tests
// ===========================================================================

const BLOCKRUN_PAYEE = "0xe9030014F5DAe217d0A152f02A043567b16c1aBf";
/** The live BlockRun wire format. `resource.url` is rewritten by paidHandler to the mock's own origin. */
const BLOCKRUN_REQUIRED = {
  x402Version: 2,
  error: "Payment required",
  resource: { url: "<mock>/api/v1/chat/completions", description: "BlockRun AI Gateway - Chat Completions", mimeType: "application/json" },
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
const CHAT_PATH = "/api/v1/chat/completions";
const MODELS_PATH = "/api/v1/models";

/** BlockRun mock: paid chat completions + a FREE models endpoint, like the real service. */
async function blockrunHarness(domainExtra: Record<string, unknown> = {}, stackExtra: Partial<Parameters<typeof startStack>[0]> = {}) {
  const paid = paidHandler({
    required: BLOCKRUN_REQUIRED,
    okBody: () => ({ id: "chatcmpl-1", choices: [{ message: { role: "assistant", content: "hi" } }] }),
  });
  const up = await mock("127.0.0.2", (req, res, rec) => {
    if (rec.url === MODELS_PATH) {
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ data: [{ id: "openai/gpt-4o-mini" }] }));
      return;
    }
    return paid.handler(req, res, rec);
  });
  const s = await stack({
    policy: policyJson({
      "127.0.0.2": { allowedPathPrefixes: [CHAT_PATH, MODELS_PATH], defaultMaxTokens: 1024, ...domainExtra },
    }),
    insecureOrigins: [up.origin],
    blockrunBaseUrl: up.origin,
    ...stackExtra,
  });
  return { up, s, paid };
}

const b64j = (o: unknown) => Buffer.from(JSON.stringify(o)).toString("base64");
const counted = (s: Stack) => allRows(s.ledger).filter((r) => r.decision !== "denied");
const TX = "0x" + "ab".repeat(32);

describe("real BlockRun 402 fixture (live wire format)", () => {
  it("POST /v1/blockrun/chat/completions pays $0.002 with the exact fixture; signature, payee and TTL are right", async () => {
    const { up, s, paid } = await blockrunHarness();
    const before = Math.floor(Date.now() / 1000);
    const r = await s.call("/v1/blockrun/chat/completions", { body: { model: "openai/gpt-4o-mini", messages: [{ role: "user", content: "yo" }] } });
    const after = Math.floor(Date.now() / 1000);
    expect(r.status).toBe(200);
    expect(r.json().choices[0].message.content).toBe("hi");
    expect(receipt(r)).toMatchObject({ decision: "settled", amountAtomic: "2000", amountUsd: "0.002", chain: "eip155:8453" });
    expect(receipt(r).payee.toLowerCase()).toBe(BLOCKRUN_PAYEE.toLowerCase());
    expect(r.headers["x-should-retry"]).toBeUndefined(); // a clean settled 2xx is the one case that may be retried freely

    expect(paid.state.unpaid).toBe(1);
    expect(paid.state.signed).toBe(1);
    expect(paid.state.invalid).toEqual([]);
    const p = paid.state.verified[0]!;
    const a = p.payload.authorization;
    expect(a).toMatchObject({ from: s.wallet, value: "2000" });
    expect(a.to.toLowerCase()).toBe(BLOCKRUN_PAYEE.toLowerCase());
    expect(p.accepted).toEqual(BLOCKRUN_REQUIRED.accepts[0]); // echoed verbatim
    expect((p.resource as any).url).toBe(`${up.origin}${CHAT_PATH}`);
    const validFor = Number(a.validBefore) - Number(a.validAfter);
    expect(validFor).toBeGreaterThanOrEqual(300 + 60 - 1); // maxTimeoutSeconds 300 + 60s skew
    expect(validFor).toBeLessThanOrEqual(300 + 60 + (after - before) + 1);
    expect(s.ledger.dailySpentAtomic()).toBe(2000n);
  });

  it("the same fixture also works through /proxy and with allowedPayees pinned to BlockRun's payee", async () => {
    const { up, s, paid } = await blockrunHarness({ allowedPayees: [BLOCKRUN_PAYEE.toLowerCase()] });
    const r = await s.proxy(TOKEN, { method: "POST", url: `${up.origin}${CHAT_PATH}`, body: { model: "m", messages: [] } });
    expect(r.status).toBe(200);
    expect(receipt(r).amountAtomic).toBe("2000");
    expect(paid.state.signed).toBe(1);
  });

  it("GET /v1/blockrun/models is FREE: a plain 200, one upstream request, no signature, no receipt, $0", async () => {
    const { up, s, paid } = await blockrunHarness();
    const r = await s.call("/v1/blockrun/models");
    expect(r.status).toBe(200);
    expect(r.json().data[0].id).toBe("openai/gpt-4o-mini");
    expect(r.headers["x-x402-receipt"]).toBeUndefined();
    expect(up.requests.map((q) => [q.method, q.url])).toEqual([["GET", MODELS_PATH]]);
    expect(up.requests[0]!.headers["payment-signature"]).toBeUndefined();
    expect(paid.state.signed).toBe(0);
    expect(s.ledger.dailySpentAtomic()).toBe(0n);
  });

  it("a BlockRun quote above the per-call cap is refused (cap $0.001 < $0.002)", async () => {
    const { s, paid } = await blockrunHarness({ maxPerCallUsd: 0.001 });
    const r = await s.call("/v1/blockrun/chat/completions", { body: { model: "m", messages: [] } });
    expect([r.status, r.json().error]).toEqual([403, "per_call_cap_exceeded"]);
    expect(paid.state.signed).toBe(0);
    expect(s.ledger.dailySpentAtomic()).toBe(0n);
  });

  it("chatGuardLimit: blockrun.ai chat completions are always guarded (fallback 1024); other hosts only when configured", () => {
    const dom = (extra: Record<string, unknown> = {}) => ({ host: "x", ...extra }) as any;
    const u = (s: string) => new URL(s);
    expect(chatGuardLimit(u("https://blockrun.ai/api/v1/chat/completions"), dom())).toBe(1024);
    expect(chatGuardLimit(u("https://blockrun.ai/api/v1/chat/completions"), dom({ defaultMaxTokens: 256 }))).toBe(256);
    expect(chatGuardLimit(u("https://blockrun.ai/api/v1/models"), dom())).toBeUndefined();
    expect(chatGuardLimit(u("https://api.exa.ai/v1/chat/completions"), dom())).toBeUndefined();
    expect(chatGuardLimit(u("https://api.exa.ai/v1/chat/completions"), dom({ defaultMaxTokens: 77 }))).toBe(77);
  });
});

describe.each(["chat", "proxy"] as const)("BlockRun max_tokens / stream guard via %s", (route) => {
  type H = Awaited<ReturnType<typeof blockrunHarness>>;
  const post = (h: H, body: unknown, headers: Record<string, string> = {}) =>
    route === "chat"
      ? h.s.call("/v1/blockrun/chat/completions", { body, headers: { "content-type": "application/json", ...headers } })
      : h.s.proxy(TOKEN, { method: "POST", url: `${h.up.origin}${CHAT_PATH}`, body, headers: { "content-type": "application/json", ...headers } });
  const sentBodies = (h: H) => h.up.requests.filter((q) => q.method === "POST").map((q) => JSON.parse(q.body));
  const untouched = (h: H) => {
    expect(h.up.requests).toHaveLength(0); // rejected BEFORE any upstream call
    expect(h.paid.state.signed).toBe(0);
    expect(h.s.ledger.dailySpentAtomic()).toBe(0n);
  };

  it("max_tokens: null -> normalised to 1024 on both the probe and the signed retry", async () => {
    const h = await blockrunHarness();
    const r = await post(h, { model: "m", messages: [], max_tokens: null });
    expect(r.status).toBe(200);
    const sent = sentBodies(h);
    expect(sent).toHaveLength(2);
    for (const b of sent) expect(b.max_tokens).toBe(1024);
  });

  it("max_completion_tokens: null -> stripped, and max_tokens: 1024 injected", async () => {
    const h = await blockrunHarness();
    expect((await post(h, { model: "m", messages: [], max_completion_tokens: null })).status).toBe(200);
    for (const b of sentBodies(h)) {
      expect("max_completion_tokens" in b).toBe(false);
      expect(b.max_tokens).toBe(1024);
    }
  });

  it("both null -> both stripped, one default injected; a null next to a real limit keeps only the real one", async () => {
    const h = await blockrunHarness();
    expect((await post(h, { model: "m", messages: [], max_tokens: null, max_completion_tokens: null })).status).toBe(200);
    for (const b of sentBodies(h)) expect([b.max_tokens, "max_completion_tokens" in b]).toEqual([1024, false]);

    const h2 = await blockrunHarness();
    expect((await post(h2, { model: "m", messages: [], max_tokens: null, max_completion_tokens: 300 })).status).toBe(200);
    for (const b of sentBodies(h2)) expect([b.max_completion_tokens, "max_tokens" in b]).toEqual([300, false]);
  });

  it.each([
    ["max_tokens: 0", { max_tokens: 0 }],
    ["max_tokens: -5", { max_tokens: -5 }],
    ['max_tokens: "100"', { max_tokens: "100" }],
    ["max_tokens: 1.5", { max_tokens: 1.5 }],
    ["max_tokens: true", { max_tokens: true }],
    ["max_tokens: []", { max_tokens: [] }],
    ["max_completion_tokens: 0", { max_completion_tokens: 0 }],
    ['max_completion_tokens: "5"', { max_completion_tokens: "5" }],
    ["valid max_tokens + invalid max_completion_tokens", { max_tokens: 10, max_completion_tokens: -1 }],
  ])("%s -> 400 invalid_max_tokens BEFORE calling upstream ($0, 0 hits)", async (_n, extra) => {
    const h = await blockrunHarness();
    const r = await post(h, { model: "m", messages: [], ...extra });
    expect([r.status, r.json().error]).toEqual([400, "invalid_max_tokens"]);
    untouched(h);
  });

  it("stream: true is ACCEPTED (no more streaming_not_supported): forwarded as stream:true with max_tokens defaulted; a JSON chat.completion reply is synthesized into SSE", async () => {
    const h = await blockrunHarness();
    const r = await post(h, { model: "m", messages: [], stream: true });
    expect(r.status).toBe(200);
    expect(r.headers["content-type"]).toBe("text/event-stream");
    expect(r.text).toContain('"content":"hi"');
    expect(r.text.endsWith("data: [DONE]\n\n")).toBe(true);
    expect(receipt(r)).toMatchObject({ decision: "settled", amountAtomic: "2000" });
    const sent = sentBodies(h);
    expect(sent).toHaveLength(2);
    for (const b of sent) expect(b).toMatchObject({ stream: true, max_tokens: 1024 });
    expect(h.s.ledger.dailySpentAtomic()).toBe(2000n);
    expect(allRows(h.s.ledger).some((x) => x.reason === "streaming_not_supported")).toBe(false);
  });

  it("stream: 'yes' -> 400 invalid_request; stream false / null are fine", async () => {
    const h = await blockrunHarness();
    const bad = await post(h, { model: "m", messages: [], stream: "yes" });
    expect([bad.status, bad.json().error]).toEqual([400, "invalid_request"]);
    untouched(h);
    expect((await post(h, { model: "m", messages: [], stream: false })).status).toBe(200);
    expect((await post(h, { model: "m", messages: [], stream: null })).status).toBe(200);
  });

  it.each([["an array", []], ["a number", 42], ["a string", '"hello"'], ["null", "null"]])(
    "non-object JSON body (%s) -> 400 invalid_request, upstream never contacted",
    async (_n, body) => {
      const h = await blockrunHarness();
      const r = await post(h, body);
      expect([r.status, r.json().error]).toEqual([400, "invalid_request"]);
      untouched(h);
    },
  );

  it("malformed JSON -> 400 invalid_request, upstream never contacted", async () => {
    const h = await blockrunHarness();
    const r = await post(h, "{ not json");
    expect([r.status, r.json().error]).toEqual([400, "invalid_request"]);
    untouched(h);
  });

  it("`Content-Type: application/json; charset=utf-8` is handled (and forwarded) properly", async () => {
    const h = await blockrunHarness();
    const r = await post(h, { model: "m", messages: [{ role: "user", content: "héllo ✓" }] }, { "content-type": "application/json; charset=utf-8" });
    expect(r.status).toBe(200);
    for (const q of h.up.requests.filter((x) => x.method === "POST")) {
      expect(q.headers["content-type"]).toBe("application/json; charset=utf-8");
      expect(JSON.parse(q.body)).toMatchObject({ max_tokens: 1024, messages: [{ content: "héllo ✓" }] });
    }
  });

  it.each(["text/plain", "application/x-www-form-urlencoded", "application/jsonx", "multipart/form-data; boundary=x"])(
    "content-type %s -> 400 invalid_request, upstream never contacted",
    async (ct) => {
      const h = await blockrunHarness();
      const r = await post(h, '{"model":"m","messages":[]}', { "content-type": ct });
      expect([r.status, r.json().error]).toEqual([400, "invalid_request"]);
      untouched(h);
    },
  );

  it("the body is re-serialised: duplicate-key tricks can't make upstream parse a different max_tokens than was validated", async () => {
    const h = await blockrunHarness();
    const raw = '{"model":"m","messages":[],"max_tokens":999999,"max_tokens":50}'; // JSON.parse keeps the LAST one
    const r = await post(h, raw);
    expect(r.status).toBe(200);
    for (const q of h.up.requests.filter((x) => x.method === "POST")) {
      expect(q.body.match(/max_tokens/g)).toHaveLength(1);
      expect(JSON.parse(q.body).max_tokens).toBe(50);
    }
  });
});

describe("downstream disconnect cancellation", () => {
  const startProxyCall = (s: Stack, url: string) =>
    startSockRequest(s.sock, "/proxy", { headers: { authorization: `Bearer ${TOKEN}` }, body: { method: "POST", url, body: { q: 1 } } });

  it("client destroys its socket during a slow unpaid 402 probe -> probe aborted, NOTHING signed or reserved, $0", async () => {
    const paid = paidHandler({ required: paymentRequired([entry(0)]) });
    const probeSeen = deferred();
    const probeSocketClosed = deferred();
    const release = deferred();
    const up = await mock("127.0.0.1", async (req, res, rec) => {
      if (typeof req.headers["payment-signature"] !== "string") {
        req.socket.once("close", () => probeSocketClosed.resolve());
        probeSeen.resolve();
        await release.promise; // slow 402
      }
      return paid.handler(req, res, rec);
    });
    const s = await stack({ policy: policyJson({ "127.0.0.1": {} }), insecureOrigins: [up.origin] });

    const call = startProxyCall(s, `${up.origin}/search`);
    await probeSeen.promise;
    call.req.destroy();
    expect(await call.done).toBeInstanceOf(Error);
    await probeSocketClosed.promise; // the proxy tore down its upstream probe too

    release.resolve(); // even if upstream now "answers", nothing may be paid
    await sleep(200);
    expect(up.requests).toHaveLength(1); // only the probe; no signed retry ever arrived
    expect(paid.state.signed).toBe(0);
    expect(allRows(s.ledger)).toHaveLength(0); // no reservation, not even a denial
    expect(s.ledger.dailySpentAtomic()).toBe(0n);
  });

  it("client aborts BEFORE the probe even starts (already-closed socket) -> nothing contacted", async () => {
    const paid = paidHandler({ required: paymentRequired([entry(0)]) });
    const up = await mock("127.0.0.1", paid.handler);
    const s = await stack({ policy: policyJson({ "127.0.0.1": {} }), insecureOrigins: [up.origin] });
    // Drive the proxy directly with an already-aborted signal.
    const ac = new AbortController();
    ac.abort();
    const caller = s.callers.authenticate(TOKEN)!;
    const { PaymentProxy } = await import("../src/proxy.js");
    const proxy = new PaymentProxy({ policy: s.policy, callers: s.callers, ledger: s.ledger, signer: s.signer, alerts: s.alerts, allowInsecureTestOrigins: [up.origin] });
    const out = await proxy.handle({ caller, method: "GET", url: `${up.origin}/search`, signal: ac.signal });
    expect(out.status).toBe(499);
    expect(up.requests).toHaveLength(0);
    expect(allRows(s.ledger)).toHaveLength(0);
  });

  it.each([
    ["upstream settles with 200", "200", "settled"],
    ["upstream answers 504", "504", "unsettled_timeout"],
  ] as const)(
    "client disconnects AFTER the signed retry was sent (%s) -> reservation is NOT released; it stays counted and is finalised",
    async (_n, mode, finalDecision) => {
      const signedArrived = deferred();
      const release = deferred<"200" | "504">();
      const paid = paidHandler({
        required: paymentRequired([entry(0)]),
        onVerified: async (_q, res) => {
          signedArrived.resolve();
          if ((await release.promise) === "504") {
            res.writeHead(504);
            res.end("gateway timeout");
            return true;
          }
          return false; // default: 200 + valid PAYMENT-RESPONSE
        },
      });
      const up = await mock("127.0.0.1", paid.handler);
      const s = await stack({ policy: policyJson({ "127.0.0.1": {} }), insecureOrigins: [up.origin] });

      const call = startProxyCall(s, `${up.origin}/search`);
      await signedArrived.promise;
      call.req.destroy();
      expect(await call.done).toBeInstanceOf(Error);
      await sleep(150); // let the daemon observe the disconnect

      // the authorization is in upstream's hands: the row must still be reserved and COUNTED
      expect(counted(s).map((r) => r.decision)).toEqual(["reserved"]);
      expect(s.ledger.dailySpentAtomic()).toBe(7000n);
      expect(allRows(s.ledger).some((r) => r.reason?.startsWith("policy_changed") || r.reason === "client_closed_request")).toBe(false);

      release.resolve(mode);
      await waitFor(() => s.ledger.recent(1)[0]?.decision === finalDecision, 5000, `row to become ${finalDecision}`);
      expect(s.ledger.dailySpentAtomic()).toBe(7000n); // still exactly one debit
      expect(paid.state.signed).toBe(1);
      expect(up.requests).toHaveLength(2); // probe + the one signed retry; no resend
    },
  );
});

describe("retry double-billing protection", () => {
  type Behaviour = "ok" | "504" | "reset" | "timeout" | "402";
  const setup = async (behaviour: Behaviour, over: Partial<Parameters<typeof startStack>[0]> = {}) => {
    const paid = paidHandler({
      required: paymentRequired([entry(0)]),
      onVerified: (q, res) => {
        if (behaviour === "504") {
          res.writeHead(504);
          res.end("gateway timeout");
          return true;
        }
        if (behaviour === "reset") {
          q.socket.destroy();
          return true;
        }
        if (behaviour === "timeout") return new Promise<boolean>(() => undefined);
        if (behaviour === "402") {
          res.writeHead(402, { "content-type": "application/json" });
          res.end('{"error":"payment_failed"}');
          return true;
        }
        return false;
      },
    });
    const up = await mock("127.0.0.1", paid.handler);
    const s = await stack({
      policy: policyJson({ "127.0.0.1": {} }),
      insecureOrigins: [up.origin],
      requestTimeoutMs: behaviour === "timeout" ? 400 : 5000,
      ...over,
    });
    return { up, s, paid };
  };
  const callWith = (s: Stack, up: Mock, idemKey?: string, over: Record<string, unknown> = {}, token = TOKEN) =>
    s.call("/proxy", {
      token,
      body: { method: "POST", url: `${up.origin}/search`, body: { q: 1 }, ...over },
      headers: idemKey ? { "idempotency-key": idemKey } : {},
    });

  it.each([
    ["504", 504],
    ["reset", 502],
    ["timeout", 504],
    ["402", 402],
  ] as const)("ambiguous signed failure (%s) -> %i with X-Should-Retry: false, and the debit stays counted", async (behaviour, status) => {
    const { up, s } = await setup(behaviour);
    const r = await callWith(s, up);
    expect(r.status).toBe(status);
    expect(r.headers["x-should-retry"]).toBe("false");
    expect(receipt(r).decision).toBe("unsettled_timeout");
    expect(s.ledger.dailySpentAtomic()).toBe(7000n);
  }, 15_000);

  it("a clean settled 2xx carries NO X-Should-Retry (only ambiguous outcomes are marked)", async () => {
    const { up, s } = await setup("ok");
    const r = await callWith(s, up);
    expect(r.status).toBe(200);
    expect(r.headers["x-should-retry"]).toBeUndefined();
  });

  it.each(["504", "ok"] as const)(
    "Idempotency-Key replay after a %s outcome -> 409 + X-Should-Retry: false and ZERO second signature (1 total debit)",
    async (behaviour) => {
      const { up, s, paid } = await setup(behaviour);
      const first = await callWith(s, up, "req-1");
      expect(first.status).toBe(behaviour === "504" ? 504 : 200);
      const second = await callWith(s, up, "req-1");
      expect(second.status).toBe(409);
      expect(second.headers["x-should-retry"]).toBe("false");
      expect(second.json().error).toBe(behaviour === "504" ? "idempotency_conflict_unsettled" : "idempotency_conflict_already_settled");
      expect(receipt(second)).toMatchObject({
        decision: behaviour === "504" ? "unsettled_timeout" : "settled",
        amountAtomic: "7000",
        nonce: receipt(first).nonce, // the receipt of the ORIGINAL payment
      });
      // a third time, still nothing new
      expect((await callWith(s, up, "req-1")).status).toBe(409);

      expect(paid.state.signed).toBe(1);
      expect(paid.state.verified).toHaveLength(1);
      expect(counted(s)).toHaveLength(1); // exactly one ledger debit
      expect(s.ledger.dailySpentAtomic()).toBe(7000n);
    },
  );

  it("reusing the key with a DIFFERENT body -> 409 + X-Should-Retry: false, no new signature", async () => {
    const { up, s, paid } = await setup("ok");
    expect((await callWith(s, up, "req-1")).status).toBe(200);
    const r = await callWith(s, up, "req-1", { body: { q: 2 } });
    expect(r.status).toBe(409);
    expect(r.headers["x-should-retry"]).toBe("false");
    expect(r.json().error).toBe("idempotency_key_reused_with_different_request");
    expect(paid.state.signed).toBe(1);
    expect(counted(s)).toHaveLength(1);
  });

  it("reusing the key with a DIFFERENT URL or METHOD -> 409 + X-Should-Retry: false, no new signature", async () => {
    const { up, s, paid } = await setup("504");
    expect((await callWith(s, up, "req-1")).status).toBe(504);
    for (const over of [{ url: `${up.origin}/contents` }, { url: `${up.origin}/search?x=1` }, { method: "PUT" }]) {
      const r = await callWith(s, up, "req-1", over);
      expect([r.status, r.headers["x-should-retry"], r.json().error], JSON.stringify(over)).toEqual([
        409,
        "false",
        "idempotency_key_reused_with_different_request",
      ]);
    }
    expect(paid.state.signed).toBe(1);
    expect(counted(s)).toHaveLength(1);
  });

  it("the key is scoped per caller; a different key is a new payment", async () => {
    const { up, s, paid } = await setup("ok", {
      callers: [
        { token: TOKEN, name: "agent-a" },
        { token: "t-agent-b", name: "agent-b" },
      ],
    });
    expect((await callWith(s, up, "req-1")).status).toBe(200);
    expect((await callWith(s, up, "req-1", {}, "t-agent-b")).status).toBe(200); // other caller, same key
    expect((await callWith(s, up, "req-2")).status).toBe(200); // same caller, new key
    expect(paid.state.signed).toBe(3);
    expect(counted(s)).toHaveLength(3);
  });

  it("applies to /v1/blockrun/chat/completions too (the OpenAI-SDK retry path)", async () => {
    const { s, paid } = await blockrunHarness();
    const go = () =>
      s.call("/v1/blockrun/chat/completions", { body: { model: "m", messages: [] }, headers: { "idempotency-key": "chat-1" } });
    expect((await go()).status).toBe(200);
    const again = await go();
    expect([again.status, again.headers["x-should-retry"]]).toEqual([409, "false"]);
    expect(paid.state.signed).toBe(1);
    expect(s.ledger.dailySpentAtomic()).toBe(2000n);
  });

  it("`X-Idempotency-Key` is honoured too; conflicting or malformed keys are rejected up front (400, no upstream call)", async () => {
    const { up, s, paid } = await setup("ok");
    const viaX = () => s.call("/proxy", { body: { method: "POST", url: `${up.origin}/search`, body: {} }, headers: { "x-idempotency-key": "k-x" } });
    expect((await viaX()).status).toBe(200);
    expect((await viaX()).status).toBe(409);
    const before = up.requests.length;
    for (const headers of [
      { "idempotency-key": "a", "x-idempotency-key": "b" },
      { "idempotency-key": "a".repeat(129) },
      { "idempotency-key": "" },
    ]) {
      const r = await s.call("/proxy", { body: { method: "POST", url: `${up.origin}/search`, body: {} }, headers });
      expect([r.status, r.json().error], JSON.stringify(headers).slice(0, 60)).toEqual([400, "invalid_idempotency_key"]);
    }
    expect(up.requests).toHaveLength(before);
    expect(paid.state.signed).toBe(1);
  });

  it("a conflict is not an error row: ledger keeps exactly one non-denied row and no extra denials", async () => {
    const { up, s } = await setup("ok");
    await callWith(s, up, "req-1");
    await callWith(s, up, "req-1");
    expect(allRows(s.ledger)).toHaveLength(1);
  });
});

describe("settlement evidence and status matrix", () => {
  /** Upstream pays-then-answers `status` with an arbitrary PAYMENT-RESPONSE built from the verified payload. */
  const run = async (status: number, evidence: ((p: PaidPayload) => unknown) | null) => {
    const paid = paidHandler({
      required: paymentRequired([entry(0)]),
      onVerified: (_q, res, p) => {
        const headers: Record<string, string> = { "content-type": "text/plain" };
        if (evidence) {
          const e = evidence(p);
          headers["payment-response"] = typeof e === "string" ? e : b64j(e);
        }
        res.writeHead(status, headers);
        res.end(status >= 200 && status < 300 ? "ok" : "no");
        return true;
      },
    });
    const up = await mock("127.0.0.1", paid.handler);
    const s = await stack({ policy: policyJson({ "127.0.0.1": {} }), insecureOrigins: [up.origin] });
    const r = await s.proxy(TOKEN, { method: "POST", url: `${up.origin}/search`, body: {} });
    return { r, s, row: s.ledger.recent(1)[0]!, paid };
  };
  const ev = (over: Record<string, unknown> = {}) => (p: PaidPayload) => ({
    success: true,
    transaction: TX,
    network: "eip155:8453",
    payer: p.payload.authorization.from,
    ...over,
  });

  it.each([400, 404, 429])("%i + PAYMENT-RESPONSE success:true with an EMPTY transaction -> stays unsettled_timeout (never `settled`)", async (status) => {
    const { r, row, s } = await run(status, ev({ transaction: "" }));
    expect(r.status).toBe(status);
    expect(row).toMatchObject({ decision: "unsettled_timeout", reason: `upstream_${status}`, tx_hash: null });
    expect(receipt(r)).toMatchObject({ decision: "unsettled_timeout", txHash: null });
    expect(r.headers["x-should-retry"]).toBe("false");
    expect(s.ledger.dailySpentAtomic()).toBe(7000n);
  });

  it.each([
    ["too short", "0x1234"],
    ["not hex", "0x" + "zz".repeat(32)],
    ["33 bytes", "0x" + "ab".repeat(33)],
    ["no 0x prefix", "ab".repeat(32)],
    ["a solana-looking signature", "5VERv8NMvzbJMEkV8xnrLkEaWRtSz9CosKDYjCJjBRnbJLgp8uirBgmQpjKhoR4tjF3ZpRzrFmBV6UjKdiSZkQUW"],
  ])("4xx + success:true with an INVALID transaction (%s) -> stays unsettled_timeout, tx not recorded", async (_n, transaction) => {
    const { row } = await run(400, ev({ transaction }));
    expect(row).toMatchObject({ decision: "unsettled_timeout", tx_hash: null });
  });

  it.each([400, 500, 502, 503])(
    "%i + success:true + a valid 32-byte tx matching network/payer -> settled with the txHash recorded",
    async (status) => {
      const { r, row, s } = await run(status, ev());
      expect(r.status).toBe(status);
      expect(row).toMatchObject({ decision: "settled", tx_hash: TX, http_status: status });
      expect(receipt(r)).toMatchObject({ decision: "settled", txHash: TX });
      expect(r.headers["x-should-retry"]).toBe("false"); // non-2xx is never freely retryable, even if settled
      expect(s.ledger.dailySpentAtomic()).toBe(7000n); // settled still counts, exactly once
    },
  );

  it("the payer comparison is case-insensitive", async () => {
    const { row } = await run(500, (p) => ({ ...ev()(p), payer: p.payload.authorization.from.toLowerCase() }));
    expect(row).toMatchObject({ decision: "settled", tx_hash: TX });
  });

  it.each([
    ["payer is someone else", (p: PaidPayload) => ({ ...ev()(p), payer: "0x1111111111111111111111111111111111111111" })],
    ["network is wrong", (p: PaidPayload) => ({ ...ev()(p), network: "eip155:1" })],
    ["header is not base64", () => "!!!not-base64"],
    ["header is not the right shape", () => ({ ok: true })],
  ])("5xx + success:true + valid tx but %s -> NOT trusted: unsettled_timeout, tx not recorded", async (_n, evidence) => {
    const { row } = await run(500, evidence);
    expect(row).toMatchObject({ decision: "unsettled_timeout", tx_hash: null });
  });

  it.each([402, 500])(
    "%i + success:false, errorReason settlement_pending, valid 32-byte tx -> unsettled_timeout WITH tx_hash preserved",
    async (status) => {
      const { r, row, s } = await run(status, ev({ success: false, errorReason: "settlement_pending" }));
      expect(r.status).toBe(status);
      expect(row).toMatchObject({ decision: "unsettled_timeout", tx_hash: TX, http_status: status });
      expect(receipt(r)).toMatchObject({ decision: "unsettled_timeout", txHash: TX });
      expect(r.headers["x-should-retry"]).toBe("false");
      expect(s.ledger.dailySpentAtomic()).toBe(7000n); // still counted
    },
  );

  it("200 + success:false (+ tx) -> unsettled_timeout / settlement_reported_failure, tx preserved", async () => {
    const { row } = await run(200, ev({ success: false, errorReason: "settlement_pending" }));
    expect(row).toMatchObject({ decision: "unsettled_timeout", reason: "settlement_reported_failure", tx_hash: TX });
  });

  it("200 + a malformed PAYMENT-RESPONSE -> unsettled_timeout / settlement_evidence_invalid (no proof, stays counted)", async () => {
    const { r, row } = await run(200, () => "garbage!");
    expect(row).toMatchObject({ decision: "unsettled_timeout", reason: "settlement_evidence_invalid", tx_hash: null });
    expect(r.headers["x-should-retry"]).toBe("false");
  });

  it("200 + confirmed settlement -> settled with tx; 200 with no PAYMENT-RESPONSE at all -> settled without tx", async () => {
    const good = await run(200, ev());
    expect(good.row).toMatchObject({ decision: "settled", tx_hash: TX });
    expect(good.r.headers["x-should-retry"]).toBeUndefined();
    const bare = await run(200, null);
    expect(bare.row).toMatchObject({ decision: "settled", tx_hash: null });
  });
});

describe("path double-encoding and request smuggling", () => {
  const open = async (domain: Record<string, unknown> = {}) => {
    const up = await mock("127.0.0.1", (_q, res) => res.end("x"));
    const s = await stack({ policy: policyJson({ "127.0.0.1": domain }), insecureOrigins: [up.origin] });
    return { up, s };
  };

  it.each([
    "/search%252f..%252fadmin",
    "/%252e%252e/admin",
    "/search/%2e%2e%2fadmin",
    "/search%2Fx",
    "/100%",
    "/a%zz",
    "/search%00",
  ])("residual percent-encoding in path %s -> 403 path_not_allowed, even with NO path allowlist", async (path) => {
    const { up, s } = await open(); // all paths allowed: only the % rule can stop these
    const r = await s.proxy(TOKEN, { url: `${up.origin}${path}` });
    expect([r.status, r.json().error]).toEqual([403, "path_not_allowed"]);
    expect(up.requests).toHaveLength(0);
    expect(s.ledger.recent(1)[0]).toMatchObject({ decision: "denied", reason: "path_not_allowed" });
  });

  it("...and the same strings are also refused under a prefix allowlist", async () => {
    const { up, s } = await open({ allowedPathPrefixes: ["/search"] });
    for (const path of ["/search%252f..%252fadmin", "/search%2e%2e/admin", "/search/%2e%2e/admin", "/search%"]) {
      const r = await s.proxy(TOKEN, { url: `${up.origin}${path}` });
      expect([path, r.status, r.json().error]).toEqual([path, 403, "path_not_allowed"]);
    }
    expect(up.requests).toHaveLength(0);
  });

  it("a percent sign in the QUERY is fine (only the path is constrained)", async () => {
    const { up, s } = await open({ allowedPathPrefixes: ["/search"] });
    const r = await s.proxy(TOKEN, { url: `${up.origin}/search?q=100%25&r=%252f` });
    expect(r.status).toBe(200);
    expect(up.requests[0]!.url).toBe("/search?q=100%25&r=%252f");
  });

  it("x-api-key / api-key / x-exa-api-key (any casing) are stripped on /proxy: upstream never sees them, on the probe OR the paid retry", async () => {
    const paid = paidHandler({ required: paymentRequired([entry(0)]) });
    const up = await mock("127.0.0.1", paid.handler);
    const s = await stack({ policy: policyJson({ "127.0.0.1": {} }), insecureOrigins: [up.origin] });
    const r = await s.proxy(TOKEN, {
      method: "POST",
      url: `${up.origin}/search`,
      body: {},
      headers: {
        "X-Api-Key": "sk-live-SECRET-1",
        "api-key": "sk-live-SECRET-2",
        "X-EXA-API-KEY": "sk-live-SECRET-3",
        authorization: "Bearer attacker-token",
        cookie: "sid=attacker",
        "payment-signature": "forged",
        "x-custom": "keep-me",
      },
    });
    expect(r.status).toBe(200);
    expect(up.requests).toHaveLength(2);
    for (const q of up.requests) {
      const all = JSON.stringify(q.headers);
      expect(all).not.toMatch(/sk-live-SECRET|attacker|forged/);
      for (const h of ["x-api-key", "api-key", "x-exa-api-key", "authorization", "cookie"]) expect(q.headers[h], h).toBeUndefined();
      expect(q.headers["x-custom"]).toBe("keep-me"); // positive control: ordinary headers do pass
    }
    expect(up.requests[0]!.headers["payment-signature"]).toBeUndefined(); // the forged one was dropped, ours only on the retry
    expect(paid.state.verified).toHaveLength(1);
  });

  it("header values / names that could smuggle a second header or request are refused (400 invalid_headers), upstream untouched", async () => {
    const { up, s } = await open();
    for (const headers of [{ "x-evil": "a\r\nx-injected: 1" }, { "x-evil": "a\nb" }, { "bad name": "v" }, { "x-nul": "a\u0000b" }]) {
      const r = await s.proxy(TOKEN, { url: `${up.origin}/x`, headers });
      expect([JSON.stringify(headers), r.status, r.json().error]).toEqual([JSON.stringify(headers), 400, "invalid_headers"]);
    }
    expect(up.requests).toHaveLength(0);
  });

  it.each(["GET", "HEAD"])("%s with a non-empty body on /proxy -> 400 invalid_request, upstream untouched", async (method) => {
    const { up, s } = await open();
    for (const body of [{ a: 1 }, "payload", [1], {}, 0, false]) {
      const r = await s.proxy(TOKEN, { method, url: `${up.origin}/x`, body });
      expect([method, JSON.stringify(body), r.status, r.json().error]).toEqual([method, JSON.stringify(body), 400, "invalid_request"]);
    }
    expect(up.requests).toHaveLength(0);
  });

  it("GET with an empty string body or no body is fine", async () => {
    const { up, s } = await open();
    expect((await s.proxy(TOKEN, { method: "GET", url: `${up.origin}/x`, body: "" })).status).toBe(200);
    expect((await s.proxy(TOKEN, { method: "GET", url: `${up.origin}/x` })).status).toBe(200);
    expect(up.requests).toHaveLength(2);
  });
});

describe("Telegram alert bucketing and global caps", () => {
  it("unlisted hostnames are bucketed: 3 different unlisted domains by one caller fire ONE alert in the cooldown window", async () => {
    let t = 5_000_000;
    const s = await stack({
      policy: policyJson({ "127.0.0.1": {} }),
      insecureOrigins: [],
      callers: [
        { token: TOKEN, name: "agent-a" },
        { token: "t-agent-b", name: "agent-b" },
      ],
      alertNow: () => t,
      alertCooldownMs: 15 * 60_000,
    });
    for (const host of ["evil1.example", "evil2.example", "evil3.example"]) {
      const r = await s.proxy(TOKEN, { url: `https://${host}/x` });
      expect([r.status, r.json().error]).toEqual([403, "unlisted_domain"]);
    }
    await s.alerts.idle();
    expect(s.alertFetch).toHaveBeenCalledTimes(1);
    expect(String((s.alertFetch.mock.calls[0] as any)[1].body)).toContain("unlisted_domain");
    // suppressed alerts are still audited
    expect(allRows(s.ledger).filter((r) => r.reason === "unlisted_domain").map((r) => r.domain).sort()).toEqual(["evil1.example", "evil2.example", "evil3.example"]);

    // another caller has its own bucket; the first caller alerts again only after the cooldown
    await s.proxy("t-agent-b", { url: "https://evil4.example/x" });
    await s.alerts.idle();
    expect(s.alertFetch).toHaveBeenCalledTimes(2);
    t += 16 * 60_000;
    await s.proxy(TOKEN, { url: "https://evil5.example/x" });
    await s.alerts.idle();
    expect(s.alertFetch).toHaveBeenCalledTimes(3);
  });

  it("the alert for an unlisted host never echoes attacker-controlled control characters into the chat message", async () => {
    const s = await stack({ policy: policyJson({ "127.0.0.1": {} }), insecureOrigins: [] });
    await s.proxy(TOKEN, { url: "https://evil.example/x" });
    await s.alerts.idle();
    const body = JSON.parse(String((s.alertFetch.mock.calls[0] as any)[1].body));
    expect(body.text).not.toMatch(/[\u0000-\u0009\u000b-\u001f]/); // only the newlines we put there ourselves
  });

  describe("Alerter global limits", () => {
    const mk = (fetchFn: (...a: any[]) => Promise<Response>, now: () => number) =>
      new Alerter({ botToken: "tok", chatId: "chat", cooldownMs: 3_600_000, fetch: fetchFn as unknown as typeof fetch, now });
    const ev = (i: number) => ({ caller: `caller-${i}`, domain: "api.exa.ai", reason: "policy_paused" });

    it("at most 4 sends are in flight; dropped alerts do not burn their cooldown and can fire once capacity frees", async () => {
      const gates: (() => void)[] = [];
      const fetchFn = vi.fn(() => new Promise<Response>((resolve) => gates.push(() => resolve(new Response("{}")))));
      const a = mk(fetchFn, () => 1_000);
      const results = [0, 1, 2, 3, 4, 5].map((i) => a.notify(ev(i)));
      expect(results).toEqual([true, true, true, true, false, false]);
      expect(fetchFn).toHaveBeenCalledTimes(4);

      gates.splice(0).forEach((g) => g());
      await a.idle();
      expect(a.notify(ev(4))).toBe(true); // was dropped earlier, so its cooldown was never consumed
      expect(a.notify(ev(0))).toBe(false); // was sent: still cooling down
      gates.splice(0).forEach((g) => g());
      await a.idle();
    });

    it("at most 10 alerts per rolling minute; the window then slides", async () => {
      let now = 10_000_000;
      const fetchFn = vi.fn(async () => new Response("{}"));
      const a = mk(fetchFn, () => now);
      let sent = 0;
      for (let i = 0; i < 14; i++) {
        if (a.notify(ev(i))) sent++;
        await a.idle();
      }
      expect(sent).toBe(10);
      expect(fetchFn).toHaveBeenCalledTimes(10);
      now += 61_000;
      expect(a.notify(ev(11))).toBe(true); // dropped before -> not on cooldown; window has slid
      await a.idle();
      expect(fetchFn).toHaveBeenCalledTimes(11);
    });
  });
});
