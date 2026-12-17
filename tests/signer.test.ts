import { chmodSync, mkdtempSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { getAddress, verifyTypedData, type Hex } from "viem";
import { privateKeyToAccount } from "viem/accounts";
import { afterAll, describe, expect, it } from "vitest";
import {
  ALLOWED_USDC,
  SignerError,
  TRANSFER_WITH_AUTHORIZATION_TYPES,
  createEip3009Signer,
  generateNonce,
  readPrivateKeyFile,
  type TransferAuthorizationRequest,
} from "../src/signer.js";
import { BASE_USDC } from "./helpers/exa-fixture.js";
import { newKey, rmDir, tmpDir } from "./helpers/harness.js";

const NOW = 1_800_000_000;
const KEY = newKey();
const account = privateKeyToAccount(KEY);
const signer = createEip3009Signer(KEY, { nowSec: () => NOW });
const PAYEE = getAddress("0x6d6E695b09861467c7d462f5AAF31cF3540B9192");

const EXPECTED_DOMAIN = {
  name: "USD Coin",
  version: "2",
  chainId: 8453,
  verifyingContract: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
} as const;

function req(over: { domain?: Partial<TransferAuthorizationRequest["domain"]>; message?: Partial<TransferAuthorizationRequest["message"]>; maxValueAtomic?: bigint } = {}): TransferAuthorizationRequest {
  return {
    domain: { ...EXPECTED_DOMAIN, ...(over.domain ?? {}) },
    message: {
      from: account.address,
      to: PAYEE,
      value: 7000n,
      validAfter: BigInt(NOW - 60),
      validBefore: BigInt(NOW + 600),
      nonce: generateNonce(),
      ...(over.message ?? {}),
    },
    maxValueAtomic: over.maxValueAtomic ?? 500_000n,
  };
}

describe("valid signature", () => {
  it("allowlist table is exactly canonical Base USDC", () => {
    expect(Object.keys(ALLOWED_USDC)).toEqual(["eip155:8453"]);
    expect(ALLOWED_USDC["eip155:8453"]).toEqual({
      network: "eip155:8453",
      chainId: 8453,
      asset: BASE_USDC,
      name: "USD Coin",
      version: "2",
    });
  });

  it("verifyTypedData recovers the wallet against the exact domain and parameters", async () => {
    const r = req();
    const signature = await signer.signTransferWithAuthorization(r);
    expect(signature).toMatch(/^0x[0-9a-f]{130}$/);
    expect(signer.address).toBe(account.address);

    const ok = await verifyTypedData({
      address: account.address,
      domain: EXPECTED_DOMAIN,
      types: TRANSFER_WITH_AUTHORIZATION_TYPES,
      primaryType: "TransferWithAuthorization",
      message: {
        from: account.address,
        to: PAYEE,
        value: 7000n,
        validAfter: BigInt(NOW - 60),
        validBefore: BigInt(NOW + 600),
        nonce: r.message.nonce,
      },
      signature,
    });
    expect(ok).toBe(true);
  });

  it("the signature does NOT verify if any single parameter differs", async () => {
    const r = req();
    const signature = await signer.signTransferWithAuthorization(r);
    const base = { ...r.message };
    const variants: Record<string, Partial<typeof base>> = {
      to: { to: getAddress("0x1111111111111111111111111111111111111111") },
      value: { value: 7001n },
      validAfter: { validAfter: base.validAfter + 1n },
      validBefore: { validBefore: base.validBefore - 1n },
      nonce: { nonce: generateNonce() },
    };
    for (const [name, v] of Object.entries(variants)) {
      const ok = await verifyTypedData({
        address: account.address,
        domain: EXPECTED_DOMAIN,
        types: TRANSFER_WITH_AUTHORIZATION_TYPES,
        primaryType: "TransferWithAuthorization",
        message: { ...base, ...v },
        signature,
      });
      expect(ok, name).toBe(false);
    }
    // wrong domain
    expect(
      await verifyTypedData({
        address: account.address,
        domain: { ...EXPECTED_DOMAIN, chainId: 1 },
        types: TRANSFER_WITH_AUTHORIZATION_TYPES,
        primaryType: "TransferWithAuthorization",
        message: base,
        signature,
      }),
    ).toBe(false);
  });

  it("accepts lowercase / checksummed addresses and an uppercase-hex nonce, signing the normalized values", async () => {
    const nonce = generateNonce();
    const r = req({
      domain: { verifyingContract: BASE_USDC.toLowerCase() as Hex },
      message: { to: PAYEE.toLowerCase() as Hex, nonce: ("0x" + nonce.slice(2).toUpperCase()) as Hex },
    });
    const signature = await signer.signTransferWithAuthorization(r);
    expect(
      await verifyTypedData({
        address: account.address,
        domain: EXPECTED_DOMAIN,
        types: TRANSFER_WITH_AUTHORIZATION_TYPES,
        primaryType: "TransferWithAuthorization",
        message: { ...req().message, to: PAYEE, nonce: nonce.toLowerCase() as Hex },
        signature,
      }),
    ).toBe(true);
  });

  it("boundary values: validBefore == now + 600 and value == ceiling", async () => {
    await expect(
      signer.signTransferWithAuthorization(req({ message: { value: 500_000n }, maxValueAtomic: 500_000n })),
    ).resolves.toMatch(/^0x/);
  });

  it("nonces are random 32-byte values", () => {
    const set = new Set(Array.from({ length: 200 }, () => generateNonce()));
    expect(set.size).toBe(200);
    for (const n of set) expect(n).toMatch(/^0x[0-9a-f]{64}$/);
  });
});

describe("independent EIP-712 verification (nothing below is imported from src/signer.ts)", () => {
  // Declared by hand from the EIP-3009 / Circle USDC spec so a regression in the signer's own
  // `types` or domain constants cannot make a test pass by accident.
  const LITERAL_TYPES = {
    TransferWithAuthorization: [
      { name: "from", type: "address" },
      { name: "to", type: "address" },
      { name: "value", type: "uint256" },
      { name: "validAfter", type: "uint256" },
      { name: "validBefore", type: "uint256" },
      { name: "nonce", type: "bytes32" },
    ],
  } as const;
  const LITERAL_DOMAIN = {
    name: "USD Coin",
    version: "2",
    chainId: 8453,
    verifyingContract: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
  } as const;
  const message = (r: TransferAuthorizationRequest) => ({
    from: r.message.from,
    to: r.message.to,
    value: r.message.value,
    validAfter: r.message.validAfter,
    validBefore: r.message.validBefore,
    nonce: r.message.nonce,
  });

  it("the emitted signature verifies against the literal types + literal domain", async () => {
    const r = req();
    const signature = await signer.signTransferWithAuthorization(r);
    expect(
      await verifyTypedData({
        address: account.address,
        domain: LITERAL_DOMAIN,
        types: LITERAL_TYPES,
        primaryType: "TransferWithAuthorization",
        message: message(r),
        signature,
      }),
    ).toBe(true);
  });

  it("the signer's exported constants equal the independently written ones", () => {
    expect(TRANSFER_WITH_AUTHORIZATION_TYPES).toEqual(LITERAL_TYPES);
    expect(ALLOWED_USDC["eip155:8453"]).toMatchObject({
      name: LITERAL_DOMAIN.name,
      version: LITERAL_DOMAIN.version,
      chainId: LITERAL_DOMAIN.chainId,
      asset: LITERAL_DOMAIN.verifyingContract,
    });
  });

  it("the digest is bound to the literal domain: changing any domain field breaks verification", async () => {
    const r = req();
    const signature = await signer.signTransferWithAuthorization(r);
    const attempts: Record<string, typeof LITERAL_DOMAIN | Record<string, unknown>> = {
      name: { ...LITERAL_DOMAIN, name: "USDC" },
      version: { ...LITERAL_DOMAIN, version: "1" },
      chainId: { ...LITERAL_DOMAIN, chainId: 1 },
      verifyingContract: { ...LITERAL_DOMAIN, verifyingContract: "0x77777777dcc4d5a8b6e418fd04d8997ef11000ee" },
    };
    for (const [field, domain] of Object.entries(attempts)) {
      const ok = await verifyTypedData({
        address: account.address,
        domain: domain as typeof LITERAL_DOMAIN,
        types: LITERAL_TYPES,
        primaryType: "TransferWithAuthorization",
        message: message(r),
        signature,
      });
      expect(ok, field).toBe(false);
    }
  });

  it("the digest is bound to the literal field ORDER/TYPES: a reordered or retyped struct does not verify", async () => {
    const r = req();
    const signature = await signer.signTransferWithAuthorization(r);
    const [from, to, value, validAfter, validBefore, nonce] = LITERAL_TYPES.TransferWithAuthorization;
    const verify = (fields: readonly { name: string; type: string }[]) =>
      verifyTypedData({
        address: account.address,
        domain: LITERAL_DOMAIN,
        types: { TransferWithAuthorization: fields },
        primaryType: "TransferWithAuthorization",
        message: message(r),
        signature,
      });
    expect(await verify([to, from, value, validAfter, validBefore, nonce])).toBe(false);
    expect(await verify([from, to, { name: "value", type: "uint128" }, validAfter, validBefore, nonce])).toBe(false);
    expect(await verify([from, to, value, validAfter, validBefore, { name: "nonce", type: "uint256" }])).toBe(false);
    expect(await verify([from, to, value, validAfter, validBefore, nonce])).toBe(true);
  });

  it("signature recovers to the wallet via a hash computed from the literal definition (no verifyTypedData)", async () => {
    const { hashTypedData, recoverAddress } = await import("viem");
    const r = req();
    const signature = await signer.signTransferWithAuthorization(r);
    const digest = hashTypedData({
      domain: LITERAL_DOMAIN,
      types: LITERAL_TYPES,
      primaryType: "TransferWithAuthorization",
      message: message(r),
    });
    expect(await recoverAddress({ hash: digest, signature })).toBe(account.address);
  });
});

describe("defense-in-depth rejections (signer re-validates everything)", () => {
  const cases: [string, TransferAuthorizationRequest, RegExp][] = [
    ["spoofed verifyingContract (Gateway)", req({ domain: { verifyingContract: "0x77777777dcc4d5a8b6e418fd04d8997ef11000ee" } }), /verifyingContract/],
    ["arbitrary verifyingContract", req({ domain: { verifyingContract: "0xdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef" } }), /verifyingContract/],
    ["wrong chainId 1", req({ domain: { chainId: 1 } }), /chainId/],
    ["wrong chainId 480", req({ domain: { chainId: 480 } }), /chainId/],
    ["wrong chainId 84532", req({ domain: { chainId: 84532 } }), /chainId/],
    ["chainId 0", req({ domain: { chainId: 0 } }), /chainId/],
    ["wrong domain.name", req({ domain: { name: "USDC" } }), /domain\.name/],
    ["wrong domain.version", req({ domain: { version: "1" } }), /domain\.version/],
    ["value 0", req({ message: { value: 0n } }), /value/],
    ["negative value", req({ message: { value: -1n } }), /value/],
    ["value > uint256", req({ message: { value: 1n << 256n }, maxValueAtomic: 1n << 300n }), /value/],
    ["value > ceiling", req({ message: { value: 500_001n } }), /ceiling/],
    ["non-bigint value", req({ message: { value: 7000 as unknown as bigint } }), /value/],
    ["validBefore == validAfter", req({ message: { validAfter: BigInt(NOW + 10), validBefore: BigInt(NOW + 10) } }), /validBefore must be > validAfter/],
    ["validBefore < validAfter", req({ message: { validAfter: BigInt(NOW + 100), validBefore: BigInt(NOW + 50) } }), /validBefore must be > validAfter/],
    ["validBefore - now > 600", req({ message: { validBefore: BigInt(NOW + 601) } }), /too far/],
    ["validBefore 7 days out (Gateway TTL)", req({ message: { validBefore: BigInt(NOW + 604_900) } }), /too far/],
    ["validBefore already expired", req({ message: { validBefore: BigInt(NOW) } }), /expired/],
    ["validAfter negative", req({ message: { validAfter: -1n } }), /validAfter/],
    ["number timestamps", req({ message: { validBefore: (NOW + 60) as unknown as bigint } }), /bigint/],
    ["from != signer", req({ message: { from: getAddress("0x1111111111111111111111111111111111111111") } }), /from/],
    ["invalid to (garbage)", req({ message: { to: "0xnothex" as Hex } }), /to address/],
    ["invalid to (short)", req({ message: { to: "0x1234" as Hex } }), /to address/],
    ["invalid to (empty)", req({ message: { to: "" as Hex } }), /to address/],
    ["nonce too short", req({ message: { nonce: "0x1234" } }), /nonce/],
    ["nonce too long", req({ message: { nonce: `0x${"ab".repeat(33)}` } }), /nonce/],
    ["nonce not hex", req({ message: { nonce: `0x${"zz".repeat(32)}` } }), /nonce/],
    ["nonce missing 0x", req({ message: { nonce: "ab".repeat(32) as Hex } }), /nonce/],
    ["nonce undefined", req({ message: { nonce: undefined as unknown as Hex } }), /nonce/],
  ];

  it.each(cases)("%s", async (_name, r, re) => {
    const p = signer.signTransferWithAuthorization(r);
    await expect(p).rejects.toBeInstanceOf(SignerError);
    await expect(p).rejects.toThrow(re);
  });

  it("ignores extra attacker-supplied fields: only the six EIP-3009 fields are signed", async () => {
    const r = req();
    (r.message as any).extraField = "evil";
    (r as any).primaryType = "Permit";
    (r as any).types = { Permit: [{ name: "spender", type: "address" }] };
    const sig = await signer.signTransferWithAuthorization(r);
    expect(
      await verifyTypedData({
        address: account.address,
        domain: EXPECTED_DOMAIN,
        types: TRANSFER_WITH_AUTHORIZATION_TYPES,
        primaryType: "TransferWithAuthorization",
        message: { ...r.message, extraField: undefined } as any,
        signature: sig,
      }),
    ).toBe(true);
  });
});

describe("signer surface is EIP-3009 only", () => {
  it("exposes exactly {address, signTransferWithAuthorization}", () => {
    expect(Object.keys(signer).sort()).toEqual(["address", "signTransferWithAuthorization"]);
    expect(typeof signer.signTransferWithAuthorization).toBe("function");
  });

  it.each(["approve", "personal_sign", "personalSign", "signMessage", "signTransaction", "sendTransaction", "signTypedData", "signAuthorization", "sign", "privateKey", "account"])(
    "has no %s",
    (name) => {
      expect((signer as any)[name]).toBeUndefined();
    },
  );

  it("never leaks the private key through enumeration or serialization", () => {
    const dump = JSON.stringify(signer) + Object.getOwnPropertyNames(signer).join(",") + String(signer.signTransferWithAuthorization);
    expect(dump.toLowerCase()).not.toContain(KEY.slice(2).toLowerCase());
  });

  it("the signer module exports no generic signing helpers", async () => {
    const mod = (await import("../src/signer.js")) as Record<string, unknown>;
    expect(Object.keys(mod).sort()).toEqual(
      [
        "ALLOWED_USDC",
        "MAX_SIGN_TTL_SECONDS",
        "SignerError",
        "TRANSFER_WITH_AUTHORIZATION_TYPES",
        "createEip3009Signer",
        "generateNonce",
        "readPrivateKeyFile",
      ].sort(),
    );
  });

  it("the only EIP-712 struct is TransferWithAuthorization", () => {
    expect(Object.keys(TRANSFER_WITH_AUTHORIZATION_TYPES)).toEqual(["TransferWithAuthorization"]);
    expect(TRANSFER_WITH_AUTHORIZATION_TYPES.TransferWithAuthorization.map((f) => f.name)).toEqual([
      "from",
      "to",
      "value",
      "validAfter",
      "validBefore",
      "nonce",
    ]);
  });
});

describe("readPrivateKeyFile", () => {
  const dir = tmpDir("x402key-");
  afterAll(() => rmDir(dir));
  let n = 0;
  const keyFile = (mode: number, content: string = KEY): string => {
    const p = join(dir, `k${n++}.key`);
    writeFileSync(p, content);
    chmodSync(p, mode); // writeFileSync's mode is subject to umask; chmod is exact
    return p;
  };

  it.each([0o644, 0o640, 0o604, 0o660, 0o666, 0o777, 0o620, 0o602])("rejects mode %o", (mode) => {
    expect(() => readPrivateKeyFile(keyFile(mode))).toThrow(SignerError);
    expect(() => readPrivateKeyFile(keyFile(mode))).toThrow(/group\/other/);
  });

  it("accepts mode 0400", () => {
    expect(readPrivateKeyFile(keyFile(0o400))).toBe(KEY.toLowerCase());
  });

  it.each([0o600, 0o700, 0o200])("rejects owner-writable/executable mode %o (SPEC 4.1: exactly 0400)", (mode) => {
    expect(() => readPrivateKeyFile(keyFile(mode))).toThrow(/chmod 0400/);
  });

  it("accepts a key without 0x prefix and with trailing newline", () => {
    expect(readPrivateKeyFile(keyFile(0o400, KEY.slice(2) + "\n"))).toBe(KEY.toLowerCase());
  });

  it.each(["", "0x1234", "not a key", "0x" + "zz".repeat(32), KEY + "00"])("rejects malformed content %j without echoing it", (content) => {
    let msg = "";
    try {
      readPrivateKeyFile(keyFile(0o400, content));
    } catch (e) {
      msg = (e as Error).message;
    }
    expect(msg).toMatch(/32-byte hex/);
    if (content.length > 8) expect(msg).not.toContain(content);
  });

  it("rejects directories and missing files", () => {
    expect(() => readPrivateKeyFile(dir)).toThrow();
    expect(() => readPrivateKeyFile(join(dir, "nope.key"))).toThrow();
  });
});
