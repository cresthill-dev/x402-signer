/**
 * Minimal EIP-3009 signer. This is the ONLY module that touches the private key.
 *
 * It can sign exactly one thing: an EIP-712 `TransferWithAuthorization` for an
 * allowlisted USDC deployment. Every invariant is re-validated here even though
 * the selector (x402.ts) and proxy already checked them (defense-in-depth).
 */
import { randomBytes } from "node:crypto";
import { getAddress, isAddress, type Address, type Hex } from "viem";
import { privateKeyToAccount } from "viem/accounts";
import { MAX_KEY_FILE_BYTES, readFileNoFollow } from "./safe-file.js";

export const MAX_SIGN_TTL_SECONDS = 600;
/** The reference x402 EIP-3009 facilitator rejects authorizations with < 6s of validity left. */
const MIN_SIGN_TTL_SECONDS = 6; // not exported: the signer's public surface is deliberately tiny (see signer.test.ts)
const MAX_ZERO_VALUE_TTL_SECONDS = 60; // not exported (see above)
const MAX_UINT256 = (1n << 256n) - 1n;

export interface AllowedAsset {
  /** CAIP-2 network id, e.g. "eip155:8453" */
  network: string;
  chainId: number;
  /** Canonical checksummed token address == EIP-712 verifyingContract */
  asset: Address;
  /** EIP-712 domain name / version */
  name: string;
  version: string;
}

/** v1: Base mainnet USDC only. */
export const ALLOWED_USDC: Readonly<Record<string, AllowedAsset>> = Object.freeze({
  "eip155:8453": Object.freeze({
    network: "eip155:8453",
    chainId: 8453,
    asset: getAddress("0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"),
    name: "USD Coin",
    version: "2",
  }),
});

export const TRANSFER_WITH_AUTHORIZATION_TYPES = {
  TransferWithAuthorization: [
    { name: "from", type: "address" },
    { name: "to", type: "address" },
    { name: "value", type: "uint256" },
    { name: "validAfter", type: "uint256" },
    { name: "validBefore", type: "uint256" },
    { name: "nonce", type: "bytes32" },
  ],
} as const;

export interface TransferAuthorizationRequest {
  domain: { name: string; version: string; chainId: number; verifyingContract: Address };
  message: {
    from: Address;
    to: Address;
    value: bigint;
    validAfter: bigint;
    validBefore: bigint;
    nonce: Hex;
  };
  /** Hard ceiling for `value` (the per-call cap the caller already enforced). */
  maxValueAtomic: bigint;
  /** Explicit opt-in to sign a value === 0 authorization (short-lived; see MAX_ZERO_VALUE_TTL_SECONDS). */
  allowZeroValue?: boolean;
}

export interface Eip3009Signer {
  readonly address: Address;
  signTransferWithAuthorization(req: TransferAuthorizationRequest): Promise<Hex>;
}

export class SignerError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "SignerError";
  }
}

export function generateNonce(): Hex {
  return `0x${randomBytes(32).toString("hex")}` as Hex;
}

const NONCE_RE = /^0x[0-9a-fA-F]{64}$/;

function sameAddress(a: string, b: string): boolean {
  return a.toLowerCase() === b.toLowerCase();
}

export function createEip3009Signer(
  privateKey: Hex,
  opts: { nowSec?: () => number } = {},
): Eip3009Signer {
  const account = privateKeyToAccount(privateKey);
  const nowSec = opts.nowSec ?? (() => Math.floor(Date.now() / 1000));

  function validate(req: TransferAuthorizationRequest): void {
    const { domain, message: m } = req;
    const allowed = Object.values(ALLOWED_USDC).find((a) => a.chainId === domain.chainId);
    if (!allowed) throw new SignerError("chainId not allowlisted");
    if (domain.name !== allowed.name) throw new SignerError("domain.name mismatch");
    if (domain.version !== allowed.version) throw new SignerError("domain.version mismatch");
    if (typeof domain.verifyingContract !== "string" || !sameAddress(domain.verifyingContract, allowed.asset)) {
      throw new SignerError("verifyingContract not allowlisted");
    }
    if (typeof m.from !== "string" || !sameAddress(m.from, account.address)) {
      throw new SignerError("from must equal signer address");
    }
    if (typeof m.to !== "string" || !isAddress(m.to, { strict: false })) throw new SignerError("invalid to address");
    if (typeof m.value !== "bigint" || m.value < 0n || m.value > MAX_UINT256) throw new SignerError("invalid value");
    if (m.value === 0n && req.allowZeroValue !== true) throw new SignerError("invalid value");
    if (typeof req.maxValueAtomic !== "bigint" || m.value > req.maxValueAtomic) {
      throw new SignerError("value exceeds ceiling");
    }
    if (typeof m.validAfter !== "bigint" || typeof m.validBefore !== "bigint") {
      throw new SignerError("validAfter/validBefore must be bigint");
    }
    if (m.validAfter < 0n) throw new SignerError("validAfter must be >= 0");
    if (m.validBefore <= m.validAfter) throw new SignerError("validBefore must be > validAfter");
    const now = BigInt(nowSec());
    if (m.validBefore <= now) throw new SignerError("validBefore already expired");
    if (m.validBefore - now < BigInt(MIN_SIGN_TTL_SECONDS)) throw new SignerError("validBefore too soon to be settled");
    if (m.validBefore - now > BigInt(MAX_SIGN_TTL_SECONDS)) throw new SignerError("validBefore too far in the future");
    if (m.value === 0n) {
      const zeroMax = BigInt(MAX_ZERO_VALUE_TTL_SECONDS);
      if (m.validBefore - now > zeroMax) throw new SignerError("validBefore too far in the future for a zero-value authorization");
      if (m.validBefore - m.validAfter > zeroMax) throw new SignerError("validity window too long for a zero-value authorization");
    }
    if (typeof m.nonce !== "string" || !NONCE_RE.test(m.nonce)) throw new SignerError("nonce must be 32 bytes hex");
  }

  return {
    address: account.address,
    async signTransferWithAuthorization(req) {
      validate(req);
      // Rebuild every field from validated values; nothing from `req` is passed through verbatim.
      return account.signTypedData({
        domain: {
          name: req.domain.name,
          version: req.domain.version,
          chainId: req.domain.chainId,
          verifyingContract: getAddress(req.domain.verifyingContract),
        },
        types: TRANSFER_WITH_AUTHORIZATION_TYPES,
        primaryType: "TransferWithAuthorization",
        message: {
          from: account.address,
          to: getAddress(req.message.to),
          value: req.message.value,
          validAfter: req.message.validAfter,
          validBefore: req.message.validBefore,
          nonce: req.message.nonce.toLowerCase() as Hex,
        },
      });
    },
  };
}

/**
 * Read a hex private key from a file (accepts with or without a 0x prefix). Per SPEC 4.1 the file
 * must be a regular, non-symlink file owned by the daemon user with mode exactly 0400.
 */
export function readPrivateKeyFile(path: string): Hex {
  let text: string;
  try {
    text = readFileNoFollow(path, {
      maxBytes: MAX_KEY_FILE_BYTES,
      validate: (st) => {
        if ((st.mode & 0o077) !== 0) {
          throw new SignerError(`key file ${path} must not be accessible by group/other (chmod 0400)`);
        }
        if ((st.mode & 0o7777) !== 0o400) {
          throw new SignerError(`key file ${path} must have mode exactly 0400 (chmod 0400)`);
        }
        const uid = process.getuid?.();
        if (uid !== undefined && st.uid !== uid) throw new SignerError(`key file ${path} must be owned by the daemon user`);
      },
    });
  } catch (e) {
    if (e instanceof SignerError) throw e;
    throw new SignerError(`cannot read key file: ${(e as Error).message}`);
  }
  const raw = text.trim();
  const hex = raw.startsWith("0x") ? raw : `0x${raw}`;
  if (!/^0x[0-9a-fA-F]{64}$/.test(hex)) throw new SignerError("key file must contain a 32-byte hex private key");
  return hex.toLowerCase() as Hex;
}
