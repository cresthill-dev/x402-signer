/** Real live Exa 7-option PAYMENT-REQUIRED payload (verbatim). */
export const EXA_FIXTURE = {
  x402Version: 2,
  resource: {
    url: "https://api.exa.ai/search",
    description: "Exa /search endpoint",
    mimeType: "application/json",
  },
  accepts: [
    {
      scheme: "exact",
      network: "eip155:8453",
      amount: "7000",
      payTo: "0x6d6E695b09861467c7d462f5AAF31cF3540B9192",
      maxTimeoutSeconds: 60,
      asset: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
      extra: { name: "USD Coin", version: "2", totalUsd: 0.007, acceptId: "legacy" },
    },
    {
      scheme: "exact",
      network: "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp",
      amount: "7000",
      payTo: "12Ec2cJmfR1C9uwejzxcuMhUgEC7wDrLgm1wBvvR5w9E",
      maxTimeoutSeconds: 60,
      asset: "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v",
      extra: { name: "USD Coin", version: "2", acceptId: "solana-usdc-mainnet" },
    },
    {
      scheme: "exact",
      network: "eip155:8453",
      amount: "7000",
      payTo: "0xB98eF29eb2be19Ae646A8FC0248255B90A332dbC",
      maxTimeoutSeconds: 604900,
      asset: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
      extra: {
        name: "GatewayWalletBatched",
        version: "1",
        verifyingContract: "0x77777777dcc4d5a8b6e418fd04d8997ef11000ee",
        minValiditySeconds: 604800,
        acceptId: "base-usdc-gateway",
      },
    },
    {
      scheme: "exact",
      network: "eip155:480",
      amount: "7000",
      payTo: "0xB98eF29eb2be19Ae646A8FC0248255B90A332dbC",
      maxTimeoutSeconds: 604900,
      asset: "0x79A02482A880bCE3F13e09Da970dC34db4CD24d1",
      extra: {
        name: "GatewayWalletBatched",
        version: "1",
        verifyingContract: "0x77777777dcc4d5a8b6e418fd04d8997ef11000ee",
        acceptId: "worldchain-usdc-gateway",
      },
    },
    {
      scheme: "exact",
      network: "eip155:5042",
      amount: "7000",
      payTo: "0xB98eF29eb2be19Ae646A8FC0248255B90A332dbC",
      maxTimeoutSeconds: 604900,
      asset: "0x3600000000000000000000000000000000000000",
      extra: {
        name: "GatewayWalletBatched",
        version: "1",
        verifyingContract: "0x77777777dcc4d5a8b6e418fd04d8997ef11000ee",
        acceptId: "arc-usdc-gateway",
      },
    },
    {
      scheme: "exact",
      network: "eip155:5042",
      amount: "7000",
      payTo: "0xB98eF29eb2be19Ae646A8FC0248255B90A332dbC",
      maxTimeoutSeconds: 3600,
      asset: "0x3600000000000000000000000000000000000000",
      extra: { assetTransferMethod: "eip3009", name: "USDC", version: "2", acceptId: "arc-usdc-circle" },
    },
    {
      scheme: "exact",
      network: "eip155:8453",
      amount: "7000",
      payTo: "0xB98eF29eb2be19Ae646A8FC0248255B90A332dbC",
      maxTimeoutSeconds: 3600,
      asset: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
      extra: { assetTransferMethod: "eip3009", name: "USD Coin", version: "2", acceptId: "base-usdc-circle" },
    },
  ],
  error: "Payment required to access this resource",
  extensions: {
    agentkit: {
      info: {
        version: "1",
        domain: "api.exa.ai",
        uri: "https://api.exa.ai/search",
        nonce: "5cda89cf42e8aa47e0a5035c6af37d43",
      },
    },
  },
} as const;

export const BASE_USDC = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
export const GATEWAY_CONTRACT = "0x77777777dcc4d5a8b6e418fd04d8997ef11000ee";
export const EXA_PAYEE_LEGACY = "0x6d6E695b09861467c7d462f5AAF31cF3540B9192";
export const EXA_PAYEE_CIRCLE = "0xB98eF29eb2be19Ae646A8FC0248255B90A332dbC";

/** Deep-cloned, mutable copy of one fixture entry. */
export function entry(i: number): Record<string, any> {
  return structuredClone(EXA_FIXTURE.accepts[i]) as Record<string, any>;
}

export function paymentRequired(accepts: unknown[], extra: Record<string, unknown> = {}): Record<string, any> {
  const { accepts: _a, ...rest } = structuredClone(EXA_FIXTURE) as Record<string, any>;
  return { ...rest, accepts, ...extra };
}

export const b64 = (v: unknown): string =>
  Buffer.from(typeof v === "string" ? v : JSON.stringify(v), "utf8").toString("base64");
