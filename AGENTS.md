# AGENTS.md — `x402-signer`

Authoritative specification: `SPEC.md` in this repo.

## Non-Negotiable Security Rules
- **Minimal TCB:** Never add `@x402/*` SDK packages, Permit2, SIWX, or arbitrary tx-signing helpers to the daemon. Only `viem` (`signTypedData`) + `zod` + SQLite WAL in runtime dependencies.
- **EIP-3009 Base USDC only (v1):** Only sign `TransferWithAuthorization` for allowlisted canonical USDC (`eip155:8453`, `0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913`). Hard-reject any unknown `verifyingContract`, `approve()`, raw tx, or `personal_sign`.
- **Atomic money math:** Always represent USDC amounts as `BigInt` atomic units (6 decimals) in policy, ledger, and signing logic — never floating-point math for cap checks.
- **Zero real keys in repo or tests:** Tests must generate ephemeral keys in memory and talk only to local mock HTTP servers. Never commit `.key`, `.env`, `policy.json`, or `callers.json`.
- **No redirects on outbound fetches:** Always use `redirect: "manual"` so allowlisted domains cannot bounce requests to unlisted origins.

## Commands
- `npm test` — run full Vitest unit & adversarial test suite (must stay fast and 100% offline).
- `npm run typecheck` — `tsc --noEmit` (zero errors required).
- `npm run build` — compile TypeScript to `dist/`.
