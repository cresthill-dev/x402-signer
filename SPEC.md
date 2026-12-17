# SPEC.md — x402 Isolated Signing Proxy (`x402-signer`)

## 1. Goal
Provide a small, self-custodial, local **HTTP payment proxy** (`x402-signer`) so local AI agents and services can pay HTTP `402` (x402 v2) APIs — such as **Exa** (`api.exa.ai`), **BlockRun** (`blockrun.ai`, OpenAI-compatible failover), and **AgentMail** (`x402.api.agentmail.to`) — without exposing a private key to agent prompts/tools and without relying on custodial/KYC wallets.

## 2. Explicit Non-Goals
- No token swaps, bridging, ERC-20 `approve()`, Permit2, SIWX logins, or arbitrary smart-contract calls.
- No custodial/KYC wallet providers.
- Out of scope for v1: Solana USDC, remote signers, additional EVM chains beyond Base (config-extensible only), and `upto` scheme.

## 3. Stack & Minimal Trusted Computing Base (TCB)
- **Runtime & Language:** TypeScript (strict ESM) on Node 22 (`>= 22.24.0`).
- **Core dependencies (pinned exact versions in `package-lock.json`):**
  - `viem` — audited EIP-712 / secp256k1 signing ONLY (`privateKeyToAccount` + `signTypedData`).
  - `zod` — strict schema validation of config, policy, proxy requests, and `PAYMENT-REQUIRED` / `PAYMENT-RESPONSE` headers.
  - Built-in `node:sqlite` in WAL mode — single-file atomic budget + audit ledger.
- **Deliberately excluded from the signer:** `@x402/*` SDK packages (avoids Permit2/SIWX/Solana attack surface and silent-fix SDK churn; x402 v2 `exact` EIP-3009 wire encoding is strict Zod-validated code).
- **Test runner:** `vitest` (devDependency only).

## 4. Security Architecture & Hard Invariants

### 4.1 Full Outbound HTTP Payment Proxy (TLS Origin Binding)
- The daemon **terminates the outbound HTTPS request itself** to the allowlisted upstream origin.
- Callers never submit arbitrary `accepts[]` blobs for blind signing; TLS cryptographically binds the `402 PAYMENT-REQUIRED` challenge to the allowlisted host.
- **Process isolation:** Runs as dedicated unprivileged Linux user `x402signer` listening on a Unix domain socket (`/run/x402-signer/proxy.sock`, `0660`) plus an optional loopback-only TCP listener (`127.0.0.1:<port>` or `[::1]:<port>`). The private key file (`0400`, owned by `x402signer`) never enters any agent env/prompt. Wallet balance is the hard physical blast-radius ceiling.

### 4.2 Strict Cryptographic Scope (EIP-3009 Base USDC Only)
- Signs **ONLY** EIP-712 `TransferWithAuthorization` (`primaryType: "TransferWithAuthorization"`).
- Hard-coded / allowlisted chain & asset table (v1: Base mainnet):
  - `network`: `eip155:8453` (`chainId: 8453`)
  - `asset` & `verifyingContract`: `0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913` (canonical Base USDC)
  - EIP-712 domain: `name: "USD Coin"`, `version: "2"`, `chainId: 8453`, `verifyingContract: 0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913`
- **Option filtering on multi-entry `accepts[]`** (e.g. live Exa responses offering 7 options including a 7-day Circle Gateway entry with `verifyingContract: 0x7777...00ee`):
  - Select ONLY an entry matching `scheme === "exact"`, allowlisted `network`, canonical `asset`, `extra.name === "USD Coin"`, `extra.version === "2"`, and NO unallowlisted `extra.verifyingContract`.
  - If `allowedPayees` is configured for the domain, `payTo` must match case-insensitively.
- **Signature fields:**
  - `from`: strictly the signer's own address.
  - `value`: parsed as `BigInt` atomic units (6 decimals for USDC), strictly `> 0n` and `<= per_call_cap_atomic` by default (`0n` permitted ONLY when per-domain opt-in `allowZeroAmount: true` and non-empty `allowedPayees` are configured).
  - `validAfter` / `validBefore`:
    - Paid calls (`value > 0n`): `validAfter = now - 60`, `validBefore = now + min(entry.maxTimeoutSeconds, policy.maxTtlSeconds)` where `policy.maxTtlSeconds <= 600` (and effective validity `>= 6s`).
    - Zero-amount auth calls (`value === 0n`, opt-in): both `validBefore - validAfter` and `validBefore - now` are hard-clamped to `<= min(60, policy.maxTtlSeconds)` (and `validBefore - now >= 6s`).
  - `nonce`: cryptographically random 32-byte hex (`crypto.randomBytes(32)`).
- Hard-reject anything outside this struct (no `approve()`, no Permit2, no raw txs, no `personal_sign`, no SIWX, no unknown `verifyingContract`).

### 4.3 Policy Engine & Atomic Budget Ledger (SQLite WAL)
- **Root-owned `policy.json`** (read-only to `x402signer`), hot-reloaded on `SIGHUP` (`x402-signer reload`), validated strictly by Zod (invalid reload keeps previous valid policy and logs error):
  - `paused: boolean` (kill switch — immediately rejects all calls with `403 policy_paused`).
  - `defaultPerCallCapUsd`: global per-call cap in USD (per-domain `maxPerCallUsd` override supported).
  - `dailyCapUsd`: global UTC calendar-day cap (`YYYY-MM-DD`).
  - `maxTtlSeconds`: hard ceiling `1..600` (default `600`).
  - `allowedDomains`: map of lowercase hostname → `{ maxPerCallUsd?, allowedPayees?: string[], allowedPathPrefixes?: string[], defaultMaxTokens?: number, allowedResourceOrigins?: string[], allowZeroAmount?: boolean }`.
    - **Opt-in delegated origins (`allowedResourceOrigins`):** exact canonical `https://` origins (scheme + lowercase host + optional non-default port, never wildcards) permitted in `PAYMENT-REQUIRED` `resource.url`. Requires non-empty `allowedPayees`.
    - **Opt-in `$0` auth (`allowZeroAmount`):** permits `$0` EIP-3009 wallet-ownership authorizations. Requires non-empty `allowedPayees`, clamps TTL to `<= min(60, maxTtlSeconds)`, accepts empty/missing `PAYMENT-RESPONSE.transaction`, and keeps `$0` auth counts separate from paid call counts in `x402-signer status`.
  - **Redirects disabled** (`redirect: "manual"`) on outbound upstream fetches so an allowlisted host cannot bounce the proxy to an unlisted host.
- **Chat-completions `max_tokens` guard & SSE:** For JSON POSTs to `/v1/blockrun/chat/completions` (or domains with `defaultMaxTokens`), if `max_tokens` and `max_completion_tokens` are omitted, inject `defaultMaxTokens` (`1024`) before sending. Supports native `stream: true` SSE relay with backpressure and idle timeouts, plus OpenAI SSE synthesis fallback if upstream returns a buffered `chat.completion`.
- **Atomic daily-cap reservation (SQLite WAL):**
  - Table `ledger`: `id`, `ts_utc`, `utc_day`, `caller`, `domain`, `path`, `payee`, `chain`, `asset`, `amount_atomic`, `nonce`, `valid_before`, `decision` (`reserved|settled|unsettled_timeout|denied`), `reason`, `http_status`, `tx_hash`.
  - Table `idempotency_keys`: binds `(caller_key, idem_key)` to a request fingerprint and `ledger_id` atomically inside `BEGIN IMMEDIATE`.
  - Before signing, run `BEGIN IMMEDIATE`: sum `amount_atomic` for `utc_day = today` where `decision IN ('reserved', 'settled', 'unsettled_timeout')`; reject if `sum + amount_atomic > daily_cap_atomic` (or caller sub-cap); otherwise insert `reserved` row and `COMMIT`.
  - After retry with `PAYMENT-SIGNATURE`:
    - `2xx` with valid settlement evidence (or absent `PAYMENT-RESPONSE`): update row → `settled` + `tx_hash`.
    - Ambiguous `5xx` / network timeout / invalid settlement evidence / body read failure on unconfirmed settlement: update row → `unsettled_timeout` (**conservatively stays counted against daily cap** and sets `X-Should-Retry: false`).
    - Explicit unsigned rejection (before dispatch): insert or release to `denied` row (not counted toward spend).
  - Optional append-only JSONL mirror (`ledger.jsonl`) for grep/backup parity.

### 4.4 Caller Auth, Interfaces & Alerts
- **Per-caller tokens:** `callers.json` (root-owned, not world-readable) maps `sha256(bearer_token)` → `caller_name` (or `{ name, dailyCapUsd? }`). Requests missing or failing `Authorization: Bearer <token>` (or `X-Proxy-Caller-Token`) get `401`.
- **Proxy HTTP API (Unix socket + optional loopback TCP):**
  - `POST /proxy` — generic allowlisted x402 proxy: JSON body `{ method, url, headers?, body? }`. Returns upstream status, response body, and `X-X402-Receipt`.
  - `POST /v1/blockrun/chat/completions` & `GET /v1/blockrun/models` — drop-in OpenAI-compatible pass-through to `https://blockrun.ai/api/v1/...`.
  - `GET /health` — unauthenticated local health check returning `{ ok, paused, walletAddress, dailySpentUsd, dailyCapUsd, dailySpentAtomic, dailyCapAtomic, policyLoadedAt }`.
- **Rate-limited Telegram alerts (optional env `TELEGRAM_BOT_TOKEN` + `TELEGRAM_CHAT_ID`):**
  - Instant alert on: `daily_cap_exceeded`, `policy_paused`, `spoofed_contract`, `non_eip3009`, `unlisted_domain`, `payee_mismatch`, `per_call_cap_exceeded`, `caller_revoked`.
  - Per-`(caller, domain, reason)` cooldown (default `15 min`) and global rate limits; alert send failure never blocks or crashes the proxy.
- **CLI (`x402-signer`):**
  - `x402-signer serve` — runs the daemon.
  - `x402-signer status` — prints wallet address, paused state, today's UTC spend vs cap, paid per-caller breakdown, `$0` auth counts, and last 10 ledger entries.
  - `x402-signer reload` — validates `policy.json` (and optional `callers.json`) and sends `SIGHUP` to daemon.
  - `x402-signer call` — minimal Unix-socket client helper for scripts.

## 5. Repo Layout
```
x402-signer/
├── LICENSE
├── README.md
├── SPEC.md
├── AGENTS.md
├── package.json
├── package-lock.json
├── tsconfig.json
├── config/
│   ├── policy.example.json
│   └── callers.example.json
├── src/
│   ├── index.ts          # CLI entrypoint (serve, status, reload, call)
│   ├── config.ts         # Zod schemas for policy.json, callers.json, daemon config
│   ├── x402.ts           # Strict x402 v2 PAYMENT-REQUIRED parser & selector
│   ├── signer.ts         # viem EIP-3009 TransferWithAuthorization signer only
│   ├── ledger.ts         # SQLite WAL atomic reservation + idempotency + JSONL mirror
│   ├── proxy.ts          # Outbound TLS fetch, chat/SSE guard, 402 retry loop
│   ├── server.ts         # Unix-socket + loopback TCP HTTP server
│   ├── safe-file.ts      # O_NOFOLLOW / fstat trust-boundary file loader
│   └── alerts.ts         # Rate-limited Telegram notifier
└── tests/
    ├── x402-adversarial.test.ts
    ├── signer.test.ts
    ├── ledger-concurrency.test.ts
    ├── proxy-e2e.test.ts
    ├── reload-and-auth.test.ts
    ├── audit-round2.test.ts
    ├── loopback-and-sse.test.ts
    └── agentmail-opt-in.test.ts
```

## 6. Acceptance Tests
All tests run 100% offline against deterministic fixtures and local mock HTTP 402 servers using ephemeral in-memory keys (never real funds):
1. **Spoofed `verifyingContract` & multi-option filtering:** Selects ONLY canonical Base USDC and clamps TTL; rejects spoofed contracts with `403` and `$0` spent.
2. **Wrong `chainId` / non-EIP-3009 / `approve()` / SIWX:** Rejects non-Base chains, non-`exact` schemes, mismatched EIP-712 domains, required extensions, and malformed/oversized headers.
3. **Per-call cap & far-future TTL:** Enforces exact `BigInt` caps and TTL ceilings (including 60s ceiling for opt-in `$0` auths).
4. **Concurrent daily-cap race:** 20 simultaneous `$0.40` requests against a `$2.00` cap yield exactly 5 settled calls and 15 `daily_cap_exceeded` rejections.
5. **Conservative timeout accounting & idempotency:** Post-sign timeouts/`5xx`/body failures remain counted (`unsettled_timeout`) and `Idempotency-Key` prevents double-signing.
6. **Domain allowlist, delegated origins & redirect blocking:** Unlisted domains and redirects are rejected; opt-in `allowedResourceOrigins` and `allowZeroAmount` require `allowedPayees`.
7. **Chat `max_tokens` guard, loopback TCP & native SSE:** Injects `defaultMaxTokens`, relays native SSE with backpressure/idle timeout, and synthesizes SSE for buffered completions.
8. **Caller auth, SIGHUP reload & kill switch:** Enforces constant-time bearer hash checks, atomic two-file reloads, fail-closed `paused: true`, and mid-flight revocation/re-checks.
9. **Cryptographic verification:** Independent `viem` `verifyTypedData` recovery matches signer address and exact EIP-3009 parameters.
