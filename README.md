# x402-signer

A hardened, isolated local **x402 v2 (EIP-3009 Base USDC) signing proxy** and **OpenAI-compatible loopback failover proxy** for AI agents.

`x402-signer` keeps the wallet private key out of agent processes, prompts, and environment variables. It runs as a dedicated unprivileged daemon over a Unix domain socket (plus an optional loopback-only TCP listener), terminates outbound HTTPS requests itself, enforces strict cryptographic and spend invariants, and settles `HTTP 402` challenges transparently.

## Why x402-signer

Giving AI agents raw wallet keys or broad payment SDKs creates unnecessary blast radius: prompt injections can exfiltrate keys, redirect requests, sign `approve()` / Permit2 / SIWX payloads, or drain balances in retry loops.

`x402-signer` isolates signing behind a minimal trusted computing base (TCB):

- **Minimal runtime dependencies:** only `viem` (`signTypedData` only), `zod`, and Node 22's built-in `node:sqlite` (WAL mode). No `@x402/*` SDKs, no Permit2, no SIWX, no raw transaction signing, no `approve()`, no `personal_sign`.
- **TLS origin binding & SSRF defense:** the daemon performs outbound HTTPS requests itself (`redirect: "manual"`), refusing unlisted domains, non-HTTPS schemes, userinfo, non-standard ports, percent-encoded path tricks, and redirects.
- **Strict EIP-3009 Base USDC scope:** signs only EIP-712 `TransferWithAuthorization` for canonical Base mainnet USDC (`eip155:8453`, `0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913`, domain `USD Coin` / `2`). Multi-option `accepts[]` payloads (such as Exa's 7-option challenge containing Circle Gateway entries) are strictly filtered.
- **Atomic budget ledger (SQLite WAL):** reserves spend inside `BEGIN IMMEDIATE` with exact `BigInt` atomic-unit math (zero floats), enforcing per-call caps, per-caller daily caps, and global UTC daily caps. Ambiguous post-sign timeouts or `5xx` errors are conservatively recorded as `unsettled_timeout` and remain counted against caps.
- **Idempotency & retry safety:** supports `Idempotency-Key` bound to `(caller_token_hash, key, request_fingerprint)` inside the reservation transaction, and emits `X-Should-Retry: false` on any non-clean outcome so SDKs never double-pay.
- **OpenAI-compatible loopback failover + native SSE streaming:** exposes `/v1/blockrun/chat/completions` and `/v1/blockrun/models` with automatic `max_tokens` defaulting, native Server-Sent Events (SSE) pass-through with backpressure and idle timeouts, and SSE fallback synthesis when upstream returns a buffered `chat.completion`.
- **Opt-in delegated origins & `$0` ownership auth:** supports PaySponge-style delegated `resource.url` origins (`allowedResourceOrigins`) and `$0` EIP-3009 wallet-ownership proofs (`allowZeroAmount`) per domain, with mandatory `allowedPayees` pinning and a 60-second `$0` TTL ceiling.
- **Fail-closed hot reload & kill switch:** validates `policy.json` and `callers.json` before atomically installing on `SIGHUP`, with an emergency `paused: true` kill switch that engages even if `callers.json` fails validation.

## Quickstart

### Requirements

- Node.js `>= 22.24.0`
- Linux / POSIX host (for Unix domain sockets and `0400`/`0600` file-permission enforcement)

### Build & Test

```bash
npm ci
npm run build
npm test
```

All tests run 100% offline against ephemeral in-memory keys and local mock HTTP servers.

### Provisioning (Recommended Isolation)

1. Run the daemon under a dedicated OS user (e.g. `x402signer`) with a root-owned config directory:
   - Private key file: owned by `x402signer`, mode `0400` (32-byte hex private key, with or without `0x`).
   - `policy.json`: owned by `root`, not group/world-writable (`0644` or `0640`).
   - `callers.json`: owned by `root`, not world-readable (`0640` root:`x402signer` or `0400`).
   - Ledger SQLite DB directory: writable only by `x402signer` (DB/WAL/SHM files are created `0600`).
2. Generate caller tokens and store only their **SHA-256 hex digests** in `callers.json`:

```bash
printf '%s' "$CALLER_TOKEN" | sha256sum
```

See `config/callers.example.json` and `config/policy.example.json`.

### Running the Daemon

```bash
node dist/index.js serve \
  --policy /etc/x402-signer/policy.json \
  --callers /etc/x402-signer/callers.json \
  --key-file /var/lib/x402-signer/signer.key \
  --db /var/lib/x402-signer/ledger.db \
  --jsonl /var/lib/x402-signer/ledger.jsonl \
  --socket /run/x402-signer/proxy.sock \
  --socket-mode 0660 \
  --pid-file /run/x402-signer/x402-signer.pid \
  --listen 127.0.0.1:4020
```

`--listen` is optional and strictly restricted to literal loopback addresses (`127.0.0.1:<port>` or `[::1]:<port>`). Non-loopback binds are refused.

### CLI Commands

```bash
# Inspect daemon health, wallet address, UTC spend, paid vs $0 counts, and recent ledger rows
x402-signer status --socket /run/x402-signer/proxy.sock --db /var/lib/x402-signer/ledger.db --policy /etc/x402-signer/policy.json

# Validate policy (and optionally callers) before sending SIGHUP
x402-signer reload --policy /etc/x402-signer/policy.json --callers /etc/x402-signer/callers.json --pid-file /run/x402-signer/x402-signer.pid

# Make an allowlisted x402 API call over the Unix socket
x402-signer call --socket /run/x402-signer/proxy.sock --token-env X402_CALLER_TOKEN \
  --url https://api.exa.ai/search --data '{"query":"x402 protocol","numResults":3}'
```

Optional rate-limited Telegram security alerts can be enabled via `TELEGRAM_BOT_TOKEN` and `TELEGRAM_CHAT_ID`.

## HTTP API

Both the Unix socket and optional loopback TCP listener serve the same authenticated handler:

- `GET /health` — unauthenticated local status (`ok`, `paused`, `walletAddress`, `dailySpentUsd`, `dailyCapUsd`, `policyLoadedAt`).
- `POST /proxy` — generic allowlisted x402 proxy. Requires `Authorization: Bearer <caller_token>` (or `X-Proxy-Caller-Token`). Body: `{ "method": "POST", "url": "https://...", "headers": {}, "body": ... }`. Returns upstream status/body plus `X-X402-Receipt`.
- `POST /v1/blockrun/chat/completions` — drop-in OpenAI-compatible chat completions proxy to `https://blockrun.ai/api/v1/chat/completions` (injects `defaultMaxTokens` if `max_tokens` and `max_completion_tokens` are omitted; supports native `stream: true` SSE).
- `GET /v1/blockrun/models` — OpenAI-compatible model listing pass-through.

## Policy Schema (`policy.json`)

```json
{
  "paused": false,
  "defaultPerCallCapUsd": 1.0,
  "dailyCapUsd": 4.0,
  "maxTtlSeconds": 600,
  "allowedDomains": {
    "api.exa.ai": {
      "allowedPathPrefixes": ["/search", "/contents", "/findSimilar", "/answer"]
    },
    "blockrun.ai": {
      "allowedPathPrefixes": ["/api/v1/chat/completions", "/api/v1/models"],
      "defaultMaxTokens": 1024
    },
    "x402.api.agentmail.to": {
      "maxPerCallUsd": 2.0,
      "allowedPathPrefixes": ["/v0/inboxes"],
      "allowedPayees": ["0x6e3184C204e596dED89E8A5693B602097F4Ab687"],
      "allowedResourceOrigins": ["https://api.paysponge.com"],
      "allowZeroAmount": true
    }
  }
}
```

### Top-Level Fields

| Field | Type | Required | Description |
|---|---|---|---|
| `paused` | `boolean` | No (`false`) | Global kill switch; immediately rejects all requests with `403 policy_paused`. |
| `defaultPerCallCapUsd` | `string \| number` | Yes | Global per-call cap in USD (up to 6 decimal places, exact `BigInt` parsing). |
| `dailyCapUsd` | `string \| number` | Yes | Global UTC calendar-day cap in USD across all callers. |
| `maxTtlSeconds` | `integer` | No (`600`) | Hard upper bound (`1..600`) on authorization validity (`validBefore - now`). |
| `allowedDomains` | `object` | Yes | Map of lowercase hostname → domain policy object. |

### Per-Domain Fields

| Field | Type | Default | Description |
|---|---|---|---|
| `maxPerCallUsd` | `string \| number` | `defaultPerCallCapUsd` | Per-domain per-call cap override (e.g. `2.0` for AgentMail inbox creation while global cap stays `1.0`). |
| `allowedPathPrefixes` | `string[]` | All paths | Allowed path prefixes (must start with `/`; no `?`, `#`, `\`, `.`, or `..`). |
| `allowedPayees` | `string[]` | Unpinned | Case-insensitive EVM `payTo` allowlist. **Mandatory** whenever `allowedResourceOrigins` or `allowZeroAmount` is enabled. |
| `defaultMaxTokens` | `integer` | — | Default `max_tokens` injected into `/v1/chat/completions` / `/api/v1/chat/completions` when omitted. |
| `allowedResourceOrigins` | `string[]` | Omitted | **Opt-in.** Exact canonical `https://` origins (scheme + lowercase host + optional non-default port, never wildcards) permitted in `PAYMENT-REQUIRED` `resource.url` when an API proxies x402 through a separate origin (e.g. PaySponge). Requires non-empty `allowedPayees`. |
| `allowZeroAmount` | `boolean` | `false` | **Opt-in.** Permits `$0` (`amount === "0"`) EIP-3009 wallet-ownership authorizations. Requires non-empty `allowedPayees`, clamps TTL (`validBefore - validAfter` and `validBefore - now`) to `min(60, maxTtlSeconds)`, accepts empty/missing `PAYMENT-RESPONSE.transaction`, and keeps `$0` auth counts separate from paid call totals in `x402-signer status` while logging every signature in SQLite/JSONL. |

## Examples

### Exa Search (`POST /proxy`)

```bash
x402-signer call --socket /run/x402-signer/proxy.sock --token-env X402_TOKEN \
  --url https://api.exa.ai/search \
  --data '{"query":"EIP-3009 transferWithAuthorization","numResults":5}'
```

### BlockRun OpenAI-Compatible Streaming (Loopback TCP)

```bash
curl -N http://127.0.0.1:4020/v1/blockrun/chat/completions \
  -H "Authorization: Bearer $X402_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"model":"openai/gpt-4o-mini","stream":true,"messages":[{"role":"user","content":"Hello"}]}'
```

### AgentMail over PaySponge (Paid Creation + `$0` Ownership Read)

```bash
# Create an inbox ($2.00 Base USDC, resource.url on https://api.paysponge.com)
x402-signer call --socket /run/x402-signer/proxy.sock --token-env X402_TOKEN \
  --method POST --url https://x402.api.agentmail.to/v0/inboxes --data '{}'

# List inboxes ($0 EIP-3009 wallet-ownership proof, clamped to <= 60s TTL)
x402-signer call --socket /run/x402-signer/proxy.sock --token-env X402_TOKEN \
  --method GET --url https://x402.api.agentmail.to/v0/inboxes
```

## Security Model & Spec

See [`SPEC.md`](./SPEC.md) for the full architecture specification and threat model, and [`AGENTS.md`](./AGENTS.md) for contributor security invariants.

## License

[MIT](./LICENSE) © 2026 cresthill-dev
