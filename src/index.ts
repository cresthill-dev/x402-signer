#!/usr/bin/env -S node --disable-warning=ExperimentalWarning
/**
 * x402-signer CLI: serve | status | reload | call
 *
 * NOTE: the production CLI never enables `allowInsecureTestOrigins`; plain-HTTP
 * upstreams exist only for programmatic use in local tests.
 */
import { closeSync, constants, existsSync, openSync, readFileSync, unlinkSync, writeSync } from "node:fs";
import http from "node:http";
import { parseArgs } from "node:util";
import { Alerter } from "./alerts.js";
import {
  CallerRegistry,
  DEFAULT_SOCKET_PATH,
  PolicyManager,
  createLogger,
  formatConfigError,
  formatListenAddress,
  formatUsdc,
  readJsonFile,
  reloadConfigs,
  resolveDaemonConfig,
  validateCallersFile,
  validatePolicyFile,
} from "./config.js";
import { Ledger } from "./ledger.js";
import { PaymentProxy } from "./proxy.js";
import { startServer } from "./server.js";
import { createEip3009Signer, readPrivateKeyFile } from "./signer.js";

const USAGE = `x402-signer <command> [options]

Commands:
  serve   --policy P --callers C --key-file K --db D [--socket S] [--socket-mode 0660]
          [--jsonl J] [--pid-file F] [--config cfg.json]
          [--listen 127.0.0.1:PORT | --listen [::1]:PORT]   (loopback-only TCP, in addition to the socket)
          [--request-timeout-ms MS]                          (upstream timeout, 1000-300000, default 250000)
  status  [--socket S] [--db D] [--policy P]
  reload  --policy P [--callers C] (--pid-file F | --pid N)
  call    --socket S --token-env ENV_VAR --url URL [--method M] [--header "K: V"]... [--data STRING]
          [--idempotency-key K] [--timeout MS]

Env fallbacks: X402_SIGNER_{POLICY,CALLERS,KEY_FILE,DB,SOCKET,SOCKET_MODE,JSONL,PID_FILE,BLOCKRUN_BASE_URL,LISTEN,REQUEST_TIMEOUT_MS}
Alerts (optional): TELEGRAM_BOT_TOKEN, TELEGRAM_CHAT_ID
`;

class UsageError extends Error {}

/** The ledger is the spend authority; an in-memory (non-durable) one would reset caps on every restart. */
function assertDurableDbPath(p: string): void {
  if (p.trim() === "" || p.trim() === ":memory:" || /^file:/i.test(p.trim())) {
    throw new UsageError("--db must be a filesystem path (in-memory / URI databases are not allowed when serving)");
  }
}

/** Write the PID file without following a pre-planted symlink. */
function writePidFile(path: string): void {
  const fd = openSync(path, constants.O_CREAT | constants.O_WRONLY | constants.O_TRUNC | constants.O_NOFOLLOW, 0o644);
  try {
    writeSync(fd, `${process.pid}\n`);
  } finally {
    closeSync(fd);
  }
}

const env = process.env;

// ---------------------------------------------------------------------------
// serve
// ---------------------------------------------------------------------------

async function cmdServe(argv: string[]): Promise<void> {
  const { values } = parseArgs({
    args: argv,
    options: {
      config: { type: "string" },
      policy: { type: "string" },
      callers: { type: "string" },
      "key-file": { type: "string" },
      db: { type: "string" },
      socket: { type: "string" },
      "socket-mode": { type: "string" },
      jsonl: { type: "string" },
      "pid-file": { type: "string" },
      listen: { type: "string" },
      "request-timeout-ms": { type: "string" },
    },
    strict: true,
  });

  const configPath = values.config ?? env.X402_SIGNER_CONFIG;
  let file: Record<string, unknown> = {};
  if (configPath) {
    const raw = readJsonFile(configPath);
    if (typeof raw !== "object" || raw === null || Array.isArray(raw)) throw new UsageError("--config must be a JSON object");
    file = raw as Record<string, unknown>;
  }
  const cfg = resolveDaemonConfig(
    {
      policyPath: values.policy,
      callersPath: values.callers,
      keyFile: values["key-file"],
      dbPath: values.db,
      socketPath: values.socket,
      socketMode: values["socket-mode"],
      jsonlPath: values.jsonl,
      pidFile: values["pid-file"],
      listen: values.listen,
      requestTimeoutMs: values["request-timeout-ms"],
    },
    env,
    file,
  );

  assertDurableDbPath(cfg.dbPath);
  const logger = createLogger();
  const policy = new PolicyManager(cfg.policyPath, logger);
  const callers = new CallerRegistry(cfg.callersPath, logger);
  const signer = createEip3009Signer(readPrivateKeyFile(cfg.keyFile));
  const ledger = new Ledger(cfg.dbPath, { jsonlPath: cfg.jsonlPath, logger });
  const alerts = Alerter.fromEnv(env, { cooldownMs: cfg.alertCooldownMs, logger });
  const proxy = new PaymentProxy({
    policy,
    callers,
    ledger,
    signer,
    alerts,
    logger,
    requestTimeoutMs: cfg.requestTimeoutMs,
    // allowInsecureTestOrigins intentionally NOT set here.
  });

  const running = await startServer({
    socketPath: cfg.socketPath,
    socketMode: cfg.socketMode,
    proxy,
    callers,
    policy,
    ledger,
    walletAddress: signer.address,
    blockrunBaseUrl: cfg.blockrunBaseUrl,
    listen: cfg.listen,
    logger,
  });

  if (cfg.pidFile) writePidFile(cfg.pidFile);
  logger.info("x402-signer listening", {
    socket: cfg.socketPath,
    listen: running.listenAddress ? formatListenAddress(running.listenAddress) : undefined,
    wallet: signer.address,
    alerts: alerts.enabled,
    paused: policy.get().paused,
  });

  process.on("SIGHUP", () => {
    // Both files are validated before either is installed (see reloadConfigs).
    const r = reloadConfigs(policy, callers, logger);
    logger.info("SIGHUP handled", { policy: r.policy.ok, callers: r.callers.ok, applied: r.applied });
  });

  let shuttingDown = false;
  const shutdown = async (sig: string): Promise<void> => {
    if (shuttingDown) return;
    shuttingDown = true;
    logger.info("shutting down", { signal: sig });
    await running.close();
    // Let in-flight signed retries finish recording settlement before SQLite closes.
    const drained = await proxy.drain(15_000);
    if (!drained) logger.warn("shutdown: timed out waiting for in-flight signed retries");
    await alerts.idle();
    ledger.close();
    if (cfg.pidFile) {
      try {
        unlinkSync(cfg.pidFile);
      } catch {
        /* already gone */
      }
    }
    process.exit(0);
  };
  process.on("SIGTERM", () => void shutdown("SIGTERM"));
  process.on("SIGINT", () => void shutdown("SIGINT"));
}

// ---------------------------------------------------------------------------
// socket helper
// ---------------------------------------------------------------------------

interface SocketResponse {
  status: number;
  headers: http.IncomingHttpHeaders;
  body: Buffer;
}

function socketRequest(
  socketPath: string,
  path: string,
  method: string,
  headers: Record<string, string> = {},
  body?: string,
  timeoutMs = 60_000,
  /** Called on response headers; return true to take over streaming the body (it is then not buffered). */
  onHead?: (status: number, headers: http.IncomingHttpHeaders) => boolean,
): Promise<SocketResponse> {
  return new Promise((resolve, reject) => {
    const req = http.request(
      { socketPath, path, method, headers: { ...headers, ...(body !== undefined ? { "content-length": String(Buffer.byteLength(body)) } : {}) }, timeout: timeoutMs },
      (res) => {
        const status = res.statusCode ?? 0;
        if (onHead?.(status, res.headers)) {
          let settled = false;
          const onDrain = (): void => void res.resume();
          const cleanupDrain = (): void => void process.stdout.removeListener("drain", onDrain);
          const onStdoutError = (err: Error): void => {
            cleanupDrain();
            process.stdout.removeListener("error", onStdoutError);
            res.destroy();
            req.destroy();
            if (!settled) {
              settled = true;
              reject(err);
            } else {
              // Downstream pipe closed while queued stdout bytes were still flushing after res ended.
              process.exitCode = 1;
            }
          };
          process.stdout.on("error", onStdoutError);
          res.on("data", (c: Buffer) => {
            if (!process.stdout.write(c)) {
              res.pause();
              process.stdout.once("drain", onDrain);
            }
          });
          res.on("end", () => {
            cleanupDrain();
            // Keep onStdoutError attached until queued writes flush (or exit) so a late EPIPE never crashes unhandled.
            const finish = (): void => {
              if (!settled) {
                settled = true;
                resolve({ status, headers: res.headers, body: Buffer.alloc(0) });
              }
            };
            if (process.stdout.writableLength > 0) {
              process.stdout.once("drain", () => {
                process.stdout.removeListener("error", onStdoutError);
                finish();
              });
            } else {
              finish();
            }
          });
          res.on("error", (e) => {
            cleanupDrain();
            process.stdout.removeListener("error", onStdoutError);
            if (!settled) {
              settled = true;
              reject(e);
            }
          });
          res.on("aborted", () => {
            cleanupDrain();
            process.stdout.removeListener("error", onStdoutError);
            if (!settled) {
              settled = true;
              reject(new Error("response aborted"));
            }
          });
          return;
        }
        const chunks: Buffer[] = [];
        res.on("data", (c: Buffer) => chunks.push(c));
        res.on("end", () => resolve({ status: res.statusCode ?? 0, headers: res.headers, body: Buffer.concat(chunks) }));
        res.on("error", reject);
      },
    );
    req.on("timeout", () => req.destroy(new Error("timed out")));
    req.on("error", reject);
    if (body !== undefined) req.write(body);
    req.end();
  });
}

// ---------------------------------------------------------------------------
// status
// ---------------------------------------------------------------------------

async function cmdStatus(argv: string[]): Promise<void> {
  const { values } = parseArgs({
    args: argv,
    options: { socket: { type: "string" }, db: { type: "string" }, policy: { type: "string" } },
    strict: true,
  });
  const socketPath = values.socket ?? env.X402_SIGNER_SOCKET ?? DEFAULT_SOCKET_PATH;
  const dbPath = values.db ?? env.X402_SIGNER_DB;
  const policyPath = values.policy ?? env.X402_SIGNER_POLICY;

  let health: Record<string, unknown> | undefined;
  try {
    const r = await socketRequest(socketPath, "/health", "GET", {}, undefined, 3000);
    if (r.status === 200) health = JSON.parse(r.body.toString("utf8")) as Record<string, unknown>;
  } catch {
    /* daemon unreachable; fall back to DB / policy file */
  }

  let capAtomic: bigint | undefined;
  let paused: boolean | undefined;
  if (health) {
    capAtomic = BigInt(String(health.dailyCapAtomic));
    paused = Boolean(health.paused);
  } else if (policyPath) {
    const p = validatePolicyFile(policyPath);
    capAtomic = p.dailyCapAtomic;
    paused = p.paused;
  }

  console.log("x402-signer status");
  console.log(`daemon:        ${health ? `up (${socketPath})` : `unreachable (${socketPath})`}`);
  console.log(`wallet:        ${health ? String(health.walletAddress) : "unknown (daemon unreachable)"}`);
  console.log(`paused:        ${paused === undefined ? "unknown" : paused ? "YES" : "no"}`);
  if (health) console.log(`policy loaded: ${String(health.policyLoadedAt)}`);

  if (!dbPath) {
    if (!health) throw new UsageError("daemon unreachable and no --db given");
    console.log(`UTC spend:     $${String(health.dailySpentUsd)} / $${String(health.dailyCapUsd)}`);
    return;
  }
  if (!existsSync(dbPath)) throw new UsageError(`database not found: ${dbPath}`);

  const ledger = new Ledger(dbPath, { readOnly: true });
  try {
    const sum = ledger.dailySummary();
    console.log(`UTC day:       ${sum.day}`);
    console.log(`UTC spend:     $${formatUsdc(sum.spentAtomic)} / ${capAtomic === undefined ? "(cap unknown)" : "$" + formatUsdc(capAtomic)}`);
    console.log("by caller (paid):");
    if (sum.byCaller.length === 0) console.log("  (none)");
    for (const c of sum.byCaller) {
      console.log(`  ${c.caller.padEnd(16)} $${formatUsdc(c.spentAtomic)}  (${c.count} call${c.count === 1 ? "" : "s"})`);
    }
    console.log(`$0 auths today: ${sum.zeroAuthCount}`);
    for (const c of sum.zeroAuthByCaller) {
      console.log(`  ${c.caller.padEnd(16)} ${c.count} auth${c.count === 1 ? "" : "s"}`);
    }
    console.log("last 10 ledger entries:");
    const rows = ledger.recent(10);
    if (rows.length === 0) console.log("  (none)");
    for (const r of rows) {
      console.log(
        `  #${r.id} ${r.ts_utc} ${r.decision.padEnd(17)} ${r.caller} ${r.domain}${r.path} ` +
          `$${formatUsdc(BigInt(r.amount_atomic))}` +
          (r.reason ? ` reason=${r.reason}` : "") +
          (r.http_status ? ` http=${r.http_status}` : "") +
          (r.tx_hash ? ` tx=${r.tx_hash}` : ""),
      );
    }
  } finally {
    ledger.close();
  }
}

// ---------------------------------------------------------------------------
// reload
// ---------------------------------------------------------------------------

function cmdReload(argv: string[]): number {
  const { values } = parseArgs({
    args: argv,
    options: {
      policy: { type: "string" },
      callers: { type: "string" },
      "pid-file": { type: "string" },
      pid: { type: "string" },
    },
    strict: true,
  });
  const policyPath = values.policy ?? env.X402_SIGNER_POLICY;
  if (!policyPath) throw new UsageError("--policy is required");

  // Validate BEFORE signalling: an invalid file must never trigger a reload attempt.
  let policy;
  try {
    policy = validatePolicyFile(policyPath);
  } catch (e) {
    throw new Error(`validation failed, SIGHUP not sent: ${formatConfigError(e)}`);
  }
  let callersError: string | undefined;
  if (values.callers) {
    try {
      validateCallersFile(values.callers);
    } catch (e) {
      callersError = formatConfigError(e);
      // Emergency pause must still reach the daemon (it applies pause-only on a broken callers file).
      if (!policy.paused) throw new Error(`validation failed, SIGHUP not sent: ${callersError}`);
      console.error(`warning: callers file invalid (${callersError}); sending SIGHUP anyway so the pause engages`);
    }
  }

  let pid: number;
  const pidFile = values["pid-file"] ?? env.X402_SIGNER_PID_FILE;
  if (values.pid !== undefined) pid = Number(values.pid);
  else if (pidFile) pid = Number(readFileSync(pidFile, "utf8").trim());
  else throw new UsageError("--pid-file or --pid is required");
  if (!Number.isInteger(pid) || pid <= 1) throw new UsageError("invalid pid");

  process.kill(pid, "SIGHUP");
  console.log(`policy valid; SIGHUP sent to ${pid}`);
  if (callersError !== undefined) {
    console.error("error: callers file failed validation; SIGHUP sent for emergency pause — verify paused=YES via 'x402-signer status'");
    return 1;
  }
  return 0;
}

// ---------------------------------------------------------------------------
// call
// ---------------------------------------------------------------------------

async function cmdCall(argv: string[]): Promise<number> {
  const { values } = parseArgs({
    args: argv,
    options: {
      socket: { type: "string" },
      "token-env": { type: "string" },
      url: { type: "string" },
      method: { type: "string" },
      header: { type: "string", multiple: true },
      data: { type: "string" },
      "idempotency-key": { type: "string" },
      timeout: { type: "string" },
    },
    strict: true,
  });
  const socketPath = values.socket ?? env.X402_SIGNER_SOCKET ?? DEFAULT_SOCKET_PATH;
  if (!values["token-env"]) throw new UsageError("--token-env is required");
  if (!values.url) throw new UsageError("--url is required");
  const token = env[values["token-env"]];
  if (!token) throw new UsageError(`environment variable ${values["token-env"]} is empty or unset`);

  const timeoutMs = values.timeout === undefined ? 310_000 : Number(values.timeout);
  if (!Number.isSafeInteger(timeoutMs) || timeoutMs <= 0) throw new UsageError("--timeout must be a positive integer (ms)");

  const headers: Record<string, string> = {};
  let idempotencyKey = values["idempotency-key"];
  for (const h of values.header ?? []) {
    const i = h.indexOf(":");
    if (i <= 0) throw new UsageError(`invalid --header ${JSON.stringify(h)} (expected "Name: value")`);
    const name = h.slice(0, i).trim();
    const value = h.slice(i + 1).trim();
    const lname = name.toLowerCase();
    if (lname === "idempotency-key" || lname === "x-idempotency-key") {
      // Lifted onto the outer HTTP request so the daemon sees exactly one authoritative key.
      if (idempotencyKey !== undefined && idempotencyKey !== value) throw new UsageError("conflicting idempotency keys");
      idempotencyKey = value;
      continue;
    }
    headers[name] = value;
  }
  if (values.data !== undefined && !Object.keys(headers).some((k) => k.toLowerCase() === "content-type")) {
    try {
      JSON.parse(values.data);
      headers["content-type"] = "application/json";
    } catch {
      /* not JSON: leave content-type to the caller */
    }
  }

  const method = (values.method ?? (values.data !== undefined ? "POST" : "GET")).toUpperCase();
  const payload = JSON.stringify({
    method,
    url: values.url,
    ...(Object.keys(headers).length ? { headers } : {}),
    ...(values.data !== undefined ? { body: values.data } : {}),
  });

  const r = await socketRequest(socketPath, "/proxy", "POST", {
    authorization: `Bearer ${token}`,
    "content-type": "application/json",
    ...(idempotencyKey !== undefined ? { "idempotency-key": idempotencyKey } : {}),
  }, payload, timeoutMs, (status, h) => {
    // SSE: log the status line as soon as headers arrive, then pipe chunks incrementally.
    if (!/^text\/event-stream/i.test(String(h["content-type"] ?? ""))) return false;
    const rc = h["x-x402-receipt"];
    console.error(`HTTP ${status}${rc ? ` receipt=${String(rc)}` : ""}`);
    return true;
  });

  if (!/^text\/event-stream/i.test(String(r.headers["content-type"] ?? ""))) {
    const receipt = r.headers["x-x402-receipt"];
    console.error(`HTTP ${r.status}${receipt ? ` receipt=${String(receipt)}` : ""}`);
    process.stdout.write(r.body); // raw bytes, exactly as received
  }
  return r.status >= 200 && r.status < 300 ? 0 : 1;
}

// ---------------------------------------------------------------------------

async function main(): Promise<number> {
  const [cmd, ...rest] = process.argv.slice(2);
  switch (cmd) {
    case "serve":
      await cmdServe(rest);
      return -1; // keep running
    case "status":
      await cmdStatus(rest);
      return 0;
    case "reload":
      return cmdReload(rest);
    case "call":
      return cmdCall(rest);
    case undefined:
    case "help":
    case "--help":
    case "-h":
      process.stdout.write(USAGE);
      return cmd === undefined ? 2 : 0;
    default:
      throw new UsageError(`unknown command ${JSON.stringify(cmd)}`);
  }
}

main().then(
  (code) => {
    if (code >= 0) process.exitCode = code;
  },
  (e: unknown) => {
    const msg = e instanceof Error && e.name !== "ZodError" ? e.message : formatConfigError(e);
    console.error(`error: ${msg}`);
    if (e instanceof UsageError) console.error("\n" + USAGE);
    process.exit(e instanceof UsageError ? 2 : 1);
  },
);
