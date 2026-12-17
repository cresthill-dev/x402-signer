/**
 * SQLite (WAL) budget + audit ledger.
 *
 * Amounts are stored as TEXT (base-10 atomic USDC) and summed with BigInt inside
 * `BEGIN IMMEDIATE`, so there is no float precision loss and no 64-bit overflow.
 */
import { dirname } from "node:path";
import { appendFileSync, chmodSync, closeSync, constants, lstatSync, openSync } from "node:fs";
import { DatabaseSync } from "node:sqlite";
import { isMainThread } from "node:worker_threads";
import { silentLogger, type Logger } from "./config.js";

export type Decision = "reserved" | "settled" | "unsettled_timeout" | "denied";
/** Decisions that count against the daily cap. */
const COUNTED = "('reserved','settled','unsettled_timeout')";

export interface LedgerRow {
  id: number;
  ts_utc: string;
  utc_day: string;
  caller: string;
  domain: string;
  path: string;
  payee: string | null;
  chain: string | null;
  asset: string | null;
  amount_atomic: string;
  nonce: string | null;
  valid_before: number | null;
  decision: Decision;
  reason: string | null;
  http_status: number | null;
  tx_hash: string | null;
}

export interface ReservationRequest {
  caller: string;
  domain: string;
  path: string;
  payee: string;
  chain: string;
  asset: string;
  amountAtomic: bigint;
  nonce: string;
  validBefore: bigint;
  dailyCapAtomic: bigint;
  /** Per-caller sub-cap, if configured. */
  callerDailyCapAtomic?: bigint;
  /** Stable caller identity for idempotency (token digest); falls back to `caller`. Rename-safe. */
  callerKey?: string;
  /** Binds (callerKey, key) to a request fingerprint in the same transaction as the reservation. */
  idempotency?: { key: string; fingerprint: string };
  /** Explicit opt-in to record a zero-amount (auth-only) reservation. */
  allowZeroAmount?: boolean;
}

export type ReserveResult =
  | { ok: true; id: number; utcDay: string }
  | {
      ok: false;
      reason: "daily_cap_exceeded";
      scope: "global" | "caller";
      spentAtomic: bigint;
      capAtomic: bigint;
      deniedId: number;
    }
  | {
      ok: false;
      reason: "idempotency_conflict";
      /** true: same request already charged; false: key reused with a different request. */
      sameRequest: boolean;
      existing: LedgerRow | undefined;
    };

export interface DeniedRecord {
  caller: string;
  domain: string;
  path: string;
  reason: string;
  payee?: string;
  chain?: string;
  asset?: string;
  amountAtomic?: bigint;
  httpStatus?: number;
}

export interface DailySummary {
  day: string;
  spentAtomic: bigint;
  /** Paid rows only (amount_atomic > 0). */
  byCaller: { caller: string; spentAtomic: bigint; count: number }[];
  /** Zero-amount authorization rows (never counted in `byCaller`). */
  zeroAuthCount: number;
  zeroAuthByCaller: { caller: string; count: number }[];
}

export interface LedgerOptions {
  jsonlPath?: string;
  logger?: Logger;
  now?: () => Date;
  /** Open an existing DB without writing (used by `x402-signer status`). */
  readOnly?: boolean;
}

const SCHEMA = `
CREATE TABLE IF NOT EXISTS ledger (
  id            INTEGER PRIMARY KEY AUTOINCREMENT,
  ts_utc        TEXT NOT NULL,
  utc_day       TEXT NOT NULL,
  caller        TEXT NOT NULL,
  domain        TEXT NOT NULL,
  path          TEXT NOT NULL,
  payee         TEXT,
  chain         TEXT,
  asset         TEXT,
  amount_atomic TEXT NOT NULL DEFAULT '0'
                CHECK (length(amount_atomic) > 0 AND amount_atomic NOT GLOB '*[^0-9]*'),
  nonce         TEXT,
  valid_before  INTEGER,
  decision      TEXT NOT NULL CHECK (decision IN ('reserved','settled','unsettled_timeout','denied')),
  reason        TEXT,
  http_status   INTEGER,
  tx_hash       TEXT
);
CREATE INDEX IF NOT EXISTS idx_ledger_day_decision ON ledger (utc_day, decision);
CREATE TABLE IF NOT EXISTS idempotency_keys (
  caller_key  TEXT NOT NULL,
  idem_key    TEXT NOT NULL,
  fingerprint TEXT NOT NULL,
  ledger_id   INTEGER NOT NULL,
  created_at  TEXT NOT NULL,
  PRIMARY KEY (caller_key, idem_key)
);
`;

const MAX_FIELD = 512;
const clip = (s: string | undefined | null): string | null =>
  s == null ? null : s.length > MAX_FIELD ? s.slice(0, MAX_FIELD) : s;

/** SQLITE_BUSY / SQLITE_LOCKED (another writer held the lock past busy_timeout). */
export function isBusyError(e: unknown): boolean {
  const err = e as { errcode?: number; message?: string } | undefined;
  return (
    err?.errcode === 5 ||
    err?.errcode === 6 ||
    /database is locked|database table is locked|SQLITE_BUSY/i.test(String(err?.message ?? ""))
  );
}

export function utcDay(d: Date): string {
  return d.toISOString().slice(0, 10);
}

export class Ledger {
  private readonly db: DatabaseSync;
  private readonly now: () => Date;
  private readonly logger: Logger;
  private readonly jsonlPath?: string;

  constructor(dbPath: string, opts: LedgerOptions = {}) {
    this.now = opts.now ?? (() => new Date());
    this.logger = opts.logger ?? silentLogger;
    this.jsonlPath = opts.readOnly ? undefined : opts.jsonlPath;
    this.db = Ledger.open(dbPath, opts.readOnly === true);
  }

  /**
   * Open (creating if needed) the database so that the .db, .db-wal and .db-shm files are all
   * owner-only: umask 077 for the duration of creation, refuse pre-existing loose files, and verify
   * that WAL mode really took effect.
   */
  private static open(dbPath: string, readOnly: boolean): DatabaseSync {
    const memory = dbPath === ":memory:";
    const files = memory ? [] : [dbPath, `${dbPath}-wal`, `${dbPath}-shm`];
    const present = (f: string): boolean => {
      try {
        const st = lstatSync(f);
        if (!st.isFile() || (st.mode & 0o077) !== 0) {
          throw new Error(`${f} must be a regular file with no group/other access (chmod 0600)`);
        }
        return true;
      } catch (e) {
        if ((e as NodeJS.ErrnoException).code === "ENOENT") return false;
        throw e;
      }
    };
    if (!memory) {
      const pst = lstatSync(dirname(dbPath));
      if ((pst.mode & 0o002) !== 0 && (pst.mode & 0o1000) === 0) {
        throw new Error(`${dirname(dbPath)} is world-writable without the sticky bit; refusing to open ledger`);
      }
    }
    const isNew = !memory && !files.map(present)[0]; // map: check every file, not just the first
    if (isNew && !isMainThread) {
      throw new Error("refusing to create a new ledger database from a worker thread (cannot control umask)");
    }
    if (isNew && readOnly) throw new Error(`database not found: ${dbPath}`);
    if (isNew) closeSync(openSync(dbPath, constants.O_CREAT | constants.O_EXCL | constants.O_RDWR | constants.O_NOFOLLOW, 0o600));
    // process.umask() can't be set from a worker thread; there the inherited umask applies and the
    // post-creation permission check below is the backstop.
    const prevUmask = memory || !isMainThread ? undefined : process.umask(0o077);
    let db: DatabaseSync | undefined;
    try {
      db = new DatabaseSync(dbPath, { readOnly });
      db.exec("PRAGMA busy_timeout = 5000;");
      if (readOnly) return db;
      const mode = (db.prepare("PRAGMA journal_mode = WAL").get() as { journal_mode?: string } | undefined)?.journal_mode;
      if (!memory && String(mode).toLowerCase() !== "wal") {
        throw new Error(`could not enable WAL journal mode (got ${String(mode)})`);
      }
      db.exec("PRAGMA foreign_keys = ON;");
      db.exec(SCHEMA);
      const cols = db.prepare("PRAGMA table_info(idempotency_keys)").all() as { name: string }[];
      if (!cols.some((c) => c.name === "caller_key")) {
        throw new Error("incompatible idempotency_keys schema: expected caller_key column");
      }
      // first write: creates the -wal/-shm files while the umask is still 077
      if (!memory) {
        if (isNew) chmodSync(dbPath, 0o600); // belt and braces; failure must be loud
        for (const f of files) {
          try {
            if ((lstatSync(f).mode & 0o077) !== 0) throw new Error(`${f} has group/other access after creation`);
          } catch (e) {
            if ((e as NodeJS.ErrnoException).code !== "ENOENT") throw e;
          }
        }
      }
      return db;
    } catch (e) {
      try {
        db?.close();
      } catch {
        /* nothing to close */
      }
      throw e;
    } finally {
      if (prevUmask !== undefined) process.umask(prevUmask);
    }
  }

  close(): void {
    this.db.close();
  }

  // -- writes ---------------------------------------------------------------

  /** Atomically check caps and insert a `reserved` row (or a `denied` row if over cap). */
  reserveAtomic(req: ReservationRequest): ReserveResult {
    if (req.amountAtomic < 0n) throw new Error("amountAtomic must be >= 0");
    if (req.amountAtomic === 0n && req.allowZeroAmount !== true) throw new Error("amountAtomic must be > 0");
    const callerKey = req.callerKey ?? req.caller;
    this.db.exec("BEGIN IMMEDIATE");
    try {
      // Sample the clock only once we hold the write lock, so the UTC day can't roll over while
      // waiting for it (a reservation must be counted in the day it is actually inserted).
      const now = this.now();
      const day = utcDay(now);
      if (req.idempotency) {
        const ex = this.db
          .prepare("SELECT fingerprint, ledger_id FROM idempotency_keys WHERE caller_key = ? AND idem_key = ?")
          .get(callerKey, req.idempotency.key) as { fingerprint: string; ledger_id: number } | undefined;
        if (ex) {
          this.db.exec("COMMIT");
          return {
            ok: false,
            reason: "idempotency_conflict",
            sameRequest: ex.fingerprint === req.idempotency.fingerprint,
            existing: this.getRow(ex.ledger_id),
          };
        }
      }
      const rows = this.db
        .prepare(`SELECT caller, amount_atomic FROM ledger WHERE utc_day = ? AND decision IN ${COUNTED}`)
        .all(day) as { caller: string; amount_atomic: string }[];
      let total = 0n;
      let callerTotal = 0n;
      for (const r of rows) {
        const a = BigInt(r.amount_atomic);
        total += a;
        if (r.caller === req.caller) callerTotal += a;
      }

      let exceeded: { scope: "global" | "caller"; spent: bigint; cap: bigint } | undefined;
      if (total + req.amountAtomic > req.dailyCapAtomic) {
        exceeded = { scope: "global", spent: total, cap: req.dailyCapAtomic };
      } else if (req.callerDailyCapAtomic !== undefined && callerTotal + req.amountAtomic > req.callerDailyCapAtomic) {
        exceeded = { scope: "caller", spent: callerTotal, cap: req.callerDailyCapAtomic };
      }

      const insert = (decision: Decision, reason: string | null): number => {
        const res = this.db
          .prepare(
            `INSERT INTO ledger (ts_utc, utc_day, caller, domain, path, payee, chain, asset, amount_atomic,
                                 nonce, valid_before, decision, reason)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
          )
          .run(
            now.toISOString(),
            day,
            clip(req.caller)!,
            clip(req.domain)!,
            clip(req.path)!,
            clip(req.payee),
            clip(req.chain),
            clip(req.asset),
            req.amountAtomic.toString(),
            clip(req.nonce),
            Number(req.validBefore),
            decision,
            reason,
          );
        return Number(res.lastInsertRowid);
      };

      if (exceeded) {
        const deniedId = insert("denied", `daily_cap_exceeded:${exceeded.scope}`);
        this.db.exec("COMMIT");
        this.mirror("denied", deniedId);
        return {
          ok: false,
          reason: "daily_cap_exceeded",
          scope: exceeded.scope,
          spentAtomic: exceeded.spent,
          capAtomic: exceeded.cap,
          deniedId,
        };
      }
      const id = insert("reserved", null);
      if (req.idempotency) {
        this.db
          .prepare("INSERT INTO idempotency_keys (caller_key, idem_key, fingerprint, ledger_id, created_at) VALUES (?, ?, ?, ?, ?)")
          .run(callerKey, req.idempotency.key, req.idempotency.fingerprint, id, now.toISOString());
      }
      this.db.exec("COMMIT");
      this.mirror("reserved", id);
      return { ok: true, id, utcDay: day };
    } catch (e) {
      this.rollback();
      throw e;
    }
  }

  /** `reserved|unsettled_timeout -> settled`. Returns false if the row was not in a transitionable state. */
  markSettled(id: number, httpStatus: number | undefined, txHash: string | null): boolean {
    return this.transition(
      id,
      "settled",
      ["reserved", "unsettled_timeout"],
      null,
      httpStatus ?? null,
      clip(txHash),
    );
  }

  /** `reserved -> unsettled_timeout` (still counted against the daily cap). */
  markUnsettledTimeout(id: number, reason: string, httpStatus?: number, txHash?: string | null): boolean {
    return this.transition(id, "unsettled_timeout", ["reserved"], clip(reason), httpStatus ?? null, clip(txHash));
  }

  /**
   * `reserved -> denied`: used only when nothing was sent over the wire (signing failed, or policy
   * changed before dispatch). Frees the idempotency key so the caller may retry.
   */
  releaseReservation(id: number, reason: string): boolean {
    this.db.exec("BEGIN IMMEDIATE");
    try {
      const released = this.transition(id, "denied", ["reserved"], clip(reason), null, null, { mirror: false });
      if (released) this.db.prepare("DELETE FROM idempotency_keys WHERE ledger_id = ?").run(id);
      this.db.exec("COMMIT");
      if (released) this.mirror("denied", id);
      return released;
    } catch (e) {
      this.rollback();
      throw e;
    }
  }

  /** Do today's counted rows (which include the caller's own reservation) still fit the given caps? */
  withinCaps(caller: string, dailyCapAtomic: bigint, callerDailyCapAtomic?: bigint, day?: string): boolean {
    const sum = this.dailySummary(day);
    if (sum.spentAtomic > dailyCapAtomic) return false;
    if (callerDailyCapAtomic !== undefined) {
      const mine = sum.byCaller.find((c) => c.caller === caller);
      if (mine && mine.spentAtomic > callerDailyCapAtomic) return false;
    }
    return true;
  }

  /** Insert a standalone `denied` row (not counted toward spend). */
  recordDenied(rec: DeniedRecord): number {
    const now = this.now();
    const res = this.db
      .prepare(
        `INSERT INTO ledger (ts_utc, utc_day, caller, domain, path, payee, chain, asset, amount_atomic,
                             decision, reason, http_status)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'denied', ?, ?)`,
      )
      .run(
        now.toISOString(),
        utcDay(now),
        clip(rec.caller)!,
        clip(rec.domain)!,
        clip(rec.path)!,
        clip(rec.payee),
        clip(rec.chain),
        clip(rec.asset),
        (rec.amountAtomic ?? 0n).toString(),
        clip(rec.reason),
        rec.httpStatus ?? null,
      );
    const id = Number(res.lastInsertRowid);
    this.mirror("denied", id);
    return id;
  }

  private transition(
    id: number,
    to: Decision,
    from: Decision[],
    reason: string | null,
    httpStatus: number | null,
    txHash: string | null,
    opts: { mirror?: boolean } = {},
  ): boolean {
    const placeholders = from.map(() => "?").join(",");
    const res = this.db
      .prepare(
        `UPDATE ledger
            SET decision = ?, reason = COALESCE(?, reason), http_status = COALESCE(?, http_status),
                tx_hash = COALESCE(?, tx_hash)
          WHERE id = ? AND decision IN (${placeholders})`,
      )
      .run(to, reason, httpStatus, txHash, id, ...from);
    const changed = Number(res.changes) === 1;
    if (!changed) this.logger.error("ledger transition rejected", { id, to });
    else if (opts.mirror !== false) this.mirror(to, id);
    return changed;
  }

  private rollback(): void {
    try {
      if (this.db.isTransaction) this.db.exec("ROLLBACK");
    } catch (e) {
      this.logger.error("ledger rollback failed", { error: (e as Error).message });
    }
  }

  // -- reads ----------------------------------------------------------------

  getRow(id: number): LedgerRow | undefined {
    return this.db.prepare("SELECT * FROM ledger WHERE id = ?").get(id) as LedgerRow | undefined;
  }

  recent(limit = 10): LedgerRow[] {
    return this.db.prepare("SELECT * FROM ledger ORDER BY id DESC LIMIT ?").all(limit) as unknown as LedgerRow[];
  }

  dailySummary(day: string = utcDay(this.now())): DailySummary {
    const rows = this.db
      .prepare(`SELECT caller, amount_atomic FROM ledger WHERE utc_day = ? AND decision IN ${COUNTED}`)
      .all(day) as { caller: string; amount_atomic: string }[];
    const per = new Map<string, { spentAtomic: bigint; count: number }>();
    const zeroPer = new Map<string, number>();
    let zeroCount = 0;
    let spent = 0n;
    for (const r of rows) {
      const a = BigInt(r.amount_atomic);
      if (a === 0n) {
        zeroCount += 1;
        zeroPer.set(r.caller, (zeroPer.get(r.caller) ?? 0) + 1);
        continue;
      }
      spent += a;
      const cur = per.get(r.caller) ?? { spentAtomic: 0n, count: 0 };
      cur.spentAtomic += a;
      cur.count += 1;
      per.set(r.caller, cur);
    }
    return {
      day,
      spentAtomic: spent,
      byCaller: [...per.entries()]
        .map(([caller, v]) => ({ caller, ...v }))
        .sort((a, b) => (a.spentAtomic === b.spentAtomic ? 0 : a.spentAtomic > b.spentAtomic ? -1 : 1)),
      zeroAuthCount: zeroCount,
      zeroAuthByCaller: [...zeroPer.entries()]
        .map(([caller, count]) => ({ caller, count }))
        .sort((a, b) => b.count - a.count || (a.caller < b.caller ? -1 : a.caller > b.caller ? 1 : 0)),
    };
  }

  dailySpentAtomic(day?: string): bigint {
    return this.dailySummary(day).spentAtomic;
  }

  // -- JSONL mirror ---------------------------------------------------------

  private mirror(event: Decision, id: number): void {
    if (!this.jsonlPath) return;
    try {
      const row = this.getRow(id);
      appendFileSync(this.jsonlPath, JSON.stringify({ event, mirroredAt: this.now().toISOString(), ...row }) + "\n", {
        mode: 0o640,
      });
    } catch (e) {
      // The SQLite ledger is authoritative; a failing mirror must not break payments.
      this.logger.error("ledger jsonl mirror failed", { error: (e as Error).message });
    }
  }
}
