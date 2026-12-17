/**
 * Rate-limited, fire-and-forget Telegram notifier. A failure here must never
 * block, delay, or crash the proxy.
 */
import { silentLogger, type Logger } from "./config.js";

/** Reasons that trigger an instant alert (SPEC 4.4). */
export const ALERTABLE_REASONS: ReadonlySet<string> = new Set([
  "daily_cap_exceeded",
  "policy_paused",
  "spoofed_contract",
  "non_eip3009",
  "unlisted_domain",
  "payee_mismatch",
  "per_call_cap_exceeded",
  "caller_revoked",
]);

export interface AlertEvent {
  caller: string;
  domain: string;
  reason: string;
  detail?: string;
}

export interface AlerterOptions {
  botToken?: string;
  chatId?: string;
  cooldownMs?: number;
  timeoutMs?: number;
  fetch?: typeof fetch;
  now?: () => number;
  logger?: Logger;
}

const MAX_COOLDOWN_ENTRIES = 5000;
/** Caps so a misbehaving (but authenticated) caller can't exhaust sockets or flood the chat. */
const MAX_INFLIGHT_SENDS = 4;
const MAX_ALERTS_PER_MINUTE = 10;
const RATE_WINDOW_MS = 60_000;
/** Cooldown bucket for hostnames that aren't on the allowlist (attacker-chosen, unbounded). */
const UNLISTED_BUCKET = "_unlisted";

// eslint-disable-next-line no-control-regex
const CONTROL_RE = /[\u0000-\u001f\u007f]/g;
const sanitize = (s: string | undefined, max: number): string => {
  const clean = (s ?? "").replace(CONTROL_RE, " ");
  return clean.length > max ? clean.slice(0, max) + "…" : clean;
};

export class Alerter {
  private readonly botToken?: string;
  private readonly chatId?: string;
  private readonly cooldownMs: number;
  private readonly timeoutMs: number;
  private readonly fetchFn: typeof fetch;
  private readonly now: () => number;
  private readonly logger: Logger;
  private readonly lastSent = new Map<string, number>();
  private readonly pending = new Set<Promise<void>>();
  private sentAt: number[] = [];

  constructor(opts: AlerterOptions = {}) {
    this.botToken = opts.botToken || undefined;
    this.chatId = opts.chatId || undefined;
    this.cooldownMs = opts.cooldownMs ?? 15 * 60 * 1000;
    this.timeoutMs = opts.timeoutMs ?? 5000;
    this.fetchFn = opts.fetch ?? fetch;
    this.now = opts.now ?? Date.now;
    this.logger = opts.logger ?? silentLogger;
  }

  static fromEnv(env: Record<string, string | undefined>, opts: Omit<AlerterOptions, "botToken" | "chatId"> = {}) {
    return new Alerter({ ...opts, botToken: env.TELEGRAM_BOT_TOKEN, chatId: env.TELEGRAM_CHAT_ID });
  }

  get enabled(): boolean {
    return Boolean(this.botToken && this.chatId);
  }

  /**
   * Returns true if an alert was dispatched. Never throws, never awaits the network.
   * The cooldown is consumed at dispatch time so a failing Telegram can't cause a retry storm.
   */
  notify(ev: AlertEvent): boolean {
    try {
      if (!this.enabled || !ALERTABLE_REASONS.has(ev.reason)) return false;
      const bucket = ev.reason === "unlisted_domain" ? UNLISTED_BUCKET : ev.domain;
      const key = `${ev.caller}\u0000${bucket}\u0000${ev.reason}`;
      const now = this.now();
      const last = this.lastSent.get(key);
      if (last !== undefined && now - last < this.cooldownMs) return false;
      // Global limits are checked before consuming the cooldown, so a dropped alert can be retried.
      this.sentAt = this.sentAt.filter((t) => now - t < RATE_WINDOW_MS);
      if (this.pending.size >= MAX_INFLIGHT_SENDS || this.sentAt.length >= MAX_ALERTS_PER_MINUTE) return false;
      this.prune(now);
      this.lastSent.set(key, now);
      this.sentAt.push(now);

      const text =
        `x402-signer alert: ${sanitize(ev.reason, 64)}\n` +
        `caller: ${sanitize(ev.caller, 64)}\n` +
        `domain: ${sanitize(ev.domain, 128)}` +
        (ev.detail ? `\ndetail: ${sanitize(ev.detail, 300)}` : "");
      const p = this.send(text).finally(() => this.pending.delete(p));
      this.pending.add(p);
      return true;
    } catch (e) {
      this.logger.error("alert dispatch failed", { error: (e as Error).message });
      return false;
    }
  }

  /** Resolves when all in-flight alerts have finished (tests / graceful shutdown). */
  async idle(): Promise<void> {
    await Promise.allSettled([...this.pending]);
  }

  private prune(now: number): void {
    if (this.lastSent.size < MAX_COOLDOWN_ENTRIES) return;
    for (const [k, t] of this.lastSent) if (now - t >= this.cooldownMs) this.lastSent.delete(k);
    // Still full of live entries (attacker-controlled keys): drop the oldest.
    while (this.lastSent.size >= MAX_COOLDOWN_ENTRIES) {
      const oldest = this.lastSent.keys().next().value;
      if (oldest === undefined) break;
      this.lastSent.delete(oldest);
    }
  }

  private async send(text: string): Promise<void> {
    try {
      const res = await this.fetchFn(`https://api.telegram.org/bot${this.botToken}/sendMessage`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ chat_id: this.chatId, text, disable_web_page_preview: true }),
        redirect: "manual",
        signal: AbortSignal.timeout(this.timeoutMs),
      });
      if (!res.ok) this.logger.warn("telegram alert rejected", { status: res.status });
      await res.body?.cancel().catch(() => undefined);
    } catch (e) {
      // Never log the URL/token: report only the error class.
      this.logger.warn("telegram alert failed", { error: (e as Error).name });
    }
  }
}
