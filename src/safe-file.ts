/**
 * Shared trust-boundary file loader. Opens with O_NOFOLLOW (no symlink swap), then validates
 * and reads through the SAME descriptor (fstat), so there is no stat->read TOCTOU window.
 */
import { closeSync, constants, fstatSync, openSync, readFileSync, type Stats } from "node:fs";

export const MAX_CONFIG_BYTES = 1024 * 1024;
export const MAX_KEY_FILE_BYTES = 4096;

export interface SafeReadOptions {
  maxBytes: number;
  /** Throw to reject the file based on its fstat() result. */
  validate?: (st: Stats) => void;
}

export function readFileNoFollow(path: string, opts: SafeReadOptions): string {
  let fd: number;
  try {
    fd = openSync(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  } catch (e) {
    if ((e as NodeJS.ErrnoException).code === "ELOOP") throw new Error(`${path} is a symlink; refusing to follow it`);
    throw e;
  }
  try {
    const st = fstatSync(fd);
    if (!st.isFile()) throw new Error(`${path} is not a regular file`);
    if (st.size > opts.maxBytes) throw new Error(`${path} exceeds ${opts.maxBytes} bytes`);
    opts.validate?.(st);
    const buf = readFileSync(fd);
    if (buf.length > opts.maxBytes) throw new Error(`${path} exceeds ${opts.maxBytes} bytes`);
    return buf.toString("utf8");
  } finally {
    closeSync(fd);
  }
}

/** Owned by root (SPEC 4.3/4.4) or by the daemon's own uid. */
export function ownedByRootOrSelf(st: Stats): boolean {
  const self = process.getuid?.();
  return self === undefined || st.uid === 0 || st.uid === self;
}
