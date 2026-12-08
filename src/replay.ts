/**
 * Single-use `jti` replay protection with a bounded in-memory reference store.
 */

import type { JtiReplayStore } from "./types.js";

export interface MemoryJtiReplayStoreOptions {
  /** Maximum number of active `jti` entries retained in memory. Defaults to `10_000`. */
  maxEntries?: number;
  /** Optional clock override returning epoch milliseconds. */
  now?: () => number;
}

/**
 * Bounded, self-pruning in-memory {@link JtiReplayStore}.
 *
 * Suitable for single-instance services, local development, and tests.
 * Multi-instance production deployments should back {@link JtiReplayStore}
 * with a shared atomic store (e.g. PostgreSQL primary key, Redis `SET NX PX`,
 * or Cloudflare Durable Objects).
 */
export class MemoryJtiReplayStore implements JtiReplayStore {
  readonly #entries = new Map<string, number>();
  readonly #maxEntries: number;
  readonly #now: () => number;

  constructor(options: MemoryJtiReplayStoreOptions = {}) {
    const maxEntries = options.maxEntries ?? 10_000;
    if (!Number.isInteger(maxEntries) || maxEntries < 1) {
      throw new RangeError("maxEntries must be a positive integer");
    }
    this.#maxEntries = maxEntries;
    this.#now = options.now ?? (() => Date.now());
  }

  get size(): number {
    return this.#entries.size;
  }

  async consume(
    issuer: string,
    jti: string,
    expiresAtMs: number,
  ): Promise<boolean> {
    if (typeof expiresAtMs !== "number" || !Number.isFinite(expiresAtMs)) {
      throw new RangeError("expiresAtMs must be a finite number");
    }
    const nowMs = this.#now();
    const key = `${issuer}\0${jti}`;
    const existingExpiry = this.#entries.get(key);

    if (existingExpiry !== undefined && existingExpiry > nowMs) {
      return false;
    }

    if (existingExpiry !== undefined) {
      this.#entries.delete(key);
    }

    if (this.#entries.size >= this.#maxEntries) {
      this.prune(nowMs);
    }

    // If still at capacity after pruning expired entries, evict oldest entries.
    while (this.#entries.size >= this.#maxEntries) {
      const oldestKey = this.#entries.keys().next().value;
      if (oldestKey === undefined) break;
      this.#entries.delete(oldestKey);
    }

    const effectiveExpiry = Math.max(expiresAtMs, nowMs + 1);
    this.#entries.set(key, effectiveExpiry);
    return true;
  }

  /** Removes all expired entries and returns the number of entries evicted. */
  prune(nowMs: number = this.#now()): number {
    let removed = 0;
    for (const [key, expiresAtMs] of this.#entries) {
      if (expiresAtMs <= nowMs) {
        this.#entries.delete(key);
        removed += 1;
      }
    }
    return removed;
  }

  clear(): void {
    this.#entries.clear();
  }
}
