import * as crypto from 'node:crypto';
import { ExecutionContext, Interceptor, InterceptorInterface } from '@nitrostack/core';

interface CacheEntry {
  value: unknown;
  expiresAt: number;
}

/**
 * Bounded in-memory SHA-256 forensic scan cache shared by HashCacheInterceptor
 * and forensic tool handlers.
 */
export class ForensicHashCache {
  private static readonly MAX_ENTRIES = 256;
  private static readonly DEFAULT_TTL_MS = 30 * 60 * 1000;
  private static readonly store = new Map<string, CacheEntry>();

  static computeKey(scope: string, payload: unknown): string {
    const normalized = typeof payload === 'string' ? payload : JSON.stringify(payload ?? {});
    const digest = crypto.createHash('sha256').update(`${scope}:${normalized}`, 'utf8').digest('hex');
    return `${scope}:${digest}`;
  }

  static get<T>(key: string): T | undefined {
    const entry = this.store.get(key);
    if (!entry) return undefined;
    if (Date.now() > entry.expiresAt) {
      this.store.delete(key);
      return undefined;
    }
    // Refresh LRU order
    this.store.delete(key);
    this.store.set(key, entry);
    return entry.value as T;
  }

  static set(key: string, value: unknown, ttlMs = this.DEFAULT_TTL_MS): void {
    if (this.store.size >= this.MAX_ENTRIES) {
      const oldestKey = this.store.keys().next().value;
      if (oldestKey) this.store.delete(oldestKey);
    }
    this.store.set(key, {
      value,
      expiresAt: Date.now() + ttlMs,
    });
  }

  static async getOrCompute<T extends Record<string, unknown>>(
    scope: string,
    payload: unknown,
    compute: () => Promise<T>,
  ): Promise<T> {
    const key = this.computeKey(scope, payload);
    const cached = this.get<T>(key);
    if (cached) {
      return {
        ...cached,
        cached: true,
      };
    }

    const fresh = await compute();
    this.set(key, fresh);
    return {
      ...fresh,
      cached: false,
    };
  }

  static clear(): void {
    this.store.clear();
  }

  static size(): number {
    return this.store.size;
  }
}

/**
 * Interceptor that provides SHA-256 deduplication for repeated forensic scans.
 * Returns `{ ...result, cached: true }` on cache hits.
 */
@Interceptor()
export class HashCacheInterceptor implements InterceptorInterface {
  async intercept(context: ExecutionContext, next: () => Promise<unknown>): Promise<unknown> {
    const ext = context as ExecutionContext & { input?: unknown };
    const scope = context.toolName || 'forensics';

    if (ext.input !== undefined) {
      const key = ForensicHashCache.computeKey(scope, ext.input);
      const hit = ForensicHashCache.get<Record<string, unknown>>(key);
      if (hit) {
        context.logger?.info('Forensic SHA-256 cache hit (interceptor)', { scope });
        return {
          ...hit,
          cached: true,
        };
      }

      const fresh = await next();
      if (fresh && typeof fresh === 'object' && !Array.isArray(fresh)) {
        const record = fresh as Record<string, unknown>;
        ForensicHashCache.set(key, record);
        return {
          ...record,
          cached: Boolean(record.cached),
        };
      }
      return fresh;
    }

    const result = await next();
    if (result && typeof result === 'object' && !Array.isArray(result)) {
      const record = result as Record<string, unknown>;
      return {
        ...record,
        cached: Boolean(record.cached),
      };
    }
    return result;
  }
}
