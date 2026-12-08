import * as crypto from 'node:crypto';
import { DIContainer, ExecutionContext, Guard, Injectable } from '@nitrostack/core';

const HTTP_HEADER_INDICATORS = [
  'host',
  'content-type',
  'accept',
  'user-agent',
  'origin',
  'referer',
  'x-forwarded-for',
  'x-forwarded-host',
  'mcp-session-id',
  'x-api-key',
  'authorization',
];

function sha256Buffer(value: string): Buffer {
  return crypto.createHash('sha256').update(value, 'utf8').digest();
}

function timingSafeMatch(candidate: string, expected: string): boolean {
  return crypto.timingSafeEqual(sha256Buffer(candidate), sha256Buffer(expected));
}

/**
 * Fail-closed API Key Guard.
 *
 * - Allows verified local STDIO IDE/NitroStudio connections (`context.transport === 'stdio'`
 *   or active server-owned STDIO session without HTTP request headers).
 * - Enforces strict timing-safe `x-api-key` or `Authorization: Bearer <key>` validation
 *   against `process.env.VERISTACK_API_KEY` on HTTP `/mcp` and test contexts.
 * - Fails closed (`return false`) whenever `VERISTACK_API_KEY` is missing or empty.
 */
@Injectable()
export class ApiKeyGuard implements Guard {
  async canActivate(context: ExecutionContext): Promise<boolean> {
    if (this.isLocalStdioContext(context)) {
      context.auth = {
        authenticated: true,
        subject: 'stdio-local-ide',
        scopes: ['forensics:*'],
      };
      return true;
    }

    const expectedKey = process.env.VERISTACK_API_KEY?.trim();
    if (!expectedKey) {
      context.logger?.warn('ApiKeyGuard denied request: VERISTACK_API_KEY is not configured');
      return false;
    }

    const providedKey = this.extractApiKey(context);
    if (!providedKey) {
      context.logger?.warn('ApiKeyGuard denied unauthenticated HTTP MCP request');
      return false;
    }

    if (!timingSafeMatch(providedKey, expectedKey)) {
      context.logger?.warn('ApiKeyGuard denied request: invalid API key');
      return false;
    }

    context.auth = {
      authenticated: true,
      subject: `apikey_${crypto.createHash('sha256').update(providedKey).digest('hex').slice(0, 12)}`,
      scopes: ['forensics:*'],
    };
    return true;
  }

  private isLocalStdioContext(context: ExecutionContext): boolean {
    const ext = context as ExecutionContext & { transport?: string };
    const meta = (context.metadata || {}) as Record<string, unknown>;

    if (ext.transport === 'stdio') {
      return true;
    }

    // If any HTTP transport header or explicit HTTP marker is present, never bypass auth.
    for (const key of Object.keys(meta)) {
      if (HTTP_HEADER_INDICATORS.includes(key.toLowerCase())) {
        return false;
      }
    }
    if (meta.transport === 'http') {
      return false;
    }

    // Match against the active NitroStackServer's process-local STDIO session ID
    // (modern adapter or legacy stdio transport) so real IDE STDIO peers pass cleanly
    // while unit tests or HTTP requests without STDIO session IDs still fail closed.
    const container = DIContainer.getInstance();
    if (!container.has('NitroStackServer')) {
      return false;
    }
    const server = container.resolve<Record<string, any>>('NitroStackServer');
    const stdioIds = [
      server?.legacyStdioSessionId,
      server?.modernAdapter?.stdioSessionId,
    ].filter((id): id is string => typeof id === 'string' && id.length > 0);

    if (stdioIds.length === 0 || !context.sessionId) {
      return false;
    }

    return stdioIds.some(
      (id) => context.sessionId === id || context.sessionId === `anon:${id}`,
    );
  }

  private extractApiKey(context: ExecutionContext): string | null {
    const meta = (context.metadata || {}) as Record<string, unknown>;

    for (const [k, v] of Object.entries(meta)) {
      if (k.toLowerCase() === 'x-api-key' && typeof v === 'string' && v.trim()) {
        return v.trim();
      }
    }

    const authValue = meta.authorization ?? meta.Authorization;
    if (typeof authValue === 'string') {
      const match = authValue.match(/^Bearer\s+(.+)$/i);
      if (match && match[1].trim()) {
        return match[1].trim();
      }
    }

    return null;
  }
}
