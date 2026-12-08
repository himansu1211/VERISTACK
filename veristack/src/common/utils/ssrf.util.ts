import * as dns from 'node:dns/promises';
import * as net from 'node:net';

const BLOCKED_HOSTNAMES = new Set([
  'localhost',
  'localhost.localdomain',
  'ip6-localhost',
  'ip6-loopback',
  'metadata.google.internal',
  'metadata',
]);

/**
 * Check whether an IPv4 address falls inside private, loopback, link-local,
 * CGNAT, or reserved ranges that must never be fetched server-side.
 */
function isBlockedIpv4(ip: string): boolean {
  const parts = ip.split('.').map((part) => Number.parseInt(part, 10));
  if (parts.length !== 4 || parts.some((p) => Number.isNaN(p) || p < 0 || p > 255)) {
    return true;
  }
  const [a, b] = parts;
  if (a === 0) return true; // 0.0.0.0/8
  if (a === 10) return true; // 10.0.0.0/8
  if (a === 127) return true; // 127.0.0.0/8 loopback
  if (a === 169 && b === 254) return true; // 169.254.0.0/16 link-local / cloud metadata
  if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12
  if (a === 192 && b === 168) return true; // 192.168.0.0/16
  if (a === 100 && b >= 64 && b <= 127) return true; // 100.64.0.0/10 CGNAT
  if (a === 198 && (b === 18 || b === 19)) return true; // benchmarking
  if (a >= 224) return true; // multicast / reserved
  return false;
}

/**
 * Check whether an IPv6 address is loopback, unique-local, link-local, or mapped private IPv4.
 */
function isBlockedIpv6(ip: string): boolean {
  const normalized = ip.toLowerCase().split('%')[0];
  if (normalized === '::' || normalized === '::1') return true;
  if (normalized.startsWith('fc') || normalized.startsWith('fd')) return true; // fc00::/7 ULA
  if (normalized.startsWith('fe8') || normalized.startsWith('fe9') || normalized.startsWith('fea') || normalized.startsWith('feb')) {
    return true; // fe80::/10 link-local
  }
  if (normalized.startsWith('ff')) return true; // multicast
  if (normalized.startsWith('::ffff:')) {
    const v4 = normalized.slice(7);
    if (net.isIPv4(v4)) return isBlockedIpv4(v4);
  }
  return false;
}

export function isBlockedIpAddress(ip: string): boolean {
  const kind = net.isIP(ip);
  if (kind === 4) return isBlockedIpv4(ip);
  if (kind === 6) return isBlockedIpv6(ip);
  return true;
}

/**
 * Validates that a user-supplied URL points to a public HTTP(S) target and does
 * not resolve to loopback, link-local, or private network addresses (SSRF guard).
 */
export async function validatePublicHttpUrl(rawUrl: string): Promise<URL> {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new Error('Invalid URL format');
  }

  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new Error(`Unsupported URL protocol '${parsed.protocol}'. Only http and https are allowed.`);
  }

  if (parsed.username || parsed.password) {
    throw new Error('URLs containing embedded credentials are not permitted.');
  }

  const hostname = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, '');
  if (!hostname || BLOCKED_HOSTNAMES.has(hostname) || hostname.endsWith('.local') || hostname.endsWith('.internal')) {
    throw new Error(`Blocked target hostname '${hostname}' (SSRF policy).`);
  }

  if (net.isIP(hostname)) {
    if (isBlockedIpAddress(hostname)) {
      throw new Error(`Blocked non-public IP target '${hostname}' (SSRF policy).`);
    }
    return parsed;
  }

  try {
    const records = await dns.lookup(hostname, { all: true });
    if (!records || records.length === 0) {
      throw new Error(`Hostname '${hostname}' failed DNS resolution.`);
    }
    for (const record of records) {
      if (isBlockedIpAddress(record.address)) {
        throw new Error(`Blocked target '${hostname}' resolving to private/loopback IP (SSRF policy).`);
      }
    }
  } catch (err) {
    if (err instanceof Error && err.message.includes('SSRF policy')) {
      throw err;
    }
    throw new Error(`Unable to safely resolve target hostname '${hostname}'.`);
  }

  return parsed;
}

/**
 * Safely fetches a remote binary resource after SSRF validation with byte-size and timeout limits.
 */
export async function safeFetchBuffer(
  rawUrl: string,
  options: { maxBytes?: number; timeoutMs?: number } = {},
): Promise<{ buffer: Buffer; contentType: string; finalUrl: string }> {
  const maxBytes = options.maxBytes ?? 12 * 1024 * 1024;
  const timeoutMs = options.timeoutMs ?? 10000;

  let currentUrl = await validatePublicHttpUrl(rawUrl);

  // Follow at most 3 redirects manually so every redirect hop passes SSRF validation.
  for (let hop = 0; hop <= 3; hop++) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    try {
      const response = await fetch(currentUrl.toString(), {
        method: 'GET',
        redirect: 'manual',
        signal: controller.signal,
        headers: {
          'User-Agent': 'VeriStack-Forensics/1.0',
        },
      });

      if (response.status >= 300 && response.status < 400) {
        const location = response.headers.get('location');
        if (!location) {
          throw new Error(`Redirect response ${response.status} missing Location header.`);
        }
        const resolvedNext = new URL(location, currentUrl);
        currentUrl = await validatePublicHttpUrl(resolvedNext.toString());
        continue;
      }

      if (!response.ok) {
        throw new Error(`Remote fetch failed with HTTP ${response.status}`);
      }

      const contentLength = response.headers.get('content-length');
      if (contentLength && Number.parseInt(contentLength, 10) > maxBytes) {
        throw new Error(`Remote payload exceeds maximum allowed size (${maxBytes} bytes).`);
      }

      const reader = response.body?.getReader();
      if (!reader) {
        const ab = await response.arrayBuffer();
        const buf = Buffer.from(ab);
        if (buf.byteLength > maxBytes) {
          throw new Error(`Remote payload exceeds maximum allowed size (${maxBytes} bytes).`);
        }
        return {
          buffer: buf,
          contentType: response.headers.get('content-type') || 'application/octet-stream',
          finalUrl: currentUrl.toString(),
        };
      }

      const chunks: Uint8Array[] = [];
      let total = 0;
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        if (value) {
          total += value.byteLength;
          if (total > maxBytes) {
            await reader.cancel().catch(() => undefined);
            throw new Error(`Remote payload exceeds maximum allowed size (${maxBytes} bytes).`);
          }
          chunks.push(value);
        }
      }

      return {
        buffer: Buffer.concat(chunks),
        contentType: response.headers.get('content-type') || 'application/octet-stream',
        finalUrl: currentUrl.toString(),
      };
    } finally {
      clearTimeout(timer);
    }
  }

  throw new Error('Exceeded maximum redirect hops while fetching target URL.');
}
