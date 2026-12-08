export interface PiiRedactionResult {
  sanitized: string;
  redactions: number;
}

const EMAIL_PATTERN = /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g;

const API_KEY_PATTERNS: RegExp[] = [
  /\bnsk_(?:live|test)_[A-Za-z0-9]{16,}\b/g,
  /\bsk-(?:proj-|ant-|live-|test-)?[A-Za-z0-9_-]{16,}\b/g,
  /\bgh[pousr]_[A-Za-z0-9_]{20,}\b/g,
  /\bgithub_pat_[A-Za-z0-9_]{22,}\b/g,
  /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/g,
  /\bAKIA[0-9A-Z]{16}\b/g,
  /\bAIza[0-9A-Za-z\-_]{35}\b/g,
  /\b(?:Bearer\s+)[A-Za-z0-9._-]{24,}\b/g,
  /\b(?:VERISTACK_API_KEY|NITROSTACK_API_KEY|SAPLING_API_KEY|SIGHTENGINE_API_SECRET)\s*[:=]\s*['"]?[A-Za-z0-9._-]{16,}['"]?/g,
];

const NATIONAL_ID_PATTERNS: RegExp[] = [
  /\b\d{3}-\d{2}-\d{4}\b/g, // US SSN
  /\b(?:SSN|National\s*ID|Passport|Aadhaar)\s*[:=#-]?\s*[A-Z0-9-]{6,16}\b/gi,
];

/**
 * Redacts emails, API credentials, and national IDs before forensic inspection
 * or external API calls so PII never leaves the trust boundary.
 */
export function redactPii(text: string): PiiRedactionResult {
  if (!text) {
    return { sanitized: text, redactions: 0 };
  }

  let redactions = 0;
  let output = text.replace(EMAIL_PATTERN, () => {
    redactions++;
    return '[REDACTED_EMAIL]';
  });

  for (const pattern of API_KEY_PATTERNS) {
    output = output.replace(pattern, () => {
      redactions++;
      return '[REDACTED_KEY]';
    });
  }

  for (const pattern of NATIONAL_ID_PATTERNS) {
    output = output.replace(pattern, () => {
      redactions++;
      return '[REDACTED_ID]';
    });
  }

  return { sanitized: output, redactions };
}

/**
 * Recursively redacts PII across string fields inside a shallow input/metadata record
 * while leaving binary base64 payloads untouched.
 */
export function redactRecordFields(
  record: Record<string, unknown>,
  skipKeys: Set<string> = new Set(['fileBase64', 'imageBase64', 'videoBase64', 'authorization', 'Authorization', 'x-api-key']),
): { sanitized: Record<string, unknown>; redactions: number } {
  let total = 0;
  const copy: Record<string, unknown> = { ...record };

  for (const [key, val] of Object.entries(copy)) {
    if (skipKeys.has(key)) continue;
    if (typeof val === 'string') {
      const { sanitized, redactions } = redactPii(val);
      copy[key] = sanitized;
      total += redactions;
    } else if (val && typeof val === 'object' && !Array.isArray(val)) {
      const nested = redactRecordFields(val as Record<string, unknown>, skipKeys);
      copy[key] = nested.sanitized;
      total += nested.redactions;
    }
  }

  return { sanitized: copy, redactions: total };
}
