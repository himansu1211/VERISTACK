import { ArgumentMetadata, Pipe, PipeInterface } from '@nitrostack/core';
import { redactPii } from '../utils/pii.util.js';

/**
 * Input validation/sanitization pipe that redacts PII (emails, API keys, SSNs/IDs)
 * from `code`, `text`, `filename`, and `pdfMetadata` before tool handlers execute.
 */
@Pipe()
export class PiiRedactPipe implements PipeInterface<Record<string, unknown>, Record<string, unknown>> {
  transform(value: Record<string, unknown>, _metadata: ArgumentMetadata): Record<string, unknown> {
    if (!value || typeof value !== 'object') {
      return value;
    }

    const sanitized: Record<string, unknown> = { ...value };
    let totalRedactions = 0;

    for (const field of ['code', 'text', 'filename'] as const) {
      const raw = sanitized[field];
      if (typeof raw === 'string') {
        const res = redactPii(raw);
        sanitized[field] = res.sanitized;
        totalRedactions += res.redactions;
      }
    }

    if (sanitized.pdfMetadata && typeof sanitized.pdfMetadata === 'object' && !Array.isArray(sanitized.pdfMetadata)) {
      const nextMeta: Record<string, string> = {};
      for (const [k, v] of Object.entries(sanitized.pdfMetadata as Record<string, unknown>)) {
        if (typeof v === 'string') {
          const res = redactPii(v);
          nextMeta[k] = res.sanitized;
          totalRedactions += res.redactions;
        }
      }
      sanitized.pdfMetadata = nextMeta;
    }

    if (totalRedactions > 0) {
      sanitized.__piiRedactedCount = totalRedactions;
    }

    return sanitized;
  }
}
