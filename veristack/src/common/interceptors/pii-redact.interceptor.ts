import { ExecutionContext, Interceptor, InterceptorInterface } from '@nitrostack/core';
import { redactPii, redactRecordFields } from '../utils/pii.util.js';

/**
 * Interceptor providing defense-in-depth PII redaction across context/input
 * and tool responses (emails, API tokens, national IDs).
 */
@Interceptor()
export class PiiRedactInterceptor implements InterceptorInterface {
  async intercept(context: ExecutionContext, next: () => Promise<unknown>): Promise<unknown> {
    let redactions = 0;
    const ext = context as ExecutionContext & { input?: Record<string, unknown> };

    if (ext.input && typeof ext.input === 'object') {
      const res = redactRecordFields(ext.input);
      ext.input = res.sanitized;
      redactions += res.redactions;
    }

    if (context.metadata && typeof context.metadata === 'object') {
      const metaRes = redactRecordFields(context.metadata as Record<string, unknown>);
      context.metadata = metaRes.sanitized as ExecutionContext['metadata'];
      redactions += metaRes.redactions;
    }

    const result = await next();

    if (result && typeof result === 'object' && !Array.isArray(result)) {
      const payload = { ...(result as Record<string, unknown>) };

      if (Array.isArray(payload.lines)) {
        payload.lines = payload.lines.map((line: Record<string, unknown>) => {
          if (typeof line?.content !== 'string') return line;
          const r = redactPii(line.content);
          redactions += r.redactions;
          return { ...line, content: r.sanitized };
        });
      }

      if (Array.isArray(payload.sentences)) {
        payload.sentences = payload.sentences.map((s: Record<string, unknown>) => {
          if (typeof s?.text !== 'string') return s;
          const r = redactPii(s.text);
          redactions += r.redactions;
          return { ...s, text: r.sanitized };
        });
      }

      if (typeof payload.extractedTextPreview === 'string') {
        const r = redactPii(payload.extractedTextPreview);
        redactions += r.redactions;
        payload.extractedTextPreview = r.sanitized;
      }

      const existingCount = typeof payload.piiRedactedCount === 'number' ? payload.piiRedactedCount : 0;
      const combinedCount = existingCount + redactions;
      if (combinedCount > 0) {
        payload.piiRedactedCount = combinedCount;
        context.logger?.info('PII redacted during forensic scan', {
          toolName: context.toolName,
          redactions: combinedCount,
        });
      }

      return payload;
    }

    return result;
  }
}
