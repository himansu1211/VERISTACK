import { ExceptionFilter, ExceptionFilterInterface, ExecutionContext } from '@nitrostack/core';

/**
 * Structured MCP exception filter for VeriStack forensic tools.
 * Sanitizes errors so secrets, API keys, and stack traces never leak to clients.
 */
@ExceptionFilter()
export class ForensicExceptionFilter implements ExceptionFilterInterface {
  catch(exception: unknown, context: ExecutionContext) {
    const rawMessage = exception instanceof Error ? exception.message : String(exception);
    const safeMessage = rawMessage
      .replace(/Bearer\s+[A-Za-z0-9._-]+/gi, 'Bearer [REDACTED]')
      .replace(/sk-[A-Za-z0-9_-]{10,}/g, '[REDACTED_KEY]');

    const isAuthError = safeMessage.toLowerCase().includes('access denied by guard');
    const isSsrfError = safeMessage.toLowerCase().includes('ssrf policy');
    const isValidationError =
      safeMessage.toLowerCase().includes('must be') ||
      safeMessage.toLowerCase().includes('required') ||
      safeMessage.toLowerCase().includes('invalid');

    const code = isAuthError
      ? 'UNAUTHORIZED'
      : isSsrfError
        ? 'SSRF_BLOCKED'
        : isValidationError
          ? 'INVALID_INPUT'
          : 'FORENSIC_ERROR';

    context.logger?.error('Forensic tool pipeline error', {
      toolName: context.toolName,
      requestId: context.requestId,
      code,
      message: safeMessage,
    });

    const payload = {
      error: true,
      code,
      tool: context.toolName || 'unknown',
      message: isAuthError
        ? 'Unauthorized: valid x-api-key or Authorization Bearer token required over HTTP /mcp.'
        : safeMessage,
      requestId: context.requestId,
      timestamp: new Date().toISOString(),
    };

    return {
      content: [
        {
          type: 'text',
          text: JSON.stringify(payload, null, 2),
        },
      ],
      isError: true,
    };
  }
}
