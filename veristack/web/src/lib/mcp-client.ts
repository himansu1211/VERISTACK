const DEFAULT_MCP_URL = 'http://localhost:3000/mcp';

function getMcpConfig() {
  return {
    mcpUrl: process.env.NITROSTACK_MCP_URL || DEFAULT_MCP_URL,
    apiKey: process.env.VERISTACK_API_KEY || '',
  };
}

interface JsonRpcResponse<T = unknown> {
  jsonrpc: string;
  id: number | string | null;
  result?: T;
  error?: { code: number; message: string };
}

function parseRpcPayload<T>(rawText: string, contentType: string): JsonRpcResponse<T> {
  if (contentType.includes('text/event-stream')) {
    for (const line of rawText.split(/\r?\n/)) {
      const trimmed = line.trim();
      if (!trimmed.startsWith('data:')) continue;
      const body = trimmed.slice(5).trim();
      if (!body) continue;
      try {
        const parsed = JSON.parse(body) as JsonRpcResponse<T>;
        if (parsed && (parsed.result !== undefined || parsed.error !== undefined)) {
          return parsed;
        }
      } catch {
        // continue scanning SSE lines
      }
    }
    throw new Error('No JSON-RPC payload found in SSE stream');
  }
  return JSON.parse(rawText) as JsonRpcResponse<T>;
}

async function sendMcpRequest<T>(
  method: string,
  params: Record<string, unknown>,
  extraHeaders: Record<string, string> = {},
): Promise<{ data: T; headers: Headers }> {
  const { mcpUrl, apiKey } = getMcpConfig();
  const headers: Record<string, string> = {
    'Content-Type': 'application/json',
    Accept: 'application/json, text/event-stream',
    ...extraHeaders,
  };
  if (apiKey) {
    headers['x-api-key'] = apiKey;
  }

  const resp = await fetch(mcpUrl, {
    method: 'POST',
    headers,
    body: JSON.stringify({
      jsonrpc: '2.0',
      id: Date.now(),
      method,
      params,
    }),
    cache: 'no-store',
  });

  if (!resp.ok) {
    let detail = '';
    try {
      detail = (await resp.text()).trim();
    } catch {
      detail = '';
    }
    throw new Error(`MCP HTTP error ${resp.status}${detail ? `: ${detail.slice(0, 220)}` : ''}`);
  }

  const text = await resp.text();
  const parsed = parseRpcPayload<T>(text, resp.headers.get('content-type') || 'application/json');
  if (parsed.error) {
    throw new Error(parsed.error.message || 'MCP request failed');
  }
  if (parsed.result === undefined) {
    throw new Error('Empty MCP result');
  }
  return { data: parsed.result, headers: resp.headers };
}

async function initializeMcpSession(): Promise<Record<string, string>> {
  const init = await sendMcpRequest('initialize', {
    protocolVersion: '2026-07-28',
    capabilities: {},
    clientInfo: { name: 'veristack-web-portal', version: '1.0.0' },
  });
  const sessionId = init.headers.get('mcp-session-id');
  return sessionId ? { 'mcp-session-id': sessionId } : {};
}

export async function callVeriStackTool<T = Record<string, unknown>>(
  name: string,
  args: Record<string, unknown>,
): Promise<T> {
  const sessionHeaders = await initializeMcpSession();
  const res = await sendMcpRequest<{
    content?: Array<{ type: string; text?: string }>;
    structuredContent?: T;
    isError?: boolean;
  }>('tools/call', { name, arguments: args }, sessionHeaders);

  if (res.data.isError) {
    const errText = res.data.content?.find((c) => c.type === 'text')?.text || 'Tool call failed';
    throw new Error(errText);
  }

  if (res.data.structuredContent) {
    return res.data.structuredContent;
  }

  const text = res.data.content?.find((c) => c.type === 'text')?.text;
  if (!text) {
    throw new Error('Tool returned no JSON text output');
  }
  return JSON.parse(text) as T;
}

export async function readVeriStackResource<T = Record<string, unknown>>(uri: string): Promise<T> {
  const sessionHeaders = await initializeMcpSession();
  const res = await sendMcpRequest<{
    contents?: Array<{ uri: string; mimeType?: string; text?: string }>;
  }>('resources/read', { uri }, sessionHeaders);

  const text = res.data.contents?.[0]?.text;
  if (!text) {
    throw new Error(`Resource '${uri}' returned empty content`);
  }
  return JSON.parse(text) as T;
}
