import { NextRequest, NextResponse } from 'next/server';
import { callVeriStackTool } from '@/lib/mcp-client';

function resolveMode(body: {
  mode?: string;
  text?: string;
  url?: string;
  file?: { name?: string; type?: string } | null;
}): 'code' | 'document' | 'image' | 'video' {
  if (body.mode === 'code' || body.mode === 'document' || body.mode === 'image' || body.mode === 'video') {
    return body.mode;
  }
  const mime = (body.file?.type || '').toLowerCase();
  const fname = (body.file?.name || '').toLowerCase();
  const url = (body.url || '').toLowerCase();

  if (mime.startsWith('image/') || /\.(png|jpe?g|webp|gif|tiff?)$/.test(fname || url)) return 'image';
  if (mime.startsWith('video/') || /\.(mp4|mov|webm|mkv|avi)$/.test(fname || url)) return 'video';
  if (/\.(docx|pdf|txt|md|csv|html)$/.test(fname)) return 'document';
  if (/\.(ts|tsx|js|jsx|py|go|rs|java|cpp|c|cs|rb|php)$/.test(fname)) return 'code';
  if (body.text && !body.file && /(?:function\s+\w+|const\s+\w+\s*=|import\s+.+from|def\s+\w+\(|class\s+\w+\s*\{)/.test(body.text)) {
    return 'code';
  }
  return 'document';
}

export async function POST(req: NextRequest) {
  try {
    const rawText = await req.text();
    const body = JSON.parse(rawText) as {
      mode?: string;
      text?: string;
      url?: string;
      language?: string;
      file?: { name?: string; type?: string; base64?: string } | null;
    };

    // Route medium/large file payloads (>2 MiB base64 JSON, e.g. videos/PDFs/photos)
    // directly to the NitroStack host's 35MB /api/scan endpoint to avoid double JSON-RPC framing.
    if (Buffer.byteLength(rawText, 'utf8') > 2 * 1024 * 1024) {
      const mcpUrl = process.env.NITROSTACK_MCP_URL || 'http://localhost:3000/mcp';
      const portalScanUrl = mcpUrl.replace(/\/mcp\/?$/, '/api/scan');
      const upstream = await fetch(portalScanUrl, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: rawText,
        cache: 'no-store',
      });
      const data = await upstream.json();
      return NextResponse.json(data, { status: upstream.status });
    }

    const mode = resolveMode(body);
    const file = body.file || null;

    if (mode === 'image') {
      const result = await callVeriStackTool('inspect_image_authenticity', {
        ...(body.url ? { imageUrl: body.url } : {}),
        ...(file?.base64 ? { imageBase64: file.base64, filename: file.name } : {}),
        checkC2pa: true,
      });
      return NextResponse.json(result);
    }

    if (mode === 'video') {
      const result = await callVeriStackTool('inspect_video_deepfake', {
        ...(body.url ? { videoUrl: body.url } : {}),
        ...(file?.base64 ? { videoBase64: file.base64, filename: file.name } : {}),
        sampleFrames: 8,
      });
      return NextResponse.json(result);
    }

    if (mode === 'code') {
      const rawCode =
        body.text ||
        (file?.base64 ? Buffer.from(file.base64.split(',')[1] || file.base64, 'base64').toString('utf8') : '');
      const result = await callVeriStackTool('inspect_code_authenticity', {
        code: rawCode,
        language: body.language || 'typescript',
        ...(file?.name ? { filename: file.name } : {}),
      });
      return NextResponse.json(result);
    }

    const result = await callVeriStackTool('inspect_document_authenticity', {
      ...(body.text?.trim() ? { text: body.text } : {}),
      ...(file?.base64 ? { fileBase64: file.base64, filename: file.name, mimeType: file.type } : {}),
    });
    return NextResponse.json(result);
  } catch (err) {
    return NextResponse.json(
      { error: true, message: err instanceof Error ? err.message : String(err) },
      { status: 400 },
    );
  }
}
