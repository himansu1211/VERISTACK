import * as fs from 'node:fs';
import * as path from 'node:path';
import { DIContainer, Module, NitroStackServer } from '@nitrostack/core';
import { ForensicHashCache } from '../common/interceptors/hash-cache.interceptor.js';
import { PiiRedactPipe } from '../common/pipes/pii-redact.pipe.js';
import { CodeForensicsService } from '../modules/forensics/services/code-forensics.service.js';
import { DocForensicsService } from '../modules/forensics/services/doc-forensics.service.js';
import { ImageForensicsService } from '../modules/forensics/services/image-forensics.service.js';
import { VideoForensicsService } from '../modules/forensics/services/video-forensics.service.js';
import {
  renderHomePageHtml,
  renderMethodologyPageHtml,
  renderNotFoundPageHtml,
  renderOpenGraphSvg,
  renderScannerPageHtml,
} from './portal.html.js';

function getRequestBaseUrl(req: any): string {
  const host = req.get?.('x-forwarded-host') || req.get?.('host') || `localhost:${process.env.PORT || '3000'}`;
  const proto = req.get?.('x-forwarded-proto') || req.protocol || 'http';
  return `${proto}://${host}`;
}

function readJsonBodyWithLimit(req: any, res: any, next: () => void, maxBytes = 35 * 1024 * 1024): void {
  if (req.body !== undefined) {
    next();
    return;
  }
  const contentType = String(req.headers?.['content-type'] || '').toLowerCase();
  if (!contentType.includes('application/json')) {
    next();
    return;
  }

  const chunks: Buffer[] = [];
  let total = 0;
  let aborted = false;

  req.on('data', (chunk: Buffer) => {
    if (aborted) return;
    total += chunk.length;
      if (total > maxBytes) {
      aborted = true;
      res.status(413).json({
        error: true,
        message: `Uploaded payload exceeds the ${Math.round(maxBytes / (1024 * 1024))}MB JSON limit (~24MB binary file).`,
      });
      req.destroy?.();
      return;
    }
    chunks.push(chunk);
  });

  req.on('end', () => {
    if (aborted) return;
    const raw = Buffer.concat(chunks).toString('utf8').trim();
    if (!raw) {
      req.body = {};
      next();
      return;
    }
    try {
      req.body = JSON.parse(raw);
      next();
    } catch {
      res.status(400).json({ error: true, message: 'Malformed JSON body.' });
    }
  });

  req.on('error', () => {
    if (!aborted && !res.headersSent) {
      res.status(400).json({ error: true, message: 'Failed to read request body.' });
    }
  });
}

@Module({
  name: 'portal',
  description: 'Interactive VeriStack AI Detector web portal and SSR/SEO routes on port 3000',
  providers: [],
})
export class PortalModule {
  private _started = false;

  /**
   * Registers PortalModule as a dynamic module so McpApplicationFactory adds it
   * to NitroStackServer.modules and executes PortalModule.start() automatically.
   */
  static forRoot() {
    return {
      module: PortalModule,
      providers: [],
    };
  }

  async start() {
    if (this._started) return;
    const container = DIContainer.getInstance();
    if (!container.has('NitroStackServer')) return;
    const server = container.resolve<NitroStackServer>('NitroStackServer');
    const httpTransport = server.getHttpTransport();
    const app = httpTransport?.getApp?.();
    if (!app) return;
    this._started = true;

    // 1. Replace default 100kb express.json parser on Express 4 (_router) and remove starter GET / route
    const stack = (app as any)._router?.stack;
    let replacedJsonParser = false;
    if (Array.isArray(stack)) {
      for (let i = stack.length - 1; i >= 0; i--) {
        const layer = stack[i];
        if (layer?.name === 'jsonParser' || layer?.handle?.name === 'jsonParser') {
          layer.handle = (req: any, res: any, next: () => void) =>
            readJsonBodyWithLimit(req, res, next, 35 * 1024 * 1024);
          replacedJsonParser = true;
        } else if (layer?.route?.path === '/' && layer?.route?.methods?.get) {
          stack.splice(i, 1);
        }
      }
    }
    if (!replacedJsonParser) {
      app.use((req: any, res: any, next: () => void) =>
        readJsonBodyWithLimit(req, res, next, 35 * 1024 * 1024),
      );
    }

    // 2. Ensure x-api-key header is permitted in CORS preflight
    app.use('/mcp', (req: any, res: any, next: () => void) => {
      res.setHeader(
        'Access-Control-Allow-Headers',
        'Content-Type, Accept, Authorization, X-API-Key, x-api-key, Mcp-Session-Id, MCP-Protocol-Version, Mcp-Method, Mcp-Name, Mcp-Param-*, Last-Event-ID',
      );
      if (req.method === 'OPTIONS') {
        res.status(200).end();
        return;
      }
      next();
    });

    // 3. 301 Permanent SEO Redirects
    app.get('/detect', (_req: any, res: any) => res.redirect(301, '/scanner'));
    app.get('/home', (_req: any, res: any) => res.redirect(301, '/'));

    // 4. SSR HTML Pages
    app.get('/', (req: any, res: any) => {
      res.setHeader('Content-Type', 'text/html; charset=utf-8');
      res.send(renderHomePageHtml(getRequestBaseUrl(req)));
    });

    app.get('/scanner', (req: any, res: any) => {
      res.setHeader('Content-Type', 'text/html; charset=utf-8');
      res.send(renderScannerPageHtml(getRequestBaseUrl(req)));
    });

    app.get('/methodology', (req: any, res: any) => {
      res.setHeader('Content-Type', 'text/html; charset=utf-8');
      res.send(renderMethodologyPageHtml(getRequestBaseUrl(req)));
    });

    // 5. SEO & Static Assets
    app.get('/robots.txt', (req: any, res: any) => {
      const base = getRequestBaseUrl(req);
      res.setHeader('Content-Type', 'text/plain; charset=utf-8');
      res.send(`User-agent: *\nAllow: /\nSitemap: ${base}/sitemap.xml\n`);
    });

    app.get('/sitemap.xml', (req: any, res: any) => {
      const base = getRequestBaseUrl(req);
      const urls = ['/', '/scanner', '/methodology'];
      const xml =
        `<?xml version="1.0" encoding="UTF-8"?>\n` +
        `<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n` +
        urls
          .map((p) => `  <url><loc>${base}${p}</loc><changefreq>weekly</changefreq></url>`)
          .join('\n') +
        `\n</urlset>\n`;
      res.setHeader('Content-Type', 'application/xml; charset=utf-8');
      res.send(xml);
    });

    app.get('/opengraph-image', (_req: any, res: any) => {
      res.setHeader('Content-Type', 'image/svg+xml; charset=utf-8');
      res.send(renderOpenGraphSvg());
    });

    app.get('/assets/veristack-hero.webp', (_req: any, res: any) => {
      const candidates = [
        path.resolve(process.cwd(), 'assets', 'veristack-hero.webp'),
        path.resolve(process.cwd(), 'web', 'public', 'veristack-hero.webp'),
      ];
      const hit = candidates.find((p) => fs.existsSync(p));
      if (!hit) {
        res.status(404).send('Asset not found');
        return;
      }
      res.setHeader('Content-Type', 'image/webp');
      res.setHeader('Cache-Control', 'public, max-age=86400');
      res.send(fs.readFileSync(hit));
    });

    // 6. Unified Multimodal Scan API Endpoint (for Port 3000 AI Detector Studio)
    const piiPipe = new PiiRedactPipe();
    const codeService = container.resolve(CodeForensicsService);
    const docService = container.resolve(DocForensicsService);
    const imageService = container.resolve(ImageForensicsService);
    const videoService = container.resolve(VideoForensicsService);

    app.post('/api/scan', async (req: any, res: any) => {
      try {
        const body = (req.body || {}) as {
          mode?: string;
          text?: string;
          url?: string;
          language?: string;
          file?: { name?: string; type?: string; base64?: string } | null;
        };

        const mode = this.resolveScanMode(body);
        const file = body.file || null;

        if (mode === 'image') {
          const payload = {
            ...(body.url ? { imageUrl: body.url } : {}),
            ...(file?.base64 ? { imageBase64: file.base64, filename: file.name } : {}),
            checkC2pa: true,
          };
          const result = await ForensicHashCache.getOrCompute('inspect_image_authenticity', payload, async () =>
            (await imageService.analyze(payload)) as unknown as Record<string, unknown>,
          );
          res.json(result);
          return;
        }

        if (mode === 'video') {
          const payload = {
            ...(body.url ? { videoUrl: body.url } : {}),
            ...(file?.base64 ? { videoBase64: file.base64, filename: file.name } : {}),
            sampleFrames: 8,
          };
          const result = await ForensicHashCache.getOrCompute('inspect_video_deepfake', payload, async () =>
            (await videoService.analyze(payload)) as unknown as Record<string, unknown>,
          );
          res.json(result);
          return;
        }

        if (mode === 'code') {
          const rawCode = body.text || (file?.base64 ? decodeTextBase64(file.base64) : '');
          if (rawCode.trim().length < 20) {
            res.status(400).json({ error: true, message: 'Code snippet must be at least 20 characters.' });
            return;
          }
          const scrubbed = piiPipe.transform(
            { code: rawCode, language: body.language || 'typescript', filename: file?.name },
            { type: 'body' },
          );
          const result = await ForensicHashCache.getOrCompute('inspect_code_authenticity', scrubbed, async () =>
            (await codeService.analyze(scrubbed as any)) as unknown as Record<string, unknown>,
          );
          res.json(result);
          return;
        }

        // Document / PDF / File mode
        const payload = {
          ...(body.text?.trim() ? { text: body.text } : {}),
          ...(file?.base64 ? { fileBase64: file.base64, filename: file.name, mimeType: file.type } : {}),
        };
        const scrubbed = piiPipe.transform(payload, { type: 'body' });
        const result = await ForensicHashCache.getOrCompute('inspect_document_authenticity', scrubbed, async () =>
          (await docService.analyze(scrubbed as any)) as unknown as Record<string, unknown>,
        );
        res.json(result);
      } catch (err) {
        res.status(400).json({
          error: true,
          message: err instanceof Error ? err.message : String(err),
        });
      }
    });
  }

  private resolveScanMode(body: {
    mode?: string;
    text?: string;
    url?: string;
    file?: { name?: string; type?: string } | null;
  }): 'code' | 'document' | 'image' | 'video' {
    if (body.mode && body.mode !== 'auto') {
      if (body.mode === 'code' || body.mode === 'document' || body.mode === 'image' || body.mode === 'video') {
        return body.mode;
      }
    }

    const mime = (body.file?.type || '').toLowerCase();
    const fname = (body.file?.name || '').toLowerCase();
    const url = (body.url || '').toLowerCase();

    if (mime.startsWith('image/') || /\.(png|jpe?g|webp|gif|tiff?)$/.test(fname || url)) {
      return 'image';
    }
    if (mime.startsWith('video/') || /\.(mp4|mov|webm|mkv|avi)$/.test(fname || url)) {
      return 'video';
    }
    if (/\.(docx|pdf|txt|md|csv|html)$/.test(fname)) {
      return 'document';
    }
    if (/\.(ts|tsx|js|jsx|py|go|rs|java|cpp|c|cs|rb|php)$/.test(fname)) {
      return 'code';
    }
    if (body.text && !body.file && /(?:function\s+\w+|const\s+\w+\s*=|import\s+.+from|def\s+\w+\(|class\s+\w+\s*\{)/.test(body.text)) {
      return 'code';
    }
    return 'document';
  }
}

function decodeTextBase64(raw: string): string {
  const m = raw.match(/^data:([^;]+);base64,(.+)$/);
  return Buffer.from(m ? m[2] : raw, 'base64').toString('utf8');
}

/**
 * Registers custom 404 fallback after NitroStackServer.start() finishes mounting
 * /mcp, /mcp/health, /sse, and /mcp/messages so protocol routes are never shadowed.
 */
export function attachPortalNotFoundHandler(server: NitroStackServer): void {
  const app = server.getHttpTransport()?.getApp?.();
  if (!app) return;
  app.use((req: any, res: any, next: () => void) => {
    if (req.path.startsWith('/mcp') || req.path.startsWith('/sse')) {
      next();
      return;
    }
    res.status(404);
    res.setHeader('Content-Type', 'text/html; charset=utf-8');
    res.send(renderNotFoundPageHtml(getRequestBaseUrl(req), req.originalUrl || req.url));
  });
}
