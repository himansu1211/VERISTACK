# VeriStack — Multimodal AI Authenticity & Provenance Firewall

live link- https://veristack-6b197105-himansu-kumar-sahu-quadai.app.nitrocloud.ai/

VeriStack is a zero-trust forensic MCP server and interactive AI detector built with the **NitroStack MCP Framework** (`@nitrostack/core` & `@nitrostack/widgets`) plus a standalone Next.js 15 App Router SSR portal in `web/`.

## Architecture

```
AI Host (Cursor / Claude / ChatGPT / NitroStudio)  ──▶  MCP (STDIO or HTTP /mcp)
                                                               │
                                                   [ ApiKeyGuard (Fail-Closed) ]
                                                   [ ForensicExceptionFilter  ]
                                                   [ PiiRedactPipe + Interceptor ]
                                                   [ HashCacheInterceptor (SHA-256) ]
                                                               │
     ┌─────────────────────────┬───────────────────────────────┼──────────────────────────┐
     ▼                         ▼                               ▼                          ▼
inspect_code_authenticity  inspect_document_authenticity  inspect_image_authenticity  inspect_video_deepfake
  @Widget('code-report')     @Widget('doc-report')          @Widget('media-report')      @Widget('media-report')
```

## Capabilities

- **Source Code (`inspect_code_authenticity`)**: Weighs 2 AM human craft (operator chaining, shorthand, organic line burstiness) against textbook LLM step comments, generic identifiers, and boilerplate `try/catch` blocks with a line-by-line heatmap widget.
- **Documents & PDFs (`inspect_document_authenticity`)**: Analyzes sentence burstiness, lexical diversity, AI transition clichés, and PDF `/Producer` / `/Creator` / font metadata (with optional `SAPLING_API_KEY` hybrid scoring).
- **Images (`inspect_image_authenticity`)**: Checks C2PA Content Credentials manifests (`jumb`/`c2pa` boxes), camera sensor/lens EXIF tags via `exifr`, Diffusion/Midjourney software markers, and optional Sightengine GenAI scoring.
- **Videos (`inspect_video_deepfake`)**: Inspects MP4/MOV/WebM container boxes, AI synthesis encoder markers, audio-sync delta, and per-frame timeline deepfake risk.
- **Methodology Resource (`veristack://methodology/thresholds`)**: Exposes scoring rubrics and C2PA trust levels directly to LLMs.

## Quick Start

```bash
# 1. Install dependencies & build MCP server + widgets
npm install
npm run build

# 2. Start production MCP server + live portal on http://localhost:3000
npm start

# OR start development mode (TypeScript watch + Widget dev server on :3001)
npm run dev

# 3. Connect directly to Cursor IDE
npx @nitrostack/cli cursor --type streamable-http --port 3000
```

## Standalone Next.js 15 Portal (`web/`)

```bash
cd web
npm install
npm run dev   # http://localhost:3002 (bridges server-side to http://localhost:3000/mcp)
```

## Example Prompts for Cursor & NitroStudio

1. *"Inspect this TypeScript function with `inspect_code_authenticity` and explain which lines look synthetic vs human-crafted."*
2. *"Check this document text and PDF Producer metadata using `inspect_document_authenticity` after checking `veristack://methodology/thresholds`."*
3. *"Verify C2PA Content Credentials and EXIF camera tags on `<imageUrl>` via `inspect_image_authenticity`."*
4. *"Audit `<videoUrl>` across 8 timeline frames with `inspect_video_deepfake`."*

