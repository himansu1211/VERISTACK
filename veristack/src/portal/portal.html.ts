import { VERISTACK_METHODOLOGY_THRESHOLDS } from '../modules/forensics/forensics.thresholds.js';

function escapeHtml(value: string): string {
  return value
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function safeJsonLd(payload: unknown): string {
  return JSON.stringify(payload).replace(/</g, '\\u003c');
}

interface PageMeta {
  title: string;
  description: string;
  canonicalPath: string;
  baseUrl: string;
  breadcrumbName: string;
}

function renderShell(meta: PageMeta, bodyHtml: string, extraScript = ''): string {
  const canonicalUrl = `${meta.baseUrl}${meta.canonicalPath}`;
  const ogImageUrl = `${meta.baseUrl}/opengraph-image`;

  const orgJsonLd = {
    '@context': 'https://schema.org',
    '@type': 'Organization',
    name: 'VeriStack',
    url: meta.baseUrl,
    logo: `${meta.baseUrl}/assets/veristack-hero.webp`,
    description:
      'Multimodal AI Content Detector for images, text, PDFs, DOCX files, source code, and deepfake videos.',
  };

  const breadcrumbItems = [
    { '@type': 'ListItem', position: 1, name: 'Home', item: `${meta.baseUrl}/` },
    ...(meta.canonicalPath !== '/'
      ? [{ '@type': 'ListItem', position: 2, name: meta.breadcrumbName, item: canonicalUrl }]
      : []),
  ];

  const breadcrumbJsonLd = {
    '@context': 'https://schema.org',
    '@type': 'BreadcrumbList',
    itemListElement: breadcrumbItems,
  };

  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>${escapeHtml(meta.title)}</title>
  <meta name="description" content="${escapeHtml(meta.description)}" />
  <link rel="canonical" href="${escapeHtml(canonicalUrl)}" />
  <meta property="og:type" content="website" />
  <meta property="og:title" content="${escapeHtml(meta.title)}" />
  <meta property="og:description" content="${escapeHtml(meta.description)}" />
  <meta property="og:url" content="${escapeHtml(canonicalUrl)}" />
  <meta property="og:image" content="${escapeHtml(ogImageUrl)}" />
  <meta name="twitter:card" content="summary_large_image" />
  <meta name="twitter:title" content="${escapeHtml(meta.title)}" />
  <meta name="twitter:description" content="${escapeHtml(meta.description)}" />
  <meta name="twitter:image" content="${escapeHtml(ogImageUrl)}" />
  <script type="application/ld+json">${safeJsonLd(orgJsonLd)}</script>
  <script type="application/ld+json">${safeJsonLd(breadcrumbJsonLd)}</script>
  <style>
    :root {
      --bg: #060913;
      --surface: #0d1424;
      --surface-2: #131d33;
      --border: rgba(148, 163, 184, 0.2);
      --text: #f8fafc;
      --muted: #94a3b8;
      --accent: #38bdf8;
      --indigo: #6366f1;
      --ok: #10b981;
      --warn: #f59e0b;
      --danger: #ef4444;
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      font-family: Inter, system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
      background:
        radial-gradient(ellipse 80% 50% at 15% -10%, rgba(56, 189, 248, 0.14), transparent),
        radial-gradient(ellipse 70% 45% at 85% 0%, rgba(99, 102, 241, 0.14), transparent),
        var(--bg);
      color: var(--text);
      min-height: 100vh;
      line-height: 1.55;
    }
    a { color: inherit; text-decoration: none; }
    .container { max-width: 1140px; margin: 0 auto; padding: 0 20px; }
    .nav {
      position: sticky; top: 0; z-index: 40;
      backdrop-filter: blur(14px);
      background: rgba(6, 9, 19, 0.86);
      border-bottom: 1px solid var(--border);
    }
    .nav-inner {
      display: flex; align-items: center; justify-content: space-between; gap: 16px;
      min-height: 64px; flex-wrap: wrap;
    }
    .brand { display: flex; align-items: center; gap: 10px; font-weight: 800; font-size: 18px; letter-spacing: -0.02em; }
    .brand-mark {
      width: 28px; height: 28px; border-radius: 8px; display: grid; place-items: center;
      background: linear-gradient(135deg, #2563eb, #10b981);
      color: #fff; font-size: 14px; font-weight: 900;
      box-shadow: 0 4px 14px rgba(37, 99, 235, 0.35);
    }
    .nav-links { display: flex; align-items: center; gap: 18px; font-size: 14px; font-weight: 600; color: var(--muted); }
    .nav-links a:hover, .nav-links a.active { color: var(--text); }
    .btn {
      display: inline-flex; align-items: center; justify-content: center; gap: 7px;
      padding: 9px 15px; border-radius: 10px; font-weight: 700; font-size: 13px;
      cursor: pointer; border: 1px solid var(--border); background: var(--surface-2); color: var(--text);
      transition: transform 0.14s ease, border-color 0.14s ease, background 0.14s ease;
    }
    .btn:hover { transform: translateY(-1px); border-color: var(--accent); }
    .btn:disabled { opacity: 0.6; cursor: wait; transform: none; }
    .btn-primary {
      background: linear-gradient(135deg, #2563eb, #0284c7);
      border-color: rgba(56, 189, 248, 0.65); color: #ffffff;
      box-shadow: 0 6px 20px rgba(14, 165, 233, 0.25);
    }
    .card {
      background: rgba(13, 20, 36, 0.88);
      border: 1px solid var(--border);
      border-radius: 16px;
      padding: 20px;
      box-shadow: 0 12px 32px rgba(0, 0, 0, 0.25);
    }
    .grid-2 { display: grid; grid-template-columns: repeat(auto-fit, minmax(300px, 1fr)); gap: 20px; }
    .grid-4 { display: grid; grid-template-columns: repeat(auto-fit, minmax(230px, 1fr)); gap: 16px; }
    .pill {
      display: inline-flex; align-items: center; gap: 6px; padding: 4px 11px; border-radius: 999px;
      font-size: 12px; font-weight: 700; border: 1px solid var(--border);
      background: rgba(56, 189, 248, 0.1); color: #7dd3fc;
    }
    .mono { font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace; }
    .tab-bar {
      display: flex; gap: 8px; flex-wrap: wrap;
      background: rgba(6, 9, 19, 0.6); padding: 6px; border-radius: 12px;
      border: 1px solid var(--border); margin-bottom: 16px;
    }
    .tab-btn {
      flex: 1 1 auto; min-width: 110px;
      display: inline-flex; align-items: center; justify-content: center; gap: 7px;
      padding: 9px 12px; border-radius: 8px; border: 1px solid transparent;
      background: transparent; color: var(--muted); font-size: 13px; font-weight: 700; cursor: pointer;
      transition: all 0.15s ease;
    }
    .tab-btn:hover { color: var(--text); }
    .tab-btn.active {
      background: rgba(56, 189, 248, 0.16); color: #ffffff;
      border-color: rgba(56, 189, 248, 0.45);
    }
    .drop-zone {
      border: 2px dashed rgba(56, 189, 248, 0.4);
      border-radius: 14px;
      padding: 24px 18px;
      text-align: center;
      margin-bottom: 16px;
      background: rgba(6, 9, 19, 0.68);
      cursor: pointer;
      transition: border-color 0.15s ease, background 0.15s ease;
    }
    .drop-zone:hover, .drop-zone.dragover {
      border-color: #38bdf8;
      background: rgba(15, 23, 42, 0.9);
    }
    footer {
      border-top: 1px solid var(--border);
      margin-top: 56px; padding: 26px 0; color: var(--muted); font-size: 13px;
    }
    @media print {
      .nav, footer, #detector-controls, #recent-history-wrap { display: none !important; }
      body { background: #fff; color: #000; }
      .card { border: 1px solid #ccc; box-shadow: none; background: #fff; color: #000; }
    }
  </style>
</head>
<body>
  <nav class="nav" aria-label="Primary Navigation">
    <div class="container nav-inner">
      <a href="/" class="brand">
        <span class="brand-mark">V</span>
        <span>VeriStack <span style="color:var(--accent);font-weight:700;">AI Detector</span></span>
      </a>
      <div class="nav-links">
        <a href="/" class="${meta.canonicalPath === '/' ? 'active' : ''}">Detector</a>
        <a href="/?mode=image" onclick="window.__setDetectorMode && window.__setDetectorMode('image')">Images</a>
        <a href="/?mode=document" onclick="window.__setDetectorMode && window.__setDetectorMode('document')">Text &amp; Files</a>
        <a href="/?mode=code" onclick="window.__setDetectorMode && window.__setDetectorMode('code')">Code</a>
        <a href="/?mode=video" onclick="window.__setDetectorMode && window.__setDetectorMode('video')">Video</a>
        <a href="/methodology" class="${meta.canonicalPath === '/methodology' ? 'active' : ''}">How It Works</a>
      </div>
    </div>
  </nav>
  <main class="container" style="padding-top: 26px;">
    ${bodyHtml}
  </main>
  <footer>
    <div class="container" style="display:flex;justify-content:space-between;flex-wrap:wrap;gap:12px;">
      <span>VeriStack — Multimodal AI Content &amp; Provenance Detector</span>
      <span style="display:flex;gap:16px;">
        <a href="/methodology">Methodology &amp; Cutoffs</a>
        <a href="/mcp/health" target="_blank" rel="noopener">System Status</a>
      </span>
    </div>
  </footer>
  ${extraScript}
</body>
</html>`;
}

function getDetectorWorkbenchHtml(): string {
  return `
  <section id="detector-workbench" class="card" style="margin-bottom: 28px;">
    <div id="detector-controls">
      <div class="tab-bar" role="tablist" aria-label="Detection modality">
        <button type="button" class="tab-btn active" data-mode-btn="auto">All-in-One Upload</button>
        <button type="button" class="tab-btn" data-mode-btn="image">AI Image</button>
        <button type="button" class="tab-btn" data-mode-btn="document">Text / PDF / DOCX</button>
        <button type="button" class="tab-btn" data-mode-btn="code">AI Code</button>
        <button type="button" class="tab-btn" data-mode-btn="video">Deepfake Video</button>
      </div>

      <div id="drop-zone" class="drop-zone" role="button" tabindex="0" aria-label="Upload file for AI detection">
        <div style="font-size:16px;font-weight:800;margin-bottom:4px;">Drop any File Here or Click to Browse</div>
        <div style="font-size:13px;color:var(--muted);margin-bottom:12px;">
          Images (.png, .jpg, .webp, .gif) • Documents (.pdf, .docx, .txt, .md) • Code (.ts, .js, .py) • Videos (.mp4, .mov, .webm)
        </div>
        <input id="file-input" type="file" accept="image/*,video/*,.pdf,.docx,.txt,.md,.csv,.json,.html,.ts,.tsx,.js,.jsx,.py,.go,.java,.rs" style="display:none;" />
        <button type="button" class="btn btn-primary" style="pointer-events:none;">Select File from Computer</button>
        <div id="file-status" style="font-size:12.5px;color:#7dd3fc;margin-top:10px;font-weight:600;">No file selected</div>
        <div id="file-preview" style="margin-top:12px;display:none;"></div>
        <div id="clear-file-wrap" style="margin-top:8px;display:none;">
          <button type="button" id="clear-file-btn" class="btn" style="padding:5px 12px;font-size:12px;">Remove File</button>
        </div>
      </div>

      <div class="grid-2" style="margin-bottom: 12px;">
        <div id="url-wrap">
          <label for="url-input" style="display:block;font-size:12px;font-weight:700;margin-bottom:6px;color:var(--muted);">Or Paste an Image / Video URL</label>
          <input id="url-input" type="url" placeholder="https://example.com/photo.jpg or clip.mp4" style="width:100%;padding:10px 12px;border-radius:10px;border:1px solid var(--border);background:#060913;color:var(--text);font-size:13.5px;" />
        </div>
        <div id="lang-wrap">
          <label for="lang-input" style="display:block;font-size:12px;font-weight:700;margin-bottom:6px;color:var(--muted);">Code Language (when checking source code)</label>
          <select id="lang-input" style="width:100%;padding:10px 12px;border-radius:10px;border:1px solid var(--border);background:#060913;color:var(--text);font-size:13.5px;">
            <option value="typescript">TypeScript</option>
            <option value="javascript">JavaScript</option>
            <option value="python">Python</option>
            <option value="go">Go</option>
            <option value="java">Java</option>
            <option value="rust">Rust</option>
            <option value="cpp">C / C++</option>
          </select>
        </div>
      </div>

      <div id="text-wrap" style="margin-bottom: 12px;">
        <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:6px;">
          <label for="text-input" style="font-size:12px;font-weight:700;color:var(--muted);">Or Paste Text, Essay, Email, or Source Code</label>
          <span id="text-counter" style="font-size:12px;color:var(--muted);">0 words • 0 chars</span>
        </div>
        <textarea id="text-input" rows="7" placeholder="Paste article/essay text (50+ characters) or source code (20+ characters)..." style="width:100%;padding:12px;border-radius:12px;border:1px solid var(--border);background:#060913;color:var(--text);font-family:inherit;font-size:13.5px;line-height:1.55;"></textarea>
      </div>

      <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:10px;">
        <div style="display:flex;gap:6px;flex-wrap:wrap;align-items:center;">
          <span style="font-size:12px;color:var(--muted);font-weight:700;margin-right:2px;">Try Sample:</span>
          <button type="button" id="sample-ai-doc" class="btn" style="padding:6px 11px;font-size:12px;">AI Essay</button>
          <button type="button" id="sample-human-doc" class="btn" style="padding:6px 11px;font-size:12px;">Human Essay</button>
          <button type="button" id="sample-image" class="btn" style="padding:6px 11px;font-size:12px;">Image</button>
          <button type="button" id="sample-ai-code" class="btn" style="padding:6px 11px;font-size:12px;">AI Code</button>
          <button type="button" id="sample-human-code" class="btn" style="padding:6px 11px;font-size:12px;">Human Code</button>
          <button type="button" id="sample-video" class="btn" style="padding:6px 11px;font-size:12px;">AI Video</button>
        </div>
        <button type="button" id="run-scan-btn" class="btn btn-primary" style="padding:12px 26px;font-size:15px;">Check for AI</button>
      </div>
    </div>

    <div id="result-box"></div>

    <div id="recent-history-wrap" style="margin-top:18px;display:none;border-top:1px solid var(--border);padding-top:14px;">
      <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:8px;">
        <span style="font-size:12px;font-weight:700;color:var(--muted);text-transform:uppercase;letter-spacing:0.04em;">Recent Checks (Browser Session)</span>
        <button type="button" id="clear-history-btn" class="btn" style="padding:4px 10px;font-size:11px;">Clear</button>
      </div>
      <div id="recent-history-list" style="display:flex;gap:8px;flex-wrap:wrap;"></div>
    </div>
  </section>`;
}

function getDetectorScript(): string {
  return `
  <script>
    (function () {
      const HISTORY_KEY = 'veristack_recent_scans_v1';
      const params = new URLSearchParams(window.location.search);
      let currentMode = params.get('mode') || 'auto';
      let uploadedFile = null;
      let lastResult = null;
      let flaggedOnly = false;

      const modeButtons = document.querySelectorAll('[data-mode-btn]');
      const dropZone = document.getElementById('drop-zone');
      const fileInput = document.getElementById('file-input');
      const fileStatus = document.getElementById('file-status');
      const filePreview = document.getElementById('file-preview');
      const clearFileWrap = document.getElementById('clear-file-wrap');
      const clearFileBtn = document.getElementById('clear-file-btn');
      const textInput = document.getElementById('text-input');
      const textCounter = document.getElementById('text-counter');
      const urlInput = document.getElementById('url-input');
      const langInput = document.getElementById('lang-input');
      const urlWrap = document.getElementById('url-wrap');
      const langWrap = document.getElementById('lang-wrap');
      const textWrap = document.getElementById('text-wrap');
      const runBtn = document.getElementById('run-scan-btn');
      const resultBox = document.getElementById('result-box');
      const historyWrap = document.getElementById('recent-history-wrap');
      const historyList = document.getElementById('recent-history-list');
      const clearHistoryBtn = document.getElementById('clear-history-btn');

      if (!dropZone || !fileInput || !runBtn) return;

      function updateCounter() {
        const val = textInput.value || '';
        const words = val.trim() ? val.trim().split(/\\s+/).length : 0;
        textCounter.textContent = words + ' words • ' + val.length + ' chars';
      }
      textInput.addEventListener('input', updateCounter);

      function setMode(mode) {
        currentMode = mode;
        modeButtons.forEach((b) => {
          const active = b.getAttribute('data-mode-btn') === mode;
          b.classList.toggle('active', active);
        });
        urlWrap.style.display = (mode === 'code' || mode === 'document') ? 'none' : 'block';
        langWrap.style.display = (mode === 'code' || mode === 'auto') ? 'block' : 'none';
        textWrap.style.display = (mode === 'image' || mode === 'video') ? 'none' : 'block';
        textInput.style.fontFamily = mode === 'code' ? 'ui-monospace, monospace' : 'inherit';
      }

      window.__setDetectorMode = function (m) {
        setMode(m);
        document.getElementById('detector-workbench')?.scrollIntoView({ behavior: 'smooth' });
      };

      modeButtons.forEach((btn) => {
        btn.addEventListener('click', () => setMode(btn.getAttribute('data-mode-btn')));
      });
      setMode(currentMode);

      function clearUploadedFile() {
        uploadedFile = null;
        fileInput.value = '';
        fileStatus.textContent = 'No file selected';
        filePreview.style.display = 'none';
        filePreview.innerHTML = '';
        clearFileWrap.style.display = 'none';
      }

      clearFileBtn.addEventListener('click', (e) => {
        e.stopPropagation();
        clearUploadedFile();
      });

      dropZone.addEventListener('click', () => fileInput.click());
      dropZone.addEventListener('keydown', (e) => {
        if (e.key === 'Enter' || e.key === ' ') {
          e.preventDefault();
          fileInput.click();
        }
      });

      function decodeUtf8Base64(dataUrl) {
        const b64 = (dataUrl.split(',')[1] || dataUrl);
        const bin = atob(b64);
        const bytes = new Uint8Array(bin.length);
        for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
        return new TextDecoder('utf-8', { fatal: false }).decode(bytes);
      }

      function showFilePreview(name, type, dataUrl) {
        clearFileWrap.style.display = 'block';
        if (type.startsWith('image/')) {
          filePreview.style.display = 'block';
          filePreview.innerHTML = '<img src="' + dataUrl + '" alt="Uploaded image preview" style="max-height:175px;max-width:100%;border-radius:10px;border:1px solid rgba(148,163,184,0.3);" />';
        } else if (type.startsWith('video/')) {
          filePreview.style.display = 'block';
          filePreview.innerHTML = '<video src="' + dataUrl + '" controls muted style="max-height:180px;max-width:100%;border-radius:10px;border:1px solid rgba(148,163,184,0.3);"></video>';
        } else {
          filePreview.style.display = 'none';
          filePreview.innerHTML = '';
        }
      }

      function handleFiles(files) {
        const file = files && files[0];
        if (!file) return;
        if (file.size > 24 * 1024 * 1024) {
          resultBox.innerHTML = '<div class="card" style="margin-top:16px;border-color:#ef4444;color:#fca5a5;"><strong>File Too Large:</strong> ' + esc(file.name) + ' is ' + (file.size / (1024 * 1024)).toFixed(1) + ' MB. Max supported upload size is 24 MB.</div>';
          return;
        }
        const reader = new FileReader();
        reader.onload = () => {
          const dataUrl = String(reader.result || '');
          uploadedFile = {
            name: file.name,
            type: file.type || 'application/octet-stream',
            base64: dataUrl,
            size: file.size
          };
          urlInput.value = '';
          fileStatus.textContent = 'Loaded: ' + file.name + ' (' + (file.size / 1024).toFixed(1) + ' KB)';
          showFilePreview(file.name, uploadedFile.type, dataUrl);

          const lower = file.name.toLowerCase();
          if (uploadedFile.type.startsWith('image/') || /\\.(png|jpe?g|webp|gif|tiff?)$/.test(lower)) {
            setMode('image');
            textInput.value = '';
          } else if (uploadedFile.type.startsWith('video/') || /\\.(mp4|mov|webm|mkv)$/.test(lower)) {
            setMode('video');
            textInput.value = '';
          } else if (/\\.(ts|tsx|js|jsx|py|go|rs|java|cpp|c|cs|rb|php)$/.test(lower)) {
            setMode('code');
            textInput.value = decodeUtf8Base64(dataUrl);
          } else {
            setMode('document');
            if (/\\.(txt|md|csv|json|log)$/.test(lower)) {
              textInput.value = decodeUtf8Base64(dataUrl);
            } else {
              textInput.value = '';
            }
          }
          updateCounter();
        };
        reader.readAsDataURL(file);
      }

      fileInput.addEventListener('change', (e) => handleFiles(e.target.files));
      dropZone.addEventListener('dragover', (e) => { e.preventDefault(); dropZone.classList.add('dragover'); });
      dropZone.addEventListener('dragleave', () => { dropZone.classList.remove('dragover'); });
      dropZone.addEventListener('drop', (e) => {
        e.preventDefault();
        dropZone.classList.remove('dragover');
        handleFiles(e.dataTransfer.files);
      });

      document.getElementById('sample-ai-doc').addEventListener('click', () => {
        clearUploadedFile(); urlInput.value = ''; setMode('document');
        fileStatus.textContent = 'Loaded AI-generated essay sample';
        textInput.value = 'In conclusion, it is important to note that navigating the complexities of modern enterprise systems requires a comprehensive overview. Furthermore, organizations must leverage innovative frameworks to ensure sustainable scalability in today\\'s fast-paced digital landscape. Moreover, these multifaceted strategies play a crucial role in long-term resilience.';
        updateCounter();
      });

      document.getElementById('sample-human-doc').addEventListener('click', () => {
        clearUploadedFile(); urlInput.value = ''; setMode('document');
        fileStatus.textContent = 'Loaded human-authored prose sample';
        textInput.value = 'Rain rattled the tin awning outside the bakery while I scrubbed flour off my sleeves. Honestly? Nobody warned me the 4 a.m. shift would break two mixers before sunrise. We patched the belt with duct tape, cursed under our breath, and still got forty loaves onto the rack by seven.';
        updateCounter();
      });

      document.getElementById('sample-ai-code').addEventListener('click', () => {
        clearUploadedFile(); urlInput.value = ''; setMode('code'); langInput.value = 'typescript';
        fileStatus.textContent = 'Loaded AI-generated TypeScript sample';
        textInput.value = '// Step 1: Initialize helper function to process items\\nexport async function handleData(responseData: any[]) {\\n  try {\\n    // Step 2: Iterate over items and return formatted result\\n    const processedItems = responseData.map((item) => item);\\n    return processedItems;\\n  } catch (error) {\\n    console.error("Error processing items", error);\\n    throw error;\\n  }\\n}';
        updateCounter();
      });

      document.getElementById('sample-human-code').addEventListener('click', () => {
        clearUploadedFile(); urlInput.value = ''; setMode('code'); langInput.value = 'typescript';
        fileStatus.textContent = 'Loaded human-crafted TypeScript sample';
        textInput.value = 'export const pick = (rows: any[], id?: string) => {\\n  if (!id) return rows[0] ?? null;\\n  const hit = rows.find((r) => r?.id === id);\\n  return hit?.payload?.trim() || null;\\n};';
        updateCounter();
      });

      function appendPngTextChunk(dataUrl, key, val) {
        try {
          const b64 = dataUrl.split(',')[1];
          const raw = Uint8Array.from(atob(b64), (c) => c.charCodeAt(0));
          if (raw.length < 24) return dataUrl;
          const kBytes = Array.from(key).map((c) => c.charCodeAt(0));
          const vBytes = Array.from(val).map((c) => c.charCodeAt(0));
          const bodyLen = kBytes.length + 1 + vBytes.length;
          const chunk = new Uint8Array(12 + bodyLen);
          const dv = new DataView(chunk.buffer);
          dv.setUint32(0, bodyLen, false);
          chunk.set([116, 69, 88, 116], 4);
          chunk.set(kBytes, 8);
          chunk[8 + kBytes.length] = 0;
          chunk.set(vBytes, 9 + kBytes.length);
          let crc = 0xffffffff;
          for (let i = 4; i < 8 + bodyLen; i++) {
            crc ^= chunk[i];
            for (let b = 0; b < 8; b++) crc = (crc >>> 1) ^ (crc & 1 ? 0xedb88320 : 0);
          }
          dv.setUint32(8 + bodyLen, (crc ^ 0xffffffff) >>> 0, false);
          const insertAt = raw.length - 12;
          const out = new Uint8Array(raw.length + chunk.length);
          out.set(raw.subarray(0, insertAt), 0);
          out.set(chunk, insertAt);
          out.set(raw.subarray(insertAt), insertAt + chunk.length);
          let bin = '';
          for (let i = 0; i < out.length; i++) bin += String.fromCharCode(out[i]);
          return 'data:image/png;base64,' + btoa(bin);
        } catch {
          return dataUrl;
        }
      }

      document.getElementById('sample-image').addEventListener('click', () => {
        setMode('image'); textInput.value = ''; urlInput.value = ''; updateCounter();
        const c = document.createElement('canvas'); c.width = 512; c.height = 512;
        const ctx = c.getContext('2d');
        const g = ctx.createLinearGradient(0, 0, 512, 512);
        g.addColorStop(0, '#38bdf8'); g.addColorStop(1, '#6366f1');
        ctx.fillStyle = g; ctx.fillRect(0, 0, 512, 512);
        const rawUrl = c.toDataURL('image/png');
        const dataUrl = appendPngTextChunk(rawUrl, 'parameters', 'photorealistic skyline\\nNegative prompt: blurry, watermark\\nSteps: 28, Sampler: Euler a, Model: Stable Diffusion XL');
        uploadedFile = { name: 'sample-ai-render.png', type: 'image/png', base64: dataUrl, size: dataUrl.length };
        fileStatus.textContent = 'Loaded sample AI-rendered PNG (with embedded Stable Diffusion tEXt chunk)';
        showFilePreview('sample-ai-render.png', 'image/png', dataUrl);
      });

      document.getElementById('sample-video').addEventListener('click', () => {
        setMode('video'); textInput.value = ''; urlInput.value = ''; updateCounter();
        const bytes = new Uint8Array([
          0,0,0,20, 102,116,121,112, 105,115,111,109, 0,0,0,0, 105,115,111,109,
          118,105,100,101, 32, 97,118,99,49, 32, 76,97,118,102,54,48, 32, 83,111,114,97
        ]);
        let bin = '';
        for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
        const dataUrl = 'data:video/mp4;base64,' + btoa(bin);
        uploadedFile = { name: 'sample-ai-clip.mp4', type: 'video/mp4', base64: dataUrl, size: bytes.length };
        fileStatus.textContent = 'Loaded sample MP4 video (with Sora encoder marker)';
        filePreview.style.display = 'none';
        clearFileWrap.style.display = 'block';
      });

      function esc(str) {
        return String(str)
          .replace(/&/g, '&amp;')
          .replace(/</g, '&lt;')
          .replace(/>/g, '&gt;')
          .replace(/"/g, '&quot;');
      }

      function humanLabel(verdict, score) {
        if (score >= 68) return 'Likely AI-Generated';
        if (score >= 36) return 'Mixed / Unverified Signals';
        return 'Likely Human / Authentic';
      }

      function loadHistory() {
        try {
          return JSON.parse(localStorage.getItem(HISTORY_KEY) || '[]');
        } catch {
          return [];
        }
      }

      function renderHistory() {
        const items = loadHistory();
        if (!items.length) {
          historyWrap.style.display = 'none';
          return;
        }
        historyWrap.style.display = 'block';
        historyList.innerHTML = items.map((item, idx) => {
          const col = item.score >= 68 ? '#ef4444' : item.score >= 36 ? '#f59e0b' : '#10b981';
          return '<button type="button" class="btn" data-hist-idx="' + idx + '" style="padding:6px 10px;font-size:12px;">' +
            '<span style="width:8px;height:8px;border-radius:999px;background:' + col + ';display:inline-block;"></span>' +
            '<span>' + esc(item.label) + ' (' + item.score + '%)</span></button>';
        }).join('');
        historyList.querySelectorAll('[data-hist-idx]').forEach((btn) => {
          btn.addEventListener('click', () => {
            const idx = Number(btn.getAttribute('data-hist-idx'));
            const hit = loadHistory()[idx];
            if (hit && hit.data) renderResult(hit.data, false);
          });
        });
      }

      clearHistoryBtn.addEventListener('click', () => {
        localStorage.removeItem(HISTORY_KEY);
        renderHistory();
      });

      function saveHistory(data, score) {
        const label = data.filename || (data.sourceLabel && !data.sourceLabel.startsWith('data:') ? data.sourceLabel.slice(0, 22) : '') || data.tool.replace('inspect_', '').replace(/_/g, ' ');
        const items = loadHistory().filter((x) => x.data?.sha256 !== data.sha256);
        items.unshift({ label, score, data });
        localStorage.setItem(HISTORY_KEY, JSON.stringify(items.slice(0, 6)));
        renderHistory();
      }

      function certPalette(cert, score) {
        const decision = cert && cert.decision ? cert.decision : (score >= 68 ? 'FALSE' : score >= 36 ? 'INCONCLUSIVE' : 'TRUE');
        if (decision === 'TRUE') {
          return { decision: 'TRUE', stamp: 'CERTIFIED: TRUE (HUMAN / AUTHENTIC)', col: '#10b981', bg: 'rgba(16,185,129,0.14)' };
        }
        if (decision === 'FALSE') {
          return { decision: 'FALSE', stamp: 'CERTIFIED: FALSE (AI-GENERATED / SYNTHETIC)', col: '#ef4444', bg: 'rgba(239,68,68,0.14)' };
        }
        return { decision: 'INCONCLUSIVE', stamp: 'INCONCLUSIVE (UNVERIFIED / MIXED SIGNALS)', col: '#f59e0b', bg: 'rgba(245,158,11,0.14)' };
      }

      function renderFlagCards(flags, isRed) {
        const title = isRed ? 'Red Flags — AI / Risk Indicators (' + flags.length + ')' : 'Green Flags — Human / Provenance Signals (' + flags.length + ')';
        const accent = isRed ? '#ef4444' : '#10b981';
        const tint = isRed ? 'rgba(239,68,68,0.08)' : 'rgba(16,185,129,0.08)';
        const emptyMsg = isRed ? 'No AI generation or manipulation red flags detected.' : 'No verified hardware or strong human provenance green flags detected.';
        return '<div style="background:#060913;border:1px solid ' + accent + '44;border-radius:12px;padding:14px;">' +
          '<div style="font-size:13px;font-weight:800;color:' + accent + ';margin-bottom:10px;text-transform:uppercase;letter-spacing:0.03em;">' + esc(title) + '</div>' +
          (flags.length === 0
            ? '<div style="font-size:12.5px;color:#94a3b8;">' + esc(emptyMsg) + '</div>'
            : '<div style="display:flex;flex-direction:column;gap:8px;">' + flags.map((f) => {
                const sign = isRed ? ('+' + Math.abs(f.scoreDelta || 0)) : ('-' + Math.abs(f.scoreDelta || 0));
                return '<div style="background:' + tint + ';border:1px solid ' + accent + '33;border-left:3px solid ' + accent + ';border-radius:8px;padding:9px 10px;">' +
                  '<div style="display:flex;justify-content:space-between;align-items:center;gap:6px;flex-wrap:wrap;margin-bottom:3px;">' +
                  '<strong style="font-size:12.5px;color:#f8fafc;">' + esc(f.title) + '</strong>' +
                  '<span style="font-size:10.5px;font-weight:800;padding:2px 7px;border-radius:999px;background:' + accent + '22;color:' + accent + ';">' + esc(f.severity) + ' • ' + esc(f.category) + ' • ' + sign + ' pts</span>' +
                  '</div>' +
                  '<div style="font-size:12px;color:#cbd5e1;line-height:1.45;">' + esc(f.detail) + '</div></div>';
              }).join('') + '</div>') +
          '</div>';
      }

      function renderResult(data, recordHistory = true) {
        lastResult = data;
        const score = data.overallAiScore ?? data.deepfakeScore ?? data.overallDeepfakeScore ?? 0;
        const humanPct = Math.max(0, 100 - score);
        const cert = data.certification || {};
        const cp = certPalette(cert, score);
        const col = cp.col;
        const title = cert.truthStatement || humanLabel(data.verdict, score);
        const certaintyPct = cert.certaintyPercent ?? Math.max(score, humanPct);
        const certaintyTier = cert.certaintyTier || 'MEDIUM';
        if (recordHistory) saveHistory(data, score);

        const r = 42;
        const circ = 2 * Math.PI * r;
        const offset = circ - (score / 100) * circ;

        let uploadHtml = '';
        const facts = data.uploadInspection && Array.isArray(data.uploadInspection.keyFacts) ? data.uploadInspection.keyFacts : [];
        if (facts.length > 0) {
          uploadHtml =
            '<div style="margin:14px 0;background:#060913;border:1px solid rgba(56,189,248,0.28);border-radius:12px;padding:14px;">' +
            '<div style="font-size:13px;font-weight:800;color:#7dd3fc;text-transform:uppercase;letter-spacing:0.03em;margin-bottom:10px;">Identified Upload Details &amp; Forensics</div>' +
            '<div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:8px;">' +
            facts.map((kf) =>
              '<div style="background:rgba(15,23,42,0.8);border:1px solid rgba(148,163,184,0.16);border-radius:8px;padding:8px 10px;">' +
              '<div style="font-size:10.5px;font-weight:700;color:#94a3b8;text-transform:uppercase;">' + esc(kf.label) + '</div>' +
              '<div style="font-size:12.5px;font-weight:600;color:#f8fafc;word-break:break-word;margin-top:2px;">' + esc(kf.value) + '</div></div>'
            ).join('') +
            '</div></div>';
        }

        const redFlags = Array.isArray(data.redFlags) ? data.redFlags : [];
        const greenFlags = Array.isArray(data.greenFlags) ? data.greenFlags : [];
        const flagsHtml =
          '<div class="grid-2" style="margin:14px 0;">' +
          renderFlagCards(redFlags, true) +
          renderFlagCards(greenFlags, false) +
          '</div>';

        let detailsHtml = '';
        if (Array.isArray(data.lines)) {
          const rows = flaggedOnly ? data.lines.filter((l) => l.aiProbability >= 55) : data.lines;
          detailsHtml =
            '<div style="display:flex;justify-content:space-between;align-items:center;margin:16px 0 8px;">' +
            '<h3 style="margin:0;font-size:15px;">Line-by-Line Code Heatmap</h3>' +
            '<button type="button" id="toggle-flagged-btn" class="btn" style="padding:5px 10px;font-size:12px;">' + (flaggedOnly ? 'Show All Lines' : 'Show Flagged Only') + '</button></div>' +
            '<div id="pin-bar" style="font-size:12px;color:#7dd3fc;margin-bottom:8px;">Hover or click any line below to see why it was scored.</div>' +
            '<div style="background:#060913;border:1px solid rgba(148,163,184,0.2);border-radius:10px;max-height:280px;overflow:auto;font-family:monospace;font-size:12px;">' +
            (rows.length ? rows.map((l) => {
              const lc = l.aiProbability >= 68 ? '#ef4444' : l.aiProbability >= 45 ? '#f59e0b' : '#10b981';
              return '<div data-reason="' + esc(l.reason || 'Nominal code cadence') + '" data-line="' + l.lineNumber + ' (' + l.aiProbability + '%)" style="display:grid;grid-template-columns:36px 44px 1fr;gap:8px;padding:4px 8px;border-left:3px solid ' + lc + ';cursor:pointer;">' +
                '<span style="color:#64748b;text-align:right;">' + l.lineNumber + '</span>' +
                '<span style="color:' + lc + ';font-weight:700;">' + l.aiProbability + '%</span>' +
                '<span style="white-space:pre-wrap;word-break:break-word;">' + esc(l.content) + '</span></div>';
            }).join('') : '<div style="padding:14px;text-align:center;color:#94a3b8;">No lines flagged above 55%.</div>') + '</div>';
        } else if (Array.isArray(data.sentences)) {
          detailsHtml =
            '<h3 style="margin:16px 0 8px;font-size:15px;">Sentence-by-Sentence AI Highlights</h3>' +
            '<div id="pin-bar" style="font-size:12px;color:#7dd3fc;margin-bottom:8px;">Hover any highlighted sentence to inspect its reasoning.</div>' +
            '<div style="background:#060913;border:1px solid rgba(148,163,184,0.2);border-radius:12px;padding:14px;line-height:1.85;font-size:14.5px;margin-bottom:14px;">' +
            data.sentences.map((s) => {
              const bg = s.aiProbability >= 68 ? 'rgba(239,68,68,0.24)' : s.aiProbability >= 45 ? 'rgba(245,158,11,0.2)' : 'rgba(16,185,129,0.12)';
              const bd = s.aiProbability >= 68 ? '#ef4444' : s.aiProbability >= 45 ? '#f59e0b' : '#10b981';
              return '<span data-reason="' + esc(s.reason || 'Natural phrasing') + '" data-line="Sentence #' + (s.index + 1) + ' (' + s.aiProbability + '% AI)" style="background:' + bg + ';border-bottom:2px solid ' + bd + ';padding:2px 4px;border-radius:4px;margin-right:4px;cursor:pointer;">' + esc(s.text) + '</span>';
            }).join(' ') + '</div>';

          if (data.pdfMetadata && Object.keys(data.pdfMetadata).length > 0) {
            detailsHtml += '<h3 style="margin:12px 0 8px;font-size:14px;">Document Metadata X-Ray</h3><div style="background:#060913;border:1px solid rgba(148,163,184,0.2);border-radius:10px;overflow:hidden;">' +
              Object.entries(data.pdfMetadata).map(([k, v]) =>
                '<div style="display:grid;grid-template-columns:150px 1fr;padding:7px 12px;font-size:12.5px;border-bottom:1px solid rgba(148,163,184,0.12);"><strong style="color:#94a3b8;">' + esc(k) + '</strong><span>' + esc(String(v)) + '</span></div>'
              ).join('') + '</div>';
          }
        } else if (Array.isArray(data.frameTimeline)) {
          detailsHtml =
            '<h3 style="margin:16px 0 8px;font-size:15px;">Frame-by-Frame Deepfake Timeline</h3>' +
            '<div id="pin-bar" style="font-size:12px;color:#7dd3fc;margin-bottom:8px;">Hover any frame bar to inspect timestamp &amp; audio-sync offset.</div>' +
            '<div style="display:grid;grid-template-columns:repeat(' + data.frameTimeline.length + ',minmax(0,1fr));gap:6px;align-items:end;height:130px;background:#060913;padding:12px;border-radius:10px;border:1px solid rgba(148,163,184,0.2);">' +
            data.frameTimeline.map((f) => {
              const fc = f.syntheticProbability >= 68 ? '#ef4444' : f.syntheticProbability >= 40 ? '#f59e0b' : '#10b981';
              return '<div data-reason="' + esc(f.artifactNote || 'Nominal frame consistency') + ' • AV offset ' + f.audioSyncDeltaMs + 'ms" data-line="Frame #' + f.frameIndex + ' @ ' + f.timestampSec + 's (' + f.syntheticProbability + '%)" style="display:flex;flex-direction:column;align-items:center;justify-content:end;height:100%;cursor:pointer;">' +
                '<span style="font-size:10px;color:#94a3b8;">' + f.syntheticProbability + '%</span>' +
                '<div style="width:100%;height:' + Math.max(12, f.syntheticProbability) + '%;background:' + fc + ';border-radius:4px;"></div>' +
                '<span style="font-size:10px;color:#64748b;">' + f.timestampSec + 's</span></div>';
            }).join('') + '</div>';
        } else if (data.exifSummary) {
          const ex = data.exifSummary;
          const rows = [
            ['C2PA Credentials', String(data.c2paStatus || 'UNSIGNED').replace(/_/g, ' ')],
            ['Image Format', String(data.format || '').toUpperCase() + (data.dimensions ? ' (' + data.dimensions.width + ' × ' + data.dimensions.height + ')' : '')],
            ['Camera Hardware', [ex.make, ex.model, ex.lensModel].filter(Boolean).join(' ') || 'No camera sensor tags'],
            ['Software Tag', ex.software || 'None'],
            ['AI Generator Marker', ex.aiSoftwareDetected || 'None detected'],
          ];
          if (data.pngTextChunks && Object.keys(data.pngTextChunks).length > 0) {
            for (const [pk, pv] of Object.entries(data.pngTextChunks)) {
              rows.push(['PNG Chunk [' + pk + ']', String(pv)]);
            }
          }
          detailsHtml = '<h3 style="margin:16px 0 8px;font-size:15px;">Image Provenance, Chunks &amp; EXIF Breakdown</h3><div style="background:#060913;border:1px solid rgba(148,163,184,0.2);border-radius:10px;overflow:hidden;">' +
            rows.map(([k, v]) => '<div style="display:grid;grid-template-columns:180px 1fr;padding:8px 12px;font-size:12.5px;border-bottom:1px solid rgba(148,163,184,0.12);"><strong style="color:#94a3b8;">' + esc(k) + '</strong><span style="word-break:break-word;">' + esc(v) + '</span></div>').join('') +
            '</div>';
        }

        resultBox.innerHTML =
          '<div class="card" style="margin-top:20px;border:2px solid ' + col + '88;background:rgba(6,9,19,0.94);">' +
          '<div style="display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:14px;padding:12px 14px;border-radius:10px;background:' + cp.bg + ';border:1px solid ' + col + '55;margin-bottom:16px;">' +
          '<div>' +
          '<span style="display:inline-block;padding:4px 12px;border-radius:999px;font-size:12px;font-weight:900;letter-spacing:0.05em;background:' + col + ';color:#04101f;">' + esc(cp.stamp) + '</span>' +
          '<div style="font-size:12.5px;color:#e2e8f0;margin-top:6px;">Certainty: <strong>' + certaintyPct + '%</strong> (' + esc(String(certaintyTier).replace(/_/g, ' ')) + ') • Red Flags: <strong>' + redFlags.length + '</strong> • Green Flags: <strong>' + greenFlags.length + '</strong></div>' +
          '</div>' +
          '<div style="text-align:right;font-size:11.5px;color:#cbd5e1;" class="mono">' +
          '<div>Cert ID: <strong>' + esc(cert.certificateId || ('VS-' + (data.sha256 || '').slice(0, 10))) + '</strong></div>' +
          '<div>Issued: ' + esc(cert.issuedAt || data.analyzedAt || '') + '</div>' +
          '</div></div>' +

          '<div style="display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:18px;margin-bottom:14px;">' +
          '<div style="display:flex;align-items:center;gap:16px;flex-wrap:wrap;">' +
          '<svg width="104" height="104" viewBox="0 0 104 104" aria-label="AI probability gauge">' +
          '<circle cx="52" cy="52" r="' + r + '" fill="none" stroke="#1e293b" stroke-width="10"/>' +
          '<circle cx="52" cy="52" r="' + r + '" fill="none" stroke="' + col + '" stroke-width="10" stroke-linecap="round" stroke-dasharray="' + circ + '" stroke-dashoffset="' + offset + '" transform="rotate(-90 52 52)"/>' +
          '<text x="52" y="57" text-anchor="middle" fill="#f8fafc" font-size="20" font-weight="800">' + score + '%</text>' +
          '</svg>' +
          '<div style="max-width:520px;"><div style="font-size:11px;color:#94a3b8;text-transform:uppercase;font-weight:700;">Verification Verdict • AI Likelihood vs. Human Authenticity</div>' +
          '<div style="font-size:21px;font-weight:800;color:' + col + ';margin:2px 0;">' + esc(title) + '</div>' +
          '<div style="font-size:13px;color:#cbd5e1;">AI Probability: <strong>' + score + '%</strong> • Human / Authentic: <strong>' + humanPct + '%</strong></div>' +
          (cert.summaryStatement ? '<div style="font-size:12.5px;color:#e2e8f0;margin-top:6px;">' + esc(cert.summaryStatement) + '</div>' : '') +
          '</div></div>' +
          '<div style="display:flex;gap:8px;flex-wrap:wrap;">' +
          '<button type="button" id="print-report-btn" class="btn">Print Official Certificate</button>' +
          '<button type="button" id="download-cert-btn" class="btn btn-primary">Download Certificate (.json)</button>' +
          '</div></div>' +

          (cert.recommendation ? '<div style="padding:10px 12px;border-radius:9px;background:rgba(56,189,248,0.08);border:1px solid rgba(56,189,248,0.25);font-size:12.5px;color:#bae6fd;margin-bottom:14px;"><strong>Certification Guidance:</strong> ' + esc(cert.recommendation) + '</div>' : '') +

          uploadHtml +
          flagsHtml +
          detailsHtml +
          '<div class="mono" style="margin-top:14px;padding-top:10px;border-top:1px solid rgba(148,163,184,0.16);font-size:11px;color:#94a3b8;word-break:break-all;">' +
          'SHA-256: ' + esc(data.sha256 || '') +
          (cert.sealHmacSha256 ? ' • HMAC Seal: ' + esc(cert.sealHmacSha256.slice(0, 24)) + '…' : '') +
          (data.cached ? ' • Cached Result' : '') +
          '</div></div>';

        const toggleBtn = document.getElementById('toggle-flagged-btn');
        if (toggleBtn) {
          toggleBtn.addEventListener('click', () => {
            flaggedOnly = !flaggedOnly;
            renderResult(lastResult, false);
          });
        }

        const pinBar = document.getElementById('pin-bar');
        resultBox.querySelectorAll('[data-reason]').forEach((el) => {
          el.addEventListener('mouseenter', () => {
            if (pinBar) pinBar.textContent = el.getAttribute('data-line') + ': ' + el.getAttribute('data-reason');
          });
        });

        document.getElementById('print-report-btn')?.addEventListener('click', () => window.print());
        document.getElementById('download-cert-btn')?.addEventListener('click', () => {
          const blob = new Blob([JSON.stringify(lastResult, null, 2)], { type: 'application/json' });
          const url = URL.createObjectURL(blob);
          const a = document.createElement('a');
          a.href = url;
          a.download = (cert.certificateId || ('veristack-report-' + (lastResult.sha256 || 'audit').slice(0, 12))) + '.json';
          a.click();
          URL.revokeObjectURL(url);
        });
      }

      runBtn.addEventListener('click', async () => {
        if (!uploadedFile && !urlInput.value.trim() && !textInput.value.trim()) {
          resultBox.innerHTML = '<div class="card" style="margin-top:16px;border-color:#f59e0b;color:#fde68a;">Upload a file, paste text/code, enter an image/video URL, or pick a sample above first.</div>';
          return;
        }
        runBtn.disabled = true;
        runBtn.textContent = 'Analyzing...';
        resultBox.innerHTML = '';
        try {
          const resp = await fetch('/api/scan', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
              mode: currentMode,
              text: textInput.value,
              url: urlInput.value.trim(),
              language: langInput.value || 'typescript',
              file: uploadedFile
            })
          });
          const data = await resp.json();
          if (!resp.ok || data.error) {
            resultBox.innerHTML = '<div class="card" style="margin-top:16px;border-color:#ef4444;color:#fca5a5;"><strong>Unable to Scan:</strong> ' + esc(data.message || data.error || 'Request failed') + '</div>';
          } else {
            flaggedOnly = false;
            renderResult(data, true);
          }
        } catch (err) {
          resultBox.innerHTML = '<div class="card" style="margin-top:16px;border-color:#ef4444;color:#fca5a5;"><strong>Network Error:</strong> ' + esc(err.message || String(err)) + '</div>';
        } finally {
          runBtn.disabled = false;
          runBtn.textContent = 'Check for AI';
        }
      });

      renderHistory();
    })();
  </script>`;
}

export function renderHomePageHtml(baseUrl: string): string {
  return renderShell(
    {
      title: 'VeriStack — AI Detector for Images, Text, PDFs, Code & Videos',
      description:
        'Verify whether images, essays, PDF/DOCX documents, source code, or videos were generated by AI using C2PA Content Credentials, EXIF inspection, and stylometric forensics.',
      canonicalPath: '/',
      baseUrl,
      breadcrumbName: 'Home',
    },
    `
    <section class="grid-2" style="align-items: center; margin-bottom: 24px;">
      <div>
        <span class="pill">Free Local AI Content &amp; Provenance Detector</span>
        <h1 style="font-size: clamp(1.9rem, 3.6vw, 2.75rem); line-height: 1.12; margin: 12px 0;">
          Check if Images, Text, Files, Code &amp; Videos Are AI-Generated
        </h1>
        <p style="color: var(--muted); font-size: 15.5px; margin: 0;">
          Upload any file or paste text below for instant AI vs. human probability scoring with sentence highlights, camera EXIF &amp; C2PA verification, code heatmaps, and video deepfake timelines.
        </p>
      </div>
      <div class="card" style="padding: 10px;">
        <img
          src="/assets/veristack-hero.webp"
          alt="VeriStack AI content detector analyzing images, text, code, and videos"
          width="960"
          height="500"
          loading="lazy"
          style="width: 100%; height: auto; border-radius: 10px; display: block;"
        />
      </div>
    </section>

    ${getDetectorWorkbenchHtml()}

    <section style="margin-bottom: 28px;">
      <h2 style="font-size: 20px; margin-bottom: 14px;">What VeriStack Inspects</h2>
      <div class="grid-4">
        <div class="card">
          <div class="pill" style="margin-bottom: 8px;">AI Images</div>
          <h3 style="margin: 0 0 6px; font-size: 16px;">C2PA &amp; Camera EXIF</h3>
          <p style="margin: 0; font-size: 13px; color: var(--muted);">Checks hardware camera sensor tags, Content Credentials, and Midjourney/DALL-E/Stable Diffusion metadata.</p>
        </div>
        <div class="card">
          <div class="pill" style="margin-bottom: 8px;">Text, PDF &amp; DOCX</div>
          <h3 style="margin: 0 0 6px; font-size: 16px;">Sentence Highlights</h3>
          <p style="margin: 0; font-size: 13px; color: var(--muted);">Extracts text and metadata from PDF/DOCX/TXT files and scores sentence burstiness and LLM clichés.</p>
        </div>
        <div class="card">
          <div class="pill" style="margin-bottom: 8px;">Source Code</div>
          <h3 style="margin: 0 0 6px; font-size: 16px;">Line-by-Line Heatmap</h3>
          <p style="margin: 0; font-size: 13px; color: var(--muted);">Distinguishes pragmatic human craft from textbook LLM comments, generic identifiers, and boilerplate.</p>
        </div>
        <div class="card">
          <div class="pill" style="margin-bottom: 8px;">Videos</div>
          <h3 style="margin: 0 0 6px; font-size: 16px;">Frame Timeline Scrubber</h3>
          <p style="margin: 0; font-size: 13px; color: var(--muted);">Inspects MP4/MOV/WebM containers, AI video markers, audio sync offsets, and sampled frame risk.</p>
        </div>
      </div>
    </section>
    `,
    getDetectorScript(),
  );
}

export function renderScannerPageHtml(baseUrl: string): string {
  return renderShell(
    {
      title: 'AI Detector Scanner — Images, Text, Files, Code & Videos | VeriStack',
      description:
        'Upload images, PDF/DOCX documents, source code, or videos to inspect AI probability and download cryptographic audit certificates.',
      canonicalPath: '/scanner',
      baseUrl,
      breadcrumbName: 'AI Detector',
    },
    `
    <div style="margin-bottom: 18px;">
      <span class="pill">Multimodal AI Detector</span>
      <h1 style="font-size: 30px; margin: 10px 0 8px;">Scan Images, Text, Files, Code &amp; Videos</h1>
      <p style="color: var(--muted); margin: 0;">
        Drop any file, paste prose/code, or enter a public image or video URL to verify AI vs. human authenticity.
      </p>
    </div>
    ${getDetectorWorkbenchHtml()}
    `,
    getDetectorScript(),
  );
}

export function renderMethodologyPageHtml(baseUrl: string): string {
  const thresholdsJson = JSON.stringify(VERISTACK_METHODOLOGY_THRESHOLDS, null, 2);
  return renderShell(
    {
      title: 'How VeriStack Detects AI — Methodology & Scoring Rubrics',
      description:
        'Scoring rubrics, C2PA Content Credential trust levels, and security protections powering VeriStack.',
      canonicalPath: '/methodology',
      baseUrl,
      breadcrumbName: 'How It Works',
    },
    `
    <div style="margin-bottom: 20px;">
      <span class="pill">Transparent Forensic Rubrics</span>
      <h1 style="font-size: 30px; margin: 10px 0 8px;">How VeriStack Scores AI vs. Human Content</h1>
      <p style="color: var(--muted); margin: 0;">
        Every scan returns an interpretable 0–100% score grounded in deterministic signals (plus optional Sapling / Sightengine APIs if configured). Also exposed to MCP agents at <span class="mono">veristack://methodology/thresholds</span>.
      </p>
    </div>

    <div class="card">
      <pre class="mono" style="margin:0;background:#060913;padding:16px;border-radius:10px;overflow:auto;font-size:12.5px;">${escapeHtml(thresholdsJson)}</pre>
    </div>
    `,
  );
}

export function renderNotFoundPageHtml(baseUrl: string, requestedPath: string): string {
  return renderShell(
    {
      title: '404 — Page Not Found | VeriStack',
      description: 'The requested VeriStack AI detector page does not exist.',
      canonicalPath: '/404',
      baseUrl,
      breadcrumbName: '404 Not Found',
    },
    `
    <div class="card" style="text-align: center; padding: 48px 24px;">
      <span class="pill" style="color: #fca5a5; border-color: rgba(239,68,68,0.4);">HTTP 404</span>
      <h1 style="font-size: 32px; margin: 14px 0 10px;">Page Not Found</h1>
      <p style="color: var(--muted); margin-bottom: 24px;">
        No page exists at <span class="mono">${escapeHtml(requestedPath)}</span>.
      </p>
      <div style="display: flex; gap: 12px; justify-content: center; flex-wrap: wrap;">
        <a href="/" class="btn btn-primary">Go to AI Detector</a>
      </div>
    </div>
    `,
  );
}

export function renderOpenGraphSvg(): string {
  return `<svg xmlns="http://www.w3.org/2000/svg" width="1200" height="630" viewBox="0 0 1200 630">
  <defs>
    <linearGradient id="bg" x1="0" y1="0" x2="1" y2="1">
      <stop offset="0%" stop-color="#060913"/>
      <stop offset="100%" stop-color="#111c36"/>
    </linearGradient>
    <linearGradient id="accent" x1="0" y1="0" x2="1" y2="0">
      <stop offset="0%" stop-color="#38bdf8"/>
      <stop offset="100%" stop-color="#10b981"/>
    </linearGradient>
  </defs>
  <rect width="1200" height="630" fill="url(#bg)"/>
  <circle cx="960" cy="315" r="190" fill="none" stroke="#1e3a8a" stroke-width="3"/>
  <circle cx="960" cy="315" r="130" fill="none" stroke="#38bdf8" stroke-width="2"/>
  <circle cx="960" cy="315" r="70" fill="none" stroke="#10b981" stroke-width="2"/>
  <rect x="70" y="90" width="290" height="38" rx="19" fill="rgba(56,189,248,0.16)" stroke="#38bdf8"/>
  <text x="95" y="115" fill="#7dd3fc" font-family="system-ui, sans-serif" font-size="18" font-weight="700">VERISTACK AI DETECTOR</text>
  <text x="70" y="220" fill="#f8fafc" font-family="system-ui, sans-serif" font-size="68" font-weight="800">VeriStack</text>
  <text x="70" y="285" fill="#94a3b8" font-family="system-ui, sans-serif" font-size="30">Check Images, Text, PDFs, Code &amp; Videos for AI</text>
  <rect x="70" y="340" width="540" height="6" rx="3" fill="url(#accent)"/>
  <text x="70" y="415" fill="#cbd5e1" font-family="monospace" font-size="22">C2PA Provenance • EXIF • Burstiness • Code Heatmap</text>
</svg>`;
}
