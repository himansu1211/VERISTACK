'use client';

import React, { useEffect, useRef, useState } from 'react';

export type ScanMode = 'auto' | 'document' | 'image' | 'code' | 'video';

interface ForensicFlag {
  id: string;
  polarity: 'RED' | 'GREEN';
  severity: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW';
  category: string;
  title: string;
  detail: string;
  scoreDelta: number;
}

interface UploadInspectionProfile {
  modality: string;
  sourceMethod: string;
  fileName?: string;
  detectedFormat: string;
  byteSizeLabel?: string;
  entropyBitsPerByte?: number;
  keyFacts: Array<{ label: string; value: string }>;
}

interface CertificationReport {
  certificateId: string;
  decision: 'TRUE' | 'FALSE' | 'INCONCLUSIVE';
  truthStatement: string;
  isAuthenticHuman: boolean | null;
  isAiGenerated: boolean | null;
  certaintyPercent: number;
  certaintyTier: string;
  aiProbability: number;
  humanProbability: number;
  redFlagCount: number;
  greenFlagCount: number;
  criticalRedFlagCount: number;
  summaryStatement: string;
  recommendation: string;
  sha256: string;
  sealHmacSha256: string;
  issuedAt: string;
  policyVersion: string;
}

interface CodeLine {
  lineNumber: number;
  content: string;
  aiProbability: number;
  reason?: string;
}

interface DocSentence {
  index: number;
  text: string;
  aiProbability: number;
  reason?: string;
}

interface VideoFrame {
  frameIndex: number;
  timestampSec: number;
  syntheticProbability: number;
  artifactNote?: string;
  audioSyncDeltaMs?: number;
}

interface ExifSummary {
  make?: string;
  model?: string;
  lensModel?: string;
  software?: string;
  aiSoftwareDetected?: string;
}

interface ScanResult {
  tool: string;
  verdict: string;
  overallAiScore?: number;
  deepfakeScore?: number;
  overallDeepfakeScore?: number;
  confidence?: string;
  signals?: string[];
  redFlags?: ForensicFlag[];
  greenFlags?: ForensicFlag[];
  uploadInspection?: UploadInspectionProfile;
  certification?: CertificationReport;
  pngTextChunks?: Record<string, string>;
  lines?: CodeLine[];
  sentences?: DocSentence[];
  pdfMetadata?: Record<string, string | number | boolean>;
  frameTimeline?: VideoFrame[];
  exifSummary?: ExifSummary;
  c2paStatus?: string;
  format?: string;
  dimensions?: { width: number; height: number };
  sha256?: string;
  analyzedAt?: string;
  cached?: boolean;
  piiRedactedCount?: number;
  filename?: string;
  sourceLabel?: string;
  [key: string]: unknown;
}

interface HistoryEntry {
  label: string;
  score: number;
  decision?: 'TRUE' | 'FALSE' | 'INCONCLUSIVE';
  data: ScanResult;
}

const HISTORY_KEY = 'veristack_recent_scans';

const TABS: Array<{ id: ScanMode; label: string }> = [
  { id: 'auto', label: 'Auto Detect' },
  { id: 'document', label: 'Text & Documents' },
  { id: 'image', label: 'Images' },
  { id: 'code', label: 'Source Code' },
  { id: 'video', label: 'Video' },
];

function extractScore(data: ScanResult): number {
  return data.overallAiScore ?? data.deepfakeScore ?? data.overallDeepfakeScore ?? 0;
}

function getDecisionStyle(cert: CertificationReport | undefined, score: number) {
  const decision = cert?.decision || (score >= 68 ? 'FALSE' : score >= 36 ? 'INCONCLUSIVE' : 'TRUE');
  if (decision === 'TRUE') {
    return {
      decision,
      color: '#10b981',
      bg: 'rgba(16, 185, 129, 0.14)',
      stamp: 'CERTIFIED: TRUE (HUMAN / AUTHENTIC)',
    };
  }
  if (decision === 'FALSE') {
    return {
      decision,
      color: '#ef4444',
      bg: 'rgba(239, 68, 68, 0.14)',
      stamp: 'CERTIFIED: FALSE (AI-GENERATED / SYNTHETIC)',
    };
  }
  return {
    decision,
    color: '#f59e0b',
    bg: 'rgba(245, 158, 11, 0.14)',
    stamp: 'INCONCLUSIVE (STRIPPED PROVENANCE / MIXED SIGNALS)',
  };
}

function humanVerdictLabel(verdict: string, score: number): string {
  const map: Record<string, string> = {
    SYNTHETIC_CODE: 'Likely AI-Generated Code',
    AI_ASSISTED: 'Mixed / AI-Assisted',
    HUMAN_WRITTEN: 'Likely Human-Written Code',
    AI_GENERATED: 'Likely AI-Generated Text',
    HUMAN_AUTHORED: 'Likely Human-Authored Text',
    SYNTHETIC_IMAGE: 'AI-Generated / Manipulated Image',
    SUSPICIOUS_NO_PROVENANCE: 'No Camera Provenance (Screenshot / Web)',
    AUTHENTIC_CAPTURE: 'Authentic Camera Photo',
    SYNTHETIC_DEEPFAKE: 'Likely Synthetic / Deepfake Video',
    LIKELY_MANIPULATED: 'Partially Altered / Unverified Video',
    AUTHENTIC_VIDEO: 'Authentic Video',
  };
  if (map[verdict]) return map[verdict];
  return score >= 68 ? 'Likely AI-Generated' : score >= 36 ? 'Mixed / Uncertain' : 'Likely Human / Authentic';
}

function decodeUtf8Base64(dataUrl: string): string {
  try {
    const idx = dataUrl.indexOf(',');
    const b64 = idx >= 0 ? dataUrl.slice(idx + 1) : dataUrl;
    const bin = atob(b64);
    const bytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
    return new TextDecoder('utf-8', { fatal: false }).decode(bytes);
  } catch {
    return '';
  }
}

function appendPngTextChunk(dataUrl: string, key: string, val: string): string {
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

export function ScannerClient({ initialMode = 'auto' }: { initialMode?: ScanMode }) {
  const [mode, setMode] = useState<ScanMode>(initialMode);
  const [text, setText] = useState('');
  const [url, setUrl] = useState('');
  const [language, setLanguage] = useState('typescript');
  const [file, setFile] = useState<{ name: string; type: string; base64: string; size: number } | null>(null);
  const [dragOver, setDragOver] = useState(false);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<ScanResult | null>(null);
  const [flaggedOnly, setFlaggedOnly] = useState(false);
  const [pinInfo, setPinInfo] = useState<{ title: string; reason: string } | null>(null);
  const [copied, setCopied] = useState(false);
  const [history, setHistory] = useState<HistoryEntry[]>([]);

  const fileInputRef = useRef<HTMLInputElement | null>(null);

  useEffect(() => {
    setMode(initialMode);
  }, [initialMode]);

  useEffect(() => {
    try {
      const raw = localStorage.getItem(HISTORY_KEY);
      if (raw) {
        const parsed = JSON.parse(raw);
        if (Array.isArray(parsed)) setHistory(parsed);
      }
    } catch {
      // Ignore storage errors
    }
  }, []);

  function saveHistory(data: ScanResult) {
    const score = extractScore(data);
    const decision = data.certification?.decision;
    const label =
      data.filename ||
      (data.sourceLabel && !data.sourceLabel.startsWith('data:') ? data.sourceLabel.slice(0, 22) : '') ||
      data.tool.replace('inspect_', '').replace(/_/g, ' ');
    setHistory((prev) => {
      const next = [
        { label, score, decision, data },
        ...prev.filter((x) => !data.sha256 || x.data?.sha256 !== data.sha256),
      ].slice(0, 6);
      try {
        localStorage.setItem(HISTORY_KEY, JSON.stringify(next));
      } catch {
        // Ignore storage errors
      }
      return next;
    });
  }

  function clearHistory() {
    setHistory([]);
    try {
      localStorage.removeItem(HISTORY_KEY);
    } catch {
      // Ignore storage errors
    }
  }

  function clearFile() {
    setFile(null);
    if (fileInputRef.current) fileInputRef.current.value = '';
  }

  function handleSelectedFile(selected: File | null | undefined) {
    if (!selected) return;
    if (selected.size > 24 * 1024 * 1024) {
      setError(`File "${selected.name}" is ${(selected.size / (1024 * 1024)).toFixed(1)} MB. Max supported upload size is 24 MB.`);
      return;
    }
    const reader = new FileReader();
    reader.onload = () => {
      const base64 = String(reader.result || '');
      const ftype = selected.type || 'application/octet-stream';
      const lower = selected.name.toLowerCase();
      setFile({ name: selected.name, type: ftype, base64, size: selected.size });
      setUrl('');
      setError(null);

      if (ftype.startsWith('image/') || /\.(png|jpe?g|webp|gif|tiff?)$/.test(lower)) {
        setMode('image');
        setText('');
      } else if (ftype.startsWith('video/') || /\.(mp4|mov|webm|mkv)$/.test(lower)) {
        setMode('video');
        setText('');
      } else if (/\.(ts|tsx|js|jsx|py|go|rs|java|cpp|c|cs|rb|php)$/.test(lower)) {
        setMode('code');
        setText(decodeUtf8Base64(base64));
      } else {
        setMode('document');
        if (/\.(txt|md|csv|json|log)$/.test(lower)) {
          setText(decodeUtf8Base64(base64));
        } else {
          setText('');
        }
      }
    };
    reader.readAsDataURL(selected);
  }

  async function runScan(e: React.FormEvent) {
    e.preventDefault();
    setLoading(true);
    setError(null);
    setCopied(false);
    setPinInfo(null);
    try {
      const res = await fetch('/api/scan', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          mode,
          text: text.trim() || undefined,
          url: url.trim() || undefined,
          language,
          file: file || undefined,
        }),
      });
      const data = await res.json();
      if (!res.ok || data.error) {
        throw new Error(data.message || data.error || 'Verification failed');
      }
      setResult(data as ScanResult);
      saveHistory(data as ScanResult);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setLoading(false);
    }
  }

  function loadAiEssaySample() {
    clearFile();
    setUrl('');
    setMode('document');
    setError(null);
    setText(
      "In conclusion, it is important to note that navigating the complexities of modern enterprise systems requires a comprehensive overview. Furthermore, organizations must leverage innovative frameworks to ensure sustainable scalability in today's fast-paced digital landscape. Moreover, these multifaceted strategies play a crucial role in long-term resilience.",
    );
  }

  function loadHumanEssaySample() {
    clearFile();
    setUrl('');
    setMode('document');
    setError(null);
    setText(
      'Rain rattled the tin awning outside the bakery while I scrubbed flour off my sleeves. Honestly? Nobody warned me the 4 a.m. shift would break two mixers before sunrise. We patched the belt with duct tape, cursed under our breath, and still got forty loaves onto the rack by seven.',
    );
  }

  function loadAiCodeSample() {
    clearFile();
    setUrl('');
    setMode('code');
    setLanguage('typescript');
    setError(null);
    setText(
      '// Step 1: Initialize helper function to process items\nexport async function handleData(responseData: any[]) {\n  try {\n    // Step 2: Iterate over items and return formatted result\n    const processedItems = responseData.map((item) => item);\n    return processedItems;\n  } catch (error) {\n    console.error("Error processing items", error);\n    throw error;\n  }\n}',
    );
  }

  function loadHumanCodeSample() {
    clearFile();
    setUrl('');
    setMode('code');
    setLanguage('typescript');
    setError(null);
    setText(
      'export const pick = (rows: any[], id?: string) => {\n  if (!id) return rows[0] ?? null;\n  const hit = rows.find((r) => r?.id === id);\n  return hit?.payload?.trim() || null;\n};',
    );
  }

  function loadSampleImage() {
    setMode('image');
    setText('');
    setUrl('');
    setError(null);
    const canvas = document.createElement('canvas');
    canvas.width = 512;
    canvas.height = 512;
    const ctx = canvas.getContext('2d');
    if (ctx) {
      const g = ctx.createLinearGradient(0, 0, 512, 512);
      g.addColorStop(0, '#38bdf8');
      g.addColorStop(1, '#6366f1');
      ctx.fillStyle = g;
      ctx.fillRect(0, 0, 512, 512);
    }
    const base64 = appendPngTextChunk(
      canvas.toDataURL('image/png'),
      'parameters',
      'photorealistic skyline\nNegative prompt: blurry, watermark\nSteps: 28, Sampler: Euler a, Model: Stable Diffusion XL',
    );
    setFile({ name: 'sample-ai-render.png', type: 'image/png', base64, size: base64.length });
  }

  function loadSampleVideo() {
    setMode('video');
    setText('');
    setUrl('');
    setError(null);
    const bytes = new Uint8Array([
      0, 0, 0, 20, 102, 116, 121, 112, 105, 115, 111, 109, 0, 0, 0, 0, 105, 115, 111, 109,
      118, 105, 100, 101, 32, 97, 118, 99, 49, 32, 76, 97, 118, 102, 54, 48, 32, 83, 111, 114, 97,
    ]);
    let binary = '';
    for (let i = 0; i < bytes.length; i++) binary += String.fromCharCode(bytes[i]);
    const base64 = 'data:video/mp4;base64,' + btoa(binary);
    setFile({ name: 'sample-sora-clip.mp4', type: 'video/mp4', base64, size: bytes.length });
  }

  function downloadCertificate() {
    if (!result) return;
    const json = JSON.stringify(result, null, 2);
    const blob = new Blob([json], { type: 'application/json' });
    const dlUrl = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = dlUrl;
    a.download = `${result.certification?.certificateId || `veristack-report-${(result.sha256 || 'audit').slice(0, 12)}`}.json`;
    a.click();
    URL.revokeObjectURL(dlUrl);
  }

  function copyCertificate() {
    if (!result) return;
    navigator.clipboard.writeText(JSON.stringify(result, null, 2));
    setCopied(true);
    setTimeout(() => setCopied(false), 2000);
  }

  const trimmed = text.trim();
  const wordCount = trimmed ? trimmed.split(/\s+/).length : 0;
  const charCount = text.length;

  const score = result ? extractScore(result) : 0;
  const humanPct = Math.max(0, 100 - score);
  const cert = result?.certification;
  const dStyle = getDecisionStyle(cert, score);
  const scoreColor = dStyle.color;
  const radius = 42;
  const circumference = 2 * Math.PI * radius;
  const strokeOffset = circumference - (score / 100) * circumference;

  const redFlags = result?.redFlags || [];
  const greenFlags = result?.greenFlags || [];
  const uploadFacts = result?.uploadInspection?.keyFacts || [];

  const visibleCodeLines = result?.lines
    ? flaggedOnly
      ? result.lines.filter((l) => l.aiProbability >= 55)
      : result.lines
    : [];

  return (
    <div className="card">
      <div className="tab-bar no-print" role="tablist" aria-label="Detection modality">
        {TABS.map((t) => (
          <button
            key={t.id}
            type="button"
            role="tab"
            aria-selected={mode === t.id}
            className={`tab-btn${mode === t.id ? ' active' : ''}`}
            onClick={() => {
              setMode(t.id);
              setError(null);
            }}
          >
            {t.label}
          </button>
        ))}
      </div>

      <form onSubmit={runScan} className="no-print">
        <div
          className={`drop-zone${dragOver ? ' dragover' : ''}`}
          onClick={() => fileInputRef.current?.click()}
          onDragOver={(e) => {
            e.preventDefault();
            setDragOver(true);
          }}
          onDragLeave={() => setDragOver(false)}
          onDrop={(e) => {
            e.preventDefault();
            setDragOver(false);
            handleSelectedFile(e.dataTransfer.files?.[0]);
          }}
        >
          <input
            ref={fileInputRef}
            id="file-input"
            type="file"
            accept=".png,.jpg,.jpeg,.webp,.gif,.tiff,.pdf,.docx,.txt,.md,.csv,.ts,.tsx,.js,.jsx,.py,.go,.rs,.mp4,.mov,.webm"
            style={{ display: 'none' }}
            onChange={(e) => handleSelectedFile(e.target.files?.[0])}
          />
          <div style={{ fontWeight: 700, marginBottom: 4 }}>
            Upload an image, PDF, DOCX, text file, source code, or video
          </div>
          <div style={{ fontSize: 12.5, color: 'var(--muted)' }}>
            Drag &amp; drop here or click to browse (max 24 MB) • Generates a certified TRUE / FALSE forensic report
          </div>
          {file && (
            <div style={{ marginTop: 10, display: 'inline-flex', alignItems: 'center', gap: 10 }}>
              <span className="pill">
                Loaded: {file.name} ({(file.size / 1024).toFixed(1)} KB)
              </span>
              <button
                type="button"
                className="btn"
                style={{ padding: '4px 10px', fontSize: 12 }}
                onClick={(e) => {
                  e.stopPropagation();
                  clearFile();
                }}
              >
                Remove
              </button>
            </div>
          )}
        </div>

        {file && (
          <div style={{ marginTop: 12, textAlign: 'center' }}>
            {file.type.startsWith('image/') && (
              <img
                src={file.base64}
                alt={file.name}
                style={{ maxHeight: 160, borderRadius: 10, border: '1px solid var(--border)' }}
              />
            )}
            {file.type.startsWith('video/') && (
              <video
                src={file.base64}
                controls
                muted
                style={{ maxHeight: 160, borderRadius: 10, border: '1px solid var(--border)' }}
              />
            )}
          </div>
        )}

        <div style={{ marginTop: 14 }}>
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 6 }}>
            <label htmlFor="text-input" style={{ fontSize: 13, fontWeight: 600 }}>
              Paste text, essay, or source code
            </label>
            <span className="mono" style={{ fontSize: 12, color: 'var(--muted)' }}>
              {wordCount} words • {charCount} chars
            </span>
          </div>
          <textarea
            id="text-input"
            value={text}
            onChange={(e) => setText(e.target.value)}
            rows={6}
            placeholder="Paste an article, student essay, PDF excerpt, or source code snippet to check whether it is TRUE (Human / Authentic) or FALSE (AI-Generated)..."
            style={{
              width: '100%',
              background: '#050811',
              border: '1px solid var(--border)',
              color: 'var(--text)',
              borderRadius: 10,
              padding: 12,
              fontFamily: mode === 'code' ? 'ui-monospace, monospace' : 'inherit',
              fontSize: 13.5,
              resize: 'vertical',
            }}
          />
        </div>

        <div className="grid-2" style={{ marginTop: 12 }}>
          <div>
            <label htmlFor="url-input" style={{ display: 'block', fontSize: 12.5, fontWeight: 600, marginBottom: 5 }}>
              Or inspect a remote public URL
            </label>
            <input
              id="url-input"
              type="url"
              value={url}
              onChange={(e) => setUrl(e.target.value)}
              placeholder="https://example.com/photo.jpg or video.mp4"
              style={{
                width: '100%',
                background: '#050811',
                border: '1px solid var(--border)',
                color: 'var(--text)',
                borderRadius: 9,
                padding: '9px 11px',
                fontSize: 13,
              }}
            />
          </div>
          {(mode === 'code' || mode === 'auto') && (
            <div>
              <label htmlFor="lang-select" style={{ display: 'block', fontSize: 12.5, fontWeight: 600, marginBottom: 5 }}>
                Code Language (when scanning code)
              </label>
              <select
                id="lang-select"
                value={language}
                onChange={(e) => setLanguage(e.target.value)}
                style={{
                  width: '100%',
                  background: '#050811',
                  border: '1px solid var(--border)',
                  color: 'var(--text)',
                  borderRadius: 9,
                  padding: '9px 11px',
                  fontSize: 13,
                }}
              >
                <option value="typescript">TypeScript / JavaScript</option>
                <option value="python">Python</option>
                <option value="go">Go</option>
                <option value="rust">Rust</option>
                <option value="java">Java / C#</option>
              </select>
            </div>
          )}
        </div>

        <div style={{ display: 'flex', flexWrap: 'wrap', alignItems: 'center', justifyContent: 'space-between', gap: 10, marginTop: 14 }}>
          <div style={{ display: 'flex', gap: 7, flexWrap: 'wrap', alignItems: 'center' }}>
            <span style={{ fontSize: 12, color: 'var(--muted)', fontWeight: 600 }}>Try sample:</span>
            <button type="button" className="btn" style={{ padding: '5px 10px', fontSize: 12 }} onClick={loadAiEssaySample}>
              AI Essay
            </button>
            <button type="button" className="btn" style={{ padding: '5px 10px', fontSize: 12 }} onClick={loadHumanEssaySample}>
              Human Essay
            </button>
            <button type="button" className="btn" style={{ padding: '5px 10px', fontSize: 12 }} onClick={loadAiCodeSample}>
              AI Code
            </button>
            <button type="button" className="btn" style={{ padding: '5px 10px', fontSize: 12 }} onClick={loadHumanCodeSample}>
              Human Code
            </button>
            <button type="button" className="btn" style={{ padding: '5px 10px', fontSize: 12 }} onClick={loadSampleImage}>
              AI Image
            </button>
            <button type="button" className="btn" style={{ padding: '5px 10px', fontSize: 12 }} onClick={loadSampleVideo}>
              AI Video
            </button>
          </div>
          <div style={{ display: 'flex', gap: 8 }}>
            <button
              type="button"
              className="btn"
              onClick={() => {
                setText('');
                setUrl('');
                clearFile();
                setError(null);
                setResult(null);
              }}
            >
              Reset
            </button>
            <button type="submit" className="btn btn-primary" disabled={loading}>
              {loading ? 'Analyzing...' : 'Check for AI'}
            </button>
          </div>
        </div>
      </form>

      {history.length > 0 && (
        <div className="no-print" style={{ marginTop: 14, paddingTop: 12, borderTop: '1px solid var(--border)', display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
          <span style={{ fontSize: 12, color: 'var(--muted)', fontWeight: 600 }}>Recent checks:</span>
          {history.map((item, idx) => (
            <button
              key={idx}
              type="button"
              className="pill"
              style={{ cursor: 'pointer', background: 'var(--surface-2)' }}
              onClick={() => {
                setResult(item.data);
                setPinInfo(null);
                setError(null);
              }}
            >
              {item.decision ? `[${item.decision}] ` : ''}
              {item.label} • {item.score}%
            </button>
          ))}
          <button
            type="button"
            className="btn"
            style={{ padding: '3px 9px', fontSize: 11.5 }}
            onClick={clearHistory}
          >
            Clear
          </button>
        </div>
      )}

      {error && (
        <div
          style={{
            marginTop: 16,
            padding: 12,
            borderRadius: 10,
            background: 'rgba(239, 68, 68, 0.14)',
            border: '1px solid rgba(239, 68, 68, 0.45)',
            color: '#fecaca',
            fontSize: 13.5,
          }}
        >
          {error}
        </div>
      )}

      {result && (
        <div
          style={{
            marginTop: 18,
            padding: 18,
            borderRadius: 12,
            border: `2px solid ${scoreColor}88`,
            background: '#050811',
          }}
        >
          {/* TRUE / FALSE Certification Stamp Banner */}
          <div
            style={{
              display: 'flex',
              justifyContent: 'space-between',
              alignItems: 'center',
              flexWrap: 'wrap',
              gap: 14,
              padding: '12px 14px',
              borderRadius: 10,
              background: dStyle.bg,
              border: `1px solid ${scoreColor}66`,
              marginBottom: 16,
            }}
          >
            <div>
              <span
                style={{
                  display: 'inline-block',
                  padding: '4px 12px',
                  borderRadius: 999,
                  fontSize: 12,
                  fontWeight: 900,
                  letterSpacing: '0.04em',
                  background: scoreColor,
                  color: '#04101f',
                }}
              >
                {dStyle.stamp}
              </span>
              <div style={{ fontSize: 12.5, color: '#e2e8f0', marginTop: 6 }}>
                Certainty: <strong>{cert?.certaintyPercent ?? Math.max(score, humanPct)}%</strong> (
                {(cert?.certaintyTier || result.confidence || 'MEDIUM').replace(/_/g, ' ')}) • Red Flags:{' '}
                <strong>{redFlags.length}</strong> • Green Flags: <strong>{greenFlags.length}</strong>
              </div>
            </div>
            <div className="mono" style={{ textAlign: 'right', fontSize: 11.5, color: '#cbd5e1' }}>
              <div>
                Cert ID: <strong>{cert?.certificateId || `VS-CERT-${(result.sha256 || '').slice(0, 12).toUpperCase()}`}</strong>
              </div>
              <div>Issued: {cert?.issuedAt || result.analyzedAt || 'Now'}</div>
            </div>
          </div>

          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: 16, marginBottom: 14 }}>
            <div style={{ display: 'flex', alignItems: 'center', gap: 16, flexWrap: 'wrap' }}>
              <svg width="104" height="104" viewBox="0 0 104 104" aria-label="AI probability gauge">
                <circle cx="52" cy="52" r={radius} fill="none" stroke="#1e293b" strokeWidth="10" />
                <circle
                  cx="52"
                  cy="52"
                  r={radius}
                  fill="none"
                  stroke={scoreColor}
                  strokeWidth="10"
                  strokeLinecap="round"
                  strokeDasharray={circumference}
                  strokeDashoffset={strokeOffset}
                  transform="rotate(-90 52 52)"
                />
                <text x="52" y="58" textAnchor="middle" fill="#f8fafc" fontSize="20" fontWeight="800">
                  {score}%
                </text>
              </svg>
              <div style={{ maxWidth: 520 }}>
                <div style={{ fontSize: 11.5, color: 'var(--muted)', textTransform: 'uppercase', fontWeight: 700 }}>
                  {humanVerdictLabel(result.verdict, score)}
                </div>
                <div style={{ fontSize: 21, fontWeight: 800, color: scoreColor, margin: '2px 0' }}>
                  {cert?.truthStatement || humanVerdictLabel(result.verdict, score)}
                </div>
                <div style={{ fontSize: 13, color: '#cbd5e1' }}>
                  AI Probability: <strong>{score}%</strong> • Human / Authentic: <strong>{humanPct}%</strong>
                </div>
                {cert?.summaryStatement && (
                  <div style={{ fontSize: 12.5, color: '#e2e8f0', marginTop: 6 }}>{cert.summaryStatement}</div>
                )}
              </div>
            </div>

            <div className="no-print" style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
              <button type="button" className="btn" onClick={copyCertificate}>
                {copied ? 'Copied JSON!' : 'Copy Certificate'}
              </button>
              <button type="button" className="btn btn-primary" onClick={downloadCertificate}>
                Download Certificate (.json)
              </button>
              <button type="button" className="btn" onClick={() => window.print()}>
                Print Official Certificate
              </button>
            </div>
          </div>

          {cert?.recommendation && (
            <div
              style={{
                padding: '10px 12px',
                borderRadius: 9,
                background: 'rgba(56, 189, 248, 0.08)',
                border: '1px solid rgba(56, 189, 248, 0.25)',
                fontSize: 12.5,
                color: '#bae6fd',
                marginBottom: 14,
              }}
            >
              <strong>Certification Guidance:</strong> {cert.recommendation}
            </div>
          )}

          {/* Identified Upload Details */}
          {uploadFacts.length > 0 && (
            <div
              style={{
                marginBottom: 14,
                background: '#090d16',
                border: '1px solid rgba(56, 189, 248, 0.28)',
                borderRadius: 12,
                padding: 14,
              }}
            >
              <div
                style={{
                  fontSize: 12.5,
                  fontWeight: 800,
                  color: '#7dd3fc',
                  textTransform: 'uppercase',
                  letterSpacing: '0.03em',
                  marginBottom: 10,
                }}
              >
                Identified Upload Details &amp; Forensics
              </div>
              <div className="grid-3">
                {uploadFacts.map((kf, i) => (
                  <div
                    key={i}
                    style={{
                      background: 'rgba(15, 23, 42, 0.85)',
                      border: '1px solid var(--border)',
                      borderRadius: 8,
                      padding: '8px 10px',
                    }}
                  >
                    <div style={{ fontSize: 10.5, fontWeight: 700, color: 'var(--muted)', textTransform: 'uppercase' }}>
                      {kf.label}
                    </div>
                    <div style={{ fontSize: 12.5, fontWeight: 600, color: 'var(--text)', wordBreak: 'break-word', marginTop: 2 }}>
                      {kf.value}
                    </div>
                  </div>
                ))}
              </div>
            </div>
          )}

          {/* Side-by-Side Red Flags vs. Green Flags */}
          <div className="grid-2" style={{ marginBottom: 14 }}>
            <div style={{ background: '#090d16', border: '1px solid rgba(239, 68, 68, 0.35)', borderRadius: 12, padding: 14 }}>
              <div style={{ fontSize: 12.5, fontWeight: 800, color: '#ef4444', marginBottom: 10, textTransform: 'uppercase' }}>
                Red Flags — AI / Risk Indicators ({redFlags.length})
              </div>
              {redFlags.length === 0 ? (
                <div style={{ fontSize: 12.5, color: 'var(--muted)' }}>
                  No AI generation or manipulation red flags detected.
                </div>
              ) : (
                <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
                  {redFlags.map((f) => (
                    <div
                      key={f.id}
                      style={{
                        background: 'rgba(239, 68, 68, 0.08)',
                        border: '1px solid rgba(239, 68, 68, 0.25)',
                        borderLeft: '3px solid #ef4444',
                        borderRadius: 8,
                        padding: '8px 10px',
                      }}
                    >
                      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 6, flexWrap: 'wrap', marginBottom: 3 }}>
                        <strong style={{ fontSize: 12.5 }}>{f.title}</strong>
                        <span
                          style={{
                            fontSize: 10.5,
                            fontWeight: 800,
                            padding: '2px 7px',
                            borderRadius: 999,
                            background: 'rgba(239, 68, 68, 0.18)',
                            color: '#fca5a5',
                          }}
                        >
                          {f.severity} • {f.category} • +{Math.abs(f.scoreDelta)} pts
                        </span>
                      </div>
                      <div style={{ fontSize: 12, color: '#cbd5e1' }}>{f.detail}</div>
                    </div>
                  ))}
                </div>
              )}
            </div>

            <div style={{ background: '#090d16', border: '1px solid rgba(16, 185, 129, 0.35)', borderRadius: 12, padding: 14 }}>
              <div style={{ fontSize: 12.5, fontWeight: 800, color: '#10b981', marginBottom: 10, textTransform: 'uppercase' }}>
                Green Flags — Human / Provenance Signals ({greenFlags.length})
              </div>
              {greenFlags.length === 0 ? (
                <div style={{ fontSize: 12.5, color: 'var(--muted)' }}>
                  No verified hardware or strong human provenance green flags detected.
                </div>
              ) : (
                <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
                  {greenFlags.map((f) => (
                    <div
                      key={f.id}
                      style={{
                        background: 'rgba(16, 185, 129, 0.08)',
                        border: '1px solid rgba(16, 185, 129, 0.25)',
                        borderLeft: '3px solid #10b981',
                        borderRadius: 8,
                        padding: '8px 10px',
                      }}
                    >
                      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 6, flexWrap: 'wrap', marginBottom: 3 }}>
                        <strong style={{ fontSize: 12.5 }}>{f.title}</strong>
                        <span
                          style={{
                            fontSize: 10.5,
                            fontWeight: 800,
                            padding: '2px 7px',
                            borderRadius: 999,
                            background: 'rgba(16, 185, 129, 0.18)',
                            color: '#6ee7b7',
                          }}
                        >
                          {f.severity} • {f.category} • -{Math.abs(f.scoreDelta)} pts
                        </span>
                      </div>
                      <div style={{ fontSize: 12, color: '#cbd5e1' }}>{f.detail}</div>
                    </div>
                  ))}
                </div>
              )}
            </div>
          </div>

          {Array.isArray(result.sentences) && (
            <div style={{ marginTop: 14 }}>
              <h3 style={{ margin: '0 0 6px', fontSize: 15 }}>Sentence-by-Sentence AI Highlights</h3>
              <div style={{ fontSize: 12, color: '#7dd3fc', marginBottom: 8 }}>
                {pinInfo ? `${pinInfo.title}: ${pinInfo.reason}` : 'Hover or click any highlighted sentence to inspect its reasoning.'}
              </div>
              <div
                style={{
                  background: '#090d16',
                  border: '1px solid var(--border)',
                  borderRadius: 10,
                  padding: 14,
                  lineHeight: 1.85,
                  fontSize: 14,
                  marginBottom: 14,
                }}
              >
                {result.sentences.map((s) => {
                  const bg =
                    s.aiProbability >= 68
                      ? 'rgba(239,68,68,0.24)'
                      : s.aiProbability >= 45
                        ? 'rgba(245,158,11,0.2)'
                        : 'rgba(16,185,129,0.12)';
                  const bd = s.aiProbability >= 68 ? '#ef4444' : s.aiProbability >= 45 ? '#f59e0b' : '#10b981';
                  return (
                    <span
                      key={s.index}
                      onMouseEnter={() =>
                        setPinInfo({
                          title: `Sentence #${s.index + 1} (${s.aiProbability}% AI)`,
                          reason: s.reason || 'Natural phrasing variation',
                        })
                      }
                      onClick={() =>
                        setPinInfo({
                          title: `Sentence #${s.index + 1} (${s.aiProbability}% AI)`,
                          reason: s.reason || 'Natural phrasing variation',
                        })
                      }
                      style={{
                        background: bg,
                        borderBottom: `2px solid ${bd}`,
                        padding: '2px 4px',
                        borderRadius: 4,
                        marginRight: 5,
                        cursor: 'pointer',
                      }}
                    >
                      {s.text}
                    </span>
                  );
                })}
              </div>

              {result.pdfMetadata && Object.keys(result.pdfMetadata).length > 0 && (
                <div>
                  <h3 style={{ margin: '10px 0 8px', fontSize: 14 }}>Document Metadata X-Ray</h3>
                  <div style={{ border: '1px solid var(--border)', borderRadius: 10, overflow: 'hidden' }}>
                    {Object.entries(result.pdfMetadata).map(([k, v]) => (
                      <div
                        key={k}
                        style={{
                          display: 'grid',
                          gridTemplateColumns: '160px 1fr',
                          padding: '7px 12px',
                          fontSize: 12.5,
                          borderBottom: '1px solid rgba(148,163,184,0.12)',
                        }}
                      >
                        <strong style={{ color: 'var(--muted)' }}>{k}</strong>
                        <span>{String(v)}</span>
                      </div>
                    ))}
                  </div>
                </div>
              )}
            </div>
          )}

          {Array.isArray(result.lines) && (
            <div style={{ marginTop: 14 }}>
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 6 }}>
                <h3 style={{ margin: 0, fontSize: 15 }}>Line-by-Line Code Heatmap</h3>
                <button
                  type="button"
                  className="btn"
                  style={{ padding: '4px 10px', fontSize: 12 }}
                  onClick={() => setFlaggedOnly((f) => !f)}
                >
                  {flaggedOnly ? 'Show All Lines' : 'Show Flagged Only'}
                </button>
              </div>
              <div style={{ fontSize: 12, color: '#7dd3fc', marginBottom: 8 }}>
                {pinInfo ? `${pinInfo.title}: ${pinInfo.reason}` : 'Hover or click any line below to see why it was scored.'}
              </div>
              <div
                className="mono"
                style={{
                  background: '#090d16',
                  border: '1px solid var(--border)',
                  borderRadius: 10,
                  maxHeight: 280,
                  overflow: 'auto',
                  fontSize: 12,
                }}
              >
                {visibleCodeLines.length > 0 ? (
                  visibleCodeLines.map((l) => {
                    const lc = l.aiProbability >= 68 ? '#ef4444' : l.aiProbability >= 45 ? '#f59e0b' : '#10b981';
                    return (
                      <div
                        key={l.lineNumber}
                        onMouseEnter={() =>
                          setPinInfo({
                            title: `Line ${l.lineNumber} (${l.aiProbability}% AI)`,
                            reason: l.reason || 'Nominal code cadence',
                          })
                        }
                        onClick={() =>
                          setPinInfo({
                            title: `Line ${l.lineNumber} (${l.aiProbability}% AI)`,
                            reason: l.reason || 'Nominal code cadence',
                          })
                        }
                        style={{
                          display: 'grid',
                          gridTemplateColumns: '36px 46px 1fr',
                          gap: 8,
                          padding: '4px 8px',
                          borderLeft: `3px solid ${lc}`,
                          cursor: 'pointer',
                        }}
                      >
                        <span style={{ color: '#64748b', textAlign: 'right' }}>{l.lineNumber}</span>
                        <span style={{ color: lc, fontWeight: 700 }}>{l.aiProbability}%</span>
                        <span style={{ whiteSpace: 'pre-wrap', wordBreak: 'break-word' }}>{l.content}</span>
                      </div>
                    );
                  })
                ) : (
                  <div style={{ padding: 14, textAlign: 'center', color: 'var(--muted)' }}>
                    No lines flagged above 55%.
                  </div>
                )}
              </div>
            </div>
          )}

          {Array.isArray(result.frameTimeline) && result.frameTimeline.length > 0 && (
            <div style={{ marginTop: 14 }}>
              <h3 style={{ margin: '0 0 6px', fontSize: 15 }}>Frame-by-Frame Deepfake Timeline</h3>
              <div style={{ fontSize: 12, color: '#7dd3fc', marginBottom: 8 }}>
                {pinInfo ? `${pinInfo.title}: ${pinInfo.reason}` : 'Hover any frame bar to inspect timestamp & audio-sync offset.'}
              </div>
              <div
                style={{
                  display: 'grid',
                  gridTemplateColumns: `repeat(${result.frameTimeline.length}, minmax(0, 1fr))`,
                  gap: 6,
                  alignItems: 'end',
                  height: 130,
                  background: '#090d16',
                  padding: 12,
                  borderRadius: 10,
                  border: '1px solid var(--border)',
                }}
              >
                {result.frameTimeline.map((f) => {
                  const fc = f.syntheticProbability >= 68 ? '#ef4444' : f.syntheticProbability >= 40 ? '#f59e0b' : '#10b981';
                  return (
                    <div
                      key={f.frameIndex}
                      onMouseEnter={() =>
                        setPinInfo({
                          title: `Frame #${f.frameIndex} @ ${f.timestampSec}s (${f.syntheticProbability}% synthetic)`,
                          reason: `${f.artifactNote || 'Nominal frame consistency'} • AV offset ${f.audioSyncDeltaMs ?? 0}ms`,
                        })
                      }
                      style={{
                        display: 'flex',
                        flexDirection: 'column',
                        alignItems: 'center',
                        justifyContent: 'end',
                        height: '100%',
                        cursor: 'pointer',
                      }}
                    >
                      <span style={{ fontSize: 10, color: 'var(--muted)' }}>{f.syntheticProbability}%</span>
                      <div
                        style={{
                          width: '100%',
                          height: `${Math.max(12, f.syntheticProbability)}%`,
                          background: fc,
                          borderRadius: 4,
                        }}
                      />
                      <span style={{ fontSize: 10, color: '#64748b' }}>{f.timestampSec}s</span>
                    </div>
                  );
                })}
              </div>
            </div>
          )}

          {result.exifSummary && (
            <div style={{ marginTop: 14 }}>
              <h3 style={{ margin: '0 0 8px', fontSize: 15 }}>Image Provenance, Chunks &amp; EXIF Breakdown</h3>
              <div style={{ border: '1px solid var(--border)', borderRadius: 10, overflow: 'hidden', background: '#090d16' }}>
                {[
                  ['C2PA Credentials', String(result.c2paStatus || 'UNSIGNED').replace(/_/g, ' ')],
                  [
                    'Image Format',
                    `${String(result.format || 'unknown').toUpperCase()}${
                      result.dimensions ? ` (${result.dimensions.width} × ${result.dimensions.height})` : ''
                    }`,
                  ],
                  [
                    'Camera Hardware',
                    [result.exifSummary.make, result.exifSummary.model, result.exifSummary.lensModel].filter(Boolean).join(' ') ||
                      'No camera sensor tags',
                  ],
                  ['Software Tag', result.exifSummary.software || 'None'],
                  ['AI Generator Marker', result.exifSummary.aiSoftwareDetected || 'None detected'],
                  ...(result.pngTextChunks
                    ? Object.entries(result.pngTextChunks).map(([k, v]) => [`PNG Chunk [${k}]`, v])
                    : []),
                ].map(([label, val]) => (
                  <div
                    key={label}
                    style={{
                      display: 'grid',
                      gridTemplateColumns: '175px 1fr',
                      padding: '8px 12px',
                      fontSize: 12.5,
                      borderBottom: '1px solid rgba(148,163,184,0.12)',
                    }}
                  >
                    <strong style={{ color: 'var(--muted)' }}>{label}</strong>
                    <span style={{ wordBreak: 'break-word' }}>{val}</span>
                  </div>
                ))}
              </div>
            </div>
          )}

          <div
            className="mono"
            style={{
              marginTop: 14,
              paddingTop: 10,
              borderTop: '1px solid var(--border)',
              fontSize: 11,
              color: 'var(--muted)',
              wordBreak: 'break-all',
            }}
          >
            SHA-256: {result.sha256 || ''}
            {cert?.sealHmacSha256 ? ` • HMAC Seal: ${cert.sealHmacSha256.slice(0, 24)}…` : ''}
            {result.cached ? ' • Cache Hit' : ''}
            {typeof result.piiRedactedCount === 'number' && result.piiRedactedCount > 0
              ? ` • PII Redacted: ${result.piiRedactedCount}`
              : ''}
          </div>
        </div>
      )}
    </div>
  );
}
