'use client';

import React, { useState } from 'react';

export interface AuditCertificateProps {
  tool: string;
  verdict: string;
  scoreLabel: string;
  score: number;
  confidence: string;
  sha256: string;
  analyzedAt: string;
  engine: string;
  signals: string[];
  payload: unknown;
  isDark: boolean;
}

export function AuditCertificate({
  tool,
  verdict,
  scoreLabel,
  score,
  confidence,
  sha256,
  analyzedAt,
  engine,
  signals,
  payload,
  isDark,
}: AuditCertificateProps) {
  const [copied, setCopied] = useState(false);

  const certificateJson = JSON.stringify(
    {
      schema: 'veristack.audit-certificate.v1',
      tool,
      verdict,
      [scoreLabel]: score,
      confidence,
      sha256,
      analyzedAt,
      engine,
      signals,
      evidence: payload,
    },
    null,
    2,
  );

  const handleCopy = async () => {
    try {
      await navigator.clipboard.writeText(certificateJson);
      setCopied(true);
      setTimeout(() => setCopied(false), 2000);
    } catch {
      // Fallback for restricted sandbox iframes
      const area = document.createElement('textarea');
      area.value = certificateJson;
      document.body.appendChild(area);
      area.select();
      document.execCommand('copy');
      document.body.removeChild(area);
      setCopied(true);
      setTimeout(() => setCopied(false), 2000);
    }
  };

  const handleDownload = () => {
    const blob = new Blob([certificateJson], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `veristack-certificate-${sha256.slice(0, 12)}.json`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
  };

  const cardBg = isDark ? '#0f172a' : '#f8fafc';
  const borderCol = isDark ? 'rgba(148, 163, 184, 0.2)' : 'rgba(15, 23, 42, 0.12)';
  const textMain = isDark ? '#f8fafc' : '#0f172a';
  const textMuted = isDark ? '#94a3b8' : '#475569';

  return (
    <div
      style={{
        background: cardBg,
        border: `1px solid ${borderCol}`,
        borderRadius: 10,
        padding: 14,
        color: textMain,
      }}
    >
      <div
        style={{
          display: 'flex',
          justifyContent: 'space-between',
          alignItems: 'center',
          gap: 10,
          flexWrap: 'wrap',
          marginBottom: 12,
        }}
      >
        <div>
          <div style={{ fontSize: 12, fontWeight: 700, letterSpacing: '0.04em', textTransform: 'uppercase', color: '#38bdf8' }}>
            Cryptographic Audit Certificate
          </div>
          <div style={{ fontSize: 11, color: textMuted, marginTop: 2 }}>
            Engine: {engine} • Timestamp: {analyzedAt}
          </div>
        </div>
        <div style={{ display: 'flex', gap: 8 }}>
          <button
            type="button"
            onClick={handleCopy}
            style={{
              padding: '6px 11px',
              borderRadius: 6,
              border: `1px solid ${borderCol}`,
              background: copied ? '#059669' : isDark ? '#1e293b' : '#ffffff',
              color: copied ? '#ffffff' : textMain,
              fontSize: 11,
              fontWeight: 600,
              cursor: 'pointer',
            }}
          >
            {copied ? 'Copied JSON' : 'Copy Audit Certificate JSON'}
          </button>
          <button
            type="button"
            onClick={handleDownload}
            style={{
              padding: '6px 11px',
              borderRadius: 6,
              border: '1px solid rgba(56, 189, 248, 0.45)',
              background: 'rgba(56, 189, 248, 0.14)',
              color: isDark ? '#7dd3fc' : '#0369a1',
              fontSize: 11,
              fontWeight: 600,
              cursor: 'pointer',
            }}
          >
            Download .json
          </button>
        </div>
      </div>

      <div
        style={{
          padding: '8px 10px',
          borderRadius: 8,
          background: isDark ? '#020617' : '#e2e8f0',
          fontFamily: 'ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace',
          fontSize: 11,
          wordBreak: 'break-all',
          marginBottom: 10,
          border: `1px solid ${borderCol}`,
        }}
      >
        <span style={{ color: '#10b981', fontWeight: 700 }}>SHA-256:</span> {sha256}
      </div>

      <pre
        style={{
          margin: 0,
          maxHeight: 200,
          overflow: 'auto',
          padding: 10,
          borderRadius: 8,
          background: isDark ? '#020617' : '#ffffff',
          border: `1px solid ${borderCol}`,
          fontFamily: 'ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace',
          fontSize: 11,
          lineHeight: 1.45,
          color: textMuted,
        }}
      >
        {certificateJson}
      </pre>
    </div>
  );
}
