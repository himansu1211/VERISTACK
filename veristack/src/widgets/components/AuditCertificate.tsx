'use client';

import React, { useState } from 'react';

export interface WidgetFlagItem {
  id: string;
  polarity: 'RED' | 'GREEN';
  severity: string;
  category: string;
  title: string;
  detail: string;
  scoreDelta: number;
}

export interface WidgetCertification {
  certificateId: string;
  decision: 'TRUE' | 'FALSE' | 'INCONCLUSIVE';
  truthStatement: string;
  certaintyPercent: number;
  certaintyTier: string;
  redFlagCount: number;
  greenFlagCount: number;
  summaryStatement: string;
  recommendation: string;
  sealHmacSha256: string;
  issuedAt: string;
  policyVersion: string;
}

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
  certification?: WidgetCertification;
  redFlags?: WidgetFlagItem[];
  greenFlags?: WidgetFlagItem[];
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
  certification,
  redFlags,
  greenFlags,
  payload,
  isDark,
}: AuditCertificateProps) {
  const [copied, setCopied] = useState(false);

  const certId = certification?.certificateId || `VS-CERT-${sha256.slice(0, 12).toUpperCase()}`;
  const decision = certification?.decision || (score >= 68 ? 'FALSE' : score >= 36 ? 'INCONCLUSIVE' : 'TRUE');
  const decisionColor = decision === 'TRUE' ? '#10b981' : decision === 'FALSE' ? '#ef4444' : '#f59e0b';

  const certificateJson = JSON.stringify(
    {
      schema: 'veristack.audit-certificate.v2',
      certificateId: certId,
      decision,
      truthStatement: certification?.truthStatement,
      certaintyPercent: certification?.certaintyPercent,
      certaintyTier: certification?.certaintyTier,
      sealHmacSha256: certification?.sealHmacSha256,
      tool,
      verdict,
      [scoreLabel]: score,
      confidence,
      sha256,
      analyzedAt,
      engine,
      redFlags: redFlags || [],
      greenFlags: greenFlags || [],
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
    a.download = `${certId}.json`;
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
        border: `1px solid ${decisionColor}66`,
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
          <span
            style={{
              display: 'inline-block',
              padding: '3px 9px',
              borderRadius: 999,
              background: decisionColor,
              color: '#04101f',
              fontSize: 10,
              fontWeight: 900,
              letterSpacing: '0.04em',
              marginBottom: 5,
            }}
          >
            CERTIFIED: {decision} ({certification?.certaintyPercent ?? Math.max(score, 100 - score)}% CERTAINTY)
          </span>
          <div style={{ fontSize: 12, fontWeight: 700, color: '#38bdf8' }}>
            {certId} • Cryptographic Audit Certificate
          </div>
          <div style={{ fontSize: 11, color: textMuted, marginTop: 2 }}>
            Engine: {engine} • Issued: {analyzedAt}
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

      {certification && (
        <div
          style={{
            padding: '8px 10px',
            borderRadius: 8,
            background: `${decisionColor}16`,
            border: `1px solid ${decisionColor}44`,
            fontSize: 11.5,
            marginBottom: 10,
          }}
        >
          <div style={{ fontWeight: 700, marginBottom: 2 }}>{certification.truthStatement}</div>
          <div style={{ color: textMuted }}>{certification.recommendation}</div>
        </div>
      )}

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
        <div>
          <span style={{ color: '#10b981', fontWeight: 700 }}>SHA-256:</span> {sha256}
        </div>
        {certification?.sealHmacSha256 && (
          <div style={{ marginTop: 3 }}>
            <span style={{ color: '#38bdf8', fontWeight: 700 }}>HMAC Seal:</span> {certification.sealHmacSha256}
          </div>
        )}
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
