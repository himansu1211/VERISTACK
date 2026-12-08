'use client';

import React from 'react';
import type { WidgetCertification, WidgetFlagItem } from './AuditCertificate';

export interface UploadInspectionSummary {
  detectedFormat: string;
  byteSizeLabel?: string;
  keyFacts: Array<{ label: string; value: string }>;
}

export function FlagsAndDetailsPanel({
  certification,
  redFlags = [],
  greenFlags = [],
  uploadInspection,
  isDark,
}: {
  certification?: WidgetCertification;
  redFlags?: WidgetFlagItem[];
  greenFlags?: WidgetFlagItem[];
  uploadInspection?: UploadInspectionSummary;
  isDark: boolean;
}) {
  const surface = isDark ? '#111827' : '#f8fafc';
  const border = isDark ? 'rgba(148, 163, 184, 0.2)' : 'rgba(15, 23, 42, 0.12)';
  const textMain = isDark ? '#f8fafc' : '#0f172a';
  const textMuted = isDark ? '#94a3b8' : '#475569';

  const decision = certification?.decision;
  const certCol = decision === 'TRUE' ? '#10b981' : decision === 'FALSE' ? '#ef4444' : '#f59e0b';

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
      {certification && (
        <div
          style={{
            padding: '10px 12px',
            borderRadius: 8,
            background: `${certCol}18`,
            border: `1px solid ${certCol}55`,
            color: textMain,
          }}
        >
          <div style={{ display: 'flex', justifyContent: 'space-between', flexWrap: 'wrap', gap: 8, marginBottom: 4 }}>
            <span style={{ fontSize: 11, fontWeight: 800, color: certCol }}>
              {certification.truthStatement}
            </span>
            <span style={{ fontSize: 11, fontWeight: 700, color: textMuted }}>
              Certainty: {certification.certaintyPercent}% • {certification.certificateId}
            </span>
          </div>
          <div style={{ fontSize: 11.5, color: textMuted }}>{certification.summaryStatement}</div>
        </div>
      )}

      {uploadInspection?.keyFacts && uploadInspection.keyFacts.length > 0 && (
        <div style={{ border: `1px solid ${border}`, borderRadius: 8, overflow: 'hidden', background: surface }}>
          <div
            style={{
              padding: '6px 10px',
              fontSize: 11,
              fontWeight: 800,
              color: '#38bdf8',
              borderBottom: `1px solid ${border}`,
              textTransform: 'uppercase',
            }}
          >
            Identified Upload Details
          </div>
          <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(180px, 1fr))', gap: 6, padding: 8 }}>
            {uploadInspection.keyFacts.map((kf, i) => (
              <div
                key={i}
                style={{
                  background: isDark ? '#020617' : '#ffffff',
                  border: `1px solid ${border}`,
                  borderRadius: 6,
                  padding: '6px 8px',
                }}
              >
                <div style={{ fontSize: 9.5, fontWeight: 700, color: textMuted, textTransform: 'uppercase' }}>{kf.label}</div>
                <div style={{ fontSize: 11, fontWeight: 600, color: textMain, wordBreak: 'break-word' }}>{kf.value}</div>
              </div>
            ))}
          </div>
        </div>
      )}

      <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(220px, 1fr))', gap: 8 }}>
        <div style={{ background: surface, border: '1px solid rgba(239, 68, 68, 0.35)', borderRadius: 8, padding: 10 }}>
          <div style={{ fontSize: 11, fontWeight: 800, color: '#ef4444', marginBottom: 6 }}>
            Red Flags ({redFlags.length})
          </div>
          {redFlags.length === 0 ? (
            <div style={{ fontSize: 11, color: textMuted }}>No AI red flags triggered.</div>
          ) : (
            <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
              {redFlags.map((f) => (
                <div
                  key={f.id}
                  style={{
                    fontSize: 11,
                    padding: '6px 8px',
                    borderRadius: 6,
                    background: 'rgba(239, 68, 68, 0.08)',
                    borderLeft: '3px solid #ef4444',
                  }}
                >
                  <div style={{ fontWeight: 700, color: textMain }}>
                    {f.title} <span style={{ color: '#ef4444' }}>({f.severity} +{Math.abs(f.scoreDelta)})</span>
                  </div>
                  <div style={{ color: textMuted, marginTop: 2 }}>{f.detail}</div>
                </div>
              ))}
            </div>
          )}
        </div>

        <div style={{ background: surface, border: '1px solid rgba(16, 185, 129, 0.35)', borderRadius: 8, padding: 10 }}>
          <div style={{ fontSize: 11, fontWeight: 800, color: '#10b981', marginBottom: 6 }}>
            Green Flags ({greenFlags.length})
          </div>
          {greenFlags.length === 0 ? (
            <div style={{ fontSize: 11, color: textMuted }}>No strong hardware/human green flags found.</div>
          ) : (
            <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
              {greenFlags.map((f) => (
                <div
                  key={f.id}
                  style={{
                    fontSize: 11,
                    padding: '6px 8px',
                    borderRadius: 6,
                    background: 'rgba(16, 185, 129, 0.08)',
                    borderLeft: '3px solid #10b981',
                  }}
                >
                  <div style={{ fontWeight: 700, color: textMain }}>
                    {f.title} <span style={{ color: '#10b981' }}>({f.severity} -{Math.abs(f.scoreDelta)})</span>
                  </div>
                  <div style={{ color: textMuted, marginTop: 2 }}>{f.detail}</div>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
