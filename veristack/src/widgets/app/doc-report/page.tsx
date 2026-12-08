'use client';

import React, { useMemo, useState } from 'react';
import { useDisplayMode, useTheme, useWidgetSDK, useWidgetState } from '@nitrostack/widgets';
import {
  AuditCertificate,
  type WidgetCertification,
  type WidgetFlagItem,
} from '../../components/AuditCertificate';
import {
  FlagsAndDetailsPanel,
  type UploadInspectionSummary,
} from '../../components/FlagsAndDetailsPanel';

export const dynamic = 'force-dynamic';

interface DocSentence {
  index: number;
  text: string;
  wordCount: number;
  aiProbability: number;
  reason?: string;
}

interface DocReportData {
  tool: string;
  verdict: 'HUMAN_AUTHORED' | 'AI_ASSISTED' | 'AI_GENERATED';
  overallAiScore: number;
  confidence: string;
  filename?: string;
  sourceType: 'text' | 'pdf' | 'file';
  signals: string[];
  redFlags?: WidgetFlagItem[];
  greenFlags?: WidgetFlagItem[];
  uploadInspection?: UploadInspectionSummary;
  certification?: WidgetCertification;
  pdfMetadata: Record<string, string>;
  metrics: {
    wordCount: number;
    sentenceCount: number;
    avgSentenceLength: number;
    sentenceLengthStdDev: number;
    burstiness: number;
    lexicalDiversity: number;
    clicheCount: number;
  };
  sentences: DocSentence[];
  sha256: string;
  analyzedAt: string;
  engine: string;
  cached?: boolean;
  piiRedactedCount?: number;
}

export default function DocReportWidget() {
  const theme = useTheme();
  const displayMode = useDisplayMode();
  const { isReady, getToolOutput, requestFullscreen, requestInline } = useWidgetSDK();
  const data = getToolOutput<DocReportData>();

  const [state, setState] = useWidgetState<{
    activeTab: 'xray' | 'metadata' | 'certificate';
    flaggedOnly: boolean;
    pinnedIndex: number | null;
  }>(() => ({
    activeTab: 'xray',
    flaggedOnly: false,
    pinnedIndex: null,
  }));

  const [hoveredSentence, setHoveredSentence] = useState<DocSentence | null>(null);
  const isDark = theme !== 'light';

  const visibleSentences = useMemo(() => {
    const all = data?.sentences || [];
    return state?.flaggedOnly ? all.filter((s) => s.aiProbability >= 55) : all;
  }, [data?.sentences, state?.flaggedOnly]);

  const pinned = useMemo(() => {
    if (hoveredSentence) return hoveredSentence;
    if (state?.pinnedIndex != null) {
      return (data?.sentences || []).find((s) => s.index === state.pinnedIndex) || null;
    }
    return (data?.sentences || [])[0] || null;
  }, [hoveredSentence, state?.pinnedIndex, data?.sentences]);

  const palette = {
    bg: isDark ? '#0b1120' : '#ffffff',
    surface: isDark ? '#111827' : '#f8fafc',
    border: isDark ? 'rgba(148, 163, 184, 0.2)' : 'rgba(15, 23, 42, 0.12)',
    text: isDark ? '#f8fafc' : '#0f172a',
    muted: isDark ? '#94a3b8' : '#475569',
  };

  if (!data) {
    return (
      <div style={{ padding: 24, background: palette.bg, color: palette.text, borderRadius: 12, fontFamily: 'system-ui, sans-serif' }}>
        {isReady ? 'No document forensic payload available.' : 'Connecting to VeriStack Widget SDK...'}
      </div>
    );
  }

  const verdictColor =
    data.verdict === 'AI_GENERATED'
      ? '#ef4444'
      : data.verdict === 'AI_ASSISTED'
        ? '#f59e0b'
        : '#10b981';

  const activeTab = state?.activeTab || 'xray';
  const metaEntries = Object.entries(data.pdfMetadata || {});

  return (
    <div
      style={{
        background: palette.bg,
        color: palette.text,
        border: `1px solid ${palette.border}`,
        borderRadius: 12,
        overflow: 'hidden',
        fontFamily: 'system-ui, -apple-system, sans-serif',
      }}
    >
      {/* Header */}
      <div
        style={{
          display: 'flex',
          justifyContent: 'space-between',
          alignItems: 'center',
          flexWrap: 'wrap',
          gap: 10,
          padding: '12px 14px',
          background: palette.surface,
          borderBottom: `1px solid ${palette.border}`,
        }}
      >
        <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
          <span
            style={{
              padding: '3px 8px',
              borderRadius: 6,
              fontSize: 11,
              fontWeight: 700,
              background: `${verdictColor}22`,
              color: verdictColor,
              border: `1px solid ${verdictColor}55`,
            }}
          >
            {data.certification?.decision
              ? `${data.certification.decision} • ${data.certification.certaintyPercent}%`
              : data.verdict.replace('_', ' ')}
          </span>
          <div>
            <div style={{ fontSize: 13, fontWeight: 700 }}>
              {data.filename || `Document X-Ray (${data.sourceType.toUpperCase()})`}
            </div>
            <div style={{ fontSize: 11, color: palette.muted }}>
              {data.engine} • SHA-256 {data.sha256.slice(0, 10)}…
              {data.cached ? ' • CACHED' : ''}
            </div>
          </div>
        </div>

        <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
          {(['xray', 'metadata', 'certificate'] as const).map((tab) => (
            <button
              key={tab}
              type="button"
              onClick={() => setState({ ...state, activeTab: tab })}
              style={{
                padding: '5px 10px',
                borderRadius: 6,
                border: `1px solid ${activeTab === tab ? '#38bdf8' : palette.border}`,
                background: activeTab === tab ? 'rgba(56, 189, 248, 0.16)' : 'transparent',
                color: activeTab === tab ? (isDark ? '#7dd3fc' : '#0369a1') : palette.muted,
                fontSize: 11,
                fontWeight: 600,
                cursor: 'pointer',
                textTransform: 'capitalize',
              }}
            >
              {tab === 'xray' ? 'Sentence X-Ray' : tab}
            </button>
          ))}
          <button
            type="button"
            onClick={() => (displayMode === 'fullscreen' ? requestInline() : requestFullscreen())}
            style={{
              padding: '5px 8px',
              borderRadius: 6,
              border: `1px solid ${palette.border}`,
              background: 'transparent',
              color: palette.muted,
              fontSize: 11,
              cursor: 'pointer',
            }}
          >
            {displayMode === 'fullscreen' ? 'Inline' : 'Expand'}
          </button>
        </div>
      </div>

      {/* 4-Column KPI Strip */}
      <div
        style={{
          display: 'grid',
          gridTemplateColumns: 'repeat(4, minmax(0, 1fr))',
          gap: 8,
          padding: '10px 14px',
          borderBottom: `1px solid ${palette.border}`,
        }}
      >
        <div style={{ background: palette.surface, padding: '8px 10px', borderRadius: 8, border: `1px solid ${palette.border}` }}>
          <div style={{ fontSize: 10, color: palette.muted, textTransform: 'uppercase' }}>AI Probability</div>
          <div style={{ fontSize: 18, fontWeight: 800, color: verdictColor }}>{data.overallAiScore}%</div>
        </div>
        <div style={{ background: palette.surface, padding: '8px 10px', borderRadius: 8, border: `1px solid ${palette.border}` }}>
          <div style={{ fontSize: 10, color: palette.muted, textTransform: 'uppercase' }}>Burstiness (CV)</div>
          <div style={{ fontSize: 16, fontWeight: 700 }}>{data.metrics?.burstiness}</div>
        </div>
        <div style={{ background: palette.surface, padding: '8px 10px', borderRadius: 8, border: `1px solid ${palette.border}` }}>
          <div style={{ fontSize: 10, color: palette.muted, textTransform: 'uppercase' }}>Clichés</div>
          <div style={{ fontSize: 16, fontWeight: 700 }}>{data.metrics?.clicheCount}</div>
        </div>
        <div style={{ background: palette.surface, padding: '8px 10px', borderRadius: 8, border: `1px solid ${palette.border}` }}>
          <div style={{ fontSize: 10, color: palette.muted, textTransform: 'uppercase' }}>Words</div>
          <div style={{ fontSize: 16, fontWeight: 700 }}>{data.metrics?.wordCount}</div>
        </div>
      </div>

      {/* Tab Content */}
      <div style={{ padding: 14 }}>
        {activeTab === 'xray' && (
          <div>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 8 }}>
              <span style={{ fontSize: 12, fontWeight: 600, color: palette.muted }}>
                Sentence Attribution Highlights
              </span>
              <button
                type="button"
                onClick={() => setState({ ...state, flaggedOnly: !state?.flaggedOnly })}
                style={{
                  padding: '4px 10px',
                  borderRadius: 6,
                  border: `1px solid ${state?.flaggedOnly ? '#f59e0b' : palette.border}`,
                  background: state?.flaggedOnly ? 'rgba(245, 158, 11, 0.16)' : palette.surface,
                  color: state?.flaggedOnly ? '#fbbf24' : palette.text,
                  fontSize: 11,
                  fontWeight: 600,
                  cursor: 'pointer',
                }}
              >
                {state?.flaggedOnly ? 'Showing Flagged Only' : 'Show Flagged Only'}
              </button>
            </div>

            <div style={{ display: 'flex', flexDirection: 'column', gap: 6, maxHeight: 280, overflow: 'auto' }}>
              {visibleSentences.map((s) => {
                const col = s.aiProbability >= 68 ? '#ef4444' : s.aiProbability >= 45 ? '#f59e0b' : '#10b981';
                return (
                  <div
                    key={s.index}
                    onMouseEnter={() => setHoveredSentence(s)}
                    onMouseLeave={() => setHoveredSentence(null)}
                    onClick={() => setState({ ...state, pinnedIndex: s.index })}
                    style={{
                      padding: '8px 10px',
                      borderRadius: 8,
                      border: `1px solid ${pinned?.index === s.index ? '#38bdf8' : palette.border}`,
                      borderLeft: `4px solid ${col}`,
                      background: isDark ? '#020617' : '#f8fafc',
                      cursor: 'pointer',
                    }}
                  >
                    <div style={{ display: 'flex', justifyContent: 'space-between', marginBottom: 4, fontSize: 11 }}>
                      <span style={{ color: col, fontWeight: 700 }}>{s.aiProbability}% AI ({s.wordCount} words)</span>
                      {s.reason && <span style={{ color: palette.muted }}>{s.reason}</span>}
                    </div>
                    <div style={{ fontSize: 12.5, lineHeight: 1.5 }}>{s.text}</div>
                  </div>
                );
              })}
            </div>
          </div>
        )}

        {activeTab === 'metadata' && (
          <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
            <FlagsAndDetailsPanel
              certification={data.certification}
              redFlags={data.redFlags}
              greenFlags={data.greenFlags}
              uploadInspection={data.uploadInspection}
              isDark={isDark}
            />

            <div style={{ border: `1px solid ${palette.border}`, borderRadius: 8, overflow: 'hidden' }}>
              <div style={{ padding: '8px 10px', background: palette.surface, fontSize: 11, fontWeight: 700, borderBottom: `1px solid ${palette.border}` }}>
                PDF / Container Metadata X-Ray
              </div>
              {metaEntries.length === 0 ? (
                <div style={{ padding: 12, fontSize: 12, color: palette.muted }}>
                  No PDF Producer/Creator metadata fields supplied or embedded.
                </div>
              ) : (
                metaEntries.map(([k, v]) => (
                  <div
                    key={k}
                    style={{
                      display: 'grid',
                      gridTemplateColumns: '140px 1fr',
                      padding: '7px 10px',
                      fontSize: 12,
                      borderBottom: `1px solid ${palette.border}`,
                    }}
                  >
                    <span style={{ color: palette.muted, fontWeight: 600 }}>{k}</span>
                    <span style={{ wordBreak: 'break-word' }}>{v}</span>
                  </div>
                ))
              )}
            </div>
          </div>
        )}

        {activeTab === 'certificate' && (
          <AuditCertificate
            tool={data.tool}
            verdict={data.verdict}
            scoreLabel="overallAiScore"
            score={data.overallAiScore}
            confidence={data.confidence}
            sha256={data.sha256}
            analyzedAt={data.analyzedAt}
            engine={data.engine}
            signals={data.signals}
            certification={data.certification}
            redFlags={data.redFlags}
            greenFlags={data.greenFlags}
            payload={data}
            isDark={isDark}
          />
        )}
      </div>

      {/* Bottom Status Bar */}
      <div
        style={{
          padding: '8px 14px',
          background: palette.surface,
          borderTop: `1px solid ${palette.border}`,
          fontSize: 11,
          color: palette.muted,
          display: 'flex',
          justifyContent: 'space-between',
          gap: 10,
        }}
      >
        <span>
          {pinned
            ? `Sentence #${pinned.index + 1} (${pinned.aiProbability}% AI): ${pinned.reason || 'Natural cadence'}`
            : 'Ready'}
        </span>
        <span>TTR: {data.metrics?.lexicalDiversity}</span>
      </div>
    </div>
  );
}
