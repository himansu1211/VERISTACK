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

interface CodeLine {
  lineNumber: number;
  content: string;
  aiProbability: number;
  reason?: string;
  category?: string;
}

interface CodeReportData {
  tool: string;
  verdict: 'HUMAN_WRITTEN' | 'AI_ASSISTED' | 'SYNTHETIC_CODE';
  overallAiScore: number;
  confidence: string;
  language: string;
  filename?: string;
  signals: string[];
  redFlags?: WidgetFlagItem[];
  greenFlags?: WidgetFlagItem[];
  uploadInspection?: UploadInspectionSummary;
  certification?: WidgetCertification;
  metrics: {
    totalLines: number;
    codeLines: number;
    commentLines: number;
    commentDensity: number;
    lineLengthStdDev: number;
    genericIdentifierCount: number;
    humanCraftSignals: number;
    boilerplateCount: number;
  };
  lines: CodeLine[];
  sha256: string;
  analyzedAt: string;
  engine: string;
  cached?: boolean;
  piiRedactedCount?: number;
}

export default function CodeReportWidget() {
  const theme = useTheme();
  const displayMode = useDisplayMode();
  const { isReady, getToolOutput, requestFullscreen, requestInline } = useWidgetSDK();
  const data = getToolOutput<CodeReportData>();

  const [state, setState] = useWidgetState<{
    activeTab: 'editor' | 'signals' | 'certificate';
    flaggedOnly: boolean;
    pinnedLine: number | null;
  }>(() => ({
    activeTab: 'editor',
    flaggedOnly: false,
    pinnedLine: null,
  }));

  const [hoveredLine, setHoveredLine] = useState<CodeLine | null>(null);
  const isDark = theme !== 'light';

  const flaggedLines = useMemo(
    () => (data?.lines || []).filter((l) => l.aiProbability >= 55),
    [data?.lines],
  );

  const visibleLines = useMemo(() => {
    const all = data?.lines || [];
    return state?.flaggedOnly ? all.filter((l) => l.aiProbability >= 55) : all;
  }, [data?.lines, state?.flaggedOnly]);

  const pinned = useMemo(() => {
    if (hoveredLine) return hoveredLine;
    if (state?.pinnedLine != null) {
      return (data?.lines || []).find((l) => l.lineNumber === state.pinnedLine) || null;
    }
    return flaggedLines[0] || (data?.lines || [])[0] || null;
  }, [hoveredLine, state?.pinnedLine, data?.lines, flaggedLines]);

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
        {isReady ? 'No code forensic payload available.' : 'Connecting to VeriStack Widget SDK...'}
      </div>
    );
  }

  const verdictColor =
    data.verdict === 'SYNTHETIC_CODE'
      ? '#ef4444'
      : data.verdict === 'AI_ASSISTED'
        ? '#f59e0b'
        : '#10b981';

  const activeTab = state?.activeTab || 'editor';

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
      {/* Top IDE Header */}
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
              {data.filename || `snippet.${data.language}`}
            </div>
            <div style={{ fontSize: 11, color: palette.muted }}>
              {data.language} • SHA-256 {data.sha256.slice(0, 10)}…
              {data.cached ? ' • CACHED' : ''}
              {data.piiRedactedCount ? ` • ${data.piiRedactedCount} PII scrubbed` : ''}
            </div>
          </div>
        </div>

        <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
          {(['editor', 'signals', 'certificate'] as const).map((tab) => (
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
              {tab}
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
          <div style={{ fontSize: 10, color: palette.muted, textTransform: 'uppercase' }}>AI Score</div>
          <div style={{ fontSize: 18, fontWeight: 800, color: verdictColor }}>{data.overallAiScore}%</div>
        </div>
        <div style={{ background: palette.surface, padding: '8px 10px', borderRadius: 8, border: `1px solid ${palette.border}` }}>
          <div style={{ fontSize: 10, color: palette.muted, textTransform: 'uppercase' }}>Confidence</div>
          <div style={{ fontSize: 16, fontWeight: 700 }}>{data.confidence}</div>
        </div>
        <div style={{ background: palette.surface, padding: '8px 10px', borderRadius: 8, border: `1px solid ${palette.border}` }}>
          <div style={{ fontSize: 10, color: palette.muted, textTransform: 'uppercase' }}>Comment Ratio</div>
          <div style={{ fontSize: 16, fontWeight: 700 }}>{Math.round((data.metrics?.commentDensity || 0) * 100)}%</div>
        </div>
        <div style={{ background: palette.surface, padding: '8px 10px', borderRadius: 8, border: `1px solid ${palette.border}` }}>
          <div style={{ fontSize: 10, color: palette.muted, textTransform: 'uppercase' }}>Flagged Lines</div>
          <div style={{ fontSize: 16, fontWeight: 700 }}>{flaggedLines.length} / {data.metrics?.totalLines || data.lines.length}</div>
        </div>
      </div>

      {/* Tab Content */}
      <div style={{ padding: 14 }}>
        {activeTab === 'editor' && (
          <div>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 8 }}>
              <span style={{ fontSize: 12, fontWeight: 600, color: palette.muted }}>
                Line-by-Line Forensic Heatmap (click or hover a line to pin attribution)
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

            <div
              style={{
                borderRadius: 8,
                border: `1px solid ${palette.border}`,
                background: isDark ? '#020617' : '#f1f5f9',
                maxHeight: 280,
                overflow: 'auto',
                fontFamily: 'ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace',
                fontSize: 12,
              }}
            >
              {visibleLines.length === 0 ? (
                <div style={{ padding: 16, textAlign: 'center', color: palette.muted }}>
                  No lines above the 55% synthetic threshold.
                </div>
              ) : (
                visibleLines.map((line) => {
                  const isHigh = line.aiProbability >= 68;
                  const isMed = line.aiProbability >= 45 && line.aiProbability < 68;
                  const rowBg = isHigh
                    ? 'rgba(239, 68, 68, 0.14)'
                    : isMed
                      ? 'rgba(245, 158, 11, 0.12)'
                      : 'transparent';
                  const barCol = isHigh ? '#ef4444' : isMed ? '#f59e0b' : '#10b981';
                  const isSelected = pinned?.lineNumber === line.lineNumber;

                  return (
                    <div
                      key={line.lineNumber}
                      onMouseEnter={() => setHoveredLine(line)}
                      onMouseLeave={() => setHoveredLine(null)}
                      onClick={() => setState({ ...state, pinnedLine: line.lineNumber })}
                      style={{
                        display: 'grid',
                        gridTemplateColumns: '38px 46px 1fr',
                        alignItems: 'center',
                        gap: 8,
                        padding: '3px 8px',
                        background: isSelected ? 'rgba(56, 189, 248, 0.18)' : rowBg,
                        borderLeft: `3px solid ${barCol}`,
                        cursor: 'pointer',
                      }}
                    >
                      <span style={{ color: palette.muted, textAlign: 'right', fontSize: 11 }}>{line.lineNumber}</span>
                      <span style={{ color: barCol, fontWeight: 700, fontSize: 10 }}>{line.aiProbability}%</span>
                      <span style={{ whiteSpace: 'pre-wrap', wordBreak: 'break-word', color: palette.text }}>
                        {line.content || ' '}
                      </span>
                    </div>
                  );
                })
              )}
            </div>
          </div>
        )}

        {activeTab === 'signals' && (
          <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
            <FlagsAndDetailsPanel
              certification={data.certification}
              redFlags={data.redFlags}
              greenFlags={data.greenFlags}
              uploadInspection={data.uploadInspection}
              isDark={isDark}
            />
            <div style={{ display: 'grid', gridTemplateColumns: 'repeat(2, minmax(0, 1fr))', gap: 8 }}>
              <div style={{ background: palette.surface, padding: 10, borderRadius: 8, border: `1px solid ${palette.border}` }}>
                <div style={{ fontSize: 11, color: palette.muted }}>Line-Length StdDev</div>
                <div style={{ fontSize: 15, fontWeight: 700 }}>σ = {data.metrics.lineLengthStdDev}</div>
              </div>
              <div style={{ background: palette.surface, padding: 10, borderRadius: 8, border: `1px solid ${palette.border}` }}>
                <div style={{ fontSize: 11, color: palette.muted }}>Generic LLM Identifiers</div>
                <div style={{ fontSize: 15, fontWeight: 700 }}>{data.metrics.genericIdentifierCount}</div>
              </div>
              <div style={{ background: palette.surface, padding: 10, borderRadius: 8, border: `1px solid ${palette.border}` }}>
                <div style={{ fontSize: 11, color: palette.muted }}>Human Craft Signals</div>
                <div style={{ fontSize: 15, fontWeight: 700, color: '#10b981' }}>{data.metrics.humanCraftSignals}</div>
              </div>
              <div style={{ background: palette.surface, padding: 10, borderRadius: 8, border: `1px solid ${palette.border}` }}>
                <div style={{ fontSize: 11, color: palette.muted }}>Boilerplate Try/Catch</div>
                <div style={{ fontSize: 15, fontWeight: 700 }}>{data.metrics.boilerplateCount}</div>
              </div>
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

      {/* Bottom IDE Status Bar */}
      <div
        style={{
          padding: '8px 14px',
          background: palette.surface,
          borderTop: `1px solid ${palette.border}`,
          fontSize: 11,
          color: palette.muted,
          display: 'flex',
          justifyContent: 'space-between',
          alignItems: 'center',
          gap: 10,
        }}
      >
        <span>
          {pinned
            ? `Line ${pinned.lineNumber} (${pinned.aiProbability}% AI): ${pinned.reason || 'Nominal syntax cadence'}`
            : 'Ready'}
        </span>
        <span>Theme: {theme || 'dark'}</span>
      </div>
    </div>
  );
}
