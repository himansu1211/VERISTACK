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

interface VideoFrameReport {
  frameIndex: number;
  timestampSec: number;
  syntheticProbability: number;
  audioSyncDeltaMs: number;
  artifactNote?: string;
}

interface MediaReportData {
  tool: 'inspect_image_authenticity' | 'inspect_video_deepfake';
  verdict: string;
  deepfakeScore?: number;
  overallDeepfakeScore?: number;
  confidence: string;
  sourceLabel: string;
  format: string;
  byteSize: number;
  dimensions?: { width: number; height: number };
  c2paStatus: 'VERIFIED_HARDWARE' | 'AI_GENERATED_CREDENTIAL' | 'UNSIGNED' | 'MANIPULATED';
  c2paDetails?: {
    checked: boolean;
    hasManifest: boolean;
    markersFound: string[];
    claimGenerator?: string;
    digitalSourceType?: string;
  };
  exifSummary?: {
    hasExif: boolean;
    make?: string;
    model?: string;
    lensModel?: string;
    software?: string;
    dateTimeOriginal?: string;
    exposureTime?: string;
    fNumber?: number;
    iso?: number;
    gpsPresent: boolean;
    rawTagCount: number;
    aiSoftwareDetected?: string;
  };
  containerSummary?: {
    majorBrand?: string;
    encoderTag?: string;
    durationSec?: number;
    hasAudioTrack: boolean;
    hasVideoTrack: boolean;
    aiGeneratorMarker?: string;
    atomCount: number;
  };
  frameTimeline?: VideoFrameReport[];
  signals: string[];
  redFlags?: WidgetFlagItem[];
  greenFlags?: WidgetFlagItem[];
  uploadInspection?: UploadInspectionSummary;
  certification?: WidgetCertification;
  sha256: string;
  analyzedAt: string;
  engine: string;
  cached?: boolean;
}

export default function MediaReportWidget() {
  const theme = useTheme();
  const displayMode = useDisplayMode();
  const { isReady, getToolOutput, requestFullscreen, requestInline } = useWidgetSDK();
  const data = getToolOutput<MediaReportData>();

  const [state, setState] = useWidgetState<{
    activeTab: 'provenance' | 'details' | 'certificate';
    selectedFrame: number | null;
  }>(() => ({
    activeTab: 'provenance',
    selectedFrame: null,
  }));

  const [hoveredFrame, setHoveredFrame] = useState<VideoFrameReport | null>(null);
  const isDark = theme !== 'light';

  const isVideo = data?.tool === 'inspect_video_deepfake' || Array.isArray(data?.frameTimeline);
  const score = data?.deepfakeScore ?? data?.overallDeepfakeScore ?? 0;

  const activeFrame = useMemo(() => {
    if (hoveredFrame) return hoveredFrame;
    if (state?.selectedFrame != null && data?.frameTimeline) {
      return data.frameTimeline.find((f) => f.frameIndex === state.selectedFrame) || null;
    }
    return data?.frameTimeline?.[0] || null;
  }, [hoveredFrame, state?.selectedFrame, data?.frameTimeline]);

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
        {isReady ? 'No media forensic payload available.' : 'Connecting to VeriStack Widget SDK...'}
      </div>
    );
  }

  const verdictColor = score >= 68 ? '#ef4444' : score >= 36 ? '#f59e0b' : '#10b981';
  const c2paColor =
    data.c2paStatus === 'VERIFIED_HARDWARE'
      ? '#10b981'
      : data.c2paStatus === 'AI_GENERATED_CREDENTIAL' || data.c2paStatus === 'MANIPULATED'
        ? '#ef4444'
        : '#f59e0b';

  const activeTab = state?.activeTab || 'provenance';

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
              : data.verdict.replace(/_/g, ' ')}
          </span>
          <div>
            <div style={{ fontSize: 13, fontWeight: 700, maxWidth: 320, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
              {isVideo ? 'Video Deepfake Scrubber' : 'Image Provenance Audit'} • {data.format.toUpperCase()}
            </div>
            <div style={{ fontSize: 11, color: palette.muted }}>
              {(data.byteSize / 1024).toFixed(1)} KB • SHA-256 {data.sha256.slice(0, 10)}…
              {data.cached ? ' • CACHED' : ''}
            </div>
          </div>
        </div>

        <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
          {(['provenance', 'details', 'certificate'] as const).map((tab) => (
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
              {tab === 'details' ? (isVideo ? 'Container' : 'EXIF Tags') : tab}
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
          <div style={{ fontSize: 10, color: palette.muted, textTransform: 'uppercase' }}>Synthetic Risk</div>
          <div style={{ fontSize: 18, fontWeight: 800, color: verdictColor }}>{score}%</div>
        </div>
        <div style={{ background: palette.surface, padding: '8px 10px', borderRadius: 8, border: `1px solid ${palette.border}` }}>
          <div style={{ fontSize: 10, color: palette.muted, textTransform: 'uppercase' }}>C2PA Status</div>
          <div style={{ fontSize: 12, fontWeight: 800, color: c2paColor, marginTop: 3 }}>
            {data.c2paStatus.replace(/_/g, ' ')}
          </div>
        </div>
        <div style={{ background: palette.surface, padding: '8px 10px', borderRadius: 8, border: `1px solid ${palette.border}` }}>
          <div style={{ fontSize: 10, color: palette.muted, textTransform: 'uppercase' }}>
            {isVideo ? 'Sampled Frames' : 'EXIF Sensor'}
          </div>
          <div style={{ fontSize: 14, fontWeight: 700, marginTop: 2 }}>
            {isVideo
              ? `${data.frameTimeline?.length || 0} frames`
              : data.exifSummary?.make || (data.exifSummary?.hasExif ? 'Present' : 'Missing')}
          </div>
        </div>
        <div style={{ background: palette.surface, padding: '8px 10px', borderRadius: 8, border: `1px solid ${palette.border}` }}>
          <div style={{ fontSize: 10, color: palette.muted, textTransform: 'uppercase' }}>Confidence</div>
          <div style={{ fontSize: 16, fontWeight: 700 }}>{data.confidence}</div>
        </div>
      </div>

      {/* Tab Content */}
      <div style={{ padding: 14 }}>
        {activeTab === 'provenance' && (
          <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
            {isVideo && data.frameTimeline && data.frameTimeline.length > 0 && (
              <div
                style={{
                  background: palette.surface,
                  border: `1px solid ${palette.border}`,
                  borderRadius: 10,
                  padding: 12,
                }}
              >
                <div style={{ fontSize: 12, fontWeight: 700, marginBottom: 10 }}>
                  Interactive Frame Timeline Scrubber (click or hover bar)
                </div>
                <div
                  style={{
                    display: 'grid',
                    gridTemplateColumns: `repeat(${data.frameTimeline.length}, minmax(0, 1fr))`,
                    gap: 6,
                    alignItems: 'end',
                    height: 110,
                    paddingTop: 10,
                  }}
                >
                  {data.frameTimeline.map((frame) => {
                    const barCol =
                      frame.syntheticProbability >= 68
                        ? '#ef4444'
                        : frame.syntheticProbability >= 40
                          ? '#f59e0b'
                          : '#10b981';
                    const isActive = activeFrame?.frameIndex === frame.frameIndex;
                    return (
                      <button
                        key={frame.frameIndex}
                        type="button"
                        onMouseEnter={() => setHoveredFrame(frame)}
                        onMouseLeave={() => setHoveredFrame(null)}
                        onClick={() => setState({ ...state, selectedFrame: frame.frameIndex })}
                        style={{
                          display: 'flex',
                          flexDirection: 'column',
                          alignItems: 'center',
                          justifyContent: 'flex-end',
                          height: '100%',
                          background: 'transparent',
                          border: 'none',
                          padding: 0,
                          cursor: 'pointer',
                        }}
                      >
                        <span style={{ fontSize: 9, color: palette.muted, marginBottom: 3 }}>
                          {frame.syntheticProbability}%
                        </span>
                        <div
                          style={{
                            width: '100%',
                            height: `${Math.max(12, frame.syntheticProbability)}%`,
                            borderRadius: 4,
                            background: barCol,
                            outline: isActive ? '2px solid #38bdf8' : 'none',
                            transition: 'all 0.15s ease',
                          }}
                        />
                        <span style={{ fontSize: 9, color: palette.muted, marginTop: 4 }}>
                          {frame.timestampSec}s
                        </span>
                      </button>
                    );
                  })}
                </div>
              </div>
            )}

            <FlagsAndDetailsPanel
              certification={data.certification}
              redFlags={data.redFlags}
              greenFlags={data.greenFlags}
              uploadInspection={data.uploadInspection}
              isDark={isDark}
            />
          </div>
        )}

        {activeTab === 'details' && !isVideo && data.exifSummary && (
          <div style={{ border: `1px solid ${palette.border}`, borderRadius: 8, overflow: 'hidden' }}>
            {[
              ['Camera Make', data.exifSummary.make || '—'],
              ['Camera Model', data.exifSummary.model || '—'],
              ['Lens Model', data.exifSummary.lensModel || '—'],
              ['Software Tag', data.exifSummary.software || '—'],
              ['AI Software Flag', data.exifSummary.aiSoftwareDetected || 'None detected'],
              ['Exposure / Aperture / ISO', [data.exifSummary.exposureTime, data.exifSummary.fNumber ? `f/${data.exifSummary.fNumber}` : null, data.exifSummary.iso ? `ISO ${data.exifSummary.iso}` : null].filter(Boolean).join(' • ') || '—'],
              ['Dimensions', data.dimensions ? `${data.dimensions.width} × ${data.dimensions.height}` : '—'],
              ['Parsed EXIF Tags', String(data.exifSummary.rawTagCount)],
            ].map(([label, val]) => (
              <div
                key={label}
                style={{
                  display: 'grid',
                  gridTemplateColumns: '170px 1fr',
                  padding: '7px 10px',
                  fontSize: 12,
                  borderBottom: `1px solid ${palette.border}`,
                }}
              >
                <span style={{ color: palette.muted, fontWeight: 600 }}>{label}</span>
                <span>{val}</span>
              </div>
            ))}
          </div>
        )}

        {activeTab === 'details' && isVideo && data.containerSummary && (
          <div style={{ border: `1px solid ${palette.border}`, borderRadius: 8, overflow: 'hidden' }}>
            {[
              ['Container Format', data.format.toUpperCase()],
              ['Major Brand', data.containerSummary.majorBrand || '—'],
              ['Encoder Signature', data.containerSummary.encoderTag || '—'],
              ['Duration', data.containerSummary.durationSec ? `${data.containerSummary.durationSec}s` : 'Unknown'],
              ['Audio Track', data.containerSummary.hasAudioTrack ? 'Present' : 'Absent'],
              ['AI Video Marker', data.containerSummary.aiGeneratorMarker || 'None detected'],
              ['ISO BMFF Atoms', String(data.containerSummary.atomCount)],
            ].map(([label, val]) => (
              <div
                key={label}
                style={{
                  display: 'grid',
                  gridTemplateColumns: '170px 1fr',
                  padding: '7px 10px',
                  fontSize: 12,
                  borderBottom: `1px solid ${palette.border}`,
                }}
              >
                <span style={{ color: palette.muted, fontWeight: 600 }}>{label}</span>
                <span>{val}</span>
              </div>
            ))}
          </div>
        )}

        {activeTab === 'certificate' && (
          <AuditCertificate
            tool={data.tool}
            verdict={data.verdict}
            scoreLabel={isVideo ? 'overallDeepfakeScore' : 'deepfakeScore'}
            score={score}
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
          {isVideo && activeFrame
            ? `Frame #${activeFrame.frameIndex} @ ${activeFrame.timestampSec}s • ${activeFrame.syntheticProbability}% deepfake • AV Δ ${activeFrame.audioSyncDeltaMs}ms${activeFrame.artifactNote ? ` (${activeFrame.artifactNote})` : ''}`
            : `Engine: ${data.engine}`}
        </span>
        <span>Theme: {theme || 'dark'}</span>
      </div>
    </div>
  );
}
