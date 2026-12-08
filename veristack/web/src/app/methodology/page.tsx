import type { Metadata } from 'next';
import React from 'react';
import { readVeriStackResource } from '@/lib/mcp-client';

export const dynamic = 'force-dynamic';

const siteUrl = process.env.NEXT_PUBLIC_SITE_URL || 'http://localhost:3002';

export const metadata: Metadata = {
  title: 'Forensic Methodology & Thresholds',
  description:
    'Scoring rubrics, C2PA trust levels, and fail-closed security specifications exposed by VeriStack.',
  alternates: {
    canonical: '/methodology',
  },
};

const FALLBACK_RUBRIC = {
  version: '1.0.0',
  note: 'Connect NitroStack MCP server on port 3000 for live veristack://methodology/thresholds resource.',
  scoringScale: {
    code: { HUMAN_WRITTEN: '0-34', AI_ASSISTED: '35-67', SYNTHETIC_CODE: '68-100' },
    document: { HUMAN_AUTHORED: '0-35', AI_ASSISTED: '36-67', AI_GENERATED: '68-100' },
    image: { AUTHENTIC_CAPTURE: '0-35', SUSPICIOUS_NO_PROVENANCE: '36-67', SYNTHETIC_IMAGE: '68-100' },
    video: { AUTHENTIC_VIDEO: '0-37', LIKELY_MANIPULATED: '38-67', SYNTHETIC_DEEPFAKE: '68-100' },
  },
};

function safeJsonLd(data: unknown): string {
  return JSON.stringify(data).replace(/</g, '\\u003c');
}

export default async function MethodologyPage() {
  let rubric: Record<string, unknown> = FALLBACK_RUBRIC;
  try {
    rubric = await readVeriStackResource('veristack://methodology/thresholds');
  } catch {
    rubric = FALLBACK_RUBRIC;
  }

  const breadcrumbJsonLd = {
    '@context': 'https://schema.org',
    '@type': 'BreadcrumbList',
    itemListElement: [
      { '@type': 'ListItem', position: 1, name: 'Home', item: `${siteUrl}/` },
      { '@type': 'ListItem', position: 2, name: 'Methodology', item: `${siteUrl}/methodology` },
    ],
  };

  return (
    <>
      <script type="application/ld+json" dangerouslySetInnerHTML={{ __html: safeJsonLd(breadcrumbJsonLd) }} />
      <div style={{ marginBottom: 20 }}>
        <span className="pill">Transparent Scoring Spec</span>
        <h1 style={{ fontSize: 30, margin: '10px 0 8px' }}>How VeriStack Detects AI Content</h1>
        <p style={{ color: 'var(--muted)', margin: 0 }}>
          Live scoring thresholds, C2PA trust levels, and deterministic signals powering VeriStack.
        </p>
      </div>
      <div className="card">
        <pre className="mono" style={{ margin: 0, background: '#020617', padding: 16, borderRadius: 10, overflow: 'auto', fontSize: 12.5 }}>
          {JSON.stringify(rubric, null, 2)}
        </pre>
      </div>
    </>
  );
}
