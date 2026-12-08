import type { Metadata } from 'next';
import Link from 'next/link';
import React from 'react';
import { ScannerClient, type ScanMode } from '@/components/ScannerClient';

export const dynamic = 'force-dynamic';

const siteUrl = process.env.NEXT_PUBLIC_SITE_URL || 'http://localhost:3002';

export const metadata: Metadata = {
  title: 'VeriStack — Multimodal AI Detector for Text, Images, Code & Video',
  description:
    'Check if any essay, PDF, DOCX, photo, source file, or video was made by AI or a human. Instant provenance, EXIF, C2PA, and forensic breakdown.',
  alternates: {
    canonical: '/',
  },
};

function safeJsonLd(data: unknown): string {
  return JSON.stringify(data).replace(/</g, '\\u003c');
}

export default async function HomePage({
  searchParams,
}: {
  searchParams: Promise<{ mode?: string }>;
}) {
  const sp = await searchParams;
  const rawMode = sp?.mode;
  const initialMode: ScanMode =
    rawMode === 'image' || rawMode === 'document' || rawMode === 'code' || rawMode === 'video'
      ? rawMode
      : 'auto';

  const breadcrumbJsonLd = {
    '@context': 'https://schema.org',
    '@type': 'BreadcrumbList',
    itemListElement: [{ '@type': 'ListItem', position: 1, name: 'Home', item: `${siteUrl}/` }],
  };

  return (
    <>
      <script type="application/ld+json" dangerouslySetInnerHTML={{ __html: safeJsonLd(breadcrumbJsonLd) }} />
      <section className="grid-2" style={{ alignItems: 'center', marginBottom: 24 }}>
        <div>
          <span className="pill">Free Multimodal AI Detector</span>
          <h1 style={{ fontSize: 'clamp(1.85rem, 3.6vw, 2.75rem)', lineHeight: 1.12, margin: '12px 0' }}>
            Detect AI Images, Text, Files, Code &amp; Videos
          </h1>
          <p style={{ color: 'var(--muted)', fontSize: 15, marginBottom: 14 }}>
            Upload a file, paste text, or enter a URL below to verify whether content is AI-generated or human-created
            using C2PA hardware credentials, EXIF sensor forensics, and burstiness analysis.
          </p>
          <div style={{ display: 'flex', gap: 10, flexWrap: 'wrap' }}>
            <Link href="/methodology" className="btn">
              How Our Detection Works
            </Link>
            <Link href="/scanner" className="btn">
              Dedicated Studio View
            </Link>
          </div>
        </div>
        <div className="card" style={{ padding: 10 }}>
          <img
            src="/veristack-hero.webp"
            alt="VeriStack AI Detector inspection dashboard preview"
            width={480}
            height={250}
            loading="lazy"
            style={{ width: '100%', height: 'auto', borderRadius: 10, display: 'block' }}
          />
        </div>
      </section>

      <ScannerClient initialMode={initialMode} />

      <section style={{ marginTop: 28 }}>
        <h2 style={{ fontSize: 20, marginBottom: 12 }}>What VeriStack Inspects</h2>
        <div className="grid-4">
          <div className="card">
            <span className="pill">Images &amp; Art</span>
            <h3 style={{ fontSize: 16, margin: '10px 0 6px' }}>C2PA &amp; Camera EXIF</h3>
            <p style={{ margin: 0, color: 'var(--muted)', fontSize: 13.5 }}>
              Checks camera lens tags, Midjourney/DALL·E/Stable Diffusion metadata, diffusion canvas sizes, and pixel forensics without false-flagging screenshots.
            </p>
          </div>
          <div className="card">
            <span className="pill">Essays, PDFs &amp; DOCX</span>
            <h3 style={{ fontSize: 16, margin: '10px 0 6px' }}>Sentence Highlight X-Ray</h3>
            <p style={{ margin: 0, color: 'var(--muted)', fontSize: 13.5 }}>
              Extracts text and metadata from PDF and Word DOCX uploads, scoring sentence burstiness and LLM transition patterns line by line.
            </p>
          </div>
          <div className="card">
            <span className="pill">Source Code</span>
            <h3 style={{ fontSize: 16, margin: '10px 0 6px' }}>Line-by-Line Heatmap</h3>
            <p style={{ margin: 0, color: 'var(--muted)', fontSize: 13.5 }}>
              Detects boilerplate scaffolding, LLM identifier clichés, comment density, and uniform rhythm across TypeScript, Python, Go, and Rust.
            </p>
          </div>
          <div className="card">
            <span className="pill">Audio &amp; Video</span>
            <h3 style={{ fontSize: 16, margin: '10px 0 6px' }}>Frame Deepfake Scrubber</h3>
            <p style={{ margin: 0, color: 'var(--muted)', fontSize: 13.5 }}>
              Inspects MP4/WebM container encoders (Sora, Runway, Lavf) and builds an interactive frame-by-frame timeline with audio-sync offset deltas.
            </p>
          </div>
        </div>
      </section>
    </>
  );
}
