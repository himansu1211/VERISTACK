import type { Metadata } from 'next';
import React from 'react';
import { ScannerClient } from '@/components/ScannerClient';

const siteUrl = process.env.NEXT_PUBLIC_SITE_URL || 'http://localhost:3002';

export const metadata: Metadata = {
  title: 'AI Detector Studio',
  description:
    'Scan images, PDFs, prose documents, source code, and videos for AI generation and provenance markers.',
  alternates: {
    canonical: '/scanner',
  },
};

function safeJsonLd(data: unknown): string {
  return JSON.stringify(data).replace(/</g, '\\u003c');
}

export default async function ScannerPage({
  searchParams,
}: {
  searchParams: Promise<{ mode?: string }>;
}) {
  const sp = await searchParams;
  const rawMode = sp?.mode;
  const initialMode =
    rawMode === 'image' || rawMode === 'document' || rawMode === 'code' || rawMode === 'video'
      ? rawMode
      : 'auto';

  const breadcrumbJsonLd = {
    '@context': 'https://schema.org',
    '@type': 'BreadcrumbList',
    itemListElement: [
      { '@type': 'ListItem', position: 1, name: 'Home', item: `${siteUrl}/` },
      { '@type': 'ListItem', position: 2, name: 'AI Detector Studio', item: `${siteUrl}/scanner` },
    ],
  };

  return (
    <>
      <script type="application/ld+json" dangerouslySetInnerHTML={{ __html: safeJsonLd(breadcrumbJsonLd) }} />
      <div style={{ marginBottom: 20 }}>
        <span className="pill">Full-Screen Workspace</span>
        <h1 style={{ fontSize: 30, margin: '10px 0 8px' }}>AI Detector Studio</h1>
        <p style={{ color: 'var(--muted)', margin: 0 }}>
          Upload images, PDFs, DOCX files, source code, or video clips to inspect AI provenance and generate a verifiable audit certificate.
        </p>
      </div>
      <ScannerClient initialMode={initialMode} />
    </>
  );
}
