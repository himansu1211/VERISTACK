import type { Metadata } from 'next';
import Link from 'next/link';
import React from 'react';
import './globals.css';

const siteUrl = process.env.NEXT_PUBLIC_SITE_URL || 'http://localhost:3002';

export const metadata: Metadata = {
  metadataBase: new URL(siteUrl),
  title: {
    default: 'VeriStack — Zero-Trust AI Authenticity & Provenance Firewall',
    template: '%s | VeriStack',
  },
  description:
    'Detect AI-generated images, documents, PDFs, source code, and deepfake videos via NitroStack MCP.',
  openGraph: {
    type: 'website',
    siteName: 'VeriStack',
    url: siteUrl,
    images: ['/opengraph-image'],
  },
  twitter: {
    card: 'summary_large_image',
    images: ['/opengraph-image'],
  },
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en">
      <body>
        <nav className="nav" aria-label="Primary Navigation">
          <div className="container nav-inner">
            <Link href="/" className="brand">
              <span className="brand-mark">VS</span>
              <span>
                VeriStack <span className="pill">AI Detector</span>
              </span>
            </Link>
            <div className="nav-links">
              <Link href="/">Detector</Link>
              <Link href="/?mode=image">Images</Link>
              <Link href="/?mode=document">Text &amp; Files</Link>
              <Link href="/?mode=code">Code</Link>
              <Link href="/?mode=video">Video</Link>
              <Link href="/methodology" className="btn btn-primary">
                How It Works
              </Link>
            </div>
          </div>
        </nav>
        <main className="container" style={{ paddingTop: 32 }}>
          {children}
        </main>
        <footer style={{ borderTop: '1px solid var(--border)', marginTop: 56, padding: '28px 0', color: 'var(--muted)', fontSize: 13 }}>
          <div className="container" style={{ display: 'flex', justifyContent: 'space-between', flexWrap: 'wrap', gap: 12 }}>
            <span>VeriStack AI Detector • Zero-Trust Provenance &amp; Forensics</span>
            <span className="mono">{siteUrl}</span>
          </div>
        </footer>
      </body>
    </html>
  );
}
