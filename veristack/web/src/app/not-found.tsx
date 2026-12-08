import Link from 'next/link';
import React from 'react';

export default function NotFoundPage() {
  return (
    <div className="card" style={{ textAlign: 'center', padding: '48px 24px' }}>
      <span className="pill" style={{ color: '#fca5a5', borderColor: 'rgba(239,68,68,0.4)' }}>
        HTTP 404
      </span>
      <h1 style={{ fontSize: 32, margin: '14px 0 10px' }}>Route Not Found</h1>
      <p style={{ color: 'var(--muted)', marginBottom: 24 }}>
        The requested VeriStack portal page does not exist.
      </p>
      <div style={{ display: 'flex', gap: 12, justifyContent: 'center', flexWrap: 'wrap' }}>
        <Link href="/" className="btn">
          Back to Overview
        </Link>
        <Link href="/scanner" className="btn btn-primary">
          Open AI Detector Studio
        </Link>
      </div>
    </div>
  );
}
