import { ImageResponse } from 'next/og';

export const size = { width: 1200, height: 630 };
export const contentType = 'image/png';

export default function OpenGraphImage() {
  return new ImageResponse(
    (
      <div
        style={{
          width: '100%',
          height: '100%',
          display: 'flex',
          flexDirection: 'column',
          justifyContent: 'center',
          padding: 72,
          background: 'linear-gradient(135deg, #070b14 0%, #111c36 100%)',
          color: '#f8fafc',
          fontFamily: 'system-ui, sans-serif',
        }}
      >
        <div style={{ fontSize: 22, color: '#38bdf8', fontWeight: 700, marginBottom: 16 }}>
          NITROSTACK MULTIMODAL MCP FIREWALL
        </div>
        <div style={{ fontSize: 72, fontWeight: 800, marginBottom: 18 }}>VeriStack</div>
        <div style={{ fontSize: 30, color: '#94a3b8' }}>
          Detect AI Images (C2PA/EXIF), Documents, Code &amp; Deepfake Videos
        </div>
      </div>
    ),
    { ...size },
  );
}
