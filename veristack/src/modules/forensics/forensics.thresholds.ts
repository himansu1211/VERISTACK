export const VERISTACK_METHODOLOGY_THRESHOLDS = {
  version: '1.0.0',
  updatedAt: '2026-12-07',
  scoringScale: {
    range: '0 - 100 (higher = higher synthetic / AI generation likelihood)',
    code: {
      HUMAN_WRITTEN: { min: 0, max: 34, summary: 'Organic line burstiness, pragmatic shorthand, sparse narration.' },
      AI_ASSISTED: { min: 35, max: 67, summary: 'Mixed human craft and standardized LLM scaffolding or comments.' },
      SYNTHETIC_CODE: { min: 68, max: 100, summary: 'Textbook step comments, generic LLM identifiers, uniform line cadence.' },
    },
    document: {
      HUMAN_AUTHORED: { min: 0, max: 35, summary: 'High sentence-length burstiness, rich lexical diversity, organic voice.' },
      AI_ASSISTED: { min: 36, max: 67, summary: 'Blended cadence or partial template/LLM transition phrasing.' },
      AI_GENERATED: { min: 68, max: 100, summary: 'Low burstiness, repetitive LLM discourse clichés, or synthetic PDF producer.' },
    },
    image: {
      AUTHENTIC_CAPTURE: { min: 0, max: 35, summary: 'Physical camera EXIF sensor/lens data and/or verified hardware C2PA manifest.' },
      SUSPICIOUS_NO_PROVENANCE: { min: 36, max: 67, summary: 'Unsigned image missing EXIF camera sensor metadata.' },
      SYNTHETIC_IMAGE: { min: 68, max: 100, summary: 'Generative AI metadata, diffusion parameters, C2PA algorithmic declaration, or GenAI detection.' },
    },
    video: {
      AUTHENTIC_VIDEO: { min: 0, max: 37, summary: 'Consistent container tracks, audio-sync alignment, or verified hardware C2PA provenance.' },
      LIKELY_MANIPULATED: { min: 38, max: 67, summary: 'Re-muxed stream lacking provenance or exhibiting timeline/AV drift anomalies.' },
      SYNTHETIC_DEEPFAKE: { min: 68, max: 100, summary: 'AI video generator signatures or high synthetic frame-timeline anomaly scores.' },
    },
  },
  c2paTrustLevels: {
    VERIFIED_HARDWARE: 'Cryptographic/container provenance indicates physical camera capture.',
    AI_GENERATED_CREDENTIAL: 'C2PA Content Credentials explicitly declare trainedAlgorithmicMedia / AI synthesis.',
    UNSIGNED: 'No C2PA Content Credentials manifest found (common after social media re-compression).',
    MANIPULATED: 'Broken or conflicting provenance assertions detected.',
  },
  securityPipeline: {
    guard: 'ApiKeyGuard (fail-closed timing-safe check over HTTP /mcp; STDIO allowed for local IDE/NitroStudio).',
    piiRedaction: 'PiiRedactPipe + PiiRedactInterceptor scrub emails, API keys, and national IDs before inspection.',
    caching: 'HashCacheInterceptor + ForensicHashCache deduplicate repeat scans by SHA-256.',
    ssrfProtection: 'validatePublicHttpUrl blocks private/loopback/link-local IPs and unsafe redirects.',
  },
} as const;
