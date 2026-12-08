import { z } from '@nitrostack/core';

/**
 * Shared Zod input schemas and TypeScript result contracts for VeriStack.
 */

export const CodeScanInputSchema = z.object({
  code: z.string().min(20, 'Code snippet must be at least 20 characters').describe('Source code to inspect for AI authorship and boilerplate patterns'),
  language: z.string().default('typescript').describe('Programming language identifier (e.g., typescript, python, javascript)'),
  filename: z.string().optional().describe('Optional filename for context and certificate labeling'),
});

export const DocScanInputSchema = z.object({
  text: z.string().min(1).optional().describe('Document prose text to inspect (minimum 50 characters unless fileBase64 is supplied)'),
  fileBase64: z.string().optional().describe('Optional base64-encoded PDF, DOCX, or text document file (supports data URL or raw base64)'),
  filename: z.string().optional().describe('Optional uploaded document filename'),
  mimeType: z.string().optional().describe('Optional MIME type of the uploaded document'),
  pdfMetadata: z.record(z.string()).optional().describe('Optional PDF/document metadata map (Producer, Creator, Author, etc.)'),
});

export const ImageScanInputSchema = z.object({
  imageUrl: z.string().url('imageUrl must be a valid http(s) URL').optional().describe('Public HTTP(S) image URL to analyze for C2PA, EXIF, and synthetic artifacts'),
  imageBase64: z.string().optional().describe('Optional base64-encoded image file (PNG, JPEG, WebP, GIF, TIFF) for local file inspection'),
  filename: z.string().optional().describe('Optional uploaded image filename'),
  checkC2pa: z.boolean().default(true).describe('Whether to verify embedded C2PA Content Credentials markers'),
});

export const VideoScanInputSchema = z.object({
  videoUrl: z.string().url('videoUrl must be a valid http(s) URL').optional().describe('Public HTTP(S) video URL to analyze for deepfake markers and container metadata'),
  videoBase64: z.string().optional().describe('Optional base64-encoded video file (MP4, MOV, WebM) for local container inspection'),
  filename: z.string().optional().describe('Optional uploaded video filename'),
  sampleFrames: z.number().min(1).max(30).default(8).describe('Number of timeline sample points to score across the video'),
});

export type CodeScanInput = z.infer<typeof CodeScanInputSchema>;
export type DocScanInput = z.infer<typeof DocScanInputSchema>;
export type ImageScanInput = z.infer<typeof ImageScanInputSchema>;
export type VideoScanInput = z.infer<typeof VideoScanInputSchema>;

export type CodeVerdict = 'HUMAN_WRITTEN' | 'AI_ASSISTED' | 'SYNTHETIC_CODE';
export type DocVerdict = 'HUMAN_AUTHORED' | 'AI_ASSISTED' | 'AI_GENERATED';
export type ImageVerdict = 'AUTHENTIC_CAPTURE' | 'SUSPICIOUS_NO_PROVENANCE' | 'SYNTHETIC_IMAGE';
export type VideoVerdict = 'AUTHENTIC_VIDEO' | 'LIKELY_MANIPULATED' | 'SYNTHETIC_DEEPFAKE';
export type C2paStatus = 'VERIFIED_HARDWARE' | 'AI_GENERATED_CREDENTIAL' | 'UNSIGNED' | 'MANIPULATED';

export type CertificationDecision = 'TRUE' | 'FALSE' | 'INCONCLUSIVE';
export type CertaintyTier = 'CONCLUSIVE' | 'HIGH_CERTAINTY' | 'MODERATE_CERTAINTY' | 'CONTESTED';

export interface ForensicFlag {
  id: string;
  polarity: 'RED' | 'GREEN';
  severity: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW';
  category: 'PROVENANCE' | 'METADATA' | 'STYLOMETRY' | 'STRUCTURE' | 'CONTAINER' | 'API_ML';
  title: string;
  detail: string;
  scoreDelta: number;
}

export interface UploadKeyFact {
  label: string;
  value: string;
}

export interface UploadInspectionProfile {
  modality: 'code' | 'document' | 'image' | 'video';
  sourceMethod: 'FILE_UPLOAD' | 'REMOTE_URL' | 'PASTED_TEXT';
  fileName?: string;
  detectedFormat: string;
  mimeType?: string;
  byteSize?: number;
  byteSizeLabel?: string;
  entropyBitsPerByte?: number;
  keyFacts: UploadKeyFact[];
}

export interface CertificationReport {
  certificateId: string;
  decision: CertificationDecision;
  truthStatement: string;
  isAuthenticHuman: boolean | null;
  isAiGenerated: boolean | null;
  certaintyPercent: number;
  certaintyTier: CertaintyTier;
  aiProbability: number;
  humanProbability: number;
  redFlagCount: number;
  greenFlagCount: number;
  criticalRedFlagCount: number;
  netEvidenceScore: number;
  summaryStatement: string;
  recommendation: string;
  sha256: string;
  sealHmacSha256: string;
  issuedAt: string;
  policyVersion: string;
}

export interface CodeLineReport {
  lineNumber: number;
  content: string;
  aiProbability: number;
  reason?: string;
  category?: 'narrated_comment' | 'generic_identifier' | 'boilerplate' | 'uniform_cadence' | 'human_craft';
}

export interface CodeForensicsResult {
  tool: 'inspect_code_authenticity';
  verdict: CodeVerdict;
  overallAiScore: number;
  confidence: 'HIGH' | 'MEDIUM' | 'LOW';
  language: string;
  filename?: string;
  signals: string[];
  redFlags: ForensicFlag[];
  greenFlags: ForensicFlag[];
  uploadInspection: UploadInspectionProfile;
  certification: CertificationReport;
  metrics: {
    totalLines: number;
    codeLines: number;
    commentLines: number;
    blankLines: number;
    commentDensity: number;
    lineLengthStdDev: number;
    avgLineLength: number;
    maxNestingDepth: number;
    genericIdentifierCount: number;
    humanCraftSignals: number;
    boilerplateCount: number;
    docBlockCount: number;
  };
  lines: CodeLineReport[];
  sha256: string;
  analyzedAt: string;
  engine: string;
  cached?: boolean;
  piiRedactedCount?: number;
}

export interface DocSentenceReport {
  index: number;
  text: string;
  wordCount: number;
  aiProbability: number;
  reason?: string;
}

export interface DocForensicsResult {
  tool: 'inspect_document_authenticity';
  verdict: DocVerdict;
  overallAiScore: number;
  confidence: 'HIGH' | 'MEDIUM' | 'LOW';
  filename?: string;
  sourceType: 'text' | 'pdf' | 'file';
  signals: string[];
  redFlags: ForensicFlag[];
  greenFlags: ForensicFlag[];
  uploadInspection: UploadInspectionProfile;
  certification: CertificationReport;
  pdfMetadata: Record<string, string>;
  metrics: {
    wordCount: number;
    charCount: number;
    sentenceCount: number;
    avgSentenceLength: number;
    sentenceLengthStdDev: number;
    burstiness: number;
    lexicalDiversity: number;
    clicheCount: number;
    uniformityRatio: number;
    emDashCount: number;
  };
  sentences: DocSentenceReport[];
  extractedTextPreview: string;
  sha256: string;
  analyzedAt: string;
  engine: string;
  cached?: boolean;
  piiRedactedCount?: number;
}

export interface ImageForensicsResult {
  tool: 'inspect_image_authenticity';
  verdict: ImageVerdict;
  deepfakeScore: number;
  confidence: 'HIGH' | 'MEDIUM' | 'LOW';
  sourceLabel: string;
  format: string;
  byteSize: number;
  dimensions?: { width: number; height: number };
  c2paStatus: C2paStatus;
  c2paDetails: {
    checked: boolean;
    hasManifest: boolean;
    markersFound: string[];
    claimGenerator?: string;
    digitalSourceType?: string;
  };
  exifSummary: {
    hasExif: boolean;
    make?: string;
    model?: string;
    lensModel?: string;
    software?: string;
    dateTimeOriginal?: string;
    exposureTime?: string;
    fNumber?: number;
    iso?: number;
    focalLengthMm?: number;
    gpsPresent: boolean;
    rawTagCount: number;
    aiSoftwareDetected?: string;
  };
  pngTextChunks?: Record<string, string>;
  signals: string[];
  redFlags: ForensicFlag[];
  greenFlags: ForensicFlag[];
  uploadInspection: UploadInspectionProfile;
  certification: CertificationReport;
  sha256: string;
  analyzedAt: string;
  engine: string;
  cached?: boolean;
}

export interface VideoFrameReport {
  frameIndex: number;
  timestampSec: number;
  syntheticProbability: number;
  audioSyncDeltaMs: number;
  artifactNote?: string;
}

export interface VideoForensicsResult {
  tool: 'inspect_video_deepfake';
  verdict: VideoVerdict;
  overallDeepfakeScore: number;
  confidence: 'HIGH' | 'MEDIUM' | 'LOW';
  sourceLabel: string;
  format: string;
  byteSize: number;
  c2paStatus: C2paStatus;
  containerSummary: {
    majorBrand?: string;
    compatibleBrands?: string[];
    encoderTag?: string;
    hardwareDeviceHint?: string;
    resolution?: { width: number; height: number };
    durationSec?: number;
    hasAudioTrack: boolean;
    hasVideoTrack: boolean;
    codecsFound: string[];
    atomsFound: string[];
    aiGeneratorMarker?: string;
    atomCount: number;
  };
  frameTimeline: VideoFrameReport[];
  signals: string[];
  redFlags: ForensicFlag[];
  greenFlags: ForensicFlag[];
  uploadInspection: UploadInspectionProfile;
  certification: CertificationReport;
  sha256: string;
  analyzedAt: string;
  engine: string;
  cached?: boolean;
}
