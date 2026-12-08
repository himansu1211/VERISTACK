import * as crypto from 'node:crypto';
import {
  CertaintyTier,
  CertificationDecision,
  CertificationReport,
  ForensicFlag,
} from '../../modules/forensics/schemas/forensics.schema.js';

export interface BuildCertificationParams {
  modality: 'code' | 'document' | 'image' | 'video';
  aiScore: number;
  authenticMax: number;
  syntheticMin: number;
  redFlags: ForensicFlag[];
  greenFlags: ForensicFlag[];
  sha256: string;
  analyzedAt: string;
  sourceLabel?: string;
}

export function formatBytesHuman(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes < 0) return '0 B';
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

/**
 * Computes Shannon byte entropy in bits/byte (0..8) over a buffer prefix.
 */
export function computeByteEntropy(buffer: Buffer): number {
  const sampleLen = Math.min(buffer.length, 65536);
  if (sampleLen === 0) return 0;
  const counts = new Uint32Array(256);
  for (let i = 0; i < sampleLen; i++) {
    counts[buffer[i]]++;
  }
  let entropy = 0;
  for (let i = 0; i < 256; i++) {
    if (counts[i] === 0) continue;
    const p = counts[i] / sampleLen;
    entropy -= p * Math.log2(p);
  }
  return Number(entropy.toFixed(3));
}

export function makeFlag(
  polarity: 'RED' | 'GREEN',
  id: string,
  severity: ForensicFlag['severity'],
  category: ForensicFlag['category'],
  title: string,
  detail: string,
  scoreDelta: number,
): ForensicFlag {
  return { id, polarity, severity, category, title, detail, scoreDelta };
}

/**
 * Builds a deterministic, tamper-evident TRUE / FALSE / INCONCLUSIVE certification
 * report from modality scores and separated Red / Green forensic flags.
 */
export function buildCertificationReport(params: BuildCertificationParams): CertificationReport {
  const aiProbability = Math.max(0, Math.min(100, Math.round(params.aiScore)));
  const humanProbability = 100 - aiProbability;
  const criticalRedFlags = params.redFlags.filter((f) => f.severity === 'CRITICAL');
  const highOrCriticalRedFlags = params.redFlags.filter(
    (f) => f.severity === 'CRITICAL' || f.severity === 'HIGH',
  );

  let decision: CertificationDecision;
  let isAuthenticHuman: boolean | null;
  let isAiGenerated: boolean | null;
  let truthStatement: string;
  let certaintyPercent: number;

  if (aiProbability >= params.syntheticMin || criticalRedFlags.length > 0) {
    decision = 'FALSE';
    isAuthenticHuman = false;
    isAiGenerated = true;
    truthStatement = 'FALSE — AI-Generated or Synthetic Origin Detected';
    const rawCertainty = Math.max(
      criticalRedFlags.length > 0 ? 90 : params.syntheticMin,
      aiProbability + (params.redFlags.length >= 3 ? 4 : 0) - params.greenFlags.length * 2,
    );
    certaintyPercent = Math.max(68, Math.min(99, Math.round(rawCertainty)));
  } else if (aiProbability <= params.authenticMax && highOrCriticalRedFlags.length === 0) {
    decision = 'TRUE';
    isAuthenticHuman = true;
    isAiGenerated = false;
    truthStatement = 'TRUE — Verified Human-Authored / Authentic Origin';
    const rawCertainty =
      humanProbability +
      (params.greenFlags.length >= 2 ? 4 : 0) -
      params.redFlags.length * 2;
    certaintyPercent = Math.max(66, Math.min(99, Math.round(rawCertainty)));
  } else {
    decision = 'INCONCLUSIVE';
    isAuthenticHuman = null;
    isAiGenerated = null;
    truthStatement = 'INCONCLUSIVE — Mixed Signals or Stripped Provenance';
    const distanceFromCenter = Math.abs(aiProbability - 50);
    certaintyPercent = Math.max(50, Math.min(67, Math.round(50 + distanceFromCenter)));
  }

  const certaintyTier: CertaintyTier =
    decision === 'INCONCLUSIVE'
      ? 'CONTESTED'
      : certaintyPercent >= 88
        ? 'CONCLUSIVE'
        : certaintyPercent >= 74
          ? 'HIGH_CERTAINTY'
          : 'MODERATE_CERTAINTY';

  const netEvidenceScore =
    params.redFlags.reduce((sum, f) => sum + Math.abs(f.scoreDelta), 0) -
    params.greenFlags.reduce((sum, f) => sum + Math.abs(f.scoreDelta), 0);

  const label = params.sourceLabel ? ` (${params.sourceLabel})` : '';
  const summaryStatement =
    decision === 'FALSE'
      ? `Certified FALSE at ${certaintyPercent}% certainty: ${params.redFlags.length} AI/synthetic red flag(s) identified${label} against ${params.greenFlags.length} authenticity signal(s).`
      : decision === 'TRUE'
        ? `Certified TRUE at ${certaintyPercent}% certainty: ${params.greenFlags.length} human/hardware authenticity green flag(s) confirmed${label} with no critical AI markers.`
        : `Rated INCONCLUSIVE (${certaintyPercent}% certainty, ${aiProbability}% AI risk): found ${params.redFlags.length} risk flag(s) and ${params.greenFlags.length} authenticity signal(s)${label}; insufficient proof for a hard TRUE or FALSE stamp.`;

  const recommendation =
    decision === 'FALSE'
      ? 'Do not certify as authentic human output. Flag or disclose AI generation and review the critical red flags listed below.'
      : decision === 'TRUE'
        ? 'Safe to certify as human-authored or genuine hardware capture based on current forensic evidence. Retain the SHA-256 certificate ID for audit trail.'
        : params.modality === 'image' || params.modality === 'video'
          ? 'Request the original unedited camera file (RAW/HEIC/MOV with intact EXIF/C2PA) before issuing a final TRUE/FALSE pass — web screenshots and social re-uploads strip provenance.'
          : 'Mixed authorship or template overlap detected. Perform human editorial/code review on the highlighted sections before certifying.';

  const certificateId = `VS-CERT-${params.sha256.slice(0, 12).toUpperCase()}`;
  const policyVersion = 'veristack-cert-v2';

  // One-way HMAC-SHA256 seal keyed by runtime secret (fallback key offline); secret is never exposed.
  const sealSecret = process.env.VERISTACK_API_KEY?.trim() || 'veristack-offline-seal-v2';
  const sealPayload = [
    policyVersion,
    certificateId,
    params.modality,
    decision,
    certaintyPercent,
    aiProbability,
    params.sha256,
    params.analyzedAt,
  ].join('|');
  const sealHmacSha256 = crypto.createHmac('sha256', sealSecret).update(sealPayload).digest('hex');

  return {
    certificateId,
    decision,
    truthStatement,
    isAuthenticHuman,
    isAiGenerated,
    certaintyPercent,
    certaintyTier,
    aiProbability,
    humanProbability,
    redFlagCount: params.redFlags.length,
    greenFlagCount: params.greenFlags.length,
    criticalRedFlagCount: criticalRedFlags.length,
    netEvidenceScore,
    summaryStatement,
    recommendation,
    sha256: params.sha256,
    sealHmacSha256,
    issuedAt: params.analyzedAt,
    policyVersion,
  };
}
