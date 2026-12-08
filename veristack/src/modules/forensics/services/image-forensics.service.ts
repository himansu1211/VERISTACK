import * as crypto from 'node:crypto';
import exifr from 'exifr';
import { Injectable } from '@nitrostack/core';
import { safeFetchBuffer } from '../../../common/utils/ssrf.util.js';
import {
  C2paStatus,
  ImageForensicsResult,
  ImageScanInput,
  ImageVerdict,
} from '../schemas/forensics.schema.js';

const AI_SOFTWARE_MARKERS = [
  'midjourney',
  'dall-e',
  'dalle',
  'openai',
  'stable diffusion',
  'automatic1111',
  'comfyui',
  'invokeai',
  'adobe firefly',
  'firefly',
  'imagen',
  'flux',
  'leonardo',
  'ideogram',
  'bing image creator',
  'dreamstudio',
  'novelai',
];

const C2PA_MARKERS = [
  'c2pa',
  'jumb',
  'jumd',
  'c2ma',
  'c2cs',
  'c2cl',
  'urn:c2pa',
  'c2pa:manifest',
  'dcterms:provenance',
];

const DIFFUSION_CANVAS_SIZES = new Set([
  '512x512',
  '768x768',
  '1024x1024',
  '1024x1792',
  '1792x1024',
  '896x1152',
  '1152x896',
  '832x1216',
  '1216x832',
]);

function decodeBase64Payload(raw: string): Buffer {
  const match = raw.match(/^data:([^;]+);base64,(.+)$/);
  return Buffer.from(match ? match[2] : raw, 'base64');
}

function detectImageFormatAndDimensions(buf: Buffer): {
  format: string;
  dimensions?: { width: number; height: number };
} {
  if (buf.length < 12) {
    return { format: 'unknown' };
  }

  if (buf[0] === 0x89 && buf[1] === 0x50 && buf[2] === 0x4e && buf[3] === 0x47) {
    const dimensions =
      buf.length >= 24
        ? { width: buf.readUInt32BE(16), height: buf.readUInt32BE(20) }
        : undefined;
    return { format: 'png', dimensions };
  }

  if (buf[0] === 0xff && buf[1] === 0xd8 && buf[2] === 0xff) {
    let offset = 2;
    let dimensions: { width: number; height: number } | undefined;
    while (offset + 4 < buf.length) {
      if (buf[offset] !== 0xff) break;
      const marker = buf[offset + 1];
      const len = buf.readUInt16BE(offset + 2);
      if (marker >= 0xc0 && marker <= 0xc3 && offset + 9 < buf.length) {
        dimensions = {
          height: buf.readUInt16BE(offset + 5),
          width: buf.readUInt16BE(offset + 7),
        };
        break;
      }
      if (len < 2) break;
      offset += 2 + len;
    }
    return { format: 'jpeg', dimensions };
  }

  if (buf.subarray(0, 4).toString('ascii') === 'RIFF' && buf.subarray(8, 12).toString('ascii') === 'WEBP') {
    let dimensions: { width: number; height: number } | undefined;
    const chunkType = buf.subarray(12, 16).toString('ascii');
    if (chunkType === 'VP8X' && buf.length >= 30) {
      dimensions = { width: 1 + buf.readUIntLE(24, 3), height: 1 + buf.readUIntLE(27, 3) };
    } else if (chunkType === 'VP8L' && buf.length >= 25) {
      const bits = buf.readUInt32LE(21);
      dimensions = { width: (bits & 0x3fff) + 1, height: ((bits >> 14) & 0x3fff) + 1 };
    } else if (chunkType === 'VP8 ' && buf.length >= 30) {
      if (buf[23] === 0x9d && buf[24] === 0x01 && buf[25] === 0x2a) {
        dimensions = {
          width: buf.readUInt16LE(26) & 0x3fff,
          height: buf.readUInt16LE(28) & 0x3fff,
        };
      }
    }
    return { format: 'webp', dimensions };
  }

  if (buf.subarray(0, 3).toString('ascii') === 'GIF' && buf.length >= 10) {
    return {
      format: 'gif',
      dimensions: { width: buf.readUInt16LE(6), height: buf.readUInt16LE(8) },
    };
  }

  return { format: 'unknown' };
}

function scanBinaryMetadata(buf: Buffer): {
  c2paMarkers: string[];
  aiSignature?: string;
  claimGenerator?: string;
  digitalSourceType?: string;
} {
  const sample = buf.subarray(0, Math.min(buf.length, 512 * 1024)).toString('latin1');
  const lower = sample.toLowerCase();

  const c2paMarkers = C2PA_MARKERS.filter((m) => lower.includes(m));
  const aiSignature = AI_SOFTWARE_MARKERS.find((m) => lower.includes(m));

  let claimGenerator: string | undefined;
  const genMatch = sample.match(/claim_generator["':=\s]+([A-Za-z0-9._/\-\s]{3,60})/i);
  if (genMatch) claimGenerator = genMatch[1].trim();

  let digitalSourceType: string | undefined;
  if (lower.includes('trainedalgorithmicmedia') || lower.includes('compositewithalgorithmic')) {
    digitalSourceType = 'trainedAlgorithmicMedia';
  } else if (lower.includes('digitalcapture')) {
    digitalSourceType = 'digitalCapture';
  }

  if (!aiSignature && (lower.includes('negative prompt:') || (lower.includes('"prompt":') && lower.includes('"steps":')))) {
    return {
      c2paMarkers,
      aiSignature: 'diffusion-png-parameters',
      claimGenerator,
      digitalSourceType,
    };
  }

  return { c2paMarkers, aiSignature, claimGenerator, digitalSourceType };
}

/**
 * Calibrated image authenticity analyzer combining C2PA Content Credentials,
 * EXIF camera sensor parsing via `exifr`, and optional Sightengine GenAI detection.
 */
@Injectable()
export class ImageForensicsService {
  async analyze(input: ImageScanInput): Promise<ImageForensicsResult> {
    if (!input.imageUrl && !input.imageBase64) {
      throw new Error('Either imageUrl or imageBase64 must be provided.');
    }

    let buffer: Buffer;
    let sourceLabel: string;

    if (input.imageBase64) {
      buffer = decodeBase64Payload(input.imageBase64);
      sourceLabel = input.filename || 'uploaded-image';
    } else {
      const fetched = await safeFetchBuffer(input.imageUrl!, { maxBytes: 12 * 1024 * 1024 });
      buffer = fetched.buffer;
      sourceLabel = fetched.finalUrl;
    }

    if (buffer.byteLength < 16) {
      throw new Error('Image payload is too small or empty to inspect.');
    }

    const sha256 = crypto.createHash('sha256').update(buffer).digest('hex');
    const { format, dimensions } = detectImageFormatAndDimensions(buffer);

    let parsedExif: Record<string, any> = {};
    try {
      parsedExif =
        (await exifr.parse(buffer, {
          xmp: true,
          iptc: true,
          icc: true,
          tiff: true,
          exif: true,
          gps: true,
        })) || {};
    } catch {
      parsedExif = {};
    }

    const binScan =
      input.checkC2pa !== false
        ? scanBinaryMetadata(buffer)
        : { c2paMarkers: [], aiSignature: undefined, claimGenerator: undefined, digitalSourceType: undefined };

    const rawTagCount = Object.keys(parsedExif).length;
    const make = typeof parsedExif.Make === 'string' ? parsedExif.Make.trim() : undefined;
    const model = typeof parsedExif.Model === 'string' ? parsedExif.Model.trim() : undefined;
    const lensModel = typeof parsedExif.LensModel === 'string' ? parsedExif.LensModel.trim() : undefined;
    const software =
      typeof parsedExif.Software === 'string'
        ? parsedExif.Software.trim()
        : typeof parsedExif.CreatorTool === 'string'
          ? parsedExif.CreatorTool.trim()
          : undefined;
    const dateTimeOriginal = parsedExif.DateTimeOriginal ? String(parsedExif.DateTimeOriginal) : undefined;
    const exposureTime = typeof parsedExif.ExposureTime === 'number' ? `${parsedExif.ExposureTime}s` : undefined;
    const fNumber = typeof parsedExif.FNumber === 'number' ? parsedExif.FNumber : undefined;
    const iso = typeof parsedExif.ISO === 'number' ? parsedExif.ISO : undefined;
    const gpsPresent = parsedExif.latitude !== undefined && parsedExif.longitude !== undefined;

    const exifTextBlob = JSON.stringify(parsedExif).toLowerCase();
    const exifAiMarker = AI_SOFTWARE_MARKERS.find((m) => exifTextBlob.includes(m));
    const aiSoftwareDetected = exifAiMarker || binScan.aiSignature;

    const hasHardwareTags = Boolean(make || model || lensModel || exposureTime || fNumber || iso);
    const hasC2pa = binScan.c2paMarkers.length >= 2 || Boolean(binScan.claimGenerator);

    let c2paStatus: C2paStatus = 'UNSIGNED';
    if (hasC2pa) {
      if (binScan.digitalSourceType === 'trainedAlgorithmicMedia' || Boolean(aiSoftwareDetected)) {
        c2paStatus = 'AI_GENERATED_CREDENTIAL';
      } else if (hasHardwareTags || binScan.digitalSourceType === 'digitalCapture') {
        c2paStatus = 'VERIFIED_HARDWARE';
      } else {
        c2paStatus = 'AI_GENERATED_CREDENTIAL';
      }
    }

    // Calibrated baseline so stripped web screenshots/photos land in SUSPICIOUS_NO_PROVENANCE (36-54%)
    // rather than false-positive SYNTHETIC_IMAGE (>=68%) unless positive AI markers exist.
    const signals: string[] = [];
    let score = 34;

    if (aiSoftwareDetected) {
      score += 52;
      signals.push(`AI generator signature detected (${aiSoftwareDetected})`);
    }

    if (c2paStatus === 'VERIFIED_HARDWARE') {
      score -= 26;
      signals.push('C2PA Content Credentials confirm hardware capture');
    } else if (c2paStatus === 'AI_GENERATED_CREDENTIAL') {
      score += 44;
      signals.push('C2PA Content Credentials declare algorithmic/AI generation');
    } else if (input.checkC2pa !== false) {
      score += 6;
      signals.push('No C2PA Content Credentials manifest present (unsigned asset)');
    }

    if (hasHardwareTags) {
      score -= 24;
      signals.push(`Camera EXIF sensor tags present (${[make, model, lensModel].filter(Boolean).join(' ')})`);
    } else {
      score += 10;
      signals.push('Missing physical camera Make/Model/Exposure EXIF metadata (common in web images/screenshots)');
    }

    const dimKey = dimensions ? `${dimensions.width}x${dimensions.height}` : '';
    if (!hasHardwareTags && DIFFUSION_CANVAS_SIZES.has(dimKey)) {
      score += 14;
      signals.push(`Standard diffusion canvas dimensions (${dimKey}) without camera EXIF`);
    }

    let deepfakeScore = Math.max(2, Math.min(99, Math.round(score)));
    let engine = 'veristack-c2pa-exif-v1';

    const seUser = process.env.SIGHTENGINE_API_USER?.trim();
    const seSecret = process.env.SIGHTENGINE_API_SECRET?.trim();
    if (seUser && seSecret && input.imageUrl) {
      const seScore = await this.trySightengineImage(input.imageUrl, seUser, seSecret);
      if (seScore !== null) {
        deepfakeScore = Math.round(deepfakeScore * 0.35 + seScore * 0.65);
        engine = 'sightengine+veristack-c2pa-exif';
        signals.unshift(`Sightengine GenAI probability blended (${Math.round(seScore)}%)`);
      }
    }

    const verdict: ImageVerdict =
      deepfakeScore >= 68
        ? 'SYNTHETIC_IMAGE'
        : deepfakeScore >= 36
          ? 'SUSPICIOUS_NO_PROVENANCE'
          : 'AUTHENTIC_CAPTURE';

    const confidence =
      aiSoftwareDetected || c2paStatus !== 'UNSIGNED' || hasHardwareTags ? 'HIGH' : 'MEDIUM';

    return {
      tool: 'inspect_image_authenticity',
      verdict,
      deepfakeScore,
      confidence,
      sourceLabel,
      format,
      byteSize: buffer.byteLength,
      ...(dimensions ? { dimensions } : {}),
      c2paStatus,
      c2paDetails: {
        checked: input.checkC2pa !== false,
        hasManifest: hasC2pa,
        markersFound: binScan.c2paMarkers,
        ...(binScan.claimGenerator ? { claimGenerator: binScan.claimGenerator } : {}),
        ...(binScan.digitalSourceType ? { digitalSourceType: binScan.digitalSourceType } : {}),
      },
      exifSummary: {
        hasExif: rawTagCount > 0,
        ...(make ? { make } : {}),
        ...(model ? { model } : {}),
        ...(lensModel ? { lensModel } : {}),
        ...(software ? { software } : {}),
        ...(dateTimeOriginal ? { dateTimeOriginal } : {}),
        ...(exposureTime ? { exposureTime } : {}),
        ...(fNumber !== undefined ? { fNumber } : {}),
        ...(iso !== undefined ? { iso } : {}),
        gpsPresent,
        rawTagCount,
        ...(aiSoftwareDetected ? { aiSoftwareDetected } : {}),
      },
      signals,
      sha256,
      analyzedAt: new Date().toISOString(),
      engine,
    };
  }

  private async trySightengineImage(
    imageUrl: string,
    apiUser: string,
    apiSecret: string,
  ): Promise<number | null> {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 6000);
    try {
      const params = new URLSearchParams({
        models: 'genai',
        api_user: apiUser,
        api_secret: apiSecret,
        url: imageUrl,
      });
      const resp = await fetch(`https://api.sightengine.com/1.0/check.json?${params.toString()}`, {
        method: 'GET',
        signal: controller.signal,
      });
      if (!resp.ok) return null;
      const data = (await resp.json()) as { type?: { ai_generated?: number } };
      if (typeof data?.type?.ai_generated === 'number') {
        return Math.max(0, Math.min(100, data.type.ai_generated * 100));
      }
      return null;
    } catch {
      return null;
    } finally {
      clearTimeout(timer);
    }
  }
}
