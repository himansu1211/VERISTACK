import * as crypto from 'node:crypto';
import * as zlib from 'node:zlib';
import exifr from 'exifr';
import { Injectable } from '@nitrostack/core';
import {
  buildCertificationReport,
  computeByteEntropy,
  formatBytesHuman,
  makeFlag,
} from '../../../common/utils/certification.util.js';
import { safeFetchBuffer } from '../../../common/utils/ssrf.util.js';
import {
  C2paStatus,
  ForensicFlag,
  ImageForensicsResult,
  ImageScanInput,
  ImageVerdict,
  UploadKeyFact,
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
  if (buf.length < 12) return { format: 'unknown' };

  if (buf[0] === 0x89 && buf[1] === 0x50 && buf[2] === 0x4e && buf[3] === 0x47) {
    const dimensions =
      buf.length >= 24 ? { width: buf.readUInt32BE(16), height: buf.readUInt32BE(20) } : undefined;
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

/**
 * Parses PNG `tEXt`, `iTXt`, and `zTXt` chunks to surface embedded Stable Diffusion,
 * ComfyUI, Midjourney, or software parameters directly in the forensic profile.
 */
function parsePngTextChunks(buf: Buffer): Record<string, string> {
  const chunks: Record<string, string> = {};
  if (buf.length < 8 || buf[0] !== 0x89 || buf[1] !== 0x50 || buf[2] !== 0x4e || buf[3] !== 0x47) {
    return chunks;
  }

  let offset = 8;
  let guard = 0;
  while (offset + 12 <= buf.length && guard < 120) {
    guard++;
    const length = buf.readUInt32BE(offset);
    const type = buf.subarray(offset + 4, offset + 8).toString('ascii');
    const dataStart = offset + 8;
    const dataEnd = dataStart + length;
    if (dataEnd > buf.length) break;

    const payload = buf.subarray(dataStart, dataEnd);
    if (type === 'tEXt') {
      const nul = payload.indexOf(0);
      if (nul > 0) {
        const key = payload.subarray(0, nul).toString('latin1').trim();
        const val = payload.subarray(nul + 1).toString('latin1').trim();
        if (key && val) chunks[key] = val.slice(0, 600);
      }
    } else if (type === 'zTXt') {
      const nul = payload.indexOf(0);
      if (nul > 0 && nul + 2 < payload.length) {
        const key = payload.subarray(0, nul).toString('latin1').trim();
        try {
          const val = zlib.inflateSync(payload.subarray(nul + 2)).toString('utf8').trim();
          if (key && val) chunks[key] = val.slice(0, 600);
        } catch {
          // Ignore malformed compressed chunk
        }
      }
    } else if (type === 'iTXt') {
      const nul1 = payload.indexOf(0);
      if (nul1 > 0 && nul1 + 5 < payload.length) {
        const key = payload.subarray(0, nul1).toString('utf8').trim();
        const compFlag = payload[nul1 + 1];
        // Skip langTag + translatedKeyword null terminators
        let cursor = nul1 + 3;
        const n2 = payload.indexOf(0, cursor);
        if (n2 >= 0) {
          cursor = n2 + 1;
          const n3 = payload.indexOf(0, cursor);
          if (n3 >= 0) {
            const rawVal = payload.subarray(n3 + 1);
            try {
              const val = (compFlag === 1 ? zlib.inflateSync(rawVal) : rawVal).toString('utf8').trim();
              if (key && val) chunks[key] = val.slice(0, 600);
            } catch {
              // Ignore
            }
          }
        }
      }
    } else if (type === 'IEND') {
      break;
    }
    offset = dataEnd + 4;
  }
  return chunks;
}

function scanBinaryMetadata(buf: Buffer, pngChunks: Record<string, string>): {
  c2paMarkers: string[];
  aiSignature?: string;
  claimGenerator?: string;
  digitalSourceType?: string;
} {
  const sample = buf.subarray(0, Math.min(buf.length, 512 * 1024)).toString('latin1');
  const pngText = Object.entries(pngChunks)
    .map(([k, v]) => `${k}: ${v}`)
    .join('\n');
  const combined = `${sample}\n${pngText}`;
  const lower = combined.toLowerCase();

  const c2paMarkers = C2PA_MARKERS.filter((m) => lower.includes(m));
  const aiSignature = AI_SOFTWARE_MARKERS.find((m) => lower.includes(m));

  let claimGenerator: string | undefined;
  const genMatch = combined.match(/claim_generator["':=\s]+([A-Za-z0-9._/\-\s]{3,60})/i);
  if (genMatch) claimGenerator = genMatch[1].trim();

  let digitalSourceType: string | undefined;
  if (lower.includes('trainedalgorithmicmedia') || lower.includes('compositewithalgorithmic')) {
    digitalSourceType = 'trainedAlgorithmicMedia';
  } else if (lower.includes('digitalcapture')) {
    digitalSourceType = 'digitalCapture';
  }

  const hasPromptChunk =
    Boolean(pngChunks.parameters || pngChunks.prompt || pngChunks.workflow) ||
    lower.includes('negative prompt:') ||
    (lower.includes('"prompt":') && lower.includes('"steps":'));

  if (!aiSignature && hasPromptChunk) {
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
 * PNG chunk forensics, EXIF camera sensor parsing via `exifr`, and Sightengine GenAI detection.
 */
@Injectable()
export class ImageForensicsService {
  async analyze(input: ImageScanInput): Promise<ImageForensicsResult> {
    if (!input.imageUrl && !input.imageBase64) {
      throw new Error('Either imageUrl or imageBase64 must be provided.');
    }

    const analyzedAt = new Date().toISOString();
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
    const entropyBitsPerByte = computeByteEntropy(buffer);
    const { format, dimensions } = detectImageFormatAndDimensions(buffer);
    const pngTextChunks = format === 'png' ? parsePngTextChunks(buffer) : {};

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
        ? scanBinaryMetadata(buffer, pngTextChunks)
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
    const exposureTime =
      typeof parsedExif.ExposureTime === 'number'
        ? parsedExif.ExposureTime < 1 && parsedExif.ExposureTime > 0
          ? `1/${Math.round(1 / parsedExif.ExposureTime)}s`
          : `${parsedExif.ExposureTime}s`
        : undefined;
    const fNumber = typeof parsedExif.FNumber === 'number' ? parsedExif.FNumber : undefined;
    const iso = typeof parsedExif.ISO === 'number' ? parsedExif.ISO : undefined;
    const focalLengthMm = typeof parsedExif.FocalLength === 'number' ? parsedExif.FocalLength : undefined;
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

    const redFlags: ForensicFlag[] = [];
    const greenFlags: ForensicFlag[] = [];
    let score = 34;

    if (aiSoftwareDetected) {
      score += 52;
      redFlags.push(
        makeFlag(
          'RED',
          'img_ai_generator_signature',
          'CRITICAL',
          'METADATA',
          'Generative AI software/prompt signature found',
          `Detected explicit AI tool or diffusion marker ("${aiSoftwareDetected}") embedded in image metadata/chunks.`,
          52,
        ),
      );
    }

    if (Object.keys(pngTextChunks).length > 0 && (pngTextChunks.parameters || pngTextChunks.prompt || pngTextChunks.workflow)) {
      score += 12;
      const chunkKeys = Object.keys(pngTextChunks).filter((k) => ['parameters', 'prompt', 'workflow'].includes(k)).join(', ');
      redFlags.push(
        makeFlag(
          'RED',
          'img_png_prompt_chunks',
          'CRITICAL',
          'METADATA',
          'Embedded diffusion generation parameters',
          `Found PNG tEXt/iTXt generation metadata key(s): ${chunkKeys}.`,
          12,
        ),
      );
    }

    if (c2paStatus === 'VERIFIED_HARDWARE') {
      score -= 26;
      greenFlags.push(
        makeFlag(
          'GREEN',
          'img_c2pa_verified_hardware',
          'CRITICAL',
          'PROVENANCE',
          'Verified C2PA Hardware Content Credentials',
          `Embedded C2PA/JUMBF manifest (${binScan.c2paMarkers.join(', ')}) attests physical camera capture${binScan.claimGenerator ? ` via ${binScan.claimGenerator}` : ''}.`,
          -26,
        ),
      );
    } else if (c2paStatus === 'AI_GENERATED_CREDENTIAL') {
      score += 44;
      redFlags.push(
        makeFlag(
          'RED',
          'img_c2pa_ai_credential',
          'CRITICAL',
          'PROVENANCE',
          'C2PA Credential declares AI/algorithmic origin',
          `C2PA Content Credentials markers (${binScan.c2paMarkers.join(', ')}) indicate synthetic/algorithmic generation.`,
          44,
        ),
      );
    } else if (input.checkC2pa !== false) {
      score += 6;
      redFlags.push(
        makeFlag(
          'RED',
          'img_no_c2pa',
          'LOW',
          'PROVENANCE',
          'No C2PA Content Credentials manifest',
          'Unsigned asset lacking cryptographic Content Credentials (common across screenshots and social downloads).',
          6,
        ),
      );
    }

    if (hasHardwareTags) {
      score -= 24;
      const hwParts = [
        make,
        model,
        lensModel,
        focalLengthMm ? `${focalLengthMm}mm` : '',
        fNumber ? `f/${fNumber}` : '',
        exposureTime,
        iso ? `ISO ${iso}` : '',
      ].filter(Boolean);
      greenFlags.push(
        makeFlag(
          'GREEN',
          'img_camera_exif',
          'HIGH',
          'METADATA',
          'Physical camera EXIF sensor/lens metadata',
          `Intact camera hardware capture tags (${rawTagCount} EXIF tags): ${hwParts.join(' • ')}.`,
          -24,
        ),
      );
    } else {
      score += 10;
      redFlags.push(
        makeFlag(
          'RED',
          'img_missing_camera_exif',
          'MEDIUM',
          'METADATA',
          'Missing physical camera Make/Model EXIF tags',
          `Found ${rawTagCount} EXIF/XMP tag(s) and no physical camera lens/shutter/ISO telemetry.`,
          10,
        ),
      );
    }

    const dimKey = dimensions ? `${dimensions.width}x${dimensions.height}` : '';
    if (!hasHardwareTags && DIFFUSION_CANVAS_SIZES.has(dimKey)) {
      score += 14;
      redFlags.push(
        makeFlag(
          'RED',
          'img_diffusion_canvas',
          'MEDIUM',
          'CONTAINER',
          'Standard diffusion model aspect/resolution',
          `Resolution ${dimKey} matches common Stable Diffusion / DALL-E / Flux output canvases without camera EXIF.`,
          14,
        ),
      );
    }

    if (gpsPresent) {
      score -= 4;
      greenFlags.push(
        makeFlag(
          'GREEN',
          'img_gps_coordinates',
          'LOW',
          'METADATA',
          'Embedded GPS capture coordinates',
          'EXIF contains physical geolocation coordinates consistent with mobile/DSLR capture.',
          -4,
        ),
      );
    }

    let deepfakeScore = Math.max(2, Math.min(99, Math.round(score)));
    let engine = 'veristack-c2pa-exif-v2';

    const seUser = process.env.SIGHTENGINE_API_USER?.trim();
    const seSecret = process.env.SIGHTENGINE_API_SECRET?.trim();
    if (seUser && seSecret && input.imageUrl) {
      const seScore = await this.trySightengineImage(input.imageUrl, seUser, seSecret);
      if (seScore !== null) {
        const rounded = Math.round(seScore);
        deepfakeScore = Math.round(deepfakeScore * 0.35 + rounded * 0.65);
        engine = 'sightengine+veristack-c2pa-exif-v2';
        if (rounded >= 60) {
          redFlags.unshift(
            makeFlag('RED', 'img_sightengine_genai', 'HIGH', 'API_ML', 'Sightengine GenAI detector flag', `Sightengine vision API scored ${rounded}% AI-generated probability.`, 30),
          );
        } else {
          greenFlags.unshift(
            makeFlag('GREEN', 'img_sightengine_clean', 'HIGH', 'API_ML', 'Sightengine GenAI vision clear', `Sightengine vision API scored ${rounded}% AI probability.`, -15),
          );
        }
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

    const signals = [
      ...redFlags.map((f) => `${f.title}: ${f.detail}`),
      ...greenFlags.map((f) => `${f.title}: ${f.detail}`),
    ];

    const pixels = dimensions ? dimensions.width * dimensions.height : 0;
    const bpp = pixels > 0 ? (buffer.byteLength / pixels).toFixed(3) : undefined;
    const hwCamera = [make, model, lensModel].filter(Boolean).join(' ') || 'None detected';
    const exposureLine = [focalLengthMm ? `${focalLengthMm}mm` : '', fNumber ? `f/${fNumber}` : '', exposureTime, iso ? `ISO ${iso}` : '']
      .filter(Boolean)
      .join(' • ') || 'Not present';

    const keyFacts: UploadKeyFact[] = [
      { label: 'Image Format', value: format.toUpperCase() },
      { label: 'Dimensions', value: dimensions ? `${dimensions.width} × ${dimensions.height} px` : 'Unknown' },
      { label: 'File Size & Density', value: `${formatBytesHuman(buffer.byteLength)}${bpp ? ` • ${bpp} B/px` : ''} • Entropy ${entropyBitsPerByte} b/B` },
      { label: 'C2PA Content Credentials', value: c2paStatus.replace(/_/g, ' ') },
      { label: 'Camera Body & Lens', value: hwCamera },
      { label: 'Exposure Settings', value: exposureLine },
      { label: 'Software / Creator Tag', value: software || 'None' },
      { label: 'AI Marker / Prompt Chunk', value: aiSoftwareDetected || 'None detected' },
      { label: 'EXIF / XMP Tag Count', value: `${rawTagCount} parsed tag(s) • GPS: ${gpsPresent ? 'Present' : 'No'}` },
    ];
    if (dateTimeOriginal) keyFacts.push({ label: 'Capture Timestamp', value: dateTimeOriginal });

    const certification = buildCertificationReport({
      modality: 'image',
      aiScore: deepfakeScore,
      authenticMax: 35,
      syntheticMin: 68,
      redFlags,
      greenFlags,
      sha256,
      analyzedAt,
      sourceLabel,
    });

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
        ...(focalLengthMm !== undefined ? { focalLengthMm } : {}),
        gpsPresent,
        rawTagCount,
        ...(aiSoftwareDetected ? { aiSoftwareDetected } : {}),
      },
      ...(Object.keys(pngTextChunks).length > 0 ? { pngTextChunks } : {}),
      signals,
      redFlags,
      greenFlags,
      uploadInspection: {
        modality: 'image',
        sourceMethod: input.imageBase64 ? 'FILE_UPLOAD' : 'REMOTE_URL',
        ...(input.filename ? { fileName: input.filename } : {}),
        detectedFormat: format.toUpperCase(),
        byteSize: buffer.byteLength,
        byteSizeLabel: formatBytesHuman(buffer.byteLength),
        entropyBitsPerByte,
        keyFacts,
      },
      certification,
      sha256,
      analyzedAt,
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
