import * as crypto from 'node:crypto';
import * as zlib from 'node:zlib';
import { Injectable } from '@nitrostack/core';
import { redactPii } from '../../../common/utils/pii.util.js';
import {
  DocForensicsResult,
  DocScanInput,
  DocSentenceReport,
  DocVerdict,
} from '../schemas/forensics.schema.js';

const AI_CLICHE_PHRASES = [
  'in conclusion',
  'it is important to note',
  'delve into',
  'moreover',
  'furthermore',
  'testament to',
  'rich tapestry',
  "in today's fast-paced",
  'underscore the importance',
  'pivotal role',
  'comprehensive overview',
  'multifaceted',
  'navigating the complexities',
  'notably',
  'additionally',
  'in summary',
  'plays a crucial role',
  'leverage',
];

const SYNTHETIC_DOC_PRODUCERS = [
  'headlesschrome',
  'puppeteer',
  'playwright',
  'wkhtmltopdf',
  'reportlab',
  'pandoc',
  'weasyprint',
  'fpdf',
  'pdfkit',
  'python-docx',
  'chatgpt',
  'openai',
  'claude',
];

function decodeBase64Payload(raw: string): Buffer {
  const match = raw.match(/^data:([^;]+);base64,(.+)$/);
  return Buffer.from(match ? match[2] : raw, 'base64');
}

function decodeXmlEntities(xml: string): string {
  return xml
    .replace(/&amp;/g, '&')
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&quot;/g, '"')
    .replace(/&apos;/g, "'");
}

/**
 * Pure-Node ZIP central directory reader for extracting `word/document.xml` and
 * `docProps` metadata from uploaded `.docx` Word files without external deps.
 */
function extractDocxInfo(buffer: Buffer): {
  metadata: Record<string, string>;
  extractedText: string;
} {
  const metadata: Record<string, string> = { Format: 'DOCX (OpenXML)' };
  const entries = new Map<string, Buffer>();

  // Locate End of Central Directory (PK\x05\x06)
  let eocdOffset = -1;
  const searchStart = Math.max(0, buffer.length - 65557);
  for (let i = buffer.length - 22; i >= searchStart; i--) {
    if (buffer.readUInt32LE(i) === 0x06054b50) {
      eocdOffset = i;
      break;
    }
  }

  if (eocdOffset !== -1) {
    const cdOffset = buffer.readUInt32LE(eocdOffset + 16);
    const totalEntries = buffer.readUInt16LE(eocdOffset + 10);
    let ptr = cdOffset;

    for (let n = 0; n < totalEntries && ptr + 46 <= buffer.length; n++) {
      if (buffer.readUInt32LE(ptr) !== 0x02014b50) break;
      const method = buffer.readUInt16LE(ptr + 10);
      const compSize = buffer.readUInt32LE(ptr + 20);
      const nameLen = buffer.readUInt16LE(ptr + 28);
      const extraLen = buffer.readUInt16LE(ptr + 30);
      const commentLen = buffer.readUInt16LE(ptr + 32);
      const localHeaderOffset = buffer.readUInt32LE(ptr + 42);
      const name = buffer.subarray(ptr + 46, ptr + 46 + nameLen).toString('utf8');
      ptr += 46 + nameLen + extraLen + commentLen;

      if (
        name === 'word/document.xml' ||
        name === 'docProps/app.xml' ||
        name === 'docProps/core.xml'
      ) {
        if (localHeaderOffset + 30 <= buffer.length && buffer.readUInt32LE(localHeaderOffset) === 0x04034b50) {
          const lhNameLen = buffer.readUInt16LE(localHeaderOffset + 26);
          const lhExtraLen = buffer.readUInt16LE(localHeaderOffset + 28);
          const dataStart = localHeaderOffset + 30 + lhNameLen + lhExtraLen;
          const compressed = buffer.subarray(dataStart, dataStart + compSize);
          try {
            const content = method === 0 ? compressed : method === 8 ? zlib.inflateRawSync(compressed) : null;
            if (content) entries.set(name, content);
          } catch {
            // Skip malformed ZIP entry
          }
        }
      }
    }
  }

  const appXml = entries.get('docProps/app.xml')?.toString('utf8') || '';
  const appMatch = appXml.match(/<Application>([^<]+)<\/Application>/);
  if (appMatch) metadata.Producer = decodeXmlEntities(appMatch[1].trim());

  const coreXml = entries.get('docProps/core.xml')?.toString('utf8') || '';
  const creatorMatch = coreXml.match(/<dc:creator>([^<]+)<\/dc:creator>/);
  if (creatorMatch) metadata.Author = decodeXmlEntities(creatorMatch[1].trim());

  const docXml = entries.get('word/document.xml')?.toString('utf8') || '';
  const paragraphs = docXml
    .replace(/<\/w:p>/g, '\n')
    .replace(/<[^>]+>/g, ' ')
    .replace(/[ \t]+/g, ' ')
    .replace(/\n\s+/g, '\n')
    .trim();

  return { metadata, extractedText: decodeXmlEntities(paragraphs) };
}

function extractPdfInfo(buffer: Buffer): {
  metadata: Record<string, string>;
  extractedText: string;
} {
  const latin1 = buffer.toString('latin1');
  const metadata: Record<string, string> = {};

  const versionMatch = latin1.match(/%PDF-(\d+\.\d+)/);
  if (versionMatch) {
    metadata.PDFVersion = versionMatch[1];
  }

  for (const tag of ['Producer', 'Creator', 'Author', 'Title', 'CreationDate', 'ModDate']) {
    const rx = new RegExp(`/${tag}\\s*\\(([^)]{1,240})\\)`);
    const found = latin1.match(rx);
    if (found && found[1]) {
      metadata[tag] = found[1].replace(/\\([()\\])/g, '$1').trim();
    }
  }

  const fontMatches = Array.from(latin1.matchAll(/\/(?:BaseFont|FontName)\s*\/([A-Za-z0-9_+,-]{2,80})/g))
    .map((m) => m[1])
    .filter((v, i, arr) => arr.indexOf(v) === i);
  if (fontMatches.length > 0) {
    metadata.EmbeddedFonts = fontMatches.slice(0, 10).join(', ');
  }

  const textChunks: string[] = [];
  for (const m of latin1.matchAll(/\(([^()\\]{3,300})\)\s*(?:Tj|'|")/g)) {
    const cleaned = m[1].replace(/[^\x20-\x7E\n]/g, ' ').replace(/\s+/g, ' ').trim();
    if (cleaned.length >= 3) textChunks.push(cleaned);
  }
  for (const m of latin1.matchAll(/\[((?:\([^)]{1,200}\)|-?\d+(?:\.\d+)?|\s)+)\]\s*TJ/g)) {
    const inner = Array.from(m[1].matchAll(/\(([^()\\]{1,200})\)/g))
      .map((sub) => sub[1])
      .join('');
    const cleaned = inner.replace(/[^\x20-\x7E\n]/g, ' ').replace(/\s+/g, ' ').trim();
    if (cleaned.length >= 3) textChunks.push(cleaned);
  }

  let extractedText = textChunks.join(' ').replace(/\s+/g, ' ').trim();
  if (extractedText.length < 40) {
    const fallbackStrings = latin1
      .replace(/[^\x20-\x7E\n]/g, ' ')
      .split(/\s{3,}/)
      .filter((s) => /[a-zA-Z]{3,}\s+[a-zA-Z]{3,}/.test(s) && !s.startsWith('obj') && !s.includes('endobj'));
    extractedText = fallbackStrings.join(' ').replace(/\s+/g, ' ').trim();
  }

  return { metadata, extractedText };
}

function splitSentences(text: string): string[] {
  return text
    .split(/(?<=[.!?])\s+|\n+/)
    .map((s) => s.trim())
    .filter((s) => s.length > 0);
}

/**
 * Deterministic document, PDF, and DOCX forensic analyzer with optional Sapling AI upgrade.
 */
@Injectable()
export class DocForensicsService {
  async analyze(input: DocScanInput & { __piiRedactedCount?: number }): Promise<DocForensicsResult> {
    let rawText = input.text?.trim() || '';
    let sourceType: DocForensicsResult['sourceType'] = 'text';
    let mergedMetadata: Record<string, string> = { ...(input.pdfMetadata || {}) };
    let hashInput: Buffer | string = rawText;
    let piiRedactedCount = input.__piiRedactedCount || 0;

    if (input.fileBase64) {
      const fileBuffer = decodeBase64Payload(input.fileBase64);
      hashInput = fileBuffer;
      const lowerName = (input.filename || '').toLowerCase();
      const isPdf =
        fileBuffer.subarray(0, 5).toString('latin1') === '%PDF-' ||
        input.mimeType === 'application/pdf' ||
        lowerName.endsWith('.pdf');
      const isDocx =
        (fileBuffer.length >= 4 && fileBuffer.readUInt32LE(0) === 0x04034b50 && lowerName.endsWith('.docx')) ||
        input.mimeType === 'application/vnd.openxmlformats-officedocument.wordprocessingml.document';

      if (isPdf) {
        sourceType = 'pdf';
        const pdfInfo = extractPdfInfo(fileBuffer);
        mergedMetadata = { ...pdfInfo.metadata, ...mergedMetadata };
        if (!rawText) rawText = pdfInfo.extractedText;
      } else if (isDocx) {
        sourceType = 'file';
        const docxInfo = extractDocxInfo(fileBuffer);
        mergedMetadata = { ...docxInfo.metadata, ...mergedMetadata };
        if (!rawText) rawText = docxInfo.extractedText;
      } else {
        sourceType = 'file';
        if (!rawText) {
          const decoded = fileBuffer.toString('utf8');
          rawText = lowerName.endsWith('.html')
            ? decoded.replace(/<[^>]+>/g, ' ').replace(/\s+/g, ' ').trim()
            : decoded.trim();
        }
      }
    }

    const scrubbed = redactPii(rawText);
    rawText = scrubbed.sanitized;
    piiRedactedCount += scrubbed.redactions;

    if (!rawText || rawText.length < 50) {
      if (sourceType === 'pdf' && rawText.length >= 10) {
        // Short extracted PDF still gets metadata analysis
      } else {
        throw new Error('Document text must be at least 50 characters (or upload a readable PDF, DOCX, or text file).');
      }
    }

    const sha256 = crypto.createHash('sha256').update(hashInput).digest('hex');

    const sentences = splitSentences(rawText);
    const words = rawText.toLowerCase().match(/[a-z0-9']+/g) || [];
    const wordCount = words.length;
    const uniqueWords = new Set(words);
    const lexicalDiversity = Number((uniqueWords.size / Math.max(1, wordCount)).toFixed(3));

    const sentenceWordCounts = sentences.map((s) => (s.match(/[a-zA-Z0-9']+/g) || []).length);
    const avgSentenceLength = Number(
      (sentenceWordCounts.reduce((a, b) => a + b, 0) / Math.max(1, sentenceWordCounts.length)).toFixed(2),
    );
    const variance =
      sentenceWordCounts.reduce((sum, len) => sum + (len - avgSentenceLength) ** 2, 0) /
      Math.max(1, sentenceWordCounts.length);
    const sentenceLengthStdDev = Number(Math.sqrt(variance).toFixed(2));
    const burstiness = Number((sentenceLengthStdDev / Math.max(1, avgSentenceLength)).toFixed(3));

    let totalCliches = 0;
    const sentenceReports: DocSentenceReport[] = sentences.map((sentence, index) => {
      const lower = sentence.toLowerCase();
      const sWords = (sentence.match(/[a-zA-Z0-9']+/g) || []).length;
      const matchedCliches = AI_CLICHE_PHRASES.filter((phrase) => lower.includes(phrase));
      totalCliches += matchedCliches.length;

      let score = 26;
      const reasons: string[] = [];

      if (matchedCliches.length > 0) {
        score += Math.min(50, matchedCliches.length * 28);
        reasons.push(`LLM transition phrase: "${matchedCliches[0]}"`);
      }

      if (sWords >= 14 && sWords <= 24 && Math.abs(sWords - avgSentenceLength) <= 4) {
        score += 18;
        reasons.push('Uniform LLM sentence cadence');
      } else if (sWords <= 6 || sWords >= 34) {
        score -= 10;
        reasons.push('High human burstiness variance');
      }

      if (/\b(?:firstly|secondly|moreover|furthermore|additionally|ultimately)\b/i.test(sentence)) {
        score += 14;
        if (reasons.length === 0) reasons.push('Structured enumeration discourse marker');
      }

      return {
        index,
        text: sentence,
        wordCount: sWords,
        aiProbability: Math.max(2, Math.min(98, Math.round(score))),
        ...(reasons.length > 0 ? { reason: reasons.join('; ') } : {}),
      };
    });

    const signals: string[] = [];
    let deterministicScore = 28;

    if (sentences.length >= 3 && burstiness < 0.32) {
      deterministicScore += 22;
      signals.push(`Low sentence-length burstiness (CV=${burstiness})`);
    } else if (burstiness >= 0.48) {
      deterministicScore -= 14;
      signals.push(`Natural human sentence burstiness (CV=${burstiness})`);
    }

    if (totalCliches > 0) {
      deterministicScore += Math.min(34, totalCliches * 13);
      signals.push(`AI transition clichés detected (${totalCliches} hits)`);
    }

    if (wordCount >= 40 && lexicalDiversity < 0.56) {
      deterministicScore += 12;
      signals.push(`Repetitive lexical diversity (TTR=${lexicalDiversity})`);
    } else if (lexicalDiversity >= 0.72) {
      deterministicScore -= 8;
      signals.push(`High lexical richness (TTR=${lexicalDiversity})`);
    }

    const producerStr = `${mergedMetadata.Producer || ''} ${mergedMetadata.Creator || ''}`.toLowerCase();
    if (producerStr.trim()) {
      const matchedSynthProducer = SYNTHETIC_DOC_PRODUCERS.find((p) => producerStr.includes(p));
      if (matchedSynthProducer) {
        deterministicScore += 14;
        signals.push(`Automated generator metadata detected (${matchedSynthProducer})`);
      } else {
        signals.push(`Document Producer: ${mergedMetadata.Producer || mergedMetadata.Creator}`);
      }
    } else if (sourceType === 'pdf') {
      deterministicScore += 8;
      signals.push('PDF missing Producer/Creator provenance metadata');
    }

    const avgSentenceScore =
      sentenceReports.reduce((s, r) => s + r.aiProbability, 0) / Math.max(1, sentenceReports.length);
    let overallAiScore = Math.max(
      2,
      Math.min(98, Math.round(deterministicScore * 0.6 + avgSentenceScore * 0.4)),
    );
    let engine = 'veristack-stylometry-v1';

    const saplingKey = process.env.SAPLING_API_KEY?.trim();
    if (saplingKey) {
      const saplingScore = await this.trySaplingApi(rawText, saplingKey);
      if (saplingScore !== null) {
        overallAiScore = Math.round(overallAiScore * 0.35 + saplingScore * 0.65);
        engine = 'sapling+veristack-stylometry';
        signals.unshift(`Sapling API score blended (${Math.round(saplingScore)}%)`);
      }
    }

    const verdict: DocVerdict =
      overallAiScore >= 68
        ? 'AI_GENERATED'
        : overallAiScore >= 36
          ? 'AI_ASSISTED'
          : 'HUMAN_AUTHORED';

    const confidence =
      wordCount >= 80 && (overallAiScore >= 72 || overallAiScore <= 25)
        ? 'HIGH'
        : wordCount >= 30
          ? 'MEDIUM'
          : 'LOW';

    if (signals.length === 0) {
      signals.push('Nominal prose stylometry profile');
    }

    return {
      tool: 'inspect_document_authenticity',
      verdict,
      overallAiScore,
      confidence,
      ...(input.filename ? { filename: input.filename } : {}),
      sourceType,
      signals,
      pdfMetadata: mergedMetadata,
      metrics: {
        wordCount,
        sentenceCount: sentences.length,
        avgSentenceLength,
        sentenceLengthStdDev,
        burstiness,
        lexicalDiversity,
        clicheCount: totalCliches,
      },
      sentences: sentenceReports,
      extractedTextPreview: rawText.slice(0, 400),
      sha256,
      analyzedAt: new Date().toISOString(),
      engine,
      ...(piiRedactedCount > 0 ? { piiRedactedCount } : {}),
    };
  }

  private async trySaplingApi(text: string, key: string): Promise<number | null> {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 5000);
    try {
      const resp = await fetch('https://api.sapling.ai/api/v1/aidetect', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ key, text: text.slice(0, 8000) }),
        signal: controller.signal,
      });
      if (!resp.ok) return null;
      const data = (await resp.json()) as { score?: number };
      if (typeof data.score === 'number') {
        return Math.max(0, Math.min(100, data.score * 100));
      }
      return null;
    } catch {
      return null;
    } finally {
      clearTimeout(timer);
    }
  }
}
