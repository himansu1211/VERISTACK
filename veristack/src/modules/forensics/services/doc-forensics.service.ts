import * as crypto from 'node:crypto';
import * as zlib from 'node:zlib';
import { Injectable } from '@nitrostack/core';
import {
  buildCertificationReport,
  computeByteEntropy,
  formatBytesHuman,
  makeFlag,
} from '../../../common/utils/certification.util.js';
import { redactPii } from '../../../common/utils/pii.util.js';
import {
  DocForensicsResult,
  DocScanInput,
  DocSentenceReport,
  DocVerdict,
  ForensicFlag,
  UploadKeyFact,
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
  'ever-evolving landscape',
  'actionable insights',
  'seamless integration',
  'foster innovation',
  'sustainable scalability',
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

const HUMAN_VOICE_MARKERS =
  /\b(?:honestly|actually|anyway|basically|i'd|i've|we've|didn't|wasn't|couldn't|shouldn't|wouldn't|don't|can't|won't|let's|gonna|kinda)\b/i;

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

function extractPdfTextTokens(rawStreamText: string): string[] {
  const chunks: string[] = [];
  for (const m of rawStreamText.matchAll(/\(([^()\\]{3,300})\)\s*(?:Tj|'|")/g)) {
    const cleaned = m[1].replace(/[^\x20-\x7E\n]/g, ' ').replace(/\s+/g, ' ').trim();
    if (cleaned.length >= 3) chunks.push(cleaned);
  }
  for (const m of rawStreamText.matchAll(/\[((?:\([^)]{1,200}\)|-?\d+(?:\.\d+)?|\s)+)\]\s*TJ/g)) {
    const inner = Array.from(m[1].matchAll(/\(([^()\\]{1,200})\)/g))
      .map((sub) => sub[1])
      .join('');
    const cleaned = inner.replace(/[^\x20-\x7E\n]/g, ' ').replace(/\s+/g, ' ').trim();
    if (cleaned.length >= 3) chunks.push(cleaned);
  }
  return chunks;
}

/**
 * Pure-Node ZIP central directory reader for `.docx` files (`word/document.xml` & `docProps`).
 */
function extractDocxInfo(buffer: Buffer): {
  metadata: Record<string, string>;
  extractedText: string;
} {
  const metadata: Record<string, string> = { Format: 'DOCX (OpenXML)' };
  const entries = new Map<string, Buffer>();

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
            // Skip corrupted entry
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
  const titleMatch = coreXml.match(/<dc:title>([^<]+)<\/dc:title>/);
  if (titleMatch) metadata.Title = decodeXmlEntities(titleMatch[1].trim());

  const docXml = entries.get('word/document.xml')?.toString('utf8') || '';
  const pCount = (docXml.match(/<w:p\b/g) || []).length;
  if (pCount > 0) metadata.Paragraphs = String(pCount);

  const paragraphs = docXml
    .replace(/<\/w:p>/g, '\n')
    .replace(/<[^>]+>/g, ' ')
    .replace(/[ \t]+/g, ' ')
    .replace(/\n\s+/g, '\n')
    .trim();

  return { metadata, extractedText: decodeXmlEntities(paragraphs) };
}

/**
 * Pure-Node PDF metadata & stream extractor supporting both plain and FlateDecode streams.
 */
function extractPdfInfo(buffer: Buffer): {
  metadata: Record<string, string>;
  extractedText: string;
} {
  const latin1 = buffer.toString('latin1');
  const metadata: Record<string, string> = {};

  const versionMatch = latin1.match(/%PDF-(\d+\.\d+)/);
  if (versionMatch) metadata.PDFVersion = versionMatch[1];

  const pageMatches = latin1.match(/\/Type\s*\/Page\b(?!s)/g);
  if (pageMatches && pageMatches.length > 0) metadata.Pages = String(pageMatches.length);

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

  const textChunks = extractPdfTextTokens(latin1);

  // Decompress FlateDecode PDF streams for real-world PDFs exported from Word/Chrome/Docs
  let searchPos = 0;
  let inflatedStreams = 0;
  while (inflatedStreams < 40) {
    const streamIdx = buffer.indexOf('stream', searchPos);
    if (streamIdx === -1) break;
    let dataStart = streamIdx + 6;
    if (buffer[dataStart] === 0x0d && buffer[dataStart + 1] === 0x0a) dataStart += 2;
    else if (buffer[dataStart] === 0x0a) dataStart += 1;

    const endIdx = buffer.indexOf('endstream', dataStart);
    if (endIdx === -1) break;
    searchPos = endIdx + 9;

    const rawSlice = buffer.subarray(dataStart, endIdx);
    if (rawSlice.length >= 8 && rawSlice.length <= 2 * 1024 * 1024) {
      try {
        const inflated = zlib.inflateSync(rawSlice).toString('latin1');
        const decompressedTokens = extractPdfTextTokens(inflated);
        if (decompressedTokens.length > 0) {
          textChunks.push(...decompressedTokens);
          inflatedStreams++;
        }
      } catch {
        // Ignore non-zlib streams
      }
    }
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
    let byteSize = Buffer.byteLength(rawText, 'utf8');
    let entropyBitsPerByte: number | undefined;
    let detectedFormat = 'Plain Text';
    let piiRedactedCount = input.__piiRedactedCount || 0;
    const analyzedAt = new Date().toISOString();

    if (input.fileBase64) {
      const fileBuffer = decodeBase64Payload(input.fileBase64);
      hashInput = fileBuffer;
      byteSize = fileBuffer.byteLength;
      entropyBitsPerByte = computeByteEntropy(fileBuffer);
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
        detectedFormat = 'PDF Document';
        const pdfInfo = extractPdfInfo(fileBuffer);
        mergedMetadata = { ...pdfInfo.metadata, ...mergedMetadata };
        if (!rawText) rawText = pdfInfo.extractedText;
      } else if (isDocx) {
        sourceType = 'file';
        detectedFormat = 'DOCX (OpenXML)';
        const docxInfo = extractDocxInfo(fileBuffer);
        mergedMetadata = { ...docxInfo.metadata, ...mergedMetadata };
        if (!rawText) rawText = docxInfo.extractedText;
      } else {
        sourceType = 'file';
        detectedFormat = lowerName.split('.').pop()?.toUpperCase() || 'Text File';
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
        // Short extracted PDF still gets metadata + content forensics
      } else {
        throw new Error('Document text must be at least 50 characters (or upload a readable PDF, DOCX, or text file).');
      }
    }

    const sha256 = crypto.createHash('sha256').update(hashInput).digest('hex');

    const sentences = splitSentences(rawText);
    const words = rawText.toLowerCase().match(/[a-z0-9']+/g) || [];
    const wordCount = words.length;
    const charCount = rawText.length;
    const uniqueWords = new Set(words);
    const lexicalDiversity = Number((uniqueWords.size / Math.max(1, wordCount)).toFixed(3));
    const emDashCount = (rawText.match(/—|--/g) || []).length;

    const sentenceWordCounts = sentences.map((s) => (s.match(/[a-zA-Z0-9']+/g) || []).length);
    const avgSentenceLength = Number(
      (sentenceWordCounts.reduce((a, b) => a + b, 0) / Math.max(1, sentenceWordCounts.length)).toFixed(2),
    );
    const variance =
      sentenceWordCounts.reduce((sum, len) => sum + (len - avgSentenceLength) ** 2, 0) /
      Math.max(1, sentenceWordCounts.length);
    const sentenceLengthStdDev = Number(Math.sqrt(variance).toFixed(2));
    const burstiness = Number((sentenceLengthStdDev / Math.max(1, avgSentenceLength)).toFixed(3));

    const uniformSentences = sentenceWordCounts.filter((len) => Math.abs(len - avgSentenceLength) <= 3).length;
    const uniformityRatio = Number((uniformSentences / Math.max(1, sentences.length)).toFixed(2));

    let totalCliches = 0;
    const foundCliches = new Set<string>();
    let humanVoiceHits = 0;
    const contrastiveFormulaCount = (
      rawText.match(/\bnot only\b[\s\S]{3,60}\bbut also\b/gi) || []
    ).length;

    const sentenceReports: DocSentenceReport[] = sentences.map((sentence, index) => {
      const lower = sentence.toLowerCase();
      const sWords = (sentence.match(/[a-zA-Z0-9']+/g) || []).length;
      const matchedCliches = AI_CLICHE_PHRASES.filter((phrase) => lower.includes(phrase));
      for (const p of matchedCliches) foundCliches.add(p);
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

      if (HUMAN_VOICE_MARKERS.test(sentence) || /[?!;]/.test(sentence)) {
        humanVoiceHits++;
        score -= 10;
        if (reasons.length === 0) reasons.push('Organic human voice / varied punctuation');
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

    const redFlags: ForensicFlag[] = [];
    const greenFlags: ForensicFlag[] = [];
    let deterministicScore = 28;

    if (sentences.length >= 3 && burstiness < 0.32) {
      deterministicScore += 22;
      redFlags.push(
        makeFlag(
          'RED',
          'doc_low_burstiness',
          'HIGH',
          'STYLOMETRY',
          'Low sentence-length burstiness',
          `Sentences have unusually steady length (CV=${burstiness}, σ=${sentenceLengthStdDev} words, ${Math.round(uniformityRatio * 100)}% uniform).`,
          22,
        ),
      );
    } else if (burstiness >= 0.48) {
      deterministicScore -= 14;
      greenFlags.push(
        makeFlag(
          'GREEN',
          'doc_natural_burstiness',
          'HIGH',
          'STYLOMETRY',
          'Natural human sentence burstiness',
          `Strong variation between short punchy lines and longer clauses (CV=${burstiness}, σ=${sentenceLengthStdDev} words).`,
          -14,
        ),
      );
    }

    if (totalCliches > 0) {
      const delta = Math.min(34, totalCliches * 13);
      deterministicScore += delta;
      const list = Array.from(foundCliches).slice(0, 5).map((p) => `"${p}"`).join(', ');
      redFlags.push(
        makeFlag(
          'RED',
          'doc_llm_cliches',
          totalCliches >= 3 ? 'CRITICAL' : totalCliches >= 2 ? 'HIGH' : 'MEDIUM',
          'STYLOMETRY',
          'LLM transition clichés detected',
          `Detected ${totalCliches} synthetic transition expression(s): ${list}.`,
          delta,
        ),
      );
    }

    if (contrastiveFormulaCount > 0) {
      const delta = Math.min(10, contrastiveFormulaCount * 5);
      deterministicScore += delta;
      redFlags.push(
        makeFlag(
          'RED',
          'doc_contrastive_formula',
          'LOW',
          'STYLOMETRY',
          'Formulaic contrastive phrasing',
          `Detected ${contrastiveFormulaCount} "not only ... but also" rhetorical template pattern(s).`,
          delta,
        ),
      );
    }

    if (wordCount >= 40 && lexicalDiversity < 0.56) {
      deterministicScore += 12;
      redFlags.push(
        makeFlag(
          'RED',
          'doc_low_lexical_diversity',
          'MEDIUM',
          'STYLOMETRY',
          'Repetitive vocabulary diversity',
          `Unique-to-total word ratio (TTR=${lexicalDiversity}) is low for a ${wordCount}-word document.`,
          12,
        ),
      );
    } else if (lexicalDiversity >= 0.72) {
      deterministicScore -= 8;
      greenFlags.push(
        makeFlag(
          'GREEN',
          'doc_high_lexical_richness',
          'MEDIUM',
          'STYLOMETRY',
          'Rich vocabulary diversity',
          `High unique-word richness (TTR=${lexicalDiversity}) across ${uniqueWords.size} distinct words.`,
          -8,
        ),
      );
    }

    if (humanVoiceHits >= 2 && totalCliches === 0) {
      const boost = Math.min(12, humanVoiceHits * 4);
      deterministicScore -= boost;
      greenFlags.push(
        makeFlag(
          'GREEN',
          'doc_personal_cadence',
          'MEDIUM',
          'STYLOMETRY',
          'Natural contractions & conversational punctuation',
          `Found ${humanVoiceHits} sentence(s) with natural contractions, interjections, or expressive punctuation.`,
          -boost,
        ),
      );
    }

    const producerStr = `${mergedMetadata.Producer || ''} ${mergedMetadata.Creator || ''}`.toLowerCase();
    if (producerStr.trim()) {
      const matchedSynthProducer = SYNTHETIC_DOC_PRODUCERS.find((p) => producerStr.includes(p));
      if (matchedSynthProducer) {
        deterministicScore += 14;
        redFlags.push(
          makeFlag(
            'RED',
            'doc_synthetic_producer',
            'HIGH',
            'METADATA',
            'Automated document generator metadata',
            `Embedded document Producer/Creator contains "${matchedSynthProducer}" (${mergedMetadata.Producer || mergedMetadata.Creator}).`,
            14,
          ),
        );
      } else {
        greenFlags.push(
          makeFlag(
            'GREEN',
            'doc_standard_producer',
            'LOW',
            'METADATA',
            'Standard desktop/authoring Producer tag',
            `Metadata reports Producer/Creator: ${mergedMetadata.Producer || mergedMetadata.Creator}.`,
            -2,
          ),
        );
      }
    } else if (sourceType === 'pdf') {
      deterministicScore += 8;
      redFlags.push(
        makeFlag(
          'RED',
          'doc_missing_pdf_producer',
          'LOW',
          'METADATA',
          'PDF missing Producer/Creator provenance',
          'PDF header/info dictionary omits standard Producer or Creator fields.',
          8,
        ),
      );
    }

    const avgSentenceScore =
      sentenceReports.reduce((s, r) => s + r.aiProbability, 0) / Math.max(1, sentenceReports.length);
    let overallAiScore = Math.max(
      2,
      Math.min(98, Math.round(deterministicScore * 0.6 + avgSentenceScore * 0.4)),
    );
    let engine = 'veristack-stylometry-v2';

    const saplingKey = process.env.SAPLING_API_KEY?.trim();
    if (saplingKey) {
      const saplingScore = await this.trySaplingApi(rawText, saplingKey);
      if (saplingScore !== null) {
        const rounded = Math.round(saplingScore);
        overallAiScore = Math.round(overallAiScore * 0.35 + rounded * 0.65);
        engine = 'sapling+veristack-stylometry-v2';
        if (rounded >= 60) {
          redFlags.unshift(
            makeFlag('RED', 'doc_sapling_api', 'HIGH', 'API_ML', 'Sapling AI model detection', `Sapling API scored text at ${rounded}% AI likelihood.`, 20),
          );
        } else {
          greenFlags.unshift(
            makeFlag('GREEN', 'doc_sapling_human', 'HIGH', 'API_ML', 'Sapling AI model authentic score', `Sapling API scored text at only ${rounded}% AI likelihood.`, -15),
          );
        }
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

    const signals = [
      ...redFlags.map((f) => `${f.title}: ${f.detail}`),
      ...greenFlags.map((f) => `${f.title}: ${f.detail}`),
    ];
    if (signals.length === 0) {
      signals.push('Nominal prose stylometry profile');
    }

    const keyFacts: UploadKeyFact[] = [
      { label: 'Detected Document Type', value: detectedFormat },
      { label: 'Volume', value: `${wordCount} words • ${charCount} chars • ${sentences.length} sentences` },
      { label: 'Sentence Cadence', value: `Avg ${avgSentenceLength} words • StdDev ${sentenceLengthStdDev} • Burstiness CV=${burstiness}` },
      { label: 'Vocabulary Richness', value: `${uniqueWords.size} unique words (TTR=${lexicalDiversity})` },
      { label: 'AI Cliché Hits', value: foundCliches.size > 0 ? Array.from(foundCliches).join(', ') : 'None found' },
      { label: 'Producer / Application', value: mergedMetadata.Producer || mergedMetadata.Creator || 'Not specified' },
    ];
    if (mergedMetadata.Author) keyFacts.push({ label: 'Author Metadata', value: mergedMetadata.Author });
    if (mergedMetadata.Pages) keyFacts.push({ label: 'PDF Pages', value: mergedMetadata.Pages });
    if (mergedMetadata.Paragraphs) keyFacts.push({ label: 'DOCX Paragraphs', value: mergedMetadata.Paragraphs });
    if (piiRedactedCount > 0) keyFacts.push({ label: 'Privacy Shield', value: `${piiRedactedCount} PII item(s) auto-redacted` });

    const certification = buildCertificationReport({
      modality: 'document',
      aiScore: overallAiScore,
      authenticMax: 35,
      syntheticMin: 68,
      redFlags,
      greenFlags,
      sha256,
      analyzedAt,
      sourceLabel: input.filename || detectedFormat,
    });

    return {
      tool: 'inspect_document_authenticity',
      verdict,
      overallAiScore,
      confidence,
      ...(input.filename ? { filename: input.filename } : {}),
      sourceType,
      signals,
      redFlags,
      greenFlags,
      uploadInspection: {
        modality: 'document',
        sourceMethod: input.fileBase64 ? 'FILE_UPLOAD' : 'PASTED_TEXT',
        ...(input.filename ? { fileName: input.filename } : {}),
        detectedFormat,
        ...(input.mimeType ? { mimeType: input.mimeType } : {}),
        byteSize,
        byteSizeLabel: formatBytesHuman(byteSize),
        ...(entropyBitsPerByte !== undefined ? { entropyBitsPerByte } : {}),
        keyFacts,
      },
      certification,
      pdfMetadata: mergedMetadata,
      metrics: {
        wordCount,
        charCount,
        sentenceCount: sentences.length,
        avgSentenceLength,
        sentenceLengthStdDev,
        burstiness,
        lexicalDiversity,
        clicheCount: totalCliches,
        uniformityRatio,
        emDashCount,
      },
      sentences: sentenceReports,
      extractedTextPreview: rawText.slice(0, 400),
      sha256,
      analyzedAt,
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
