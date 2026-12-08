import * as crypto from 'node:crypto';
import { Injectable } from '@nitrostack/core';
import {
  buildCertificationReport,
  formatBytesHuman,
  makeFlag,
} from '../../../common/utils/certification.util.js';
import {
  CodeForensicsResult,
  CodeLineReport,
  CodeScanInput,
  CodeVerdict,
  ForensicFlag,
  UploadKeyFact,
} from '../schemas/forensics.schema.js';

const GENERIC_LLM_IDENTIFIERS = [
  'handleData',
  'processItem',
  'processItems',
  'fetchData',
  'responseData',
  'resultData',
  'validateInput',
  'processedData',
  'processedItems',
  'formattedResult',
  'dataList',
  'itemList',
  'performAction',
  'executeTask',
  'sampleData',
  'mockData',
  'outputResult',
];

const NARRATED_COMMENT_PATTERNS = [
  /\/\/\s*step\s*\d+[:.\s-]/i,
  /\/\/\s*(?:initialize|define|create|validate|check if|loop through|iterate over|return the|helper function|handle error|ensure that|example usage|replace with)\b/i,
  /\/\*\*[\s\S]*@(?:param|returns?|example)\b/,
  /#\s*(?:step\s*\d+|initialize|validate|helper function|return the|example usage)\b/i,
];

const HUMAN_CRAFT_PATTERNS = [
  /\?\?/,
  /\?\./,
  /=>/,
  /\b(?:req|res|ctx|cfg|idx|buf|err|tmp|cb|fn|ok|el|kv|rx)\b/,
  /!==?\s*(?:null|undefined|0|-1)/,
  /\b(?:TODO|FIXME|HACK|NOTE|XXX):/,
  /if\s*\([^)]+\)\s*return\b/,
];

function stdDev(values: number[]): number {
  if (values.length <= 1) return 0;
  const mean = values.reduce((acc, v) => acc + v, 0) / values.length;
  const variance = values.reduce((acc, v) => acc + (v - mean) ** 2, 0) / values.length;
  return Math.sqrt(variance);
}

/**
 * Deterministic AST/lexical & cadence forensic analyzer weighing "2 AM Human Craft"
 * signals against "Textbook LLM" narration and boilerplate.
 */
@Injectable()
export class CodeForensicsService {
  async analyze(input: CodeScanInput & { __piiRedactedCount?: number }): Promise<CodeForensicsResult> {
    const code = input.code;
    const language = input.language || 'typescript';
    const analyzedAt = new Date().toISOString();
    const byteSize = Buffer.byteLength(code, 'utf8');
    const sha256 = crypto.createHash('sha256').update(code, 'utf8').digest('hex');

    const rawLines = code.split(/\r?\n/);
    const totalLines = rawLines.length;
    let commentLines = 0;
    let codeLines = 0;
    let blankLines = 0;
    let genericIdentifierCount = 0;
    let humanCraftSignals = 0;
    let boilerplateCount = 0;
    let narratedCommentHits = 0;
    let docBlockCount = 0;
    let currentDepth = 0;
    let maxNestingDepth = 0;

    const matchedIdentifiers = new Set<string>();
    const flaggedLineNums: number[] = [];
    const nonEmptyLengths: number[] = [];
    const lineReports: CodeLineReport[] = [];

    for (let idx = 0; idx < rawLines.length; idx++) {
      const content = rawLines[idx];
      const trimmed = content.trim();
      const lineNumber = idx + 1;

      if (!trimmed) {
        blankLines++;
        lineReports.push({ lineNumber, content, aiProbability: 12 });
        continue;
      }

      nonEmptyLengths.push(trimmed.length);
      const opens = (trimmed.match(/\{/g) || []).length;
      const closes = (trimmed.match(/\}/g) || []).length;
      currentDepth = Math.max(0, currentDepth + opens - closes);
      if (currentDepth > maxNestingDepth) maxNestingDepth = currentDepth;

      const isComment =
        trimmed.startsWith('//') ||
        trimmed.startsWith('/*') ||
        trimmed.startsWith('*') ||
        trimmed.startsWith('#') ||
        trimmed.startsWith('"""');

      if (/\/\*\*|@(?:param|returns?)\b|"""/.test(trimmed)) {
        docBlockCount++;
      }

      if (isComment) {
        commentLines++;
      } else {
        codeLines++;
      }

      let lineScore = 28;
      const reasons: string[] = [];
      let category: CodeLineReport['category'] | undefined;

      if (isComment && NARRATED_COMMENT_PATTERNS.some((rx) => rx.test(trimmed))) {
        narratedCommentHits++;
        lineScore += 46;
        reasons.push('Narrated textbook/step comment');
        category = 'narrated_comment';
      }

      let lineGenericHits = 0;
      for (const id of GENERIC_LLM_IDENTIFIERS) {
        if (new RegExp(`\\b${id}\\b`).test(trimmed)) {
          lineGenericHits++;
          matchedIdentifiers.add(id);
        }
      }
      if (lineGenericHits > 0) {
        genericIdentifierCount += lineGenericHits;
        lineScore += Math.min(45, lineGenericHits * 25);
        reasons.push('Generic LLM identifier naming');
        category = category ?? 'generic_identifier';
      }

      if (
        /\btry\s*\{/.test(trimmed) ||
        /\bcatch\s*\(\s*(?:error|err|e)(?::\s*(?:any|unknown))?\s*\)/.test(trimmed) ||
        /console\.(?:log|error)\(\s*['"`](?:Error|Failed|An error occurred)/i.test(trimmed)
      ) {
        boilerplateCount++;
        lineScore += 24;
        reasons.push('Standardized boilerplate error wrapper');
        category = category ?? 'boilerplate';
      }

      let lineHumanHits = 0;
      for (const rx of HUMAN_CRAFT_PATTERNS) {
        if (rx.test(trimmed)) {
          lineHumanHits++;
        }
      }
      if (lineHumanHits > 0) {
        humanCraftSignals += lineHumanHits;
        lineScore -= Math.min(28, lineHumanHits * 11);
        if (reasons.length === 0) {
          reasons.push('Pragmatic shorthand / operator chaining');
          category = 'human_craft';
        }
      }

      if (trimmed.length >= 42 && trimmed.length <= 76 && !isComment && lineHumanHits === 0) {
        lineScore += 8;
        category = category ?? 'uniform_cadence';
      }

      const clamped = Math.max(2, Math.min(99, Math.round(lineScore)));
      if (clamped >= 55) flaggedLineNums.push(lineNumber);

      lineReports.push({
        lineNumber,
        content,
        aiProbability: clamped,
        ...(reasons.length > 0 ? { reason: reasons.join('; ') } : {}),
        ...(category ? { category } : {}),
      });
    }

    const effectiveCodeLines = Math.max(1, codeLines);
    const commentDensity = Number((commentLines / Math.max(1, totalLines)).toFixed(3));
    const lineLengthStdDev = Number(stdDev(nonEmptyLengths).toFixed(2));
    const avgLineLength = Number(
      (nonEmptyLengths.reduce((s, v) => s + v, 0) / Math.max(1, nonEmptyLengths.length)).toFixed(1),
    );

    let overall = 28;
    const redFlags: ForensicFlag[] = [];
    const greenFlags: ForensicFlag[] = [];

    if (commentDensity >= 0.24 || narratedCommentHits >= 2) {
      const boost = Math.min(28, Math.round(commentDensity * 45) + narratedCommentHits * 7);
      overall += boost;
      redFlags.push(
        makeFlag(
          'RED',
          'code_narrated_comments',
          narratedCommentHits >= 2 ? 'HIGH' : 'MEDIUM',
          'STYLOMETRY',
          'Step-by-step narrated comments',
          `Comment density is ${Math.round(commentDensity * 100)}% with ${narratedCommentHits} textbook narration comment(s) explaining obvious control flow.`,
          boost,
        ),
      );
    } else if (commentDensity === 0 && effectiveCodeLines >= 8) {
      overall -= 14;
      greenFlags.push(
        makeFlag(
          'GREEN',
          'code_terse_craft',
          'HIGH',
          'STYLOMETRY',
          'Terse zero-narration implementation',
          `${effectiveCodeLines} executable lines with zero tutorial comments, typical of pragmatic human engineering.`,
          -14,
        ),
      );
    }

    if (genericIdentifierCount > 0) {
      const delta = Math.min(26, genericIdentifierCount * 9);
      overall += delta;
      const list = Array.from(matchedIdentifiers).slice(0, 6).join(', ');
      redFlags.push(
        makeFlag(
          'RED',
          'code_generic_identifiers',
          genericIdentifierCount >= 3 ? 'HIGH' : 'MEDIUM',
          'STRUCTURE',
          'Generic LLM placeholder identifiers',
          `Found ${genericIdentifierCount} generic identifier reference(s): ${list}.`,
          delta,
        ),
      );
    }

    if (boilerplateCount >= 2) {
      const delta = Math.min(18, boilerplateCount * 6);
      overall += delta;
      redFlags.push(
        makeFlag(
          'RED',
          'code_boilerplate_wrappers',
          'MEDIUM',
          'STRUCTURE',
          'Formulaic try/catch & logging scaffolding',
          `Detected ${boilerplateCount} textbook try/catch or generic console error wrapper constructs.`,
          delta,
        ),
      );
    }

    if (docBlockCount >= 2) {
      const delta = Math.min(10, docBlockCount * 4);
      overall += delta;
      redFlags.push(
        makeFlag(
          'RED',
          'code_heavy_docblocks',
          'LOW',
          'STYLOMETRY',
          'Uniform docblock / parameter annotations',
          `Found ${docBlockCount} formal JSDoc/docstring lines mirroring templated model output.`,
          delta,
        ),
      );
    }

    if (nonEmptyLengths.length >= 6 && lineLengthStdDev < 13.5) {
      overall += 14;
      redFlags.push(
        makeFlag(
          'RED',
          'code_uniform_cadence',
          'MEDIUM',
          'STYLOMETRY',
          'Uniform textbook line-length cadence',
          `Line lengths cluster tightly (σ=${lineLengthStdDev} chars, mean=${avgLineLength} chars), typical of token-sampled generation.`,
          14,
        ),
      );
    } else if (lineLengthStdDev >= 18) {
      overall -= 10;
      greenFlags.push(
        makeFlag(
          'GREEN',
          'code_organic_variance',
          'HIGH',
          'STYLOMETRY',
          'Organic line-length burstiness',
          `High structural variation across lines (σ=${lineLengthStdDev} chars, mean=${avgLineLength} chars).`,
          -10,
        ),
      );
    }

    if (humanCraftSignals >= 3) {
      const boost = Math.min(22, humanCraftSignals * 4);
      overall -= boost;
      greenFlags.push(
        makeFlag(
          'GREEN',
          'code_human_shorthand',
          'HIGH',
          'STRUCTURE',
          'Pragmatic shorthand & compact operators',
          `Detected ${humanCraftSignals} idiomatic constructs (??, ?., =>, early returns, or compact variable names).`,
          -boost,
        ),
      );
    }

    const avgLineScore =
      lineReports.reduce((sum, l) => sum + l.aiProbability, 0) / Math.max(1, lineReports.length);
    const overallAiScore = Math.max(2, Math.min(98, Math.round(overall * 0.65 + avgLineScore * 0.35)));

    const verdict: CodeVerdict =
      overallAiScore >= 68
        ? 'SYNTHETIC_CODE'
        : overallAiScore >= 35
          ? 'AI_ASSISTED'
          : 'HUMAN_WRITTEN';

    const confidence =
      overallAiScore >= 75 || overallAiScore <= 22 ? 'HIGH' : totalLines >= 10 ? 'MEDIUM' : 'LOW';

    const signals = [
      ...redFlags.map((f) => `${f.title}: ${f.detail}`),
      ...greenFlags.map((f) => `${f.title}: ${f.detail}`),
    ];
    if (signals.length === 0) {
      signals.push('Balanced lexical & structural distribution');
    }

    const keyFacts: UploadKeyFact[] = [
      { label: 'Input Format', value: `${language.toUpperCase()} Source Code` },
      { label: 'Payload Size', value: `${formatBytesHuman(byteSize)} (${totalLines} lines)` },
      { label: 'Line Composition', value: `${codeLines} code • ${commentLines} comments (${Math.round(commentDensity * 100)}%) • ${blankLines} blank` },
      { label: 'Line Cadence', value: `Mean ${avgLineLength} chars • StdDev σ=${lineLengthStdDev}` },
      { label: 'LLM Naming Hits', value: matchedIdentifiers.size > 0 ? Array.from(matchedIdentifiers).join(', ') : 'None detected' },
      { label: 'Human Craft Signals', value: `${humanCraftSignals} idiomatic hits • Max nesting ${maxNestingDepth}` },
      { label: 'Flagged Lines', value: flaggedLineNums.length > 0 ? `Lines ${flaggedLineNums.slice(0, 12).join(', ')}` : 'None above 55%' },
    ];
    if (input.__piiRedactedCount) {
      keyFacts.push({ label: 'Zero-Trust Privacy', value: `${input.__piiRedactedCount} secret/PII token(s) auto-redacted` });
    }

    const certification = buildCertificationReport({
      modality: 'code',
      aiScore: overallAiScore,
      authenticMax: 34,
      syntheticMin: 68,
      redFlags,
      greenFlags,
      sha256,
      analyzedAt,
      sourceLabel: input.filename || `${language} snippet`,
    });

    return {
      tool: 'inspect_code_authenticity',
      verdict,
      overallAiScore,
      confidence,
      language,
      ...(input.filename ? { filename: input.filename } : {}),
      signals,
      redFlags,
      greenFlags,
      uploadInspection: {
        modality: 'code',
        sourceMethod: input.filename ? 'FILE_UPLOAD' : 'PASTED_TEXT',
        ...(input.filename ? { fileName: input.filename } : {}),
        detectedFormat: language,
        byteSize,
        byteSizeLabel: formatBytesHuman(byteSize),
        keyFacts,
      },
      certification,
      metrics: {
        totalLines,
        codeLines,
        commentLines,
        blankLines,
        commentDensity,
        lineLengthStdDev,
        avgLineLength,
        maxNestingDepth,
        genericIdentifierCount,
        humanCraftSignals,
        boilerplateCount,
        docBlockCount,
      },
      lines: lineReports,
      sha256,
      analyzedAt,
      engine: 'veristack-ast-lexical-v2',
      ...(input.__piiRedactedCount ? { piiRedactedCount: input.__piiRedactedCount } : {}),
    };
  }
}
