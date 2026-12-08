import * as crypto from 'node:crypto';
import { Injectable } from '@nitrostack/core';
import {
  CodeForensicsResult,
  CodeLineReport,
  CodeScanInput,
  CodeVerdict,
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
  'formattedResult',
  'dataList',
  'itemList',
  'performAction',
  'executeTask',
];

const NARRATED_COMMENT_PATTERNS = [
  /\/\/\s*step\s*\d+[:.\s-]/i,
  /\/\/\s*(?:initialize|define|create|validate|check if|loop through|iterate over|return the|helper function|handle error|ensure that)\b/i,
  /\/\*\*[\s\S]*@(?:param|returns?|example)\b/,
  /#\s*(?:step\s*\d+|initialize|validate|helper function|return the)\b/i,
];

const HUMAN_CRAFT_PATTERNS = [
  /\?\?/,
  /\?\./,
  /=>/,
  /\b(?:req|res|ctx|cfg|idx|buf|err|tmp|cb|fn|ok|el|kv)\b/,
  /!==?\s*(?:null|undefined|0|-1)/,
  /\b(?:TODO|FIXME|HACK|NOTE):/,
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
    const sha256 = crypto.createHash('sha256').update(code, 'utf8').digest('hex');

    const rawLines = code.split(/\r?\n/);
    const totalLines = rawLines.length;
    let commentLines = 0;
    let codeLines = 0;
    let genericIdentifierCount = 0;
    let humanCraftSignals = 0;
    let boilerplateCount = 0;
    let narratedCommentHits = 0;

    const nonEmptyLengths: number[] = [];
    const lineReports: CodeLineReport[] = [];

    for (let idx = 0; idx < rawLines.length; idx++) {
      const content = rawLines[idx];
      const trimmed = content.trim();
      const lineNumber = idx + 1;

      if (!trimmed) {
        lineReports.push({ lineNumber, content, aiProbability: 12 });
        continue;
      }

      nonEmptyLengths.push(trimmed.length);
      const isComment =
        trimmed.startsWith('//') ||
        trimmed.startsWith('/*') ||
        trimmed.startsWith('*') ||
        trimmed.startsWith('#');

      if (isComment) {
        commentLines++;
      } else {
        codeLines++;
      }

      let lineScore = 30;
      const reasons: string[] = [];
      let category: CodeLineReport['category'] | undefined;

      // 1. Check narrated LLM comments
      if (isComment && NARRATED_COMMENT_PATTERNS.some((rx) => rx.test(trimmed))) {
        narratedCommentHits++;
        lineScore += 46;
        reasons.push('Narrated textbook/step comment');
        category = 'narrated_comment';
      }

      // 2. Check generic LLM identifiers
      let lineGenericHits = 0;
      for (const id of GENERIC_LLM_IDENTIFIERS) {
        if (new RegExp(`\\b${id}\\b`).test(trimmed)) {
          lineGenericHits++;
        }
      }
      if (lineGenericHits > 0) {
        genericIdentifierCount += lineGenericHits;
        lineScore += Math.min(45, lineGenericHits * 25);
        reasons.push('Generic LLM identifier naming');
        category = category ?? 'generic_identifier';
      }

      // 3. Boilerplate try/catch & console.error wrappers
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

      // 4. Human craft heuristics (reduce AI probability)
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

      // Uniform textbook line length bonus
      if (trimmed.length >= 42 && trimmed.length <= 76 && !isComment && lineHumanHits === 0) {
        lineScore += 8;
        category = category ?? 'uniform_cadence';
      }

      const clamped = Math.max(2, Math.min(99, Math.round(lineScore)));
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

    // Aggregate document-level score
    let overall = 28;
    const signals: string[] = [];

    if (commentDensity >= 0.24 || narratedCommentHits >= 2) {
      const boost = Math.min(28, Math.round(commentDensity * 45) + narratedCommentHits * 7);
      overall += boost;
      signals.push(`High narrated comment density (${Math.round(commentDensity * 100)}%)`);
    } else if (commentDensity === 0 && effectiveCodeLines >= 8) {
      overall -= 14;
      signals.push('Zero-comment terse implementation (2 AM human craft signal)');
    }

    if (genericIdentifierCount > 0) {
      overall += Math.min(26, genericIdentifierCount * 9);
      signals.push(`Generic LLM identifiers detected (${genericIdentifierCount} hits)`);
    }

    if (boilerplateCount >= 2) {
      overall += Math.min(18, boilerplateCount * 6);
      signals.push(`Textbook try/catch boilerplate wrappers (${boilerplateCount})`);
    }

    if (nonEmptyLengths.length >= 6 && lineLengthStdDev < 13.5) {
      overall += 14;
      signals.push(`Uniform line-length cadence (σ=${lineLengthStdDev})`);
    } else if (lineLengthStdDev >= 18) {
      overall -= 10;
      signals.push(`Organic line-length burstiness (σ=${lineLengthStdDev})`);
    }

    if (humanCraftSignals >= 3) {
      overall -= Math.min(22, humanCraftSignals * 4);
      signals.push(`Pragmatic human craft operators & shorthand (${humanCraftSignals} hits)`);
    }

    // Blend with line-level average so flagged hotspots pull score meaningfully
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

    if (signals.length === 0) {
      signals.push('Balanced lexical & structural distribution');
    }

    return {
      tool: 'inspect_code_authenticity',
      verdict,
      overallAiScore,
      confidence,
      language,
      ...(input.filename ? { filename: input.filename } : {}),
      signals,
      metrics: {
        totalLines,
        codeLines,
        commentLines,
        commentDensity,
        lineLengthStdDev,
        genericIdentifierCount,
        humanCraftSignals,
        boilerplateCount,
      },
      lines: lineReports,
      sha256,
      analyzedAt: new Date().toISOString(),
      engine: 'veristack-ast-lexical-v1',
      ...(input.__piiRedactedCount ? { piiRedactedCount: input.__piiRedactedCount } : {}),
    };
  }
}
