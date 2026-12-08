import {
  ControllerDecorator as Controller,
  ExecutionContext,
  JsonObject,
  PromptDecorator as Prompt,
  ResourceDecorator as Resource,
  ToolDecorator as Tool,
  UseFilters,
  UseGuards,
  UseInterceptors,
  UsePipes,
  Widget,
} from '@nitrostack/core';
import { ForensicExceptionFilter } from '../../common/filters/forensic-exception.filter.js';
import { ApiKeyGuard } from '../../common/guards/api-key.guard.js';
import {
  ForensicHashCache,
  HashCacheInterceptor,
} from '../../common/interceptors/hash-cache.interceptor.js';
import { PiiRedactInterceptor } from '../../common/interceptors/pii-redact.interceptor.js';
import { PiiRedactPipe } from '../../common/pipes/pii-redact.pipe.js';
import { VERISTACK_METHODOLOGY_THRESHOLDS } from './forensics.thresholds.js';
import {
  CodeScanInput,
  CodeScanInputSchema,
  DocScanInput,
  DocScanInputSchema,
  ImageScanInput,
  ImageScanInputSchema,
  VideoScanInput,
  VideoScanInputSchema,
} from './schemas/forensics.schema.js';
import { CodeForensicsService } from './services/code-forensics.service.js';
import { DocForensicsService } from './services/doc-forensics.service.js';
import { ImageForensicsService } from './services/image-forensics.service.js';
import { VideoForensicsService } from './services/video-forensics.service.js';

@Controller()
export class ForensicsController {
  constructor(
    private readonly codeForensics: CodeForensicsService,
    private readonly docForensics: DocForensicsService,
    private readonly imageForensics: ImageForensicsService,
    private readonly videoForensics: VideoForensicsService,
  ) {}

  @Tool({
    name: 'inspect_code_authenticity',
    title: 'Inspect Code Authenticity',
    description:
      'Perform deterministic AST, token-uniformity, comment-density, and boilerplate forensic inspection on source code with line-by-line heatmap scoring.',
    inputSchema: CodeScanInputSchema,
    invocation: {
      invoking: 'Running AST & lexical code forensics...',
      invoked: 'Code forensic heatmap ready',
    },
    examples: {
      request: {
        language: 'typescript',
        filename: 'handler.ts',
        code: '// Step 1: Initialize helper function to process items\nexport async function handleData(responseData: any[]) {\n  try {\n    const processedItems = responseData.map((item) => item);\n    return processedItems;\n  } catch (error) {\n    console.error("Error processing items", error);\n    throw error;\n  }\n}',
      },
      response: {
        tool: 'inspect_code_authenticity',
        verdict: 'SYNTHETIC_CODE',
        overallAiScore: 76,
      },
    },
  })
  @Widget('code-report')
  @UseGuards(ApiKeyGuard)
  @UseFilters(ForensicExceptionFilter)
  @UseInterceptors(PiiRedactInterceptor, HashCacheInterceptor)
  @UsePipes(PiiRedactPipe)
  async inspectCodeAuthenticity(input: CodeScanInput, ctx: ExecutionContext) {
    ctx.logger.info('Inspecting code authenticity', {
      language: input.language,
      filename: input.filename,
    });
    return ForensicHashCache.getOrCompute('inspect_code_authenticity', input, async () =>
      (await this.codeForensics.analyze(input)) as unknown as Record<string, unknown>,
    );
  }

  @Tool({
    name: 'inspect_document_authenticity',
    title: 'Inspect Document Authenticity',
    description:
      'Analyze prose burstiness, cliché phrases, lexical diversity, and PDF Producer/Creator/font metadata (supports plain text or uploaded base64 PDF/text files).',
    inputSchema: DocScanInputSchema,
    invocation: {
      invoking: 'Analyzing document stylometry and PDF X-Ray metadata...',
      invoked: 'Document forensic report ready',
    },
    examples: {
      request: {
        text: 'In conclusion, it is important to note that navigating the complexities of modern software requires a comprehensive overview. Furthermore, organizations must leverage innovative frameworks to ensure sustainable scalability in today\'s fast-paced digital landscape.',
        pdfMetadata: { Producer: 'HeadlessChrome' },
      },
      response: {
        tool: 'inspect_document_authenticity',
        verdict: 'AI_GENERATED',
        overallAiScore: 84,
      },
    },
  })
  @Widget('doc-report')
  @UseGuards(ApiKeyGuard)
  @UseFilters(ForensicExceptionFilter)
  @UseInterceptors(PiiRedactInterceptor, HashCacheInterceptor)
  @UsePipes(PiiRedactPipe)
  async inspectDocumentAuthenticity(input: DocScanInput, ctx: ExecutionContext) {
    ctx.logger.info('Inspecting document authenticity', {
      filename: input.filename,
      hasFileBase64: Boolean(input.fileBase64),
    });
    return ForensicHashCache.getOrCompute('inspect_document_authenticity', input, async () =>
      (await this.docForensics.analyze(input)) as unknown as Record<string, unknown>,
    );
  }

  @Tool({
    name: 'inspect_image_authenticity',
    title: 'Inspect Image Authenticity',
    description:
      'Inspect an image URL or uploaded base64 image for C2PA Content Credentials, camera sensor/lens EXIF metadata via exifr, AI generator tags, and optional Sightengine GenAI scores.',
    inputSchema: ImageScanInputSchema,
    invocation: {
      invoking: 'Checking C2PA credentials & EXIF camera provenance...',
      invoked: 'Image provenance report ready',
    },
    examples: {
      request: {
        imageUrl: 'https://upload.wikimedia.org/wikipedia/commons/thumb/3/3a/Cat03.jpg/320px-Cat03.jpg',
        checkC2pa: true,
      },
      response: {
        tool: 'inspect_image_authenticity',
        verdict: 'SUSPICIOUS_NO_PROVENANCE',
        c2paStatus: 'UNSIGNED',
      },
    },
  })
  @Widget({ route: 'media-report', prefersBorder: true })
  @UseGuards(ApiKeyGuard)
  @UseFilters(ForensicExceptionFilter)
  @UseInterceptors(PiiRedactInterceptor, HashCacheInterceptor)
  @UsePipes(PiiRedactPipe)
  async inspectImageAuthenticity(input: ImageScanInput, ctx: ExecutionContext) {
    ctx.logger.info('Inspecting image authenticity', {
      hasUrl: Boolean(input.imageUrl),
      hasBase64: Boolean(input.imageBase64),
      checkC2pa: input.checkC2pa,
    });
    return ForensicHashCache.getOrCompute('inspect_image_authenticity', input, async () =>
      (await this.imageForensics.analyze(input)) as unknown as Record<string, unknown>,
    );
  }

  @Tool({
    name: 'inspect_video_deepfake',
    title: 'Inspect Video Deepfake',
    description:
      'Inspect a video URL or uploaded base64 video container for encoder/AI-synthesis markers, audio-sync alignment, C2PA boxes, and per-frame timeline deepfake probabilities.',
    inputSchema: VideoScanInputSchema,
    invocation: {
      invoking: 'Sampling video container & frame timeline...',
      invoked: 'Video deepfake timeline ready',
    },
    examples: {
      request: {
        videoUrl: 'https://interactive-examples.mdn.mozilla.net/media/cc0-videos/flower.mp4',
        sampleFrames: 8,
      },
      response: {
        tool: 'inspect_video_deepfake',
        verdict: 'LIKELY_MANIPULATED',
        overallDeepfakeScore: 44,
      },
    },
  })
  @Widget({ route: 'media-report', prefersBorder: true })
  @UseGuards(ApiKeyGuard)
  @UseFilters(ForensicExceptionFilter)
  @UseInterceptors(PiiRedactInterceptor, HashCacheInterceptor)
  @UsePipes(PiiRedactPipe)
  async inspectVideoDeepfake(input: VideoScanInput, ctx: ExecutionContext) {
    ctx.logger.info('Inspecting video deepfake', {
      hasUrl: Boolean(input.videoUrl),
      hasBase64: Boolean(input.videoBase64),
      sampleFrames: input.sampleFrames,
    });
    return ForensicHashCache.getOrCompute('inspect_video_deepfake', input, async () =>
      (await this.videoForensics.analyze(input)) as unknown as Record<string, unknown>,
    );
  }

  @Resource({
    uri: 'veristack://methodology/thresholds',
    name: 'VeriStack Methodology & Thresholds',
    description:
      'Deterministic scoring rubrics, verdict cutoffs, C2PA trust levels, and security pipeline specifications used by VeriStack.',
    mimeType: 'application/json',
    examples: {
      response: VERISTACK_METHODOLOGY_THRESHOLDS as unknown as JsonObject,
    },
  })
  async getThresholds(_uri: string, ctx: ExecutionContext) {
    ctx.logger.info('Serving VeriStack methodology thresholds resource');
    return VERISTACK_METHODOLOGY_THRESHOLDS;
  }

  @Prompt({
    name: 'forensic_audit_guide',
    description: 'Guided zero-trust forensic inspection prompt for auditing suspicious code, documents, images, or videos.',
    arguments: [
      {
        name: 'artifactType',
        description: 'Type of artifact to audit (code, document, image, or video)',
        required: false,
      },
    ],
  })
  async getForensicAuditGuide(args: Record<string, unknown>, ctx: ExecutionContext) {
    ctx.logger.info('Generating forensic audit guide prompt');
    const artifactType = typeof args.artifactType === 'string' && args.artifactType ? args.artifactType : 'multimodal artifact';
    return [
      {
        role: 'user' as const,
        content: `Run a zero-trust VeriStack forensic authenticity audit on this ${artifactType} and explain the exact evidence behind the score.`,
      },
      {
        role: 'assistant' as const,
        content:
          'First read `veristack://methodology/thresholds` so your explanation aligns with exact VeriStack cutoffs. Then invoke the matching forensic tool (`inspect_code_authenticity`, `inspect_document_authenticity`, `inspect_image_authenticity`, or `inspect_video_deepfake`), cite concrete forensic signals (AST/cadence, burstiness/PDF Producer, C2PA/EXIF tags, or container/frame timeline), and summarize the SHA-256 audit hash.',
      },
    ];
  }
}
