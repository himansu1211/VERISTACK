import { Module } from '@nitrostack/core';
import { ForensicExceptionFilter } from '../../common/filters/forensic-exception.filter.js';
import { ApiKeyGuard } from '../../common/guards/api-key.guard.js';
import { HashCacheInterceptor } from '../../common/interceptors/hash-cache.interceptor.js';
import { PiiRedactInterceptor } from '../../common/interceptors/pii-redact.interceptor.js';
import { PiiRedactPipe } from '../../common/pipes/pii-redact.pipe.js';
import { ForensicsController } from './forensics.controller.js';
import { CodeForensicsService } from './services/code-forensics.service.js';
import { DocForensicsService } from './services/doc-forensics.service.js';
import { ImageForensicsService } from './services/image-forensics.service.js';
import { VideoForensicsService } from './services/video-forensics.service.js';

@Module({
  name: 'forensics',
  description: 'Multimodal AI authenticity & provenance forensic tools and methodology resources',
  providers: [
    CodeForensicsService,
    DocForensicsService,
    ImageForensicsService,
    VideoForensicsService,
    ApiKeyGuard,
    PiiRedactInterceptor,
    HashCacheInterceptor,
    PiiRedactPipe,
    ForensicExceptionFilter,
  ],
  controllers: [ForensicsController],
})
export class ForensicsModule {}
