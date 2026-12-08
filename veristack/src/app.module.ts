import { ConfigModule, McpApp, Module } from '@nitrostack/core';
import { SystemHealthCheck } from './health/system.health.js';
import { ForensicsModule } from './modules/forensics/forensics.module.js';
import { PortalModule } from './portal/portal.module.js';

/**
 * Root Application Module for VeriStack
 *
 * Registers the multimodal ForensicsModule, PortalModule (port 3000 AI Detector
 * UI & SSR/SEO endpoints), and system health monitoring.
 */
@McpApp({
  module: AppModule,
  server: {
    name: 'veristack',
    version: '1.0.0',
  },
  logging: {
    level: 'info',
  },
})
@Module({
  name: 'app',
  description: 'VeriStack Multimodal AI Authenticity & Provenance Firewall',
  imports: [
    ConfigModule.forRoot(),
    ForensicsModule,
    PortalModule.forRoot(),
  ],
  providers: [
    SystemHealthCheck,
  ],
})
export class AppModule {}
