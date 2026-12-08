/**
 * VeriStack MCP Server Entry Point
 *
 * Bootstraps NitroStack with unified STDIO + Streamable HTTP / SSE support
 * and attaches the port 3000 interactive portal 404 fallback after protocol routes mount.
 */
import 'dotenv/config';
import { McpApplicationFactory } from '@nitrostack/core';
import { AppModule } from './app.module.js';
import { attachPortalNotFoundHandler } from './portal/portal.module.js';

async function bootstrap() {
  const server = await McpApplicationFactory.create(AppModule);
  await server.start();
  attachPortalNotFoundHandler(server);
}

bootstrap().catch((error) => {
  console.error('Failed to start VeriStack MCP server:', error);
  process.exit(1);
});
