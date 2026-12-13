import { buildApp } from './app.js';

const port = Number(process.env.PORT ?? 8080);
const host = process.env.HOST ?? '0.0.0.0';
const trustProxy = (process.env.TRUST_PROXY ?? 'true').toLowerCase() === 'true';
const allowPrivateHosts = (process.env.ALLOW_PRIVATE_HOSTS ?? 'false').toLowerCase() === 'true';
const ttlSeconds = Number(process.env.TTL_SECONDS ?? 120);
const maxPerIp = Number(process.env.MAX_PER_IP ?? 4);
const blocklistFile = process.env.BLOCKLIST_FILE ?? './data/banidos.txt';
const adminToken = process.env.ADMIN_TOKEN ?? '';

const app = buildApp({
  ttlSeconds,
  maxPerIp,
  trustProxy,
  allowPrivateHosts,
  blocklistFile,
  adminToken,
  logger: true,
});

try {
  await app.listen({ port, host });
  app.log.info(`Diretório PBSLoader ouvindo em http://${host}:${port} (TTL=${ttlSeconds}s, maxPerIp=${maxPerIp})`);
} catch (err) {
  app.log.error(err);
  process.exit(1);
}

for (const signal of ['SIGINT', 'SIGTERM'] as const) {
  process.on(signal, async () => {
    await app.close();
    process.exit(0);
  });
}
