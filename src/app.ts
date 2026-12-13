import Fastify, { type FastifyInstance, type FastifyRequest } from 'fastify';
import {
  buildAnnouncePayload,
  buildRemovePayload,
  decodeHexFixed,
  fingerprintOf,
  PUBLIC_KEY_BYTES,
  SIGNATURE_BYTES,
  timingSafeTokenEqual,
  verifyP256Signature,
} from './crypto.js';
import { DirectoryStore } from './store.js';
import {
  isPrivateOrReservedIp,
  isValidCatalogDigest,
  isValidDisplayText,
  isValidPort,
  MAX_CLOCK_SKEW_SECONDS,
  MAX_PLAYERS_LIMIT,
  normalizeIp,
  validateHostOverride,
} from './validation.js';

export interface AppOptions {
  ttlSeconds?: number;
  maxPerIp?: number;
  trustProxy?: boolean;
  allowPrivateHosts?: boolean;
  blocklistFile?: string;
  adminToken?: string;
  nowMs?: () => number;
  logger?: boolean;
}

class FixedWindowLimiter {
  private readonly hits = new Map<string, { count: number; resetAtMs: number }>();

  constructor(private readonly maxRequests: number, private readonly windowMs: number) {}

  allow(key: string, nowMs: number): boolean {
    if (this.hits.size > 20_000) {
      for (const [k, v] of this.hits) {
        if (v.resetAtMs <= nowMs) this.hits.delete(k);
      }
    }
    const cur = this.hits.get(key);
    if (!cur || cur.resetAtMs <= nowMs) {
      this.hits.set(key, { count: 1, resetAtMs: nowMs + this.windowMs });
      return true;
    }
    if (cur.count >= this.maxRequests) return false;
    cur.count++;
    return true;
  }
}

export function buildApp(options: AppOptions = {}): FastifyInstance {
  const ttlSeconds = Math.max(30, Math.min(600, options.ttlSeconds ?? 120));
  const maxPerIp = Math.max(1, Math.min(20, options.maxPerIp ?? 4));
  const allowPrivateHosts = options.allowPrivateHosts ?? false;
  const adminToken = options.adminToken?.trim() ?? '';
  const nowMs = options.nowMs ?? (() => Date.now());
  const startedAtMs = nowMs();

  const store = new DirectoryStore({
    ttlMs: ttlSeconds * 1000,
    maxPerIp,
    blocklistFile: options.blocklistFile,
  });

  const announceLimiter = new FixedWindowLimiter(120, 60_000);
  const listLimiter = new FixedWindowLimiter(180, 60_000);

  const app = Fastify({
    logger: options.logger ?? false,
    trustProxy: options.trustProxy ?? false,
    bodyLimit: 8 * 1024,
  });

  function clientIp(req: FastifyRequest): string {
    return normalizeIp(req.ip || '0.0.0.0');
  }

  app.get('/health', async () => {
    const t = nowMs();
    return {
      ok: true,
      activeServers: store.activeCount(t),
      uptimeSeconds: Math.max(0, Math.floor((t - startedAtMs) / 1000)),
    };
  });

  app.get('/v1/servers', async (req, reply) => {
    const t = nowMs();
    if (!listLimiter.allow(clientIp(req), t)) {
      return reply.code(429).send({ error: 'muitas consultas; tente novamente em instantes' });
    }
    reply.header('Cache-Control', 'public, max-age=10');
    return {
      generatedAtUtc: new Date(t).toISOString(),
      ttlSeconds,
      servers: store.listActive(t),
    };
  });

  app.post('/v1/announce', async (req, reply) => {
    const t = nowMs();
    const ip = clientIp(req);
    if (!announceLimiter.allow(ip, t)) {
      return reply.code(429).send({ error: 'taxa de anúncios excedida' });
    }

    const body = req.body as Record<string, unknown> | null;
    if (!body || typeof body !== 'object') {
      return reply.code(400).send({ error: 'corpo JSON inválido' });
    }

    const pubKey = decodeHexFixed(body.publicKey, PUBLIC_KEY_BYTES);
    const sig = decodeHexFixed(body.signature, SIGNATURE_BYTES);
    if (!pubKey || !sig) {
      return reply.code(400).send({ error: 'publicKey e signature devem ter 64 bytes em hex' });
    }

    const timestamp = body.timestamp;
    const nowSec = Math.floor(t / 1000);
    if (typeof timestamp !== 'number' || !Number.isInteger(timestamp) || Math.abs(nowSec - timestamp) > MAX_CLOCK_SKEW_SECONDS) {
      return reply.code(400).send({ error: 'timestamp fora da janela aceita (±5 min)' });
    }

    if (!isValidPort(body.port)) {
      return reply.code(400).send({ error: 'port deve ser um inteiro entre 1024 e 65535' });
    }
    if (!isValidDisplayText(body.name) || !isValidDisplayText(body.map)) {
      return reply.code(400).send({ error: 'name e map são obrigatórios (até 64 bytes UTF-8, sem caracteres de controle)' });
    }
    const maxPlayers = body.maxPlayers;
    const players = body.players;
    if (typeof maxPlayers !== 'number' || !Number.isInteger(maxPlayers) || maxPlayers < 1 || maxPlayers > MAX_PLAYERS_LIMIT) {
      return reply.code(400).send({ error: `maxPlayers deve estar entre 1 e ${MAX_PLAYERS_LIMIT}` });
    }
    if (typeof players !== 'number' || !Number.isInteger(players) || players < 0 || players > maxPlayers) {
      return reply.code(400).send({ error: 'players deve estar entre 0 e maxPlayers' });
    }
    if (typeof body.passwordRequired !== 'boolean') {
      return reply.code(400).send({ error: 'passwordRequired deve ser booleano' });
    }
    if (typeof body.protocolVersion !== 'number' || !Number.isInteger(body.protocolVersion) || body.protocolVersion < 1 || body.protocolVersion > 65535) {
      return reply.code(400).send({ error: 'protocolVersion inválido' });
    }
    if (!isValidCatalogDigest(body.catalogDigest)) {
      return reply.code(400).send({ error: 'catalogDigest inválido' });
    }

    const hostCheck = validateHostOverride(body.hostOverride, allowPrivateHosts);
    if (!hostCheck.ok) {
      return reply.code(400).send({ error: hostCheck.error });
    }

    const name = body.name.trim();
    const map = body.map.trim();
    const catalogDigest = typeof body.catalogDigest === 'string' ? body.catalogDigest.toLowerCase() : '';

    const payload = buildAnnouncePayload({
      timestamp,
      port: body.port,
      hostOverride: hostCheck.value,
      name,
      map,
      players,
      maxPlayers,
      passwordRequired: body.passwordRequired,
      protocolVersion: body.protocolVersion,
      catalogDigest,
    });

    if (!verifyP256Signature(pubKey, payload, sig)) {
      return reply.code(401).send({ error: 'assinatura ECDSA P-256 inválida' });
    }

    const advertisedHost = hostCheck.value || ip;
    if (!allowPrivateHosts && isPrivateOrReservedIp(advertisedHost) && hostCheck.value === '') {
      return reply.code(400).send({ error: 'IP de origem privado; configure endereco_publico ou acesse via IP público' });
    }

    const fingerprint = fingerprintOf(pubKey);
    const saved = store.upsert(
      {
        fingerprint,
        publicKey: pubKey.toString('hex'),
        host: advertisedHost,
        port: body.port,
        name,
        map,
        players,
        maxPlayers,
        passwordRequired: body.passwordRequired,
        protocolVersion: body.protocolVersion,
        catalogDigest,
      },
      ip,
      t,
    );

    if (!saved.ok) {
      return reply.code(saved.status).send({ error: saved.error });
    }

    return {
      ok: true,
      id: saved.server.id,
      shortFingerprint: saved.server.shortFingerprint,
      host: saved.server.host,
      port: saved.server.port,
      expiresInSeconds: ttlSeconds,
    };
  });

  app.delete('/v1/announce', async (req, reply) => {
    const t = nowMs();
    const ip = clientIp(req);
    if (!announceLimiter.allow(ip, t)) {
      return reply.code(429).send({ error: 'taxa excedida' });
    }

    const body = req.body as Record<string, unknown> | null;
    if (!body || typeof body !== 'object') {
      return reply.code(400).send({ error: 'corpo JSON inválido' });
    }

    const pubKey = decodeHexFixed(body.publicKey, PUBLIC_KEY_BYTES);
    const sig = decodeHexFixed(body.signature, SIGNATURE_BYTES);
    if (!pubKey || !sig) {
      return reply.code(400).send({ error: 'publicKey e signature inválidos' });
    }

    const timestamp = body.timestamp;
    const nowSec = Math.floor(t / 1000);
    if (typeof timestamp !== 'number' || !Number.isInteger(timestamp) || Math.abs(nowSec - timestamp) > MAX_CLOCK_SKEW_SECONDS) {
      return reply.code(400).send({ error: 'timestamp fora da janela aceita' });
    }
    if (!isValidPort(body.port)) {
      return reply.code(400).send({ error: 'port inválido' });
    }

    const payload = buildRemovePayload({ timestamp, port: body.port });
    if (!verifyP256Signature(pubKey, payload, sig)) {
      return reply.code(401).send({ error: 'assinatura ECDSA P-256 inválida' });
    }

    const removed = store.remove(fingerprintOf(pubKey), body.port);
    return { ok: true, removed };
  });

  // Rotas opcionais de moderação (só respondem se ADMIN_TOKEN estiver definido no ambiente).
  function requireAdmin(req: FastifyRequest): { ok: true } | { ok: false; status: number } {
    if (!adminToken) return { ok: false, status: 404 };
    const header = req.headers['x-admin-token'];
    const provided = Array.isArray(header) ? header[0] : header;
    return timingSafeTokenEqual(provided, adminToken) ? { ok: true } : { ok: false, status: 401 };
  }

  app.get('/v1/admin/blocked', async (req, reply) => {
    const auth = requireAdmin(req);
    if (!auth.ok) return reply.code(auth.status).send({ error: 'não autorizado' });
    return { blocked: store.listBlocked() };
  });

  app.post('/v1/admin/block', async (req, reply) => {
    const auth = requireAdmin(req);
    if (!auth.ok) return reply.code(auth.status).send({ error: 'não autorizado' });
    const body = req.body as Record<string, unknown> | null;
    if (!body || typeof body.fingerprint !== 'string' || body.fingerprint.trim().length < 8) {
      return reply.code(400).send({ error: 'fingerprint inválido' });
    }
    const blocked = store.block(body.fingerprint);
    return { ok: true, blocked };
  });

  app.delete('/v1/admin/block/:fingerprint', async (req, reply) => {
    const auth = requireAdmin(req);
    if (!auth.ok) return reply.code(auth.status).send({ error: 'não autorizado' });
    const params = req.params as { fingerprint: string };
    return { ok: true, removed: store.unblock(params.fingerprint) };
  });

  return app;
}
