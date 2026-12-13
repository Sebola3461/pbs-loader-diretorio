import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { buildApp } from '../src/app.js';
import {
  buildAnnouncePayload,
  buildRemovePayload,
  fingerprintOf,
  shortFingerprintOf,
  verifyP256Signature,
} from '../src/crypto.js';
import { isPrivateOrReservedIp, validateHostOverride } from '../src/validation.js';

interface TestIdentity {
  privateKey: crypto.KeyObject;
  publicKeyRaw: Buffer;
  publicKeyHex: string;
  fingerprint: string;
  shortFingerprint: string;
}

function createIdentity(): TestIdentity {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  const jwk = publicKey.export({ format: 'jwk' });
  const x = Buffer.from(jwk.x as string, 'base64url');
  const y = Buffer.from(jwk.y as string, 'base64url');
  const publicKeyRaw = Buffer.concat([x, y]);
  const fingerprint = fingerprintOf(publicKeyRaw);
  return {
    privateKey,
    publicKeyRaw,
    publicKeyHex: publicKeyRaw.toString('hex'),
    fingerprint,
    shortFingerprint: shortFingerprintOf(fingerprint),
  };
}

function signAnnounce(
  id: TestIdentity,
  fields: {
    timestamp: number;
    port: number;
    hostOverride?: string;
    name: string;
    map: string;
    players: number;
    maxPlayers: number;
    passwordRequired: boolean;
    protocolVersion: number;
    catalogDigest?: string;
  },
) {
  const hostOverride = (fields.hostOverride ?? '').trim().toLowerCase();
  const catalogDigest = (fields.catalogDigest ?? '').trim().toLowerCase();
  const payload = buildAnnouncePayload({
    timestamp: fields.timestamp,
    port: fields.port,
    hostOverride,
    name: fields.name.trim(),
    map: fields.map.trim(),
    players: fields.players,
    maxPlayers: fields.maxPlayers,
    passwordRequired: fields.passwordRequired,
    protocolVersion: fields.protocolVersion,
    catalogDigest,
  });
  const sig = crypto.sign('sha256', payload, { key: id.privateKey, dsaEncoding: 'ieee-p1363' });
  return {
    publicKey: id.publicKeyHex,
    signature: sig.toString('hex'),
    timestamp: fields.timestamp,
    port: fields.port,
    hostOverride,
    name: fields.name,
    map: fields.map,
    players: fields.players,
    maxPlayers: fields.maxPlayers,
    passwordRequired: fields.passwordRequired,
    protocolVersion: fields.protocolVersion,
    catalogDigest,
  };
}

function signRemove(id: TestIdentity, timestamp: number, port: number) {
  const payload = buildRemovePayload({ timestamp, port });
  const sig = crypto.sign('sha256', payload, { key: id.privateKey, dsaEncoding: 'ieee-p1363' });
  return {
    publicKey: id.publicKeyHex,
    signature: sig.toString('hex'),
    timestamp,
    port,
  };
}

describe('interoperabilidade criptográfica com C# ServerIdentity', () => {
  // Vetores reais gerados por PBSLoaderCommonMultiplayer.Protocol (ServerIdentity + DirectoryProtocol) em .NET.
  const csharpFingerprint = 'ec6cda091fb67a508275dea389c886766392c82a7688c56f5435b86e9eb82032';
  const csharpShort = 'ec6c-da09-1fb6-7a50';
  const csharpAnnounce = {
    publicKey:
      '16a7212f1f1252053c50ffe0d4f9325e51f31c4243673a880ca9f3a470a018dbc314fb093e068a6c5ef081b72cf9ab1809a08f86a26d15cc3d534183c241ede4',
    signature:
      'e8171a9946434582e3b16e8398f65cf52005e808ec0040d7d5d5c4fc24dd5c6d580660e4e4fc88e38d81b0ff32cd3a30bed3d1d6c17809a1098ff57b23ec0367',
    timestamp: 1735000000,
    port: 7777,
    hostOverride: 'jogar.pbs-loader.tech',
    name: 'Linha Expressa SP',
    map: 'Guarulhos Remake',
    players: 12,
    maxPlayers: 32,
    passwordRequired: false,
    protocolVersion: 3,
    catalogDigest: 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
  };
  const csharpRemove = {
    publicKey: csharpAnnounce.publicKey,
    signature:
      'cc681095a84568768153c18e9ae38865badbefab8cd11f781177b7590ace5bc1cdd4adbcbbadfc2644419dc29720318a224f3dd69c3c45e3e44c407f67b76c8e',
    timestamp: 1735000030,
    port: 7777,
  };

  it('aceita anúncio e remoção assinados diretamente pelo C# (.NET ECDSA P-256 P1363)', async () => {
    const pubRaw = Buffer.from(csharpAnnounce.publicKey, 'hex');
    expect(fingerprintOf(pubRaw)).toBe(csharpFingerprint);
    expect(shortFingerprintOf(csharpFingerprint)).toBe(csharpShort);

    let now = csharpAnnounce.timestamp * 1000;
    const app = buildApp({ nowMs: () => now, ttlSeconds: 120, trustProxy: true });

    const resAnnounce = await app.inject({
      method: 'POST',
      url: '/v1/announce',
      remoteAddress: '189.11.176.98',
      payload: csharpAnnounce,
    });
    expect(resAnnounce.statusCode).toBe(200);
    expect(resAnnounce.json()).toMatchObject({
      ok: true,
      id: csharpFingerprint,
      shortFingerprint: csharpShort,
      host: 'jogar.pbs-loader.tech',
      port: 7777,
    });

    const resList = await app.inject({ method: 'GET', url: '/v1/servers' });
    expect(resList.statusCode).toBe(200);
    const listBody = resList.json();
    expect(listBody.servers).toHaveLength(1);
    expect(listBody.servers[0]).toMatchObject({
      id: csharpFingerprint,
      host: 'jogar.pbs-loader.tech',
      port: 7777,
      name: 'Linha Expressa SP',
      map: 'Guarulhos Remake',
      players: 12,
      maxPlayers: 32,
      passwordRequired: false,
      protocolVersion: 3,
    });

    now = csharpRemove.timestamp * 1000;
    const resRemove = await app.inject({
      method: 'DELETE',
      url: '/v1/announce',
      remoteAddress: '189.11.176.98',
      payload: csharpRemove,
    });
    expect(resRemove.statusCode).toBe(200);
    expect(resRemove.json()).toEqual({ ok: true, removed: true });

    const resAfter = await app.inject({ method: 'GET', url: '/v1/servers' });
    expect(resAfter.json().servers).toHaveLength(0);
    await app.close();
  });

  it('rejeita assinatura C# adulterada em qualquer campo', () => {
    const pubRaw = Buffer.from(csharpAnnounce.publicKey, 'hex');
    const sigRaw = Buffer.from(csharpAnnounce.signature, 'hex');
    const tampered = buildAnnouncePayload({ ...csharpAnnounce, players: 13 });
    expect(verifyP256Signature(pubRaw, tampered, sigRaw)).toBe(false);
  });
});

describe('API do diretório público', () => {
  it('anuncia, ordena por jogadores, expira por TTL e responde /health', async () => {
    let now = 1_735_000_000_000;
    const app = buildApp({ nowMs: () => now, ttlSeconds: 60 });
    const s1 = createIdentity();
    const s2 = createIdentity();

    const r1 = await app.inject({
      method: 'POST',
      url: '/v1/announce',
      remoteAddress: '203.0.113.10',
      payload: signAnnounce(s1, {
        timestamp: Math.floor(now / 1000),
        port: 7777,
        name: 'Servidor A',
        map: 'Mapa SP',
        players: 3,
        maxPlayers: 32,
        passwordRequired: false,
        protocolVersion: 3,
      }),
    });
    expect(r1.statusCode).toBe(200);
    expect(r1.json().host).toBe('203.0.113.10');

    const r2 = await app.inject({
      method: 'POST',
      url: '/v1/announce',
      remoteAddress: '203.0.113.11',
      payload: signAnnounce(s2, {
        timestamp: Math.floor(now / 1000),
        port: 7778,
        name: 'Servidor B',
        map: 'Mapa RJ',
        players: 18,
        maxPlayers: 32,
        passwordRequired: true,
        protocolVersion: 3,
      }),
    });
    expect(r2.statusCode).toBe(200);

    const list = (await app.inject({ method: 'GET', url: '/v1/servers' })).json();
    expect(list.servers.map((s: { name: string }) => s.name)).toEqual(['Servidor B', 'Servidor A']);

    const health = (await app.inject({ method: 'GET', url: '/health' })).json();
    expect(health).toMatchObject({ ok: true, activeServers: 2 });

    // Avança além do TTL de 60s -> ambos devem expirar.
    now += 61_000;
    const expired = (await app.inject({ method: 'GET', url: '/v1/servers' })).json();
    expect(expired.servers).toHaveLength(0);
    await app.close();
  });

  it('rejeita IP privado, timestamp expirado e excesso de servidores por IP', async () => {
    const now = 1_735_000_000_000;
    const app = buildApp({ nowMs: () => now, maxPerIp: 2 });

    const priv = createIdentity();
    const resPriv = await app.inject({
      method: 'POST',
      url: '/v1/announce',
      remoteAddress: '192.168.1.50',
      payload: signAnnounce(priv, {
        timestamp: Math.floor(now / 1000),
        port: 7777,
        name: 'Privado',
        map: 'Mapa',
        players: 0,
        maxPlayers: 16,
        passwordRequired: false,
        protocolVersion: 3,
      }),
    });
    expect(resPriv.statusCode).toBe(400);

    const old = createIdentity();
    const resOld = await app.inject({
      method: 'POST',
      url: '/v1/announce',
      remoteAddress: '198.51.100.5',
      payload: signAnnounce(old, {
        timestamp: Math.floor(now / 1000) - 600,
        port: 7777,
        name: 'Atrasado',
        map: 'Mapa',
        players: 0,
        maxPlayers: 16,
        passwordRequired: false,
        protocolVersion: 3,
      }),
    });
    expect(resOld.statusCode).toBe(400);

    // 2 servidores no mesmo IP passam; o 3º bate no limite maxPerIp=2.
    for (let i = 0; i < 3; i++) {
      const id = createIdentity();
      const res = await app.inject({
        method: 'POST',
        url: '/v1/announce',
        remoteAddress: '198.51.100.20',
        payload: signAnnounce(id, {
          timestamp: Math.floor(now / 1000),
          port: 7777 + i,
          name: `Srv ${i}`,
          map: 'Mapa',
          players: i,
          maxPlayers: 16,
          passwordRequired: false,
          protocolVersion: 3,
        }),
      });
      expect(res.statusCode).toBe(i < 2 ? 200 : 429);
    }

    await app.close();
  });

  it('bloqueia e desbloqueia servidores via moderação admin com persistência em arquivo', async () => {
    const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'pbsu-dir-'));
    const blocklistFile = path.join(tempDir, 'banidos.txt');
    const now = 1_735_000_000_000;
    const app = buildApp({ nowMs: () => now, adminToken: 'segredo-forte-123', blocklistFile });

    try {
      const id = createIdentity();
      const announcePayload = signAnnounce(id, {
        timestamp: Math.floor(now / 1000),
        port: 7777,
        name: 'Spam',
        map: 'Mapa',
        players: 1,
        maxPlayers: 16,
        passwordRequired: false,
        protocolVersion: 3,
      });

      expect((await app.inject({ method: 'POST', url: '/v1/announce', remoteAddress: '198.51.100.40', payload: announcePayload })).statusCode).toBe(200);

      // Sem token -> 401
      expect((await app.inject({ method: 'POST', url: '/v1/admin/block', payload: { fingerprint: id.fingerprint } })).statusCode).toBe(401);

      // Com token -> bloqueia e remove da lista ativa imediatamente
      const blockRes = await app.inject({
        method: 'POST',
        url: '/v1/admin/block',
        headers: { 'x-admin-token': 'segredo-forte-123' },
        payload: { fingerprint: id.shortFingerprint },
      });
      expect(blockRes.statusCode).toBe(200);
      expect((await app.inject({ method: 'GET', url: '/v1/servers' })).json().servers).toHaveLength(0);

      // Novo anúncio do mesmo servidor -> 403
      expect((await app.inject({ method: 'POST', url: '/v1/announce', remoteAddress: '198.51.100.40', payload: announcePayload })).statusCode).toBe(403);
      expect(fs.readFileSync(blocklistFile, 'utf8')).toContain(id.shortFingerprint);

      // Desbloqueio -> volta a aceitar
      const unblockRes = await app.inject({
        method: 'DELETE',
        url: `/v1/admin/block/${id.shortFingerprint}`,
        headers: { 'x-admin-token': 'segredo-forte-123' },
      });
      expect(unblockRes.statusCode).toBe(200);
      expect((await app.inject({ method: 'POST', url: '/v1/announce', remoteAddress: '198.51.100.40', payload: announcePayload })).statusCode).toBe(200);

      // Remoção assinada com chave errada -> 401
      const other = createIdentity();
      const badRemove = signRemove(other, Math.floor(now / 1000), 7777);
      badRemove.publicKey = id.publicKeyHex;
      expect((await app.inject({ method: 'DELETE', url: '/v1/announce', remoteAddress: '198.51.100.40', payload: badRemove })).statusCode).toBe(401);
    } finally {
      await app.close();
      fs.rmSync(tempDir, { recursive: true, force: true });
    }
  });

  it('valida regras de IP privado e hostOverride', () => {
    expect(isPrivateOrReservedIp('127.0.0.1')).toBe(true);
    expect(isPrivateOrReservedIp('10.0.0.5')).toBe(true);
    expect(isPrivateOrReservedIp('192.168.0.10')).toBe(true);
    expect(isPrivateOrReservedIp('100.64.0.1')).toBe(true);
    expect(isPrivateOrReservedIp('189.11.176.98')).toBe(false);

    expect(validateHostOverride('localhost', false).ok).toBe(false);
    expect(validateHostOverride('192.168.1.5', false).ok).toBe(false);
    expect(validateHostOverride('Jogar.PBS-Loader.Tech', false)).toEqual({ ok: true, value: 'jogar.pbs-loader.tech' });
    expect(validateHostOverride('189.11.176.98', false)).toEqual({ ok: true, value: '189.11.176.98' });
  });
});
