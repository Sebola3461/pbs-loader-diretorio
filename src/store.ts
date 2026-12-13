import fs from 'node:fs';
import path from 'node:path';
import { shortFingerprintOf } from './crypto.js';

export interface PublicServerEntry {
  id: string;
  fingerprint: string;
  shortFingerprint: string;
  publicKey: string;
  host: string;
  port: number;
  name: string;
  map: string;
  players: number;
  maxPlayers: number;
  passwordRequired: boolean;
  protocolVersion: number;
  catalogDigest: string;
  lastSeenUtc: string;
}

interface StoredServer extends PublicServerEntry {
  sourceIp: string;
  expiresAtMs: number;
}

export interface DirectoryStoreOptions {
  ttlMs: number;
  maxPerIp: number;
  blocklistFile?: string;
}

export class DirectoryStore {
  private readonly servers = new Map<string, StoredServer>();
  private readonly blocked = new Set<string>();
  private readonly ttlMs: number;
  private readonly maxPerIp: number;
  private readonly blocklistFile?: string;

  constructor(options: DirectoryStoreOptions) {
    this.ttlMs = options.ttlMs;
    this.maxPerIp = options.maxPerIp;
    this.blocklistFile = options.blocklistFile;
    this.loadBlocklist();
  }

  isBlocked(fingerprint: string): boolean {
    const clean = fingerprint.toLowerCase();
    return this.blocked.has(clean) || this.blocked.has(shortFingerprintOf(clean));
  }

  listBlocked(): string[] {
    return Array.from(this.blocked).sort();
  }

  block(fingerprintOrShort: string): string {
    const clean = fingerprintOrShort.trim().toLowerCase();
    this.blocked.add(clean);
    for (const [key, entry] of this.servers.entries()) {
      if (key === clean || entry.shortFingerprint === clean) {
        this.servers.delete(key);
      }
    }
    this.saveBlocklist();
    return clean;
  }

  unblock(fingerprintOrShort: string): boolean {
    const clean = fingerprintOrShort.trim().toLowerCase();
    const removed = this.blocked.delete(clean);
    if (removed) this.saveBlocklist();
    return removed;
  }

  upsert(
    entry: Omit<PublicServerEntry, 'id' | 'shortFingerprint' | 'lastSeenUtc'>,
    sourceIp: string,
    nowMs: number,
  ): { ok: true; server: PublicServerEntry } | { ok: false; status: number; error: string } {
    this.prune(nowMs);
    if (this.isBlocked(entry.fingerprint)) {
      return { ok: false, status: 403, error: 'servidor bloqueado no diretório' };
    }

    const existing = this.servers.get(entry.fingerprint);
    if (!existing) {
      let fromSameIp = 0;
      for (const s of this.servers.values()) {
        if (s.sourceIp === sourceIp) fromSameIp++;
      }
      if (fromSameIp >= this.maxPerIp) {
        return { ok: false, status: 429, error: `limite de ${this.maxPerIp} servidores ativos por IP atingido` };
      }
    }

    const stored: StoredServer = {
      ...entry,
      id: entry.fingerprint,
      shortFingerprint: shortFingerprintOf(entry.fingerprint),
      lastSeenUtc: new Date(nowMs).toISOString(),
      sourceIp,
      expiresAtMs: nowMs + this.ttlMs,
    };
    this.servers.set(entry.fingerprint, stored);
    return { ok: true, server: toPublic(stored) };
  }

  remove(fingerprint: string, port: number): boolean {
    const existing = this.servers.get(fingerprint);
    if (!existing || existing.port !== port) return false;
    return this.servers.delete(fingerprint);
  }

  listActive(nowMs: number): PublicServerEntry[] {
    this.prune(nowMs);
    return Array.from(this.servers.values())
      .map(toPublic)
      .sort((a, b) => (b.players - a.players) || a.name.localeCompare(b.name, 'pt-BR'));
  }

  activeCount(nowMs: number): number {
    this.prune(nowMs);
    return this.servers.size;
  }

  prune(nowMs: number): void {
    for (const [key, entry] of this.servers.entries()) {
      if (entry.expiresAtMs <= nowMs) {
        this.servers.delete(key);
      }
    }
  }

  private loadBlocklist(): void {
    if (!this.blocklistFile || !fs.existsSync(this.blocklistFile)) return;
    const raw = fs.readFileSync(this.blocklistFile, 'utf8');
    for (const line of raw.split(/\r?\n/)) {
      const clean = line.split('#')[0].trim().toLowerCase();
      if (clean.length > 0) this.blocked.add(clean);
    }
  }

  private saveBlocklist(): void {
    if (!this.blocklistFile) return;
    fs.mkdirSync(path.dirname(path.resolve(this.blocklistFile)), { recursive: true });
    const temp = `${this.blocklistFile}.tmp`;
    fs.writeFileSync(temp, Array.from(this.blocked).sort().join('\n') + '\n', 'utf8');
    fs.renameSync(temp, this.blocklistFile);
  }
}

function toPublic(s: StoredServer): PublicServerEntry {
  return {
    id: s.id,
    fingerprint: s.fingerprint,
    shortFingerprint: s.shortFingerprint,
    publicKey: s.publicKey,
    host: s.host,
    port: s.port,
    name: s.name,
    map: s.map,
    players: s.players,
    maxPlayers: s.maxPlayers,
    passwordRequired: s.passwordRequired,
    protocolVersion: s.protocolVersion,
    catalogDigest: s.catalogDigest,
    lastSeenUtc: s.lastSeenUtc,
  };
}
