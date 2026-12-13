import crypto from 'node:crypto';

// Cabeçalho DER SPKI para ECDSA NIST P-256 (prime256v1) + prefixo 0x04 de ponto não comprimido (X || Y).
const P256_SPKI_PREFIX = Buffer.from(
  '3059301306072a8648ce3d020106082a8648ce3d03010703420004',
  'hex',
);

export const PUBLIC_KEY_BYTES = 64;
export const SIGNATURE_BYTES = 64;

export interface AnnouncePayloadFields {
  timestamp: number;
  port: number;
  hostOverride: string;
  name: string;
  map: string;
  players: number;
  maxPlayers: number;
  passwordRequired: boolean;
  protocolVersion: number;
  catalogDigest: string;
}

export interface RemovePayloadFields {
  timestamp: number;
  port: number;
}

/** SHA-256 em hex minúsculo da chave pública bruta (64 bytes, X || Y), idêntico a ServerIdentity.FingerprintOf no C#. */
export function fingerprintOf(rawPublicKey: Buffer): string {
  if (rawPublicKey.length !== PUBLIC_KEY_BYTES) {
    throw new Error('public key must be 64 bytes');
  }
  return crypto.createHash('sha256').update(rawPublicKey).digest('hex');
}

export function shortFingerprintOf(fingerprintHex: string): string {
  if (fingerprintHex.length < 16) return fingerprintHex;
  return `${fingerprintHex.slice(0, 4)}-${fingerprintHex.slice(4, 8)}-${fingerprintHex.slice(8, 12)}-${fingerprintHex.slice(12, 16)}`;
}

/** Payload canônico assinado pelo mp-servidor em POST /v1/announce. */
export function buildAnnouncePayload(fields: AnnouncePayloadFields): Buffer {
  const canonical = [
    'pbsu-directory-announce-v1',
    String(fields.timestamp),
    String(fields.port),
    fields.hostOverride,
    fields.name,
    fields.map,
    String(fields.players),
    String(fields.maxPlayers),
    fields.passwordRequired ? '1' : '0',
    String(fields.protocolVersion),
    fields.catalogDigest.toLowerCase(),
  ].join('\n');
  return Buffer.from(canonical, 'utf8');
}

/** Payload canônico assinado pelo mp-servidor em DELETE /v1/announce. */
export function buildRemovePayload(fields: RemovePayloadFields): Buffer {
  const canonical = [
    'pbsu-directory-remove-v1',
    String(fields.timestamp),
    String(fields.port),
  ].join('\n');
  return Buffer.from(canonical, 'utf8');
}

/**
 * Verifica assinatura ECDSA P-256 (SHA-256, IEEE P1363 R || S de 64 bytes) usando chave pública bruta de 64 bytes (X || Y).
 * Compatível bit a bit com ServerIdentity.cs do PBSLoaderCommonMultiplayer.Protocol.
 */
export function verifyP256Signature(
  rawPublicKey: Buffer,
  payload: Buffer,
  signature: Buffer,
): boolean {
  if (rawPublicKey.length !== PUBLIC_KEY_BYTES || signature.length !== SIGNATURE_BYTES) {
    return false;
  }
  try {
    const spki = Buffer.concat([P256_SPKI_PREFIX, rawPublicKey]);
    const key = crypto.createPublicKey({ key: spki, format: 'der', type: 'spki' });
    return crypto.verify(
      'sha256',
      payload,
      { key, dsaEncoding: 'ieee-p1363' },
      signature,
    );
  } catch {
    return false;
  }
}

export function decodeHexFixed(value: unknown, expectedBytes: number): Buffer | null {
  if (typeof value !== 'string' || value.length !== expectedBytes * 2) return null;
  if (!/^[0-9a-fA-F]+$/.test(value)) return null;
  return Buffer.from(value, 'hex');
}

export function timingSafeTokenEqual(provided: string | undefined, expected: string): boolean {
  if (!provided || !expected) return false;
  const a = Buffer.from(provided, 'utf8');
  const b = Buffer.from(expected, 'utf8');
  if (a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
}
