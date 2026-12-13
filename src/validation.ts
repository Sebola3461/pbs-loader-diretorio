import net from 'node:net';

export const MAX_TEXT_BYTES = 64;
export const MAX_HOST_CHARS = 128;
export const MAX_CLOCK_SKEW_SECONDS = 300;
export const MAX_PLAYERS_LIMIT = 64;

const HOSTNAME_RE = /^(?=.{1,128}$)[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)+$/;

export function hasHiddenChars(text: string): boolean {
  for (let i = 0; i < text.length; i++) {
    const code = text.charCodeAt(i);
    if (code < 0x20 || code === 0x7f) return true;
    if (code === 0x2028 || code === 0x2029 || code === 0xfeff) return true;
  }
  return false;
}

export function isValidDisplayText(value: unknown, allowEmpty = false): value is string {
  if (typeof value !== 'string') return false;
  const trimmed = value.trim();
  if (!allowEmpty && trimmed.length === 0) return false;
  if (Buffer.byteLength(trimmed, 'utf8') > MAX_TEXT_BYTES) return false;
  return !hasHiddenChars(trimmed);
}

export function isValidPort(value: unknown): value is number {
  return typeof value === 'number' && Number.isInteger(value) && value >= 1024 && value <= 65535;
}

export function isValidCatalogDigest(value: unknown): value is string {
  if (value === undefined || value === null || value === '') return true;
  return typeof value === 'string' && /^[0-9a-fA-F]{64}$/.test(value);
}

export function normalizeIp(raw: string): string {
  const trimmed = raw.trim();
  if (trimmed.startsWith('::ffff:')) {
    const v4 = trimmed.slice(7);
    if (net.isIPv4(v4)) return v4;
  }
  return trimmed;
}

/** Verifica se o IP é loopback, rede privada RFC1918, link-local ou reservado. */
export function isPrivateOrReservedIp(ip: string): boolean {
  const clean = normalizeIp(ip);
  if (net.isIPv4(clean)) {
    const parts = clean.split('.').map(Number);
    const [a, b] = parts;
    if (a === 0 || a === 10 || a === 127) return true;
    if (a === 169 && b === 254) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    if (a === 100 && b >= 64 && b <= 127) return true; // CGNAT
    if (a >= 224) return true;
    return false;
  }
  if (net.isIPv6(clean)) {
    const lower = clean.toLowerCase();
    if (lower === '::1' || lower === '::') return true;
    if (lower.startsWith('fe80:') || lower.startsWith('fc') || lower.startsWith('fd')) return true;
    return false;
  }
  return true;
}

export function validateHostOverride(raw: unknown, allowPrivateHosts: boolean): { ok: true; value: string } | { ok: false; error: string } {
  if (raw === undefined || raw === null || raw === '') return { ok: true, value: '' };
  if (typeof raw !== 'string') return { ok: false, error: 'hostOverride deve ser texto' };
  const host = raw.trim();
  if (host.length === 0) return { ok: true, value: '' };
  if (host.length > MAX_HOST_CHARS || hasHiddenChars(host)) {
    return { ok: false, error: 'hostOverride inválido' };
  }

  const lower = host.toLowerCase();
  if (!allowPrivateHosts && (lower === 'localhost' || lower.endsWith('.local') || lower.endsWith('.internal'))) {
    return { ok: false, error: 'hostOverride não pode apontar para endereço local' };
  }

  if (net.isIP(host) !== 0) {
    if (!allowPrivateHosts && isPrivateOrReservedIp(host)) {
      return { ok: false, error: 'hostOverride não pode apontar para IP privado ou reservado' };
    }
    return { ok: true, value: normalizeIp(host) };
  }

  if (!HOSTNAME_RE.test(host)) {
    return { ok: false, error: 'hostOverride deve ser um domínio válido ou IP público' };
  }
  return { ok: true, value: lower };
}
