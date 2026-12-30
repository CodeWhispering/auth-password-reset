/**
 * TOTP (RFC 6238) e Base32 (RFC 4648), só com node:crypto: o mesmo código de 6 dígitos que
 * Google Authenticator, Microsoft Authenticator, Authy e 1Password mostram.
 *
 * O segredo fica cifrado no banco (AES-256-GCM com uma chave derivada de APP_SECRET), então
 * um vazamento só do banco não entrega os segredos.
 */
import { createCipheriv, createDecipheriv, createHmac, randomBytes, scryptSync, timingSafeEqual } from 'node:crypto';

const ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

export function base32Encode(buf) {
  let bits = 0;
  let value = 0;
  let out = '';
  for (const byte of buf) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      out += ALPHABET[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) out += ALPHABET[(value << (5 - bits)) & 31];
  return out;
}

export function base32Decode(str) {
  const clean = String(str).toUpperCase().replace(/[\s=-]/g, '');
  let bits = 0;
  let value = 0;
  const out = [];
  for (const ch of clean) {
    const i = ALPHABET.indexOf(ch);
    if (i < 0) throw new Error(`caractere inválido em Base32: ${ch}`);
    value = (value << 5) | i;
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 255);
      bits -= 8;
    }
  }
  return Buffer.from(out);
}

/** HOTP (RFC 4226): HMAC-SHA1 do contador, "truncamento dinâmico", 6 dígitos. */
export function hotp(secret, counter, digits = 6) {
  const msg = Buffer.alloc(8);
  msg.writeBigUInt64BE(BigInt(counter));
  const h = createHmac('sha1', secret).update(msg).digest();
  const offset = h[h.length - 1] & 0x0f;
  const code = ((h[offset] & 0x7f) << 24) | (h[offset + 1] << 16) | (h[offset + 2] << 8) | h[offset + 3];
  return String(code % 10 ** digits).padStart(digits, '0');
}

export const STEP = 30;
export const stepAt = (ms) => Math.floor(ms / 1000 / STEP);
export const totp = (secret, ms = Date.now()) => hotp(secret, stepAt(ms));

/**
 * Confere o código aceitando 1 passo antes e 1 depois (relógio do celular um pouco fora).
 * Devolve o passo usado (para impedir que o mesmo código seja usado de novo) ou null.
 */
export function verifyTotp(secret, code, { now = Date.now(), window = 1, lastStep = -1 } = {}) {
  const c = String(code ?? '').replace(/\s/g, '');
  if (!/^\d{6}$/.test(c)) return null;
  const current = stepAt(now);
  for (let k = -window; k <= window; k += 1) {
    const step = current + k;
    if (step <= lastStep) continue;
    const expected = hotp(secret, step);
    if (timingSafeEqual(Buffer.from(expected), Buffer.from(c))) return step;
  }
  return null;
}

export const newSecret = () => randomBytes(20);

/** Endereço otpauth:// que vira QR Code para o app autenticador ler. */
export function otpauthUri({ secret, account, issuer }) {
  const label = `${encodeURIComponent(issuer)}:${encodeURIComponent(account)}`;
  return `otpauth://totp/${label}?secret=${base32Encode(secret)}&issuer=${encodeURIComponent(issuer)}&algorithm=SHA1&digits=6&period=${STEP}`;
}

/** Cifra/decifra o segredo para guardar no banco. */
export function createSealer(appSecret) {
  if (!appSecret || appSecret.length < 16) throw new Error('APP_SECRET precisa ter 16+ caracteres.');
  const key = scryptSync(appSecret, 'auth-password-reset:totp', 32);
  return {
    seal(plain) {
      const iv = randomBytes(12);
      const c = createCipheriv('aes-256-gcm', key, iv);
      const data = Buffer.concat([c.update(plain), c.final()]);
      return Buffer.concat([iv, c.getAuthTag(), data]).toString('base64');
    },
    open(sealed) {
      const buf = Buffer.from(sealed, 'base64');
      const d = createDecipheriv('aes-256-gcm', key, buf.subarray(0, 12));
      d.setAuthTag(buf.subarray(12, 28));
      return Buffer.concat([d.update(buf.subarray(28)), d.final()]);
    },
  };
}

/** 10 códigos de recuperação de 10 caracteres (xxxxx-xxxxx), sem letras confundíveis. */
export function recoveryCodes(n = 10) {
  const chars = 'abcdefghjkmnpqrstuvwxyz23456789';
  return Array.from({ length: n }, () => {
    const b = randomBytes(10);
    const s = [...b].map((x) => chars[x % chars.length]).join('');
    return `${s.slice(0, 5)}-${s.slice(5)}`;
  });
}
