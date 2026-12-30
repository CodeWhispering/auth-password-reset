import { describe, expect, it } from 'vitest';
import { base32Decode, base32Encode, createSealer, hotp, otpauthUri, recoveryCodes, totp, verifyTotp } from '../server/totp.js';
import { checkPassword, deviceLabel, passwordStrength } from '../server/rules.js';

const RFC = Buffer.from('12345678901234567890');

describe('TOTP', () => {
  it('vetores oficiais do HOTP (RFC 4226) e do TOTP (RFC 6238)', () => {
    expect([0, 1, 2, 3, 4, 5, 6, 7, 8, 9].map((c) => hotp(RFC, c))).toEqual(['755224', '287082', '359152', '969429', '338314', '254676', '287922', '162583', '399871', '520489']);
    expect(hotp(RFC, Math.floor(59 / 30), 8)).toBe('94287082');
    expect(hotp(RFC, Math.floor(1111111109 / 30), 8)).toBe('07081804');
    expect(hotp(RFC, Math.floor(20000000000 / 30), 8)).toBe('65353130');
  });

  it('Base32 de ida e volta (RFC 4648)', () => {
    expect(base32Encode(Buffer.from('foobar'))).toBe('MZXW6YTBOI');
    expect(base32Decode('mzxw 6ytb oi').toString()).toBe('foobar');
    const s = Buffer.from([0, 255, 17, 34, 99, 200, 1, 2, 3, 4]);
    expect(base32Decode(base32Encode(s))).toEqual(s);
    expect(() => base32Decode('A1')).toThrow(/inválido/);
  });

  it('aceita um passo de diferença no relógio e não aceita o mesmo código duas vezes', () => {
    const now = 1_766_000_000_000;
    const code = totp(RFC, now - 30_000);
    const step = verifyTotp(RFC, code, { now });
    expect(step).toBe(Math.floor(now / 30_000) - 1);
    expect(verifyTotp(RFC, code, { now, lastStep: step })).toBeNull();
    expect(verifyTotp(RFC, totp(RFC, now - 90_000), { now })).toBeNull();
    expect(verifyTotp(RFC, '12345', { now })).toBeNull();
    expect(verifyTotp(RFC, `${totp(RFC, now).slice(0, 3)} ${totp(RFC, now).slice(3)}`, { now })).not.toBeNull();
  });

  it('segredo cifrado (AES-GCM): abre com a chave certa, falha se adulterado', () => {
    const a = createSealer('x'.repeat(32));
    const sealed = a.seal(RFC);
    expect(a.open(sealed)).toEqual(RFC);
    expect(sealed).not.toContain(RFC.toString('base64'));
    expect(() => createSealer('y'.repeat(32)).open(sealed)).toThrow();
    const bad = Buffer.from(sealed, 'base64');
    bad[bad.length - 1] ^= 1;
    expect(() => a.open(bad.toString('base64'))).toThrow();
    expect(() => createSealer('curta')).toThrow(/16\+/);
  });

  it('URI do QR Code e códigos de recuperação únicos', () => {
    expect(otpauthUri({ secret: Buffer.from('foobar'), account: 'ana@example.com', issuer: 'Conta Segura' })).toBe('otpauth://totp/Conta%20Segura:ana%40example.com?secret=MZXW6YTBOI&issuer=Conta%20Segura&algorithm=SHA1&digits=6&period=30');
    const codes = recoveryCodes();
    expect(codes).toHaveLength(10);
    expect(new Set(codes).size).toBe(10);
    expect(codes.every((c) => /^[a-z2-9]{5}-[a-z2-9]{5}$/.test(c) && !/[01ilo]/.test(c))).toBe(true);
  });
});

describe('regras de senha e aparelho', () => {
  it('recusa curta, comum (com variações), repetitiva e com nome ou e-mail', () => {
    expect(checkPassword('curta')).toMatch(/10 caracteres/);
    expect(checkPassword('senha12345')).toMatch(/muito usada/);
    expect(checkPassword('Senha@123!!')).toMatch(/muito usada/);
    expect(checkPassword('aaaaaaaaaaaa')).toMatch(/repetitiva/);
    expect(checkPassword('marina.duarte2026', { email: 'marina.duarte@example.com' })).toMatch(/e-mail/);
    expect(checkPassword('duarte-e-familia', { name: 'Marina Duarte' })).toMatch(/nome/);
    expect(checkPassword('1234567890abc')).toMatch(/Sequências/);
    expect(checkPassword('trem azul passa as sete')).toBeNull();
  });

  it('força: frase longa é forte; a barrinha nunca chama de forte o que o servidor recusa', () => {
    expect(passwordStrength('trem azul passa as sete')).toBe(4);
    expect(passwordStrength('Kx9!mz2#Qw')).toBe(3);
    expect(passwordStrength('senha12345')).toBe(1);
    expect(passwordStrength('')).toBe(0);
  });

  it('nome do aparelho pelo User-Agent', () => {
    expect(deviceLabel('Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36')).toBe('Chrome no Windows');
    expect(deviceLabel('Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 Version/18.0 Mobile/15E148 Safari/604.1')).toBe('Safari no iPhone');
    expect(deviceLabel('Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0')).toBe('Firefox no Linux');
    expect(deviceLabel('Mozilla/5.0 (Windows NT 10.0) AppleWebKit/537.36 Chrome/131.0 Safari/537.36 Edg/131.0')).toBe('Edge no Windows');
    expect(deviceLabel('curl/8.5.0')).toBe('Programa no sistema desconhecido');
  });
});
