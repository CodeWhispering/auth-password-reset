import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { createAccounts } from '../server/accounts.js';
import { createAuthServer } from '../server/app.js';
import { base32Decode, totp } from '../server/totp.js';
import { client } from './helpers/client.js';

process.emitWarning = () => {};
let clock = Date.UTC(2026, 11, 17, 15, 0, 0);
const tick = (ms) => (clock += ms);
let accounts, server, base;
const PASS = 'trem azul passa as sete';
const ANDROID = 'Mozilla/5.0 (Linux; Android 14) AppleWebKit/537.36 Chrome/131.0 Mobile Safari/537.36';
const listen = (s) => new Promise((r) => s.listen(0, '127.0.0.1', () => r(`http://127.0.0.1:${s.address().port}`)));
const mails = () => accounts.outbox();
const lastLink = (purpose) => mails().find((m) => m.purpose === purpose)?.text.match(/#\/redefinir\/(\S+)/)?.[1];

beforeAll(async () => {
  accounts = createAccounts(':memory:', { appSecret: 's'.repeat(40), appUrl: 'https://conta.example.com', now: () => clock });
  server = createAuthServer({ accounts, appName: 'Conta Segura', appUrl: 'https://conta.example.com', trustProxy: true, rateLimit: { limit: 100_000, windowMs: 60_000 } });
  base = await listen(server);
});
afterAll(() => new Promise((r) => server.close(r)));

describe('cadastro, sessão e CSRF', () => {
  it('valida, recusa e-mail repetido e entra com cookie HttpOnly', async () => {
    const c = client(base);
    const bad = await c.post('/api/conta', { nome: '', email: 'x', senha: 'senha12345' });
    expect(bad.status).toBe(422);
    expect(Object.keys(bad.data.error.details).sort()).toEqual(['email', 'nome', 'senha']);
    const ok = await c.post('/api/conta', { nome: 'Ana Ribeiro', email: 'Ana@Example.com ', senha: PASS });
    expect(ok.status).toBe(201);
    const cookie = ok.headers.getSetCookie()[0];
    expect(cookie).toMatch(/^sid=[\w-]{43}; Path=\/; HttpOnly; SameSite=Lax; Max-Age=2592000$/);
    expect((await c.get('/api/eu')).data.user).toMatchObject({ email: 'ana@example.com', twoFactor: false });
    expect((await client(base).post('/api/conta', { nome: 'Outra', email: 'ana@example.com', senha: PASS })).status).toBe(409);
  });

  it('sem o cabeçalho anti-CSRF ou com origem de fora, nada muda', async () => {
    const r1 = await fetch(`${base}/api/sessao`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{}' });
    expect(r1.status).toBe(403);
    const c = client(base);
    expect((await c.call('POST', '/api/sessao', { email: 'a', senha: 'b' }, { Origin: 'https://site-malicioso.example' })).status).toBe(403);
    expect((await c.call('POST', '/api/sessao', { email: 'ana@example.com', senha: PASS }, { Origin: 'https://conta.example.com' })).status).toBe(200);
  });
});

describe('login e bloqueio', () => {
  it('mesma mensagem para e-mail inexistente; bloqueio após 5 erros, por IP + e-mail, que expira', async () => {
    const c = client(base, { ip: '10.0.0.5' });
    const unknown = await c.post('/api/sessao', { email: 'ninguem@example.com', senha: 'qualquer coisa' });
    const wrong = await c.post('/api/sessao', { email: 'ana@example.com', senha: 'errada errada' });
    expect([unknown.status, wrong.status]).toEqual([401, 401]);
    expect(unknown.data.error.message).toBe(wrong.data.error.message.replace(/ Restam.*$/, ''));
    for (let i = 0; i < 3; i += 1) await c.post('/api/sessao', { email: 'ana@example.com', senha: 'errada errada' });
    const last = await c.post('/api/sessao', { email: 'ana@example.com', senha: 'errada errada' });
    expect(last.data.error.message).toMatch(/bloqueadas por 15 minutos/);
    const locked = await c.post('/api/sessao', { email: 'ana@example.com', senha: PASS });
    expect(locked.status).toBe(429);
    expect(locked.headers.get('retry-after')).toBe('900');
    expect((await client(base, { ip: '10.0.0.9' }).post('/api/sessao', { email: 'ana@example.com', senha: PASS })).status).toBe(200);
    tick(15 * 60_000 + 1000);
    expect((await c.post('/api/sessao', { email: 'ana@example.com', senha: PASS })).status).toBe(200);
  });

  it('aparelho novo gera aviso por e-mail; o mesmo aparelho não', async () => {
    const before = mails().filter((m) => m.purpose === 'novo_acesso').length;
    await client(base, { ua: ANDROID }).post('/api/sessao', { email: 'ana@example.com', senha: PASS });
    await client(base, { ua: ANDROID }).post('/api/sessao', { email: 'ana@example.com', senha: PASS });
    const after = mails().filter((m) => m.purpose === 'novo_acesso');
    expect(after.length).toBe(before + 1);
    expect(after[0].text).toMatch(/Chrome no Android/);
  });
});

describe('esqueci a senha', () => {
  it('resposta igual exista ou não a conta; link de uso único, que expira e derruba as sessões', async () => {
    const other = client(base);
    await other.post('/api/sessao', { email: 'ana@example.com', senha: PASS });
    const c = client(base);
    const a = await c.post('/api/senha/esqueci', { email: 'ninguem@example.com' });
    const b = await c.post('/api/senha/esqueci', { email: 'ana@example.com' });
    expect([a.status, b.status]).toEqual([202, 202]);
    expect(a.data).toEqual(b.data);
    const token = lastLink('redefinir_senha');
    expect(mails()[0].text).toContain('https://conta.example.com/#/redefinir/');
    expect((await c.get(`/api/senha/redefinir/${token}`)).data).toMatchObject({ email: 'an•@example.com', twoFactor: false });
    const weak = await c.post('/api/senha/redefinir', { token, senha: 'senha12345' });
    expect(weak.data.error.details.senha).toMatch(/muito usada/);
    const same = await c.post('/api/senha/redefinir', { token, senha: PASS });
    expect(same.data.error.details.senha).toMatch(/diferente da atual/);
    const ok = await c.post('/api/senha/redefinir', { token, senha: 'cafe com pao de queijo' });
    expect(ok.status).toBe(200);
    expect((await c.get('/api/eu')).status).toBe(200);
    expect((await other.get('/api/eu')).status).toBe(401); // os outros aparelhos saíram
    expect((await c.post('/api/senha/redefinir', { token, senha: 'outra senha comprida' })).status).toBe(410);
    expect(mails()[0].purpose).toBe('senha_alterada');
    // link vencido
    await c.post('/api/senha/esqueci', { email: 'ana@example.com' });
    const late = lastLink('redefinir_senha');
    tick(31 * 60_000);
    expect((await c.get(`/api/senha/redefinir/${late}`)).status).toBe(410);
  });

  it('no máximo 3 links por hora (em silêncio)', async () => {
    tick(2 * 3600_000);
    const count = () => mails().filter((m) => m.purpose === 'redefinir_senha').length;
    const start = count();
    for (let i = 0; i < 5; i += 1) await client(base).post('/api/senha/esqueci', { email: 'ana@example.com' });
    expect(count() - start).toBe(3);
  });
});

let secret;
let codes;
describe('verificação em duas etapas', () => {
  let c;
  it('ativa só com um código certo e entrega 10 códigos de recuperação', async () => {
    c = client(base);
    await c.post('/api/sessao', { email: 'ana@example.com', senha: 'cafe com pao de queijo' });
    const start = await c.post('/api/2fa/iniciar');
    expect(start.data.uri).toMatch(/^otpauth:\/\/totp\/Conta%20Segura:ana%40example\.com\?secret=[A-Z2-7]{32}&/);
    expect(start.data.qr).toMatch(/^<svg/);
    secret = base32Decode(start.data.secret);
    expect((await c.post('/api/2fa/ativar', { codigo: '000000' })).status).toBe(422);
    const on = await c.post('/api/2fa/ativar', { codigo: totp(secret, clock) });
    codes = on.data.recoveryCodes;
    expect(codes).toHaveLength(10);
    expect((await c.get('/api/eu')).data.user).toMatchObject({ twoFactor: true, recoveryLeft: 10 });
  });

  it('login pede o código; código errado, repetido ou ticket vencido não entram', async () => {
    tick(60_000);
    const d = client(base);
    const first = await d.post('/api/sessao', { email: 'ana@example.com', senha: 'cafe com pao de queijo' });
    expect(first.data).toEqual({ mfa: true, ticket: expect.any(String) });
    expect(d.jar.has('sid')).toBe(false);
    expect((await d.post('/api/sessao/2fa', { ticket: first.data.ticket, codigo: '123456' })).status).toBe(401);
    const code = totp(secret, clock);
    expect((await d.post('/api/sessao/2fa', { ticket: first.data.ticket, codigo: code })).status).toBe(200);
    const e = client(base);
    const again = await e.post('/api/sessao', { email: 'ana@example.com', senha: 'cafe com pao de queijo' });
    expect((await e.post('/api/sessao/2fa', { ticket: again.data.ticket, codigo: code })).status).toBe(401); // mesmo código: não
    tick(6 * 60_000);
    expect((await e.post('/api/sessao/2fa', { ticket: again.data.ticket, codigo: totp(secret, clock) })).data.error.code).toBe('mfa_expired');
  });

  it('código de recuperação entra uma vez e avisa por e-mail', async () => {
    const d = client(base);
    const t1 = (await d.post('/api/sessao', { email: 'ana@example.com', senha: 'cafe com pao de queijo' })).data.ticket;
    expect((await d.post('/api/sessao/2fa', { ticket: t1, codigo: codes[0].toUpperCase() })).status).toBe(200);
    expect(mails()[0]).toMatchObject({ purpose: 'codigo_recuperacao' });
    expect(mails()[0].text).toMatch(/Restam 9/);
    const t2 = (await d.post('/api/sessao', { email: 'ana@example.com', senha: 'cafe com pao de queijo' })).data.ticket;
    expect((await d.post('/api/sessao/2fa', { ticket: t2, codigo: codes[0] })).status).toBe(401);
  });

  it('redefinir senha com 2FA ligado exige também o código', async () => {
    tick(3 * 3600_000);
    await client(base).post('/api/senha/esqueci', { email: 'ana@example.com' });
    const token = lastLink('redefinir_senha');
    const r = client(base);
    expect((await r.get(`/api/senha/redefinir/${token}`)).data.twoFactor).toBe(true);
    const no = await r.post('/api/senha/redefinir', { token, senha: 'girassol no jardim azul' });
    expect(no.data.error.details.codigo).toMatch(/duas etapas/);
    expect((await r.post('/api/senha/redefinir', { token, senha: 'girassol no jardim azul', codigo: codes[1] })).status).toBe(200);
  });

  it('revisão de segurança: com só o link, não dá para chutar o código do 2FA', async () => {
    tick(3 * 3600_000);
    await client(base).post('/api/senha/esqueci', { email: 'ana@example.com' });
    const token = lastLink('redefinir_senha');
    const r = client(base);
    const tries = [];
    for (let i = 0; i < 6; i++) tries.push((await r.post('/api/senha/redefinir', { token, senha: 'outra senha bem comprida', codigo: String(100000 + i) })).status);
    expect(tries).toEqual([422, 422, 422, 422, 422, 410]);
    // no 5º erro o link morreu: nem o código certo serve mais
    tick(16 * 60_000);
    expect((await r.post('/api/senha/redefinir', { token, senha: 'outra senha bem comprida', codigo: totp(secret, clock) })).status).toBe(410);
  });
});

describe('aparelhos, troca de senha e atividade', () => {
  const login = async (ua) => {
    const x = client(base, { ua });
    const t = (await x.post('/api/sessao', { email: 'ana@example.com', senha: 'girassol no jardim azul' })).data.ticket;
    tick(31_000); // um código novo a cada login (o anterior não vale de novo)
    expect((await x.post('/api/sessao/2fa', { ticket: t, codigo: totp(secret, clock) })).status).toBe(200);
    return x;
  };

  it('lista, desconecta um, desconecta os outros; trocar senha mantém este aparelho', async () => {
    const me = await login();
    const phone = await login(ANDROID);
    const list = (await me.get('/api/aparelhos')).data;
    const current = list.find((d) => d.current);
    expect(current.device).toBe('Chrome no Windows');
    expect((await me.del(`/api/aparelhos/${current.id}`)).status).toBe(422);
    const android = list.find((d) => d.device === 'Chrome no Android' && !d.current);
    expect((await me.del(`/api/aparelhos/${android.id}`)).status).toBe(204);
    expect((await phone.get('/api/eu')).status).toBe(401);
    await login(ANDROID);
    expect((await me.del('/api/aparelhos')).data.ended).toBeGreaterThan(0);
    expect((await me.get('/api/aparelhos')).data).toHaveLength(1);
    const bad = await me.post('/api/senha/trocar', { atual: 'errada', senha: 'outra frase bem comprida' });
    expect(bad.data.error.details.atual).toBe('Senha atual incorreta.');
    const third = await login();
    expect((await me.post('/api/senha/trocar', { atual: 'girassol no jardim azul', senha: 'outra frase bem comprida' })).status).toBe(200);
    expect((await me.get('/api/eu')).status).toBe(200);
    expect((await third.get('/api/eu')).status).toBe(401);
    const kinds = (await me.get('/api/atividade')).data.map((e) => e.kind);
    expect(kinds).toEqual(expect.arrayContaining(['senha_trocada', 'aparelho_desconectado', 'codigo_recuperacao', '2fa_ativada', 'senha_redefinida', 'senha_errada', 'bloqueado', 'conta_criada', '2fa_errado']));
  });

  it('desativar 2FA pede a senha; sair apaga a sessão', async () => {
    const me = await login.call(null).catch(() => null);
    expect(me).toBeNull(); // a senha mudou no teste anterior
    const x = client(base);
    const t = (await x.post('/api/sessao', { email: 'ana@example.com', senha: 'outra frase bem comprida' })).data.ticket;
    tick(31_000);
    await x.post('/api/sessao/2fa', { ticket: t, codigo: totp(secret, clock) });
    expect((await x.post('/api/2fa/desativar', { senha: 'errada' })).status).toBe(422);
    expect((await x.post('/api/2fa/desativar', { senha: 'outra frase bem comprida' })).status).toBe(200);
    expect(mails()[0].subject).toMatch(/desativada/);
    expect((await x.del('/api/sessao')).headers.getSetCookie()[0]).toMatch(/^sid=; .*Max-Age=0/);
    expect((await x.get('/api/eu')).status).toBe(401);
  });
});

describe('revisão de segurança: cadastro em massa', () => {
  it('o mesmo endereço não cria mais de 10 contas por hora', async () => {
    const c = client(base, { ip: '10.9.9.9' });
    const codes = [];
    for (let i = 0; i < 11; i++) codes.push((await c.post('/api/conta', { nome: `Pessoa ${i}`, email: `massa${i}@example.com`, senha: PASS })).status);
    expect(codes.slice(0, 10).every((s) => s === 201)).toBe(true);
    expect(codes[10]).toBe(429);
  });
});
