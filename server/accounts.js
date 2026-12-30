/**
 * Regras da conta: cadastro, login com bloqueio, verificação em duas etapas, recuperação e
 * troca de senha, sessões e registro de atividade. Tudo em SQLite; tokens e códigos ficam só
 * como hash (SHA-256), senhas com scrypt e o segredo do TOTP cifrado.
 */
import { createHash, randomBytes, timingSafeEqual } from 'node:crypto';
import { openDatabase, transaction } from './db.js';
import { HttpError } from './http.js';
import { createRateLimiter, hashPassword, hashToken, newToken, verifyPassword } from './security.js';
import { base32Encode, createSealer, newSecret, otpauthUri, recoveryCodes, verifyTotp } from './totp.js';
import { checkPassword, deviceLabel, normalizeEmail, validEmail } from './rules.js';
import { createMailer, templates } from './mail.js';

export const TTL = {
  session: 30 * 24 * 3600_000, // limite absoluto
  idle: 7 * 24 * 3600_000, // sem uso
  reset: 30 * 60_000,
  mfaTicket: 5 * 60_000,
  setup: 10 * 60_000,
};
export const MAX_RESETS_PER_HOUR = 3;

const MIGRATIONS = [
  `CREATE TABLE users (
     id INTEGER PRIMARY KEY,
     email TEXT NOT NULL UNIQUE,
     name TEXT NOT NULL,
     password_hash TEXT NOT NULL,
     totp_secret TEXT,
     totp_pending TEXT,
     totp_pending_at INTEGER,
     totp_last_step INTEGER NOT NULL DEFAULT -1,
     created_at INTEGER NOT NULL,
     password_changed_at INTEGER NOT NULL
   );
   CREATE TABLE sessions (
     hash BLOB PRIMARY KEY,
     id TEXT NOT NULL UNIQUE,
     user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
     created_at INTEGER NOT NULL,
     last_seen_at INTEGER NOT NULL,
     ip TEXT,
     device TEXT
   );
   CREATE TABLE reset_tokens (
     hash BLOB PRIMARY KEY,
     user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
     created_at INTEGER NOT NULL,
     expires_at INTEGER NOT NULL,
     used_at INTEGER
   );
   CREATE TABLE mfa_tickets (
     hash BLOB PRIMARY KEY,
     user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
     expires_at INTEGER NOT NULL,
     attempts INTEGER NOT NULL DEFAULT 0,
     ip TEXT,
     device TEXT
   );
   CREATE TABLE recovery_codes (
     user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
     hash BLOB NOT NULL,
     used_at INTEGER
   );
   CREATE TABLE events (
     id INTEGER PRIMARY KEY,
     user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
     at INTEGER NOT NULL,
     kind TEXT NOT NULL,
     ip TEXT,
     device TEXT
   );
   CREATE TABLE outbox (
     id INTEGER PRIMARY KEY,
     purpose TEXT NOT NULL,
     to_address TEXT NOT NULL,
     subject TEXT NOT NULL,
     text TEXT,
     html TEXT,
     status TEXT NOT NULL,
     error TEXT,
     message_id TEXT,
     created_at INTEGER NOT NULL,
     sent_at INTEGER
   );
   CREATE INDEX idx_events_user ON events(user_id, at);
   CREATE INDEX idx_sessions_user ON sessions(user_id);`,
];

const hashCode = (code) => createHash('sha256').update(String(code).toLowerCase().replace(/[^a-z0-9]/g, '')).digest();
const err = (status, code, message, details) => new HttpError(status, code, message, details);

export function createAccounts(file, { appSecret, appName = 'Conta Segura', appUrl = 'http://127.0.0.1:3061', now = () => Date.now(), mail = {}, lockout = {} }) {
  const db = openDatabase(file, MIGRATIONS);
  db.exec('PRAGMA foreign_keys = ON');
  const sealer = createSealer(appSecret);
  const ipLimiter = createRateLimiter({ max: 5, windowMs: 15 * 60_000, lockMs: 15 * 60_000, now, ...lockout.perIp });
  const emailLimiter = createRateLimiter({ max: 20, windowMs: 60 * 60_000, lockMs: 60 * 60_000, now, ...lockout.perEmail });
  const mfaLimiter = createRateLimiter({ max: 5, windowMs: 15 * 60_000, lockMs: 15 * 60_000, now });
  // contas em massa do mesmo endereço: no máximo 10 cadastros por hora
  const registerLimiter = createRateLimiter({ max: 10, windowMs: 60 * 60_000, lockMs: 60 * 60_000, now, ...lockout.register });
  const outbox = {
    add: ({ purpose, to, subject, text, html, status }) => Number(db.prepare('INSERT INTO outbox (purpose, to_address, subject, text, html, status, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)').run(purpose, to, subject, text, html, status, now()).lastInsertRowid),
    mark: (id, { status, error = null, messageId = null }) => db.prepare('UPDATE outbox SET status = ?, error = ?, message_id = ?, sent_at = ? WHERE id = ?').run(status, error, messageId, status === 'sent' ? now() : null, id),
  };
  const mailer = createMailer({ mode: 'outbox', from: { name: appName, address: 'nao-responda@example.com' }, ...mail, outbox });
  const mails = templates(appName);
  const link = (path) => `${appUrl.replace(/\/$/, '')}/#/${path}`;
  const when = (ms = now()) => new Date(ms).toLocaleString('pt-BR', { dateStyle: 'short', timeStyle: 'short', timeZone: 'America/Sao_Paulo' });
  // hash fixo para gastar o mesmo tempo quando o e-mail não existe (não denuncia cadastro pelo tempo)
  const dummyHash = hashPassword(randomBytes(16).toString('hex'));

  const userBy = (where, v) => db.prepare(`SELECT * FROM users WHERE ${where} = ?`).get(v);
  const log = (userId, kind, ctx = {}) => db.prepare('INSERT INTO events (user_id, at, kind, ip, device) VALUES (?, ?, ?, ?, ?)').run(userId, now(), kind, ctx.ip ?? null, ctx.device ?? null);
  const publicUser = (u) => ({ id: u.id, email: u.email, name: u.name, twoFactor: Boolean(u.totp_secret), recoveryLeft: u.totp_secret ? db.prepare('SELECT COUNT(*) AS n FROM recovery_codes WHERE user_id = ? AND used_at IS NULL').get(u.id).n : 0, createdAt: new Date(u.created_at).toISOString() });

  function createSession(user, ctx) {
    const { token, hash } = newToken();
    const id = randomBytes(9).toString('base64url');
    db.prepare('INSERT INTO sessions (hash, id, user_id, created_at, last_seen_at, ip, device) VALUES (?, ?, ?, ?, ?, ?, ?)').run(hash, id, user.id, now(), now(), ctx.ip ?? null, ctx.device ?? null);
    return { token, id, maxAge: Math.floor(TTL.session / 1000) };
  }

  /** Sessão pelo token do cookie; expira por inatividade ou pelo limite absoluto. */
  function session(token) {
    if (!token) return null;
    const s = db.prepare('SELECT * FROM sessions WHERE hash = ?').get(hashToken(token));
    if (!s) return null;
    const t = now();
    if (t - s.created_at > TTL.session || t - s.last_seen_at > TTL.idle) {
      db.prepare('DELETE FROM sessions WHERE hash = ?').run(s.hash);
      return null;
    }
    if (t - s.last_seen_at > 60_000) db.prepare('UPDATE sessions SET last_seen_at = ? WHERE hash = ?').run(t, s.hash);
    const user = userBy('id', s.user_id);
    return user ? { user, sessionId: s.id } : null;
  }

  function isNewDevice(userId, device) {
    return !db.prepare("SELECT 1 FROM events WHERE user_id = ? AND kind IN ('login', 'conta_criada') AND device = ? LIMIT 1").get(userId, device);
  }

  /** Conclui o login (depois da senha, e do segundo fator se houver). */
  function finishLogin(user, ctx) {
    const fresh = isNewDevice(user.id, ctx.device);
    log(user.id, 'login', ctx);
    if (fresh) mailer.deliver('novo_acesso', user.email, mails.newDevice({ name: user.name, when: when(), device: ctx.device, ip: ctx.ip, accountUrl: link('conta/aparelhos') }));
    return { user: publicUser(user), session: createSession(user, ctx), newDevice: fresh };
  }

  // ------------------------------------------------------------------ cadastro e login
  async function register({ name, email, password }, ctx) {
    const regKey = `cadastro|${ctx?.ip ?? ''}`;
    const regWait = registerLimiter.retryAfter(regKey);
    if (regWait) throw err(429, 'too_many_registrations', `Muitos cadastros deste endereço. Tente de novo em ${Math.ceil(regWait / 60)} min.`, { retryAfter: regWait });
    registerLimiter.fail(regKey);
    const d = {};
    const n = String(name ?? '').trim().replace(/\s+/g, ' ');
    const e = normalizeEmail(email);
    if (!n) d.nome = 'Informe seu nome.';
    else if (n.length > 80) d.nome = 'Até 80 caracteres.';
    if (!validEmail(e)) d.email = 'E-mail inválido.';
    const pw = checkPassword(password, { email: e, name: n });
    if (pw) d.senha = pw;
    if (Object.keys(d).length) throw err(422, 'validation_failed', 'Confira os campos destacados.', d);
    if (userBy('email', e)) throw err(409, 'email_taken', 'Já existe uma conta com este e-mail.', { email: 'Já existe uma conta com este e-mail. Entre ou use “Esqueci minha senha”.' });
    const hash = await hashPassword(password);
    const id = Number(db.prepare('INSERT INTO users (email, name, password_hash, created_at, password_changed_at) VALUES (?, ?, ?, ?, ?)').run(e, n, hash, now(), now()).lastInsertRowid);
    const user = userBy('id', id);
    log(id, 'conta_criada', ctx);
    return { user: publicUser(user), session: createSession(user, ctx) };
  }

  async function login({ email, password }, ctx) {
    const e = normalizeEmail(email);
    const key = `${ctx.ip}|${e}`;
    const wait = Math.max(ipLimiter.retryAfter(key), emailLimiter.retryAfter(e));
    if (wait) {
      const u = userBy('email', e);
      if (u) log(u.id, 'bloqueado', ctx);
      throw err(429, 'locked', `Muitas tentativas. Tente de novo em ${Math.ceil(wait / 60)} min.`, { retryAfter: wait });
    }
    const user = userBy('email', e);
    const ok = user ? await verifyPassword(String(password ?? ''), user.password_hash) : (await verifyPassword(String(password ?? ''), await dummyHash), false);
    if (!ok) {
      const r = ipLimiter.fail(key);
      emailLimiter.fail(e);
      if (user) log(user.id, 'senha_errada', ctx);
      throw err(401, 'invalid_credentials', r.locked ? 'E-mail ou senha incorretos. Por segurança, novas tentativas ficam bloqueadas por 15 minutos.' : `E-mail ou senha incorretos.${r.remaining <= 2 ? ` Restam ${r.remaining} tentativa${r.remaining === 1 ? '' : 's'} antes do bloqueio.` : ''}`);
    }
    ipLimiter.reset(key);
    if (user.totp_secret) {
      const { token, hash } = newToken();
      db.prepare('INSERT INTO mfa_tickets (hash, user_id, expires_at, ip, device) VALUES (?, ?, ?, ?, ?)').run(hash, user.id, now() + TTL.mfaTicket, ctx.ip ?? null, ctx.device ?? null);
      return { mfa: true, ticket: token };
    }
    return finishLogin(user, ctx);
  }

  /** Segunda etapa: código do app (6 dígitos) ou um código de recuperação. */
  function loginSecondFactor({ ticket, code }, ctx) {
    const t = db.prepare('SELECT * FROM mfa_tickets WHERE hash = ?').get(hashToken(String(ticket ?? '')));
    if (!t || t.expires_at < now()) throw err(401, 'mfa_expired', 'A etapa de verificação expirou. Entre de novo com e-mail e senha.');
    const user = userBy('id', t.user_id);
    const wait = mfaLimiter.retryAfter(String(user.id));
    if (wait) throw err(429, 'locked', `Muitos códigos errados. Tente de novo em ${Math.ceil(wait / 60)} min.`, { retryAfter: wait });
    const clean = String(code ?? '').trim();
    let used = null;
    if (/^\d{6}$/.test(clean.replace(/\s/g, ''))) {
      const step = verifyTotp(sealer.open(user.totp_secret), clean, { now: now(), lastStep: user.totp_last_step });
      if (step !== null) {
        db.prepare('UPDATE users SET totp_last_step = ? WHERE id = ?').run(step, user.id);
        used = 'totp';
      }
    } else {
      const r = db.prepare('UPDATE recovery_codes SET used_at = ? WHERE user_id = ? AND hash = ? AND used_at IS NULL').run(now(), user.id, hashCode(clean));
      if (r.changes) used = 'recovery';
    }
    if (!used) {
      mfaLimiter.fail(String(user.id));
      db.prepare('UPDATE mfa_tickets SET attempts = attempts + 1 WHERE hash = ?').run(t.hash);
      log(user.id, '2fa_errado', ctx);
      if (t.attempts + 1 >= 5) db.prepare('DELETE FROM mfa_tickets WHERE hash = ?').run(t.hash);
      throw err(401, 'mfa_invalid', 'Código incorreto ou já usado.', { codigo: 'Código incorreto ou já usado. Confira o relógio do celular se o erro continuar.' });
    }
    mfaLimiter.reset(String(user.id));
    db.prepare('DELETE FROM mfa_tickets WHERE hash = ?').run(t.hash);
    if (used === 'recovery') {
      const left = db.prepare('SELECT COUNT(*) AS n FROM recovery_codes WHERE user_id = ? AND used_at IS NULL').get(user.id).n;
      log(user.id, 'codigo_recuperacao', ctx);
      mailer.deliver('codigo_recuperacao', user.email, mails.recoveryUsed({ name: user.name, when: when(), left, accountUrl: link('conta/seguranca') }));
    }
    return finishLogin(userBy('id', user.id), ctx);
  }

  function logout(token) {
    if (token) db.prepare('DELETE FROM sessions WHERE hash = ?').run(hashToken(token));
  }

  // ------------------------------------------------------------------ senha
  /** Sempre responde igual: não revela se o e-mail tem conta. */
  function requestReset({ email }, ctx) {
    const e = normalizeEmail(email);
    if (!validEmail(e)) throw err(422, 'validation_failed', 'E-mail inválido.', { email: 'E-mail inválido.' });
    const user = userBy('email', e);
    if (!user) return;
    const recent = db.prepare('SELECT COUNT(*) AS n FROM reset_tokens WHERE user_id = ? AND created_at > ?').get(user.id, now() - 3600_000).n;
    if (recent >= MAX_RESETS_PER_HOUR) return; // silencioso: o limite também não pode denunciar a conta
    const { token, hash } = newToken();
    db.prepare('INSERT INTO reset_tokens (hash, user_id, created_at, expires_at) VALUES (?, ?, ?, ?)').run(hash, user.id, now(), now() + TTL.reset);
    log(user.id, 'redefinicao_pedida', ctx);
    mailer.deliver('redefinir_senha', user.email, mails.reset({ name: user.name, url: link(`redefinir/${token}`), minutes: TTL.reset / 60_000 }));
  }

  function resetTokenUser(token) {
    const r = db.prepare('SELECT * FROM reset_tokens WHERE hash = ?').get(hashToken(String(token ?? '')));
    if (!r || r.used_at || r.expires_at < now()) return null;
    return { row: r, user: userBy('id', r.user_id) };
  }
  const checkReset = (token) => {
    const r = resetTokenUser(token);
    if (!r) throw err(410, 'token_invalid', 'Este link expirou ou já foi usado. Peça um novo em “Esqueci minha senha”.');
    const [local, domain] = r.user.email.split('@');
    return { email: `${local.slice(0, 2)}${'•'.repeat(Math.max(1, local.length - 2))}@${domain}`, twoFactor: Boolean(r.user.totp_secret), expiresAt: new Date(r.row.expires_at).toISOString() };
  };

  async function applyNewPassword(user, password, ctx, { how, keepSession = null }) {
    const pw = checkPassword(password, { email: user.email, name: user.name });
    if (pw) throw err(422, 'validation_failed', 'Senha fraca.', { senha: pw });
    if (await verifyPassword(password, user.password_hash)) throw err(422, 'validation_failed', 'Use uma senha diferente da atual.', { senha: 'Use uma senha diferente da atual.' });
    const hash = await hashPassword(password);
    transaction(db, () => {
      db.prepare('UPDATE users SET password_hash = ?, password_changed_at = ? WHERE id = ?').run(hash, now(), user.id);
      // todas as outras sessões saem; links de redefinição pendentes deixam de valer
      if (keepSession) db.prepare('DELETE FROM sessions WHERE user_id = ? AND id <> ?').run(user.id, keepSession);
      else db.prepare('DELETE FROM sessions WHERE user_id = ?').run(user.id);
      db.prepare('UPDATE reset_tokens SET used_at = ? WHERE user_id = ? AND used_at IS NULL').run(now(), user.id);
    });
    log(user.id, how === 'redefinida' ? 'senha_redefinida' : 'senha_trocada', ctx);
    mailer.deliver('senha_alterada', user.email, mails.passwordChanged({ name: user.name, when: when(), how, accountUrl: link('esqueci') }));
  }

  /** Redefinir pelo link. Com 2FA ligado, pede também o código (o link sozinho não basta). */
  async function resetPassword({ token, password, code }, ctx) {
    const r = resetTokenUser(token);
    if (!r) throw err(410, 'token_invalid', 'Este link expirou ou já foi usado. Peça um novo em “Esqueci minha senha”.');
    const { user } = r;
    if (user.totp_secret) {
      // o código do 2FA aqui também tem limite: quem tem só o link não pode tentar o milhão de códigos
      const wait = mfaLimiter.retryAfter(String(user.id));
      if (wait) throw err(429, 'locked', `Muitos códigos errados. Tente de novo em ${Math.ceil(wait / 60)} min.`, { retryAfter: wait });
      const clean = String(code ?? '').trim();
      const step = /^\d{6}$/.test(clean) ? verifyTotp(sealer.open(user.totp_secret), clean, { now: now(), lastStep: user.totp_last_step }) : null;
      const recovery = step === null && clean ? db.prepare('UPDATE recovery_codes SET used_at = ? WHERE user_id = ? AND hash = ? AND used_at IS NULL').run(now(), user.id, hashCode(clean)).changes : 0;
      if (step === null && !recovery) {
        if (clean) {
          const { locked } = mfaLimiter.fail(String(user.id));
          // bloqueou: o link deixa de valer, e a pessoa precisa pedir outro
          if (locked) db.prepare('UPDATE reset_tokens SET used_at = ? WHERE user_id = ? AND used_at IS NULL').run(now(), user.id);
        }
        throw err(422, 'validation_failed', 'Código de verificação necessário.', { codigo: 'Sua conta tem verificação em duas etapas: informe o código do app ou um código de recuperação.' });
      }
      mfaLimiter.reset(String(user.id));
      if (step !== null) db.prepare('UPDATE users SET totp_last_step = ? WHERE id = ?').run(step, user.id);
    }
    await applyNewPassword(user, password, ctx, { how: 'redefinida' });
    ipLimiter.reset(`${ctx.ip}|${user.email}`);
    emailLimiter.reset(user.email);
    return finishLogin(userBy('id', user.id), ctx);
  }

  async function changePassword(user, sessionId, { current, password }, ctx) {
    if (!(await verifyPassword(String(current ?? ''), user.password_hash))) throw err(422, 'validation_failed', 'Senha atual incorreta.', { atual: 'Senha atual incorreta.' });
    await applyNewPassword(user, password, ctx, { how: 'trocada', keepSession: sessionId });
  }

  // ------------------------------------------------------------------ 2FA
  function startTwoFactor(user) {
    if (user.totp_secret) throw err(409, 'already_on', 'A verificação em duas etapas já está ativa.');
    const secret = newSecret();
    db.prepare('UPDATE users SET totp_pending = ?, totp_pending_at = ? WHERE id = ?').run(sealer.seal(secret), now(), user.id);
    return { secret: base32Encode(secret).match(/.{1,4}/g).join(' '), uri: otpauthUri({ secret, account: user.email, issuer: appName }) };
  }

  function enableTwoFactor(user, { code }, ctx) {
    const u = userBy('id', user.id);
    if (!u.totp_pending || now() - u.totp_pending_at > TTL.setup) throw err(410, 'setup_expired', 'A configuração expirou. Comece de novo.');
    const secret = sealer.open(u.totp_pending);
    const step = verifyTotp(secret, code, { now: now() });
    if (step === null) throw err(422, 'validation_failed', 'Código incorreto.', { codigo: 'Código incorreto. Confira se o app mostra a conta certa e se o relógio do celular está no automático.' });
    const codes = recoveryCodes();
    transaction(db, () => {
      db.prepare('UPDATE users SET totp_secret = ?, totp_pending = NULL, totp_pending_at = NULL, totp_last_step = ? WHERE id = ?').run(u.totp_pending, step, u.id);
      db.prepare('DELETE FROM recovery_codes WHERE user_id = ?').run(u.id);
      const ins = db.prepare('INSERT INTO recovery_codes (user_id, hash) VALUES (?, ?)');
      for (const c of codes) ins.run(u.id, hashCode(c));
    });
    log(u.id, '2fa_ativada', ctx);
    mailer.deliver('2fa', u.email, mails.twoFactor({ name: u.name, on: true, when: when(), accountUrl: link('conta/seguranca') }));
    return { recoveryCodes: codes };
  }

  async function disableTwoFactor(user, { password }, ctx) {
    if (!user.totp_secret) throw err(409, 'already_off', 'A verificação em duas etapas não está ativa.');
    if (!(await verifyPassword(String(password ?? ''), user.password_hash))) throw err(422, 'validation_failed', 'Senha incorreta.', { senha: 'Senha incorreta.' });
    transaction(db, () => {
      db.prepare('UPDATE users SET totp_secret = NULL, totp_last_step = -1 WHERE id = ?').run(user.id);
      db.prepare('DELETE FROM recovery_codes WHERE user_id = ?').run(user.id);
    });
    log(user.id, '2fa_desativada', ctx);
    mailer.deliver('2fa', user.email, mails.twoFactor({ name: user.name, on: false, when: when(), accountUrl: link('conta/seguranca') }));
  }

  async function regenerateCodes(user, { password }, ctx) {
    if (!user.totp_secret) throw err(409, 'already_off', 'Ative a verificação em duas etapas primeiro.');
    if (!(await verifyPassword(String(password ?? ''), user.password_hash))) throw err(422, 'validation_failed', 'Senha incorreta.', { senha: 'Senha incorreta.' });
    const codes = recoveryCodes();
    transaction(db, () => {
      db.prepare('DELETE FROM recovery_codes WHERE user_id = ?').run(user.id);
      const ins = db.prepare('INSERT INTO recovery_codes (user_id, hash) VALUES (?, ?)');
      for (const c of codes) ins.run(user.id, hashCode(c));
    });
    log(user.id, 'codigos_gerados', ctx);
    return { recoveryCodes: codes };
  }

  // ------------------------------------------------------------------ aparelhos e atividade
  const sessions = (userId, currentId) =>
    db
      .prepare('SELECT id, created_at, last_seen_at, ip, device FROM sessions WHERE user_id = ? ORDER BY last_seen_at DESC')
      .all(userId)
      .map((s) => ({ id: s.id, device: s.device, ip: s.ip, createdAt: new Date(s.created_at).toISOString(), lastSeenAt: new Date(s.last_seen_at).toISOString(), current: s.id === currentId }));
  function endSession(userId, id, currentId, ctx) {
    if (id === currentId) throw err(422, 'current_session', 'Para sair deste aparelho, use “Sair”.');
    const r = db.prepare('DELETE FROM sessions WHERE user_id = ? AND id = ?').run(userId, id);
    if (!r.changes) throw err(404, 'not_found', 'Aparelho não encontrado.');
    log(userId, 'aparelho_desconectado', ctx);
  }
  function endOtherSessions(userId, currentId, ctx) {
    const r = db.prepare('DELETE FROM sessions WHERE user_id = ? AND id <> ?').run(userId, currentId);
    if (r.changes) log(userId, 'aparelho_desconectado', ctx);
    return { ended: Number(r.changes) };
  }
  const activity = (userId) =>
    db
      .prepare('SELECT at, kind, ip, device FROM events WHERE user_id = ? ORDER BY id DESC LIMIT 50')
      .all(userId)
      .map((e) => ({ at: new Date(e.at).toISOString(), kind: e.kind, ip: e.ip, device: e.device }));

  const outboxList = () =>
    db
      .prepare('SELECT * FROM outbox ORDER BY id DESC LIMIT 30')
      .all()
      .map((m) => ({ id: m.id, purpose: m.purpose, to: m.to_address, subject: m.subject, text: m.text, status: m.status, createdAt: new Date(m.created_at).toISOString() }));

  return {
    register,
    login,
    loginSecondFactor,
    logout,
    session,
    requestReset,
    checkReset,
    resetPassword,
    changePassword,
    startTwoFactor,
    enableTwoFactor,
    disableTwoFactor,
    regenerateCodes,
    sessions,
    endSession,
    endOtherSessions,
    activity,
    publicUser: (u) => publicUser(userBy('id', u.id)),
    outbox: outboxList,
    mailer,
    deviceLabel,
    close: () => db.close(),
  };
}

// usado nos testes para comparar códigos sem depender da ordem
export const sameCode = (a, b) => timingSafeEqual(hashCode(a), hashCode(b));
