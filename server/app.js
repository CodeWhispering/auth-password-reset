/**
 * API de autenticação. Sessão em cookie HttpOnly + SameSite=Lax; toda requisição que muda
 * algo precisa do cabeçalho X-Requested-With (um site de fora não consegue enviá-lo sem CORS,
 * que aqui é negado) e, se vier Origin, ele tem de ser o do próprio app.
 */
import QRCode from 'qrcode';
import { HttpError, createHttpServer, createRouter, readJson, sendJson } from './http.js';
import { parseCookies } from './security.js';
import { deviceLabel } from './rules.js';

export const COOKIE = 'sid';

export function createAuthServer({ accounts, appName, appUrl, mailMode = 'outbox', secureCookie = false, trustProxy = false, staticDir = null, allowLocalOrigins = false, rateLimit = { limit: 300, windowMs: 60_000 } }) {
  const allowedOrigins = new Set([new URL(appUrl).origin]);
  const cookie = (value, maxAge) => [`${COOKIE}=${value}`, 'Path=/', 'HttpOnly', 'SameSite=Lax', `Max-Age=${maxAge}`, ...(secureCookie ? ['Secure'] : [])].join('; ');

  const ctxOf = (req, client) => ({ ip: client, device: deviceLabel(req.headers['user-agent']) });
  const route = (handler, { auth = false } = {}) => async ({ req, res, params, client }) => {
    if (req.method !== 'GET') {
      if (req.headers['x-requested-with'] !== 'fetch') throw new HttpError(403, 'csrf', 'Requisição recusada: falta o cabeçalho X-Requested-With.');
      const origin = req.headers.origin;
      const local = allowLocalOrigins && /^http:\/\/(?:localhost|127\.0\.0\.1)(?::\d+)?$/.test(origin ?? '');
      if (origin && !local && !allowedOrigins.has(origin) && origin !== `http://${req.headers.host}` && origin !== `https://${req.headers.host}`) throw new HttpError(403, 'csrf', 'Origem não permitida.');
    }
    const token = parseCookies(req.headers.cookie)[COOKIE];
    const s = accounts.session(token);
    if (auth && !s) throw new HttpError(401, 'unauthenticated', 'Entre na sua conta para continuar.');
    const body = req.method === 'POST' || req.method === 'PUT' ? await readJson(req) : {};
    const out = await handler({ body, params, ctx: ctxOf(req, client), s, token, res });
    if (out?.cookie !== undefined) {
      res.extraHeaders['Set-Cookie'] = out.cookie;
      delete out.cookie;
    }
    return sendJson(res, out?.status ?? 200, out?.status === 204 ? undefined : (out?.body ?? out ?? { ok: true }));
  };
  const loggedIn = (r) => ({ body: { user: r.user, newDevice: r.newDevice ?? false }, cookie: cookie(r.session.token, r.session.maxAge) });

  const router = createRouter()
    .get('/api/config', route(() => ({ appName, mailMode, outbox: mailMode !== 'smtp' })))
    .get('/api/eu', route(({ s }) => ({ user: accounts.publicUser(s.user), sessionId: s.sessionId }), { auth: true }))
    .post('/api/conta', route(async ({ body, ctx }) => ({ ...loggedIn(await accounts.register({ name: body.nome, email: body.email, password: body.senha }, ctx)), status: 201 })))
    .post(
      '/api/sessao',
      route(async ({ body, ctx }) => {
        const r = await accounts.login({ email: body.email, password: body.senha }, ctx);
        return r.mfa ? { body: { mfa: true, ticket: r.ticket } } : loggedIn(r);
      }),
    )
    .post('/api/sessao/2fa', route(({ body, ctx }) => loggedIn(accounts.loginSecondFactor({ ticket: body.ticket, code: body.codigo }, ctx))))
    .delete(
      '/api/sessao',
      route(({ token }) => {
        accounts.logout(token);
        return { status: 204, cookie: cookie('', 0) };
      }),
    )
    .post(
      '/api/senha/esqueci',
      route(({ body, ctx }) => {
        accounts.requestReset({ email: body.email }, ctx);
        return { status: 202, body: { ok: true, message: 'Se houver uma conta com este e-mail, enviamos um link para criar uma nova senha. Ele vale por 30 minutos.' } };
      }),
    )
    .get('/api/senha/redefinir/:token', route(({ params }) => accounts.checkReset(params.token)))
    .post('/api/senha/redefinir', route(async ({ body, ctx }) => loggedIn(await accounts.resetPassword({ token: body.token, password: body.senha, code: body.codigo }, ctx))))
    .post(
      '/api/senha/trocar',
      route(async ({ body, ctx, s }) => {
        await accounts.changePassword(s.user, s.sessionId, { current: body.atual, password: body.senha }, ctx);
        return { ok: true };
      }, { auth: true }),
    )
    .post(
      '/api/2fa/iniciar',
      route(async ({ s }) => {
        const r = accounts.startTwoFactor(s.user);
        return { ...r, qr: await QRCode.toString(r.uri, { type: 'svg', margin: 1, errorCorrectionLevel: 'M' }) };
      }, { auth: true }),
    )
    .post('/api/2fa/ativar', route(({ body, ctx, s }) => accounts.enableTwoFactor(s.user, { code: body.codigo }, ctx), { auth: true }))
    .post(
      '/api/2fa/desativar',
      route(async ({ body, ctx, s }) => {
        await accounts.disableTwoFactor(s.user, { password: body.senha }, ctx);
        return { ok: true };
      }, { auth: true }),
    )
    .post('/api/2fa/codigos', route(({ body, ctx, s }) => accounts.regenerateCodes(s.user, { password: body.senha }, ctx), { auth: true }))
    .get('/api/aparelhos', route(({ s }) => accounts.sessions(s.user.id, s.sessionId), { auth: true }))
    .delete('/api/aparelhos', route(({ s, ctx }) => accounts.endOtherSessions(s.user.id, s.sessionId, ctx), { auth: true }))
    .delete(
      '/api/aparelhos/:id',
      route(({ s, params, ctx }) => {
        accounts.endSession(s.user.id, params.id, s.sessionId, ctx);
        return { status: 204 };
      }, { auth: true }),
    )
    .get('/api/atividade', route(({ s }) => accounts.activity(s.user.id), { auth: true }))
    .get(
      '/api/caixa-de-saida',
      route(() => {
        if (mailMode === 'smtp') throw new HttpError(404, 'not_found', 'Com SMTP configurado, os e-mails vão para a caixa de verdade.');
        return accounts.outbox();
      }),
    );

  return createHttpServer({ router, staticDir, rateLimit, trustProxy });
}
