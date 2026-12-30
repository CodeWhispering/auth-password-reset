/**
 * Inicia o app. Variáveis em .env (veja .env.example e o README).
 */
import { existsSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const emitWarning = process.emitWarning;
process.emitWarning = (w, ...a) => (String(w).includes('SQLite') ? undefined : emitWarning.call(process, w, ...a));
const { loadEnvFile } = await import('./http.js');
const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
await loadEnvFile(resolve(root, '.env'));
const { createAccounts } = await import('./accounts.js');
const { createAuthServer } = await import('./app.js');

const env = process.env;
const fail = (m) => {
  console.error(m);
  process.exit(1);
};
const port = Number(env.PORT || 3061);
const host = env.HOST || '127.0.0.1';
const appUrl = env.APP_URL || `http://127.0.0.1:${port}`;
const appSecret = env.APP_SECRET ?? '';
if (appSecret.length < 32) fail('Defina APP_SECRET com 32+ caracteres aleatórios no .env (ele cifra os segredos do 2FA). Ex.: node -e "console.log(require(\'crypto\').randomBytes(32).toString(\'hex\'))"');
const mailMode = env.MAIL_MODE || 'outbox';
if (mailMode === 'smtp' && !env.SMTP_HOST) fail('MAIL_MODE=smtp precisa de SMTP_HOST (e normalmente SMTP_USER e SMTP_PASS).');
const secureCookie = appUrl.startsWith('https://');
if (!['127.0.0.1', 'localhost', '::1'].includes(host) && !secureCookie) console.warn('Atenção: aberto na rede sem HTTPS. Use um proxy com HTTPS e APP_URL=https://… em produção.');
const appName = env.APP_NAME || 'Conta Segura';
const accounts = createAccounts(resolve(root, env.DATABASE_FILE || 'data/contas.db'), {
  appSecret,
  appName,
  appUrl,
  mail: {
    mode: mailMode,
    from: { name: appName, address: env.MAIL_FROM || 'nao-responda@example.com' },
    smtp: { host: env.SMTP_HOST, port: Number(env.SMTP_PORT || 587), secure: env.SMTP_SECURE === 'true', user: env.SMTP_USER, pass: env.SMTP_PASS },
  },
});
const dist = resolve(root, 'dist');
const server = createAuthServer({ accounts, appName, appUrl, mailMode, secureCookie, trustProxy: env.TRUST_PROXY === 'true', staticDir: env.SERVE_STATIC === 'false' ? null : existsSync(dist) ? dist : null });
server.listen(port, host, () => {
  console.log(`${appName} em http://${host}:${port} · links dos e-mails apontam para ${appUrl}`);
  console.log(mailMode === 'smtp' ? `E-mails por SMTP (${env.SMTP_HOST}).` : 'E-mails na caixa de saída de desenvolvimento (aba “Caixa de saída”).');
  process.send?.({ ready: true, port });
});
const stop = () => server.close(async () => (await accounts.mailer.idle(), accounts.close(), process.exit(0)));
process.on('SIGINT', stop);
process.on('SIGTERM', stop);
