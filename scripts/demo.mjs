/**
 * Demonstração: banco em memória, e-mails na caixa de saída e um APP_SECRET gerado na hora.
 *   npm run build && npm run demo
 */
import { randomBytes } from 'node:crypto';
import { existsSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

process.emitWarning = () => {};
const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const { createAccounts } = await import('../server/accounts.js');
const { createAuthServer } = await import('../server/app.js');

const i = process.argv.indexOf('--porta');
const port = Number(i >= 0 ? process.argv[i + 1] : 3061);
const appUrl = `http://127.0.0.1:${port}`;
const accounts = createAccounts(':memory:', { appSecret: randomBytes(32).toString('hex'), appUrl, appName: 'Conta Segura' });
const dist = resolve(root, 'dist');
const server = createAuthServer({ accounts, appName: 'Conta Segura', appUrl, staticDir: existsSync(dist) ? dist : null, allowLocalOrigins: true, rateLimit: { limit: 5000, windowMs: 60_000 } });
server.listen(port, '127.0.0.1', () => {
  console.log(`Demonstração em ${appUrl} (banco em memória; e-mails na Caixa de saída)`);
  process.send?.({ ready: true, port });
});
const stop = () => server.close(() => process.exit(0));
process.on('SIGINT', stop);
process.on('SIGTERM', stop);
