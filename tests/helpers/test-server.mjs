// Servidor para os testes de interface (banco em memória, e-mails na caixa de saída).
process.emitWarning = () => {};
const { createAccounts } = await import('../../server/accounts.js');
const { createAuthServer } = await import('../../server/app.js');

const accounts = createAccounts(':memory:', { appSecret: 't'.repeat(40), appUrl: 'http://127.0.0.1:1' });
const server = createAuthServer({ accounts, appName: 'Conta Segura', appUrl: 'http://127.0.0.1:1', rateLimit: { limit: 100_000, windowMs: 60_000 } });
server.listen(0, '127.0.0.1', () => console.log(`PORT=${server.address().port}`));
process.on('SIGTERM', () => server.close(() => process.exit(0)));
