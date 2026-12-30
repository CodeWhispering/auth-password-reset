// @vitest-environment jsdom
import { act, cleanup, render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import path from 'node:path';
import { afterAll, afterEach, beforeAll, describe, expect, it } from 'vitest';
import { App } from '../src/App';
import { base32Decode, totp } from '../server/totp.js';
import { spawnTestServer } from './helpers/spawn-server.js';

const nodeFetch = globalThis.fetch;
let server;
const jar = new Map();

beforeAll(async () => {
  server = await spawnTestServer(path.resolve(__dirname, 'helpers/test-server.mjs'));
  // fetch do navegador simulado: mesma origem, com cookies (o jsdom não guarda cookies HttpOnly do fetch do Node)
  globalThis.fetch = async (url, opts = {}) => {
    const headers = { ...(opts.headers ?? {}) };
    if (jar.size) headers.Cookie = [...jar].map(([k, v]) => `${k}=${v}`).join('; ');
    const res = await nodeFetch(server.base + url, { ...opts, headers });
    for (const c of res.headers.getSetCookie()) {
      const [k, v] = c.split(';')[0].split('=');
      if (v) jar.set(k, v);
      else jar.delete(k);
    }
    return res;
  };
});
afterEach(cleanup);
afterAll(async () => {
  globalThis.fetch = nodeFetch;
  await server?.stop();
});
const goTo = (hash) => act(() => {
  window.location.hash = hash;
  window.dispatchEvent(new HashChangeEvent('hashchange'));
});

describe('interface (React)', () => {
  it('cadastro: a mesma regra de senha do servidor aparece enquanto digita', async () => {
    const user = userEvent.setup();
    window.location.hash = '#/criar';
    render(<App />);
    await screen.findByRole('heading', { name: 'Criar conta' });
    await user.type(screen.getByLabelText('Nome'), 'Luiz Pedro');
    await user.type(screen.getByLabelText('E-mail'), 'luiz@example.com');
    await user.type(screen.getByLabelText('Senha'), 'senha12345');
    expect(screen.getByText(/muito usada/)).toBeTruthy();
    await user.clear(screen.getByLabelText('Senha'));
    await user.type(screen.getByLabelText('Senha'), 'trem azul passa as sete');
    expect(screen.getByText('Senha forte.')).toBeTruthy();
    await user.click(screen.getByRole('button', { name: 'Criar conta' }));
    await screen.findByRole('heading', { name: 'Verificação em duas etapas' });
    expect(screen.getByText('luiz@example.com')).toBeTruthy();
  });

  it('ativa o 2FA com o código do app e mostra os códigos de recuperação', async () => {
    const user = userEvent.setup();
    render(<App />);
    await user.click(await screen.findByRole('button', { name: 'Ativar verificação em duas etapas' }));
    const secret = (await screen.findByText(/^[A-Z2-7]{4}( [A-Z2-7]{4})+$/)).textContent.replace(/\s/g, '');
    await user.type(screen.getByLabelText('Código'), '000000');
    await user.click(screen.getByRole('button', { name: 'Confirmar e ativar' }));
    expect(await screen.findByText(/Código incorreto/)).toBeTruthy();
    await user.clear(screen.getByLabelText('Código'));
    await user.type(screen.getByLabelText('Código'), totp(base32Decode(secret)));
    await user.click(screen.getByRole('button', { name: 'Confirmar e ativar' }));
    await screen.findByRole('button', { name: 'Já guardei os códigos' });
    const list = document.querySelector('.codes__list');
    expect(within(list).getAllByRole('listitem').map((li) => li.textContent).every((c) => /^[a-z2-9]{5}-[a-z2-9]{5}$/.test(c))).toBe(true);
    expect(within(list).getAllByRole('listitem')).toHaveLength(10);
    await user.click(screen.getByRole('button', { name: 'Já guardei os códigos' }));
    expect(await screen.findByText('Ativa')).toBeTruthy();
  });

  it('sair e entrar de novo pede o código; erro aparece no campo', async () => {
    const user = userEvent.setup();
    render(<App />);
    await user.click(await screen.findByRole('button', { name: 'Sair' }));
    await screen.findByRole('heading', { name: 'Entrar' });
    await user.type(screen.getByLabelText('E-mail'), 'luiz@example.com');
    await user.type(screen.getByLabelText('Senha'), 'trem azul passa as sete');
    await user.click(screen.getByRole('button', { name: 'Entrar' }));
    await screen.findByRole('heading', { name: 'Verificação em duas etapas' });
    await user.type(screen.getByLabelText('Código do app'), '111111');
    await user.click(screen.getByRole('button', { name: 'Entrar' }));
    expect(await screen.findByText(/Código incorreto ou já usado/)).toBeTruthy();
    expect(screen.getByLabelText('Código do app').getAttribute('aria-invalid')).toBe('true');
    await user.click(screen.getByRole('button', { name: /Perdi o celular/ }));
    expect(screen.getByLabelText('Código de recuperação')).toBeTruthy();
  });

  it('esqueci a senha: resposta neutra e o e-mail com o link na caixa de saída', async () => {
    const user = userEvent.setup();
    goTo('#/esqueci');
    render(<App />);
    await user.type(await screen.findByLabelText('E-mail'), 'luiz@example.com');
    await user.click(screen.getByRole('button', { name: 'Enviar link' }));
    expect(await screen.findByText(/Se houver uma conta com este e-mail/)).toBeTruthy();
    goTo('#/caixa');
    await user.click(await screen.findByRole('button', { name: /Redefinir sua senha/ }));
    const link = (await screen.findByRole('link', { name: /#\/redefinir\// })).getAttribute('href');
    goTo(link.slice(link.indexOf('#')));
    expect(await screen.findByRole('heading', { name: 'Nova senha' })).toBeTruthy();
    expect(screen.getByLabelText(/Código do app autenticador/)).toBeTruthy(); // 2FA ligado: o link sozinho não basta
  });
});
