import { useCallback, useEffect, useState } from 'react';
import { api, type Config, type User } from './api';
import { Notice } from './components/Notice';
import { AccountPage } from './pages/AccountPage';
import { ForgotPage, LoginPage, RegisterPage, ResetPage } from './pages/AuthPages';
import { OutboxPage } from './pages/OutboxPage';
import { go, useHashRoute } from './router';

const PUBLIC = ['entrar', 'criar', 'esqueci', 'redefinir', 'caixa'];

export function App() {
  const route = useHashRoute();
  const [config, setConfig] = useState<Config | null>(null);
  const [user, setUser] = useState<User | null | undefined>(undefined);
  const [flash, setFlash] = useState<string | null>(null);
  const [page, ...rest] = route.split('/');

  useEffect(() => {
    api<Config>('/config').then(setConfig);
    api<{ user: User }>('/eu').then(
      (r) => setUser(r.user),
      () => setUser(null),
    );
  }, []);
  useEffect(() => {
    if (user === undefined) return;
    if (user && ['entrar', 'criar'].includes(page)) go('conta/seguranca');
    if (!user && !PUBLIC.includes(page)) go('entrar');
  }, [user, page]);

  const done = useCallback((u: User, info?: { newDevice?: boolean }) => {
    setUser(u);
    setFlash(info?.newDevice ? 'Primeiro acesso deste aparelho: enviamos um aviso para o seu e-mail.' : null);
    go('conta/seguranca');
  }, []);
  const logout = async () => {
    await api('/sessao', { method: 'DELETE' });
    setUser(null);
    go('entrar');
  };

  if (user === undefined || !config) return <div className="loading">Carregando…</div>;
  const name = config.appName;
  let content;
  if (page === 'conta' && user) content = <AccountPage user={user} tab={rest[0] ?? 'seguranca'} onUser={setUser} onLogout={logout} />;
  else if (page === 'criar') content = <RegisterPage onDone={done} />;
  else if (page === 'esqueci') content = <ForgotPage outbox={config.outbox} />;
  else if (page === 'redefinir') content = <ResetPage token={rest.join('/')} onDone={done} />;
  else if (page === 'caixa' && config.outbox) content = <OutboxPage />;
  else content = <LoginPage onDone={done} />;
  const authLayout = page !== 'conta';

  return (
    <div className={authLayout ? 'shell shell--auth' : 'shell'}>
      <header className="top">
        <a className="brand" href={user ? '#/conta/seguranca' : '#/entrar'}>
          <span className="brand__mark" aria-hidden="true" />
          {name}
        </a>
        {config.outbox && (
          <a className="top__dev" href="#/caixa" aria-current={page === 'caixa' ? 'page' : undefined}>
            Caixa de saída <span className="muted">(desenvolvimento)</span>
          </a>
        )}
      </header>
      {authLayout ? (
        <div className="auth">
          <aside className="auth__side" aria-hidden="true">
            <p className="auth__claim">Sua conta, protegida em camadas.</p>
            <ul>
              <li>Senha conferida contra as mais usadas em vazamentos</li>
              <li>Bloqueio depois de tentativas erradas</li>
              <li>Código do app autenticador ao entrar</li>
              <li>Aviso por e-mail quando um aparelho novo acessa</li>
            </ul>
          </aside>
          <div className="auth__main">{content}</div>
        </div>
      ) : (
        <>
          {flash && (
            <div className="flash">
              <Notice kind="info">{flash}</Notice>
            </div>
          )}
          {content}
        </>
      )}
    </div>
  );
}
