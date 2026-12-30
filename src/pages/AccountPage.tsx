import { useCallback, useEffect, useState, type FormEvent } from 'react';
import { api, type Device, type Event, type User } from '../api';
import { Field } from '../components/Field';
import { Notice } from '../components/Notice';
import { Strength } from '../components/Strength';
import { useSubmit } from '../hooks';
import { go } from '../router';

const KINDS: Record<string, string> = {
  conta_criada: 'Conta criada',
  login: 'Entrou na conta',
  senha_errada: 'Senha errada',
  bloqueado: 'Tentativa durante o bloqueio',
  '2fa_errado': 'Código de verificação errado',
  codigo_recuperacao: 'Entrou com código de recuperação',
  redefinicao_pedida: 'Pediu link para redefinir a senha',
  senha_redefinida: 'Senha redefinida pelo link',
  senha_trocada: 'Senha trocada',
  '2fa_ativada': 'Verificação em duas etapas ativada',
  '2fa_desativada': 'Verificação em duas etapas desativada',
  codigos_gerados: 'Novos códigos de recuperação',
  aparelho_desconectado: 'Aparelho desconectado',
};
const BAD = new Set(['senha_errada', 'bloqueado', '2fa_errado']);
const fmt = (iso: string) => new Date(iso).toLocaleString('pt-BR', { dateStyle: 'short', timeStyle: 'short' });
const ago = (iso: string) => {
  const m = Math.round((Date.now() - new Date(iso).getTime()) / 60000);
  return m < 1 ? 'agora' : m < 60 ? `há ${m} min` : m < 1440 ? `há ${Math.round(m / 60)} h` : `há ${Math.round(m / 1440)} dias`;
};

export function AccountPage({ user, tab, onUser, onLogout }: { user: User; tab: string; onUser: (u: User) => void; onLogout: () => void }) {
  const tabs = [
    ['seguranca', 'Segurança'],
    ['aparelhos', 'Aparelhos'],
    ['atividade', 'Atividade'],
  ];
  const current = tabs.some(([k]) => k === tab) ? tab : 'seguranca';
  const refresh = useCallback(async () => onUser((await api<{ user: User }>('/eu')).user), [onUser]);
  return (
    <div className="account">
      <aside className="account__nav">
        <div className="who">
          <span className="avatar" aria-hidden="true">
            {user.name.slice(0, 1).toUpperCase()}
          </span>
          <div>
            <strong>{user.name}</strong>
            <span className="muted small">{user.email}</span>
          </div>
        </div>
        <nav aria-label="Conta">
          {tabs.map(([k, label]) => (
            <a key={k} href={`#/conta/${k}`} aria-current={current === k ? 'page' : undefined}>
              {label}
            </a>
          ))}
        </nav>
        <button className="btn btn--ghost btn--block" onClick={onLogout}>
          Sair
        </button>
      </aside>
      <main className="account__main">
        {current === 'seguranca' && <Security user={user} refresh={refresh} />}
        {current === 'aparelhos' && <Devices />}
        {current === 'atividade' && <Activity />}
      </main>
    </div>
  );
}

function Security({ user, refresh }: { user: User; refresh: () => Promise<void> }) {
  return (
    <>
      <section className="panel">
        <h2>Verificação em duas etapas</h2>
        <TwoFactor user={user} refresh={refresh} />
      </section>
      <section className="panel">
        <h2>Trocar senha</h2>
        <ChangePassword user={user} />
      </section>
    </>
  );
}

function CodesList({ codes }: { codes: string[] }) {
  const text = codes.join('\n');
  return (
    <div className="codes">
      <Notice kind="warn">Guarde estes códigos agora (gerenciador de senhas ou papel). Eles não aparecem de novo; cada um entra uma vez, se você perder o celular.</Notice>
      <ol className="codes__list">
        {codes.map((c) => (
          <li key={c}>
            <code>{c}</code>
          </li>
        ))}
      </ol>
      <div className="row">
        <button type="button" className="btn btn--ghost btn--sm" onClick={() => navigator.clipboard?.writeText(text)}>
          Copiar
        </button>
        <a className="btn btn--ghost btn--sm" download="codigos-de-recuperacao.txt" href={`data:text/plain;charset=utf-8,${encodeURIComponent(text)}`}>
          Baixar .txt
        </a>
      </div>
    </div>
  );
}

function TwoFactor({ user, refresh }: { user: User; refresh: () => Promise<void> }) {
  const [setup, setSetup] = useState<{ secret: string; qr: string } | null>(null);
  const [codes, setCodes] = useState<string[] | null>(null);
  const [codigo, setCodigo] = useState('');
  const [senha, setSenha] = useState('');
  const [mode, setMode] = useState<'off' | 'regen' | null>(null);
  const f = useSubmit();
  if (codes) {
    return (
      <>
        <Notice kind="ok">Pronto: a verificação em duas etapas está ativa.</Notice>
        <CodesList codes={codes} />
        <button className="btn" onClick={() => setCodes(null)}>
          Já guardei os códigos
        </button>
      </>
    );
  }
  if (user.twoFactor) {
    const confirm = (e: FormEvent) => {
      e.preventDefault();
      f.run(async () => {
        if (mode === 'off') await api('/2fa/desativar', { method: 'POST', body: { senha } });
        else setCodes((await api<{ recoveryCodes: string[] }>('/2fa/codigos', { method: 'POST', body: { senha } })).recoveryCodes);
        setSenha('');
        setMode(null);
        await refresh();
      });
    };
    return (
      <>
        <p className="status-line">
          <span className="badge badge--ok">Ativa</span> Ao entrar, além da senha, é pedido o código do app autenticador. Códigos de recuperação restantes: <strong>{user.recoveryLeft}</strong>.
        </p>
        {user.recoveryLeft <= 3 && <Notice kind="warn">Poucos códigos de recuperação. Gere novos.</Notice>}
        {mode ? (
          <form onSubmit={confirm} className="inline-form" noValidate>
            <Field label={`Confirme sua senha para ${mode === 'off' ? 'desativar' : 'gerar novos códigos'}`} type="password" value={senha} onChange={(e) => setSenha(e.target.value)} autoComplete="current-password" error={f.fields.senha} autoFocus />
            {f.error && <Notice kind="error">{f.error}</Notice>}
            <div className="row">
              <button className={`btn${mode === 'off' ? ' btn--danger' : ''}`} disabled={f.busy}>
                {mode === 'off' ? 'Desativar' : 'Gerar novos códigos'}
              </button>
              <button type="button" className="btn btn--ghost" onClick={() => setMode(null)}>
                Cancelar
              </button>
            </div>
          </form>
        ) : (
          <div className="row">
            <button className="btn btn--ghost" onClick={() => setMode('regen')}>
              Gerar novos códigos
            </button>
            <button className="btn btn--ghost btn--danger-text" onClick={() => setMode('off')}>
              Desativar
            </button>
          </div>
        )}
      </>
    );
  }
  if (!setup) {
    return (
      <>
        <p>Proteja a conta mesmo que alguém descubra sua senha: ao entrar, será pedido um código de 6 dígitos do app autenticador do seu celular (Google Authenticator, Microsoft Authenticator, Authy, 1Password…).</p>
        {f.error && <Notice kind="error">{f.error}</Notice>}
        <button className="btn" disabled={f.busy} onClick={() => f.run(async () => setSetup(await api<{ secret: string; qr: string }>('/2fa/iniciar', { method: 'POST', body: {} })))}>
          Ativar verificação em duas etapas
        </button>
      </>
    );
  }
  const enable = (e: FormEvent) => {
    e.preventDefault();
    f.run(async () => {
      const r = await api<{ recoveryCodes: string[] }>('/2fa/ativar', { method: 'POST', body: { codigo } });
      setCodes(r.recoveryCodes);
      setSetup(null);
      setCodigo('');
      await refresh();
    });
  };
  return (
    <form className="setup" onSubmit={enable} noValidate>
      <ol className="steps">
        <li>
          <strong>Leia o QR Code</strong> com o app autenticador.
          <div className="qr" role="img" aria-label="QR Code para o app autenticador" dangerouslySetInnerHTML={{ __html: setup.qr }} />
          <details>
            <summary>Não consegue ler? Digite a chave</summary>
            <code className="secret">{setup.secret}</code>
          </details>
        </li>
        <li>
          <strong>Digite o código</strong> de 6 dígitos que o app mostra.
          <Field label="Código" value={codigo} onChange={(e) => setCodigo(e.target.value)} inputMode="numeric" autoComplete="one-time-code" maxLength={6} placeholder="000000" className="code-input" error={f.fields.codigo} />
        </li>
      </ol>
      {f.error && <Notice kind="error">{f.error}</Notice>}
      <div className="row">
        <button className="btn" disabled={f.busy}>
          Confirmar e ativar
        </button>
        <button type="button" className="btn btn--ghost" onClick={() => setSetup(null)}>
          Cancelar
        </button>
      </div>
    </form>
  );
}

function ChangePassword({ user }: { user: User }) {
  const [v, setV] = useState({ atual: '', senha: '' });
  const [ok, setOk] = useState(false);
  const f = useSubmit();
  const submit = (e: FormEvent) => {
    e.preventDefault();
    setOk(false);
    f.run(async () => {
      await api('/senha/trocar', { method: 'POST', body: v });
      setV({ atual: '', senha: '' });
      setOk(true);
    });
  };
  return (
    <form onSubmit={submit} noValidate className="inline-form">
      {ok && <Notice kind="ok">Senha trocada. Os outros aparelhos saíram da conta; este continua conectado.</Notice>}
      {f.error && <Notice kind="error">{f.error}</Notice>}
      <Field label="Senha atual" type="password" reveal value={v.atual} onChange={(e) => setV({ ...v, atual: e.target.value })} autoComplete="current-password" error={f.fields.atual} />
      <Field label="Nova senha" type="password" reveal value={v.senha} onChange={(e) => setV({ ...v, senha: e.target.value })} autoComplete="new-password" error={f.fields.senha} hint={<Strength password={v.senha} email={user.email} name={user.name} />} />
      <button className="btn" disabled={f.busy}>
        Trocar senha
      </button>
    </form>
  );
}

function Devices() {
  const [list, setList] = useState<Device[] | null>(null);
  const f = useSubmit();
  const load = useCallback(() => api<Device[]>('/aparelhos').then(setList), []);
  useEffect(() => {
    load();
  }, [load]);
  const others = list?.filter((d) => !d.current).length ?? 0;
  return (
    <section className="panel">
      <div className="panel__head">
        <h2>Aparelhos conectados</h2>
        {others > 0 && (
          <button className="btn btn--ghost btn--sm" onClick={() => f.run(async () => (await api('/aparelhos', { method: 'DELETE' }), await load()))}>
            Desconectar os outros ({others})
          </button>
        )}
      </div>
      <p className="muted">Não reconhece algum? Desconecte e troque a senha.</p>
      <ul className="devices">
        {list?.map((d) => (
          <li key={d.id} className={d.current ? 'current' : ''}>
            <span className="device__icon" aria-hidden="true">
              {/iPhone|Android|iPad/.test(d.device) ? '▯' : '▭'}
            </span>
            <div>
              <strong>{d.device}</strong>
              {d.current && <span className="badge badge--ok">este aparelho</span>}
              <span className="muted small">
                {d.ip} · entrou em {fmt(d.createdAt)} · usado {ago(d.lastSeenAt)}
              </span>
            </div>
            {!d.current && (
              <button className="btn btn--ghost btn--sm" onClick={() => f.run(async () => (await api(`/aparelhos/${d.id}`, { method: 'DELETE' }), await load()))} aria-label={`Desconectar ${d.device}`}>
                Desconectar
              </button>
            )}
          </li>
        ))}
      </ul>
    </section>
  );
}

function Activity() {
  const [list, setList] = useState<Event[] | null>(null);
  useEffect(() => {
    api<Event[]>('/atividade').then(setList);
  }, []);
  return (
    <section className="panel">
      <h2>Atividade recente</h2>
      <p className="muted">Entradas, tentativas e mudanças de segurança. Tentativas erradas aparecem em vermelho.</p>
      <ol className="timeline">
        {list?.map((e, i) => (
          <li key={i} className={BAD.has(e.kind) ? 'bad' : ''}>
            <span className="timeline__when">{fmt(e.at)}</span>
            <span className="timeline__what">{KINDS[e.kind] ?? e.kind}</span>
            <span className="muted small">
              {e.device} · {e.ip}
            </span>
          </li>
        ))}
      </ol>
      <button className="link" onClick={() => go('esqueci')}>
        Algo estranho? Redefina a senha
      </button>
    </section>
  );
}
