import { useEffect, useState, type FormEvent } from 'react';
import { api, type User } from '../api';
import { Field } from '../components/Field';
import { Notice } from '../components/Notice';
import { Strength } from '../components/Strength';
import { useSubmit } from '../hooks';
import { go } from '../router';

type Done = (user: User, info?: { newDevice?: boolean }) => void;
type Login = { user: User; newDevice: boolean } | { mfa: true; ticket: string };

export function LoginPage({ onDone }: { onDone: Done }) {
  const [email, setEmail] = useState('');
  const [senha, setSenha] = useState('');
  const [ticket, setTicket] = useState<string | null>(null);
  const [codigo, setCodigo] = useState('');
  const [useRecovery, setUseRecovery] = useState(false);
  const f = useSubmit();

  const submit = (e: FormEvent) => {
    e.preventDefault();
    f.run(async () => {
      if (!ticket) {
        const r = await api<Login>('/sessao', { method: 'POST', body: { email, senha } });
        if ('mfa' in r) {
          setTicket(r.ticket);
          setSenha('');
        } else onDone(r.user, r);
      } else {
        const r = await api<{ user: User; newDevice: boolean }>('/sessao/2fa', { method: 'POST', body: { ticket, codigo } });
        onDone(r.user, r);
      }
    });
  };

  if (ticket) {
    return (
      <form className="card" onSubmit={submit} noValidate>
        <h1>Verificação em duas etapas</h1>
        <p className="muted">{useRecovery ? 'Digite um dos códigos de recuperação que você guardou. Cada um funciona uma vez.' : 'Abra o app autenticador e digite o código de 6 dígitos desta conta.'}</p>
        {f.error && <Notice kind="error">{f.error}</Notice>}
        <Field
          label={useRecovery ? 'Código de recuperação' : 'Código do app'}
          value={codigo}
          onChange={(e) => setCodigo(e.target.value)}
          inputMode={useRecovery ? 'text' : 'numeric'}
          autoComplete="one-time-code"
          maxLength={useRecovery ? 11 : 6}
          placeholder={useRecovery ? 'xxxxx-xxxxx' : '000000'}
          className={useRecovery ? '' : 'code-input'}
          error={f.fields.codigo}
          autoFocus
        />
        <button className="btn btn--block" disabled={f.busy}>
          {f.busy ? 'Conferindo…' : 'Entrar'}
        </button>
        <div className="links">
          <button type="button" className="link" onClick={() => (setUseRecovery((v) => !v), setCodigo(''))}>
            {useRecovery ? 'Usar o código do app' : 'Perdi o celular: usar código de recuperação'}
          </button>
          <button type="button" className="link" onClick={() => (setTicket(null), setCodigo(''))}>
            Voltar
          </button>
        </div>
      </form>
    );
  }
  return (
    <form className="card" onSubmit={submit} noValidate>
      <h1>Entrar</h1>
      {f.error && <Notice kind="error">{f.error}</Notice>}
      <Field label="E-mail" type="email" value={email} onChange={(e) => setEmail(e.target.value)} autoComplete="username" error={f.fields.email} autoFocus />
      <Field label="Senha" type="password" reveal value={senha} onChange={(e) => setSenha(e.target.value)} autoComplete="current-password" error={f.fields.senha} />
      <button className="btn btn--block" disabled={f.busy}>
        {f.busy ? 'Entrando…' : 'Entrar'}
      </button>
      <div className="links">
        <a href="#/esqueci">Esqueci minha senha</a>
        <a href="#/criar">Criar conta</a>
      </div>
    </form>
  );
}

export function RegisterPage({ onDone }: { onDone: Done }) {
  const [v, setV] = useState({ nome: '', email: '', senha: '' });
  const f = useSubmit();
  const set = (k: keyof typeof v) => (e: React.ChangeEvent<HTMLInputElement>) => setV({ ...v, [k]: e.target.value });
  const submit = (e: FormEvent) => {
    e.preventDefault();
    f.run(async () => {
      const r = await api<{ user: User }>('/conta', { method: 'POST', body: v });
      onDone(r.user);
    });
  };
  return (
    <form className="card" onSubmit={submit} noValidate>
      <h1>Criar conta</h1>
      {f.error && <Notice kind="error">{f.error}</Notice>}
      <Field label="Nome" value={v.nome} onChange={set('nome')} autoComplete="name" error={f.fields.nome} autoFocus />
      <Field label="E-mail" type="email" value={v.email} onChange={set('email')} autoComplete="email" error={f.fields.email} />
      <Field label="Senha" type="password" reveal value={v.senha} onChange={set('senha')} autoComplete="new-password" error={f.fields.senha} hint={<Strength password={v.senha} email={v.email} name={v.nome} />} />
      <button className="btn btn--block" disabled={f.busy}>
        {f.busy ? 'Criando…' : 'Criar conta'}
      </button>
      <div className="links">
        <span className="muted">Já tem conta?</span> <a href="#/entrar">Entrar</a>
      </div>
    </form>
  );
}

export function ForgotPage({ outbox }: { outbox: boolean }) {
  const [email, setEmail] = useState('');
  const [sent, setSent] = useState<string | null>(null);
  const f = useSubmit();
  const submit = (e: FormEvent) => {
    e.preventDefault();
    f.run(async () => {
      const r = await api<{ message: string }>('/senha/esqueci', { method: 'POST', body: { email } });
      setSent(r.message);
    });
  };
  return (
    <form className="card" onSubmit={submit} noValidate>
      <h1>Esqueci minha senha</h1>
      <p className="muted">Informe o e-mail da conta. Se ele estiver cadastrado, você recebe um link de uso único para criar uma nova senha.</p>
      {sent && (
        <Notice kind="ok">
          {sent}
          {outbox && (
            <>
              {' '}
              Em desenvolvimento, o e-mail aparece na <a href="#/caixa">caixa de saída</a>.
            </>
          )}
        </Notice>
      )}
      {f.error && <Notice kind="error">{f.error}</Notice>}
      <Field label="E-mail" type="email" value={email} onChange={(e) => setEmail(e.target.value)} autoComplete="email" error={f.fields.email} autoFocus />
      <button className="btn btn--block" disabled={f.busy}>
        {f.busy ? 'Enviando…' : 'Enviar link'}
      </button>
      <div className="links">
        <a href="#/entrar">Voltar para o login</a>
      </div>
    </form>
  );
}

export function ResetPage({ token, onDone }: { token: string; onDone: Done }) {
  const [info, setInfo] = useState<{ email: string; twoFactor: boolean } | null>(null);
  const [invalid, setInvalid] = useState<string | null>(null);
  const [senha, setSenha] = useState('');
  const [codigo, setCodigo] = useState('');
  const f = useSubmit();
  useEffect(() => {
    api<{ email: string; twoFactor: boolean }>(`/senha/redefinir/${encodeURIComponent(token)}`).then(setInfo, (e) => setInvalid(e.message));
  }, [token]);
  const submit = (e: FormEvent) => {
    e.preventDefault();
    f.run(async () => {
      const r = await api<{ user: User }>('/senha/redefinir', { method: 'POST', body: { token, senha, codigo } });
      onDone(r.user, { newDevice: false });
    });
  };
  if (invalid)
    return (
      <div className="card">
        <h1>Link inválido</h1>
        <Notice kind="error">{invalid}</Notice>
        <button className="btn btn--block" onClick={() => go('esqueci')}>
          Pedir um novo link
        </button>
      </div>
    );
  if (!info) return <div className="card muted">Conferindo o link…</div>;
  return (
    <form className="card" onSubmit={submit} noValidate>
      <h1>Nova senha</h1>
      <p className="muted">
        Para <strong>{info.email}</strong>. Ao salvar, todos os aparelhos conectados saem da conta.
      </p>
      {f.error && <Notice kind="error">{f.error}</Notice>}
      <Field label="Nova senha" type="password" reveal value={senha} onChange={(e) => setSenha(e.target.value)} autoComplete="new-password" error={f.fields.senha} hint={<Strength password={senha} />} autoFocus />
      {info.twoFactor && <Field label="Código do app autenticador (ou de recuperação)" value={codigo} onChange={(e) => setCodigo(e.target.value)} autoComplete="one-time-code" error={f.fields.codigo} hint="Sua conta tem verificação em duas etapas: o link do e-mail sozinho não basta." />}
      <button className="btn btn--block" disabled={f.busy}>
        {f.busy ? 'Salvando…' : 'Salvar nova senha'}
      </button>
    </form>
  );
}
