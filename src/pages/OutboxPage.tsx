import { useEffect, useState } from 'react';
import { api, type Mail } from '../api';

/** Caixa de saída de desenvolvimento: os e-mails que seriam enviados, com o link clicável. */
export function OutboxPage() {
  const [list, setList] = useState<Mail[] | null>(null);
  const [open, setOpen] = useState<number | null>(null);
  useEffect(() => {
    const load = () => api<Mail[]>('/caixa-de-saida').then(setList, () => setList([]));
    load();
    const t = setInterval(load, 3000);
    return () => clearInterval(t);
  }, []);
  const linkify = (text: string) => text.split(/(https?:\/\/\S+)/).map((part, i) => (/^https?:\/\//.test(part) ? <a key={i} href={part}>{part}</a> : part));
  return (
    <div className="card card--wide">
      <h1>Caixa de saída</h1>
      <p className="muted">Modo de desenvolvimento: os e-mails ficam aqui em vez de ir para a caixa de verdade (MAIL_MODE=outbox). Com SMTP configurado, esta página some.</p>
      {list && !list.length && <p className="muted">Nenhum e-mail ainda.</p>}
      <ul className="mails">
        {list?.map((m) => (
          <li key={m.id}>
            <button className="mail__head" onClick={() => setOpen(open === m.id ? null : m.id)} aria-expanded={open === m.id}>
              <strong>{m.subject}</strong>
              <span className="muted small">
                para {m.to} · {new Date(m.createdAt).toLocaleString('pt-BR', { timeStyle: 'short', dateStyle: 'short' })}
              </span>
            </button>
            {open === m.id && m.text && <pre className="mail__body">{linkify(m.text)}</pre>}
          </li>
        ))}
      </ul>
    </div>
  );
}
