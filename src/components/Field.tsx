import { useId, useState, type InputHTMLAttributes, type ReactNode } from 'react';

type Props = InputHTMLAttributes<HTMLInputElement> & { label: string; error?: string | null; hint?: ReactNode; reveal?: boolean };

/** Campo com rótulo, erro ligado por aria-describedby e (para senhas) botão de mostrar. */
export function Field({ label, error, hint, reveal = false, type = 'text', ...rest }: Props) {
  const id = useId();
  const [shown, setShown] = useState(false);
  const describedBy = [error ? `${id}-err` : null, hint ? `${id}-hint` : null].filter(Boolean).join(' ') || undefined;
  return (
    <div className={`field${error ? ' field--error' : ''}`}>
      <label htmlFor={id}>{label}</label>
      <div className="field__box">
        <input id={id} type={reveal && shown ? 'text' : type} aria-invalid={error ? true : undefined} aria-describedby={describedBy} {...rest} />
        {reveal && (
          <button type="button" className="field__eye" onClick={() => setShown((v) => !v)} aria-label={shown ? 'Esconder senha' : 'Mostrar senha'} aria-pressed={shown}>
            {shown ? 'esconder' : 'mostrar'}
          </button>
        )}
      </div>
      {hint && (
        <div className="field__hint" id={`${id}-hint`}>
          {hint}
        </div>
      )}
      {error && (
        <p className="field__error" id={`${id}-err`} role="alert">
          {error}
        </p>
      )}
    </div>
  );
}
