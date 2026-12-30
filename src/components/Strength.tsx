import { checkPassword, passwordStrength } from '../../server/rules.js';

const LABELS = ['muito fraca', 'fraca', 'razoável', 'boa', 'forte'];

/** Barrinha de força + a mesma mensagem que o servidor daria. */
export function Strength({ password, email = '', name = '' }: { password: string; email?: string; name?: string }) {
  if (!password) return <span className="muted">Pelo menos 10 caracteres. Uma frase curta é fácil de lembrar e difícil de adivinhar.</span>;
  const level = passwordStrength(password, { email, name });
  const problem = checkPassword(password, { email, name });
  return (
    <span className="strength">
      <span className={`strength__bar s${level}`} aria-hidden="true">
        {[0, 1, 2, 3].map((i) => (
          <i key={i} className={i < level ? 'on' : ''} />
        ))}
      </span>
      <span>{problem ?? `Senha ${LABELS[level]}.`}</span>
    </span>
  );
}
