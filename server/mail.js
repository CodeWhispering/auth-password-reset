/**
 * E-mails da conta: modelos (texto + HTML) e o envio.
 *
 * Modos (MAIL_MODE):
 * - "outbox": não envia; guarda a mensagem inteira na caixa de saída do banco, que a página
 *   mostra em desenvolvimento. É o padrão, para testar o fluxo todo sem servidor de e-mail.
 * - "smtp": envia pelo servidor SMTP configurado. Na caixa de saída fica só o registro
 *   (destinatário, assunto, situação), sem o corpo: o link com o token não fica no banco.
 * - "console": como "outbox", e também escreve o texto no terminal do servidor.
 *
 * O envio acontece em segundo plano: a resposta HTTP não espera o SMTP, então o tempo de
 * resposta não denuncia se um e-mail está cadastrado.
 */
import { sendMail } from './smtp.js';

export const MAIL_MODES = ['outbox', 'smtp', 'console'];

const escapeHtml = (s) => String(s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]);

/** Monta texto e HTML a partir de parágrafos e de um botão opcional. */
function compose({ appName, greeting, paragraphs, action, footer }) {
  const text = [greeting, '', ...paragraphs.flatMap((p) => [p, '']), ...(action ? [`${action.label}: ${action.url}`, ''] : []), footer ?? `— ${appName}`].join('\n');
  const button = action
    ? `<p style="margin:28px 0"><a href="${escapeHtml(action.url)}" style="background:#14532d;color:#fff;padding:12px 22px;border-radius:8px;text-decoration:none;font-weight:600">${escapeHtml(action.label)}</a></p><p style="font-size:13px;color:#555">Se o botão não funcionar, copie este endereço no navegador:<br><span style="word-break:break-all">${escapeHtml(action.url)}</span></p>`
    : '';
  const html = `<!doctype html><html lang="pt-BR"><body style="margin:0;background:#f4f1ea;padding:24px;font-family:Arial,Helvetica,sans-serif;color:#1c1c1c"><div style="max-width:520px;margin:0 auto;background:#fff;border-radius:12px;padding:32px"><p style="font-weight:700;letter-spacing:.02em;color:#14532d;margin:0 0 20px">${escapeHtml(appName)}</p><p>${escapeHtml(greeting)}</p>${paragraphs.map((p) => `<p style="line-height:1.55">${escapeHtml(p)}</p>`).join('')}${button}<p style="font-size:13px;color:#555;margin-top:28px">${escapeHtml(footer ?? `— ${appName}`)}</p></div></body></html>`;
  return { text, html };
}

const firstName = (name) => String(name ?? '').trim().split(/\s+/)[0] || 'olá';

/** Modelos. Cada um devolve { subject, text, html }. */
export function templates(appName) {
  const hi = (name) => `Olá, ${firstName(name)}!`;
  const ignore = 'Se não foi você, pode ignorar esta mensagem: nada muda na sua conta.';
  const notYou = (url) => `Se não foi você, troque sua senha agora e encerre os aparelhos desconhecidos: ${url}`;
  return {
    reset: ({ name, url, minutes }) => ({
      subject: `Redefinir sua senha — ${appName}`,
      ...compose({ appName, greeting: hi(name), paragraphs: ['Recebemos um pedido para redefinir a senha da sua conta.', `O link vale por ${minutes} minutos e funciona uma vez. Ao criar a nova senha, todos os aparelhos conectados saem da conta.`, ignore], action: { label: 'Criar nova senha', url } }),
    }),
    passwordChanged: ({ name, when, how, accountUrl }) => ({
      subject: `Sua senha foi alterada — ${appName}`,
      ...compose({ appName, greeting: hi(name), paragraphs: [`A senha da sua conta foi ${how} em ${when}. Os outros aparelhos conectados saíram da conta.`, `Se não foi você, use “Esqueci minha senha” agora para recuperar o acesso: ${accountUrl}`] }),
    }),
    newDevice: ({ name, when, device, ip, accountUrl }) => ({
      subject: `Novo acesso à sua conta — ${appName}`,
      ...compose({ appName, greeting: hi(name), paragraphs: [`Sua conta foi acessada de um aparelho que ainda não tínhamos visto: ${device}, em ${when} (endereço ${ip}).`, 'Se foi você, não precisa fazer nada.', notYou(accountUrl)], action: { label: 'Ver aparelhos conectados', url: accountUrl } }),
    }),
    twoFactor: ({ name, on, when, accountUrl }) => ({
      subject: `Verificação em duas etapas ${on ? 'ativada' : 'desativada'} — ${appName}`,
      ...compose({ appName, greeting: hi(name), paragraphs: [on ? `A verificação em duas etapas foi ativada em ${when}. A partir de agora, além da senha, será pedido o código do app autenticador.` : `A verificação em duas etapas foi desativada em ${when}. Sua conta volta a pedir só a senha.`, notYou(accountUrl)] }),
    }),
    recoveryUsed: ({ name, when, left, accountUrl }) => ({
      subject: `Código de recuperação usado — ${appName}`,
      ...compose({ appName, greeting: hi(name), paragraphs: [`Um código de recuperação foi usado para entrar na sua conta em ${when}. Restam ${left}.`, left <= 3 ? 'Estão acabando: gere novos códigos na página da conta.' : 'Cada código funciona uma vez.', notYou(accountUrl)] }),
    }),
  };
}

/**
 * @param {{ mode?: string, smtp?: object, from: { name?: string, address: string }, outbox: { add: Function, mark: Function }, log?: Function }} options
 * outbox.add(entry) → id; outbox.mark(id, { status, error?, messageId? })
 */
export function createMailer({ mode = 'outbox', smtp = {}, from, outbox, log = console.log, send = sendMail }) {
  if (!MAIL_MODES.includes(mode)) throw new Error(`MAIL_MODE inválido: ${mode}. Use ${MAIL_MODES.join(', ')}.`);
  const pending = new Set();

  function deliver(purpose, to, message) {
    const keepBody = mode !== 'smtp';
    const id = outbox.add({ purpose, to, subject: message.subject, text: keepBody ? message.text : null, html: keepBody ? message.html : null, status: mode === 'smtp' ? 'queued' : 'stored' });
    if (mode === 'console') log(`\n✉  Para: ${to}\n   Assunto: ${message.subject}\n\n${message.text.replace(/^/gm, '   ')}\n`);
    if (mode !== 'smtp') return;
    const job = send(smtp, { from, to, ...message })
      .then((r) => outbox.mark(id, { status: 'sent', messageId: r.messageId }))
      .catch((error) => {
        outbox.mark(id, { status: 'failed', error: error.message });
        log(`Falha ao enviar e-mail para ${to}: ${error.message}`);
      })
      .finally(() => pending.delete(job));
    pending.add(job);
  }

  return {
    mode,
    deliver,
    /** Espera os envios em andamento (testes e desligamento do servidor). */
    idle: () => Promise.allSettled([...pending]),
  };
}
