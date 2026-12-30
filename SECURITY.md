# Segurança

> Revisão de código focada em segurança feita em dezembro de 2026. **Não é uma auditoria independente nem um teste de invasão (pentest).** Antes de usar com dados de clientes, faça uma avaliação profissional.

Projeto: **#91 Autenticação com 2FA e recuperação de senha**.

## O que foi conferido e está certo

- Link de redefinição com token aleatório guardado só como hash, de uso único, com validade curta; usar derruba as outras sessões e os links pendentes.
- "Esqueci a senha" responde igual exista ou não a conta, com limite silencioso de links por hora.
- 2FA por TOTP com janela de ±30 s e proteção contra reutilização do mesmo código; segredo do 2FA cifrado no banco; códigos de recuperação de uso único guardados como hash.
- Sessão em cookie `HttpOnly`, proteção contra CSRF (cabeçalho próprio + conferência de origem), bloqueio de login por IP + e-mail e por e-mail.
- Aviso por e-mail de login em aparelho novo, troca de senha e uso de código de recuperação.

## O que a revisão encontrou e foi corrigido

| Gravidade | Problema | Correção |
| --- | --- | --- |
| Alta | Quem tivesse só o link de redefinição (e-mail interceptado, por exemplo) podia chutar o código do 2FA sem limite: o código errado não contava tentativa e o link continuava valendo. | 5 códigos errados bloqueiam por 15 min e invalidam o link. Teste: `tests/api.test.js`, "com só o link, não dá para chutar o código do 2FA". |
| Média | Cadastro sem limite por endereço. | No máximo 10 cadastros por hora por endereço. Teste: "cadastro em massa". |

## Recomendações antes de usar em produção

- O cadastro avisa quando o e-mail já tem conta (o "esqueci a senha", não). Se isso importar, troque por confirmação por e-mail.
- Trocar a senha estando logado pede a senha atual sem limite de tentativas; como exige uma sessão aberta, o risco é baixo, mas dá para somar ao bloqueio de login.
- O `APP_SECRET` cifra os segredos do 2FA: guarde-o fora do repositório e faça backup dele junto com o banco.

## Como avisar sobre uma falha

Não abra issue pública. Use **Security → Report a vulnerability** neste repositório (aviso privado), com o passo a passo para reproduzir.
