![Conta Segura: autenticação com recuperação de senha e 2FA](.github/banner.png)

# Conta Segura: autenticação com recuperação de senha e 2FA

[![Testes](https://github.com/CodeWhispering/auth-password-reset/actions/workflows/testes.yml/badge.svg)](https://github.com/CodeWhispering/auth-password-reset/actions/workflows/testes.yml)

Autenticação completa, do jeito que se espera de um sistema em produção:

- cadastro e login;
- **recuperação de senha por link de uso único**;
- **verificação em duas etapas com app autenticador (TOTP)** e códigos de recuperação;
- **aparelhos conectados** que dá para desconectar;
- **aviso por e-mail** quando um aparelho novo entra;
- histórico de atividade.

O front é **React + TypeScript** (Vite). O back é **Node.js** com SQLite embutido (`node:sqlite`) e só `node:crypto` na parte de segurança: scrypt, TOTP, AES-GCM e tokens. A única dependência do servidor é `qrcode`, que desenha o QR Code.

![Login pedindo o código do app autenticador](screenshots/desktop.png)

> As capturas são da demonstração: banco em memória e e-mails na **caixa de saída de desenvolvimento**. Na captura, o 2FA foi ativado com um código calculado a partir da chave mostrada na tela, como um app autenticador faria.

## Fluxo principal

![Fluxo: ativar 2FA, login pedindo o código, atividade da conta e e-mails de aviso](.github/fluxo.gif)

## Segurança, item por item

| Tema | Como foi feito |
|---|---|
| Senhas | **scrypt** com sal aleatório. Pelo menos 10 caracteres, recusa as mais usadas em vazamentos (inclusive variações, como `Senha@123!!`) e senha que contém o nome ou o e-mail. **A mesma regra roda na página e no servidor**: o React importa o mesmo arquivo. |
| Força bruta | Bloqueio de 15 min depois de 5 erros por **IP + e-mail**, e um limite por e-mail para ataques espalhados por vários IPs. Avisa quantas tentativas restam. |
| Enumeração de contas | “E-mail ou senha incorretos” igual nos dois casos, com o **mesmo tempo** (um hash é calculado mesmo para e-mail inexistente). “Esqueci a senha” responde igual exista ou não a conta, e o limite de 3 links por hora também é silencioso. |
| Link de redefinição | Token de 256 bits; o banco guarda **só o SHA-256**. Vale 30 min, funciona **uma vez**, e ao usar **todas as sessões caem**. Vai no `#` da URL, então não aparece em logs do servidor. |
| Envenenamento do link | O link do e-mail usa **sempre `APP_URL`**, nunca o cabeçalho `Host`, que um atacante controla. |
| 2FA (TOTP) | RFC 6238 implementada à mão e conferida com os **vetores oficiais**. Aceita ±30 s de diferença de relógio e **não aceita o mesmo código duas vezes**. O segredo fica **cifrado com AES-256-GCM** (chave derivada de `APP_SECRET`). |
| Códigos de recuperação | 10 códigos sem letras confundíveis, guardados como hash. Cada um entra uma vez, e usar um **avisa por e-mail** quantos restam. |
| Redefinir com 2FA ligado | O link do e-mail **não basta**: pede também o código do app ou um código de recuperação. Assim, quem invade o seu e-mail não toma a conta. |
| Sessão | Cookie `HttpOnly`, `SameSite=Lax` e `Secure` com HTTPS, com expiração por inatividade (7 dias) e absoluta (30 dias). Trocar a senha derruba os outros aparelhos e mantém este. |
| CSRF | Toda requisição que muda algo exige o cabeçalho `X-Requested-With`, que um site de fora não consegue mandar sem CORS (negado), e confere `Origin`. |
| Aparelho novo | O User-Agent vira “Chrome no Windows”, “Safari no iPhone”…; no primeiro acesso de cada um, vai um e-mail com data, aparelho e IP. |

| Ativar o 2FA (QR Code) | Atividade (tentativas erradas em vermelho) | Caixa de saída | Celular |
|---|---|---|---|
| ![Ativar](screenshots/ativar-2fa.png) | ![Atividade](screenshots/atividade.png) | ![Caixa](screenshots/caixa.png) | ![Celular](screenshots/mobile.png) |

## E-mails

| `MAIL_MODE` | O que acontece |
|---|---|
| `outbox` (padrão) | Nada é enviado: os e-mails aparecem na página **Caixa de saída**, com o link clicável. Bom para desenvolver. |
| `console` | Como `outbox`, e também no terminal. |
| `smtp` | Envio real pelo servidor configurado (Gmail, Outlook, Mailgun…), com o **cliente SMTP próprio** do projeto `user-registration`: TLS/STARTTLS e AUTH. A caixa de saída fica só com o registro, sem o corpo (o link não fica no banco). |

Os e-mails são: link de redefinição, senha alterada, aparelho novo, 2FA ligado ou desligado e código de recuperação usado.

## Como rodar

> **No Windows:** dois cliques em `iniciar.bat` instalam as dependências (só na primeira vez) e abrem o projeto com os dados de demonstração.

Requer **Node.js 22.13 ou mais novo**. Funciona no Windows, macOS e Linux.

```bash
npm install
cp .env.example .env           # e preencha APP_SECRET (32+ caracteres aleatórios)
npm run dev                    # API na porta 3061 + Vite em http://localhost:5173
npm run build && npm start     # http://127.0.0.1:3061
npm run build && npm run demo  # banco em memória, sem .env
```

Para gerar o `APP_SECRET`: `node -e "console.log(require('crypto').randomBytes(32).toString('hex'))"`. Em produção, ponha o app atrás de HTTPS e use `APP_URL=https://…`; o cookie vira `Secure` sozinho.

## API

| Método | Rota | O que faz |
|---|---|---|
| POST | `/api/conta` | Cadastro `{ nome, email, senha }` |
| POST · DELETE | `/api/sessao` | Entrar `{ email, senha }` (com 2FA: `{ mfa, ticket }`) / sair |
| POST | `/api/sessao/2fa` | `{ ticket, codigo }` (código do app ou de recuperação) |
| GET | `/api/eu` | Usuário da sessão |
| POST | `/api/senha/esqueci` | `{ email }` → 202 sempre |
| GET · POST | `/api/senha/redefinir/:token` · `/api/senha/redefinir` | Conferir o link / `{ token, senha, codigo? }` |
| POST | `/api/senha/trocar` | `{ atual, senha }` |
| POST | `/api/2fa/iniciar` · `/ativar` · `/desativar` · `/codigos` | QR Code, ativar com código, desativar ou gerar códigos (pede a senha) |
| GET · DELETE | `/api/aparelhos` · `/api/aparelhos/:id` | Listar / desconectar os outros / um |
| GET | `/api/atividade` · `/api/caixa-de-saida` | Histórico / e-mails (só fora do modo SMTP) |

## Arquitetura

```mermaid
flowchart LR
  UI["React<br/>(mesmas regras de senha)"] -->|"cookie HttpOnly + X-Requested-With"| API["server/app.js"]
  API --> ACC["accounts.js<br/>cadastro, login, redefinição"]
  ACC --> SEC["security.js<br/>scrypt, limites, sessões"]
  ACC --> TOTP["totp.js<br/>RFC 6238, segredo em AES-256-GCM"]
  ACC --> MAIL["mail.js → smtp.js<br/>ou caixa de saída local"]
  ACC --> DB[("SQLite<br/>só hashes de tokens")]
```

## Decisões técnicas

- A **mesma regra de senha** roda na página e no servidor: o React importa o mesmo arquivo.
- Resposta e **tempo iguais** para e-mail inexistente ou senha errada: não dá para descobrir quem tem conta.
- Tokens (redefinição, sessão, recuperação) ficam no banco **só como hash**.
- TOTP implementado à mão e conferido com os **vetores oficiais** da RFC; o mesmo código não entra duas vezes.
- Com 2FA ligado, o link do e-mail **não basta** para trocar a senha; errar o código 5 vezes queima o link.
- O link do e-mail usa sempre `APP_URL`, nunca o cabeçalho `Host`.

## Estrutura

```
server/
  accounts.js  regras da conta: cadastro, login, bloqueio, 2FA, redefinição, sessões, atividade
  totp.js      TOTP/HOTP, Base32, cifra do segredo, códigos de recuperação
  rules.js     regras de senha e nome do aparelho (importado também pelo React)
  security.js  scrypt, tokens, limitador (do login-validation)
  mail.js · smtp.js  modelos de e-mail e cliente SMTP próprio (do user-registration)
  app.js       rotas, cookie e proteção CSRF
src/           React + TypeScript: páginas de login, cadastro, esqueci, redefinir, conta e caixa de saída
```

## Testes

```bash
npm test
```

São 24 testes:

- **TOTP** com os vetores oficiais das RFC 4226 e 6238, Base32, código repetido e cifra adulterada;
- **regras de senha** e nome do aparelho;
- **API** com relógio controlado: CSRF, bloqueio que expira, aparelho novo, link de uso único que expira e derruba sessões, limite silencioso, 2FA no login e na redefinição, códigos de recuperação, aparelhos e troca de senha;
- **interface React** com Testing Library: cadastro, ativar 2FA, login com código e link na caixa de saída.

## Projetos relacionados

Três projetos de autenticação, do básico ao completo:

- [#12 Página de login com validação](https://github.com/CodeWhispering/login-validation): o básico bem feito: senha com scrypt, sessão em cookie HttpOnly e bloqueio após tentativas.
- [#32 Autenticação JWT](https://github.com/CodeWhispering/jwt-auth-api): tokens: JWT assinado (EdDSA), JWKS, refresh token com rotação e detecção de reuso.
- **#91 Autenticação com 2FA e recuperação de senha (este):** o ciclo completo da conta: recuperação de senha, 2FA (TOTP), dispositivos conectados e aviso de login novo.

## Revisão de segurança

O que foi conferido, o que foi corrigido e o que falta antes de produção está em [SECURITY.md](SECURITY.md).

## Licença

MIT
