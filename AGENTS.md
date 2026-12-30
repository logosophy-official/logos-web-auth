# AGENTS.md — logos-web-auth

Módulo de autenticação e autorização para o `logos-web`: sessões stateless
(AES-256-GCM), hash de senhas (scrypt/PBKDF2), CSRF double-submit e grants
efêmeros com binding de contexto — todas as camadas criptográficas vêm do
`logos-crypto` como recursos CDI. Toda a lógica de auth vive aqui, registrada
via CDI; o `logos-web` continua sem saber nada de autenticação.

Gerado a partir de `logosophy/logos-module-template` (cookiecutter). Leia este
arquivo antes de alterar o projeto.

## Como o logos funciona

- `Application(modules=[CryptoModule(secret_key=...), WebModule(...), WebAuthModule(...)])`
  compõe os contextos CDI; cada módulo faz `context.nested(Container({...}))`
  via `ContextBuilder` (container literal e declarativo, sem loops, sem
  registro imperativo).
- Injeção vai pelo construtor via parâmetros do `Service(...)`; referências
  com `Reference`, classes por string com `Class` (`add_class`), grupos por
  `Group` (`add_group`, lazy quando a resolução deve ser sob demanda),
  `OptionalReference` (do `logos_web.reference`) para recurso que pode não
  existir, `NextMiddlewareReference` para o próximo elo da cadeia de
  middlewares, `Decorated(context)` para encadear no recurso já existente.
- Recursos nomeados por prefixo: `web.auth.*`, `web.middleware.auth*`.
- `main.py` na raiz expõe `app = Application(...)` para testes locais com
  `LOGOS_APP_URL=main:app` e para rodar o servidor
  (`uv run logos server:run`, que sobe `logos_web.asgi:app`) — **exige**
  `LOGOS_SECRET_KEY` (hex 32 bytes); sem ela o servidor não sobe (fail-closed).

## Camadas de segurança (todas delegadas ao logos-crypto)

| Camada | Recurso do logos-crypto | Uso no logos-web-auth |
|---|---|---|
| Hash de senhas | `crypto.hasher_type:<tipo>` (scrypt padrão) | `web.auth.hasher` instancia a classe do group; `web.auth.users` usa para criar usuários |
| Sessão stateless | `crypto.ephemeral` (AES-256-GCM, exp/jti no envelope) | `web.auth.sessions`: cookie `logos_session`, AAD = fingerprint do request (IP+UA), denylist de revogação via `AbstractRevocationStore` (InMemory por padrão; RedisRevocationStore com `redis_url` — compartilhada entre workers) |
| CSRF | `crypto.csrf` (signed double-submit) | `web.auth.controller` protege POST login/logout (cookie + campo/header, HMAC + janela temporal, escopo amarrado ao fingerprint) |
| Autorização fina | `crypto.grants` (AAD = fingerprint, escopo por pedido) | `web.auth.service.login` emite grant efêmero com os escopos do usuário; `web.auth.authorizer` valida escopos da sessão |
| Rate limit | — (janela em memória por chave; Redis com `redis_url`) | `web.auth.rate_limiter`: `attempt` reserva atomicamente antes do trabalho caro (concorrentes não furam o limite) e devolve um id de reserva para `release(key, reservation)`; chave `IP:username` (rate_key) → 429; em memória: purge por janela e teto de chaves; com Redis: ZSET + Lua atômico + EXPIRE (global entre workers) |
| Fingerprint | — | `web.auth.fingerprinter`: sha256(`ip|user-agent`); `trusted_proxies` (IPs/CIDRs) habilita `X-Forwarded-For` só de proxy confiável — e usa o **rightmost-untrusted** (descarta proxies da direita; o leftmost é spoofável) |

## Recursos registrados pelo WebAuthModule

- `redis_url` (parâmetro do módulo ou env `LOGOS_REDIS_URL`): quando configurado,
  registra `web.auth.redis` (cliente async), `web.auth.rate_limiter` como
  `RedisRateLimiter` (ZSET + Lua atômico, global entre workers) e
  `web.auth.revocation_store` como `RedisRevocationStore` (SETEX com TTL),
  injetado no `web.auth.sessions`. Requer o extra `redis` (`uv add logos-web-auth[redis]`);
  sem o pacote instalado e com `redis_url` set, falha explícita (fail-closed).
  Sem `redis_url`, tudo continua em memória (retrocompatível).
- `web.auth.user_store` — padrão `MemoryUserStore`; com
  `WebAuthModule(user_store_path='data/users.db')` vira `SqliteUserStore`
  (`store.py`): SQLite WAL + `BEGIN IMMEDIATE` + lock, permissão 0600, username
  cifrado via `crypto.vault` (blind index HMAC para busca) — à prova de dump.
  **Nunca pickle** (CWE-502: desserializar executa código). Sobrescreva
  registrando outro `web.auth.user_store` num módulo depois deste.
- `web.auth.hasher` — `HasherService`, instancia a classe de
  `crypto.hasher_type:<tipo>` (parâmetro `hasher_type`, padrão `scrypt`).
- `web.auth.users` — `UserService.create(username, password, scopes)` (hash + unicidade + senha mínima).
- `web.auth.sessions` — `SessionService` (create/resolve/revoke de sessão + cookie).
- `web.auth.rate_limiter` — `RateLimiter` (`max_login_attempts`/`login_window_seconds` do módulo).
- `web.auth.fingerprinter` — `Fingerprinter` (`trusted_proxies` do módulo).
- `web.auth.csrf` / `web.auth.grants` — referências a `crypto.csrf` / `crypto.grants`.
- `web.auth.service` — `AuthService`: `authenticate`, `login`, `logout` (revoga no servidor), `resolve_request`.
- `web.auth.authorizer` — `Authorizer` (`allows`/`require` por escopos com
  hierarquia por `.`: pai cobre filho, `'*'` coringa, filho não cobre pai).
- `logos_web_auth.references.ScopedMethod` — referência de rota com permissão
  declarada (`scopes`/`require_auth`/`login_path`): embute o handler com
  validação automática do guard (401/403/303). Sem permissão, devolve o handler puro.
- `logos_web_auth.register.ScopedYamlRouteRegister` — YAML de rotas com campos
  `auth:` e `scopes:` por rota (via `WebAuthModule(routes_yaml=...)`).
  **O `YamlRouteRegister` padrão do logos-web ignora esses campos** — só use
  o Scoped para rotas com permissão (teste em `test_scoped.py` prova o ignore).
- `web.auth.guard` — `Guard` por request: lê `web.auth.user` do contexto.
- `web.auth.controller` — endpoints JSON: `GET/POST <login_path>`, `POST <logout_path>`, `GET <me_path>`.
- `cli.command:auth:user:create` — `logos auth:user:create --username X [--scopes a,b]`;
  sem `--scopes`, menu interativo com os escopos do projeto (rotas + usuários);
  senha via `--password` (evitar), env `LOGOS_USER_PASSWORD` ou prompt getpass
  com confirmação; nunca imprime senha/hash; erro → exit 1; Ctrl+C → exit 130.
- `cli.command:auth:scopes` — `logos auth:scopes`: lista escopos das rotas
  (ScopedMethod) e dos usuários (store.list_all) para auditoria.
- OAuth2/OIDC opcional (`oauth_providers={...}` no módulo): rotas literais
  `/auth/oauth/<provider>/login|callback`, fluxo Authorization Code + PKCE,
  state efêmero single-use com AAD=fingerprint, troca de code server-side,
  id_token validado via JWKS (RS256/ES256, iss/aud/exp/nonce) ou userinfo,
  vínculo por (provider, sub) → email verificado → cria usuário. Store de
  vínculos `web.auth.oauth.identities` (Memory/SQLite, email cifrado via vault).
  Nunca logar tokens do provedor; client_secret só server-side (env
  OAUTH_<NAME>_CLIENT_SECRET).
- SSO/IdP próprio (`oauth_clients={...}` no módulo): group `web.auth.sso.client` +
  `web.auth.sso.client:<id>` por client (`SsoClient`), `web.auth.sso` (`SsoService`:
  authorize/token/userinfo) e `web.auth.sso.controller`; rotas
  `{sso_prefix}/authorize|token|userinfo` (padrão `/oauth/...`). Code efêmero
  single-use (denylist sha256), PKCE S256, redirect_uri em allowlist exata,
  client_secret via `hmac.compare_digest` (401), id_token via
  `crypto.token_factory` 'signed' (omitido sem signing_key → modo só access_token).
  `sso_issuer` vira o `iss`; prefixo/ttls via `sso_prefix`/`sso_code_ttl`/`sso_access_ttl`.
- `web.middleware.auth` — injeta `web.auth.user`/`web.auth.session` no contexto do request.
- `web.middleware.auth.required` — 401 (ou redirect 303 em GET se `login_redirect=True`).
- `web.router_register` — `AuthRouteRegister` encadeado via `parent` (rotas de auth).

Para ativar no servidor: `WebModule(middlewares=[..., 'web.middleware.auth'])`.

## Convenções

- `name` no `pyproject.toml` em **kebab-case** (`logos-web-auth`); pacote
  importável em `src/` em **snake_case** (`logos_web_auth`).
- Python >= 3.14, gerenciado com `uv` (build backend `uv_build`, wheel only).
- Fontes `.py` em **CRLF**. Preservar ao editar.
- Imports absolutos do pacote; `from __future__ import annotations` no topo.
- Contratos como ABCs em `abstract.py` com `@abstractmethod` (corpo `...`);
  implementações nos demais módulos; métodos de domínio são `async def`.
- Exceção de domínio própria: `logos_web_auth.errors.AuthError(ValueError)`
  (e `PermissionDeniedError(AuthError)`); falha explícita e cedo, sem fallback
  silencioso em nada de segurança.
- `__init__.py` só com o `WebAuthModule` — sem re-exports, sem `__all__`.
- Imports: stdlib, linha em branco, third-party, linha em branco, local;
  duas linhas em branco entre definições de top level (PEP 8). Type hints em
  todas as assinaturas; atributos internos com `_` prefixo; `__init__`
  explícito com `super().__init__()`.
- Dependências: `logos-cdi` e `logos-web` do index privado Gemfury
  `https://pypi.fury.io/logosophy/` (públicos para read); `logos-crypto` entra
  por **path local** (`../logos-crypto`) até ser publicado no Fury — ver o
  comentário no `pyproject.toml`. `starlette` vem do PyPI.
- Permissão por rota é declarativa (YAML `auth`/`scopes` ou `ScopedMethod`) e
  fail-closed: sem `web.middleware.auth` na cadeia, `web.auth.user` não existe
  e a rota responde 401. Hierarquia de escopos só por `.` (ponto).
- Segurança de entrada/saída: nada de segredo em log; cookie de sessão sempre
  `HttpOnly` + `SameSite=Lax` + `Secure` por padrão (`secure_cookies=True`); CSRF por cookie não-HttpOnly (double-submit)
  comparado em tempo constante e com escopo amarrado ao fingerprint; redirects
  pós-login passam por `urls.safe_redirect_path` (bloqueia `//`, `/\` e
  caracteres de controle — anti open redirect); body de login limitado
  (`max_body_bytes` → 413); rate limit atômico por `IP:username` (429); logout
  revoga o token no servidor (denylist de hash do token, em memória por
  processo).

## Comandos úteis

```bash
uv lock && uv sync --dev     # instala deps (logos-crypto vem do path local)
uv run pytest -q             # testes
uv run logos server:run      # roda o servidor de exemplo (usa main.py)
uv build --wheel             # gera só a wheel (dist/)
```

## Padrão de skills

- **Skills do módulo** ficam em `src/logos_web_auth/skills/<slug>/SKILL.md`
  (commitidas; entram no wheel como package data).
- **Skills coletadas no projeto** vão para `.agents/skills/<slug>/` via
  `logos collect:skills` e **não são commitidas** (`.agents/skills/` está no
  `.gitignore`).

## Publicação

CI em `.github/workflows/ci.yml`: `test` em push/PR; `publish` em tags `v*`.
**Antes de publicar este pacote no Fury**, publicar o `logos-crypto` e trocar
o source de path para `index = "fury"` no `pyproject.toml` (e remover o
checkout extra do logos-crypto no CI). Para publicar:
`git tag v0.1.0 && git push origin v0.1.0`.

## Filosofias do projeto (logos)

- **CDI como cola**: o módulo registra recursos declarativamente; o app só
  compõe módulos.
- **Uma responsabilidade por recurso**: store guarda usuários, serviço orquestra
  login, authorizer valida escopos, middleware injeta identidade no request.
- **Falha explícita e cedo**: credenciais inválidas, sessão adulterada/expirada,
  CSRF inválido, escopo insuficiente — tudo levanta `AuthError`/`CryptoError`
  com mensagem clara; cookie de sessão inválido no request vira anônimo (não
  derruba página pública).
- **Segurança por construção**: a sessão é um token efêmero AES-256-GCM com
  AAD no fingerprint do request (anti-bearer); a senha nunca é comparada em
  texto (scrypt + `compare_digest` no logos-crypto); usuário inexistente faz
  verify contra hash dummy para não vazar Timing; rehash automático quando
  `needs_rehash`.
- **Testes em camadas**: unitário com stubs locais (`Stub*`), integração
  montando `Application(modules=[CryptoModule(...), WebAuthModule(...)])`, e
  e2e via `TestClient` do Starlette com cookies reais. `uv run pytest -q`
  verde, contagem de testes sempre crescendo a cada mudança de comportamento.
