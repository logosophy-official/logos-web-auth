---
name: logos-web-auth
description: Load when adding authentication or authorization to a logos-web app — CDI resources web.auth.* (user store, password hasher, stateless sessions, CSRF double-submit, grants), the web.middleware.auth / web.middleware.auth.required chain, and the /auth/login|logout|me JSON endpoints. All crypto comes from logos-crypto (crypto.hasher_type, crypto.ephemeral, crypto.csrf, crypto.grants).
---

# logos-web-auth

Módulo de autenticação e autorização para o logos-web, como recursos CDI. Toda a
criptografia é delegada ao logos-crypto — aqui só se compõe.

## Composição mínima

```python
import secrets
from logos_cdi.application import Application
from logos_crypto import CryptoModule
from logos_web import WebModule
from logos_web_auth import WebAuthModule

app = Application(modules=[
    CryptoModule(secret_key=secrets.token_bytes(32)),
    WebModule(middlewares=['web.middleware.exception', 'web.middleware.auth']),
    WebAuthModule(),
])
```

O módulo registra as rotas JSON `GET/POST /auth/login`, `POST /auth/logout`,
`GET /auth/me` (encadeadas no `web.router_register` via `parent`).

## Recursos (prefixo web.auth.*)

| Recurso | Uso |
|---|---|
| `web.auth.user_store` | `get_by_username` / `get_by_id` / `save` (upsert); padrão `MemoryUserStore`; com `WebAuthModule(user_store_path=...)` vira `SqliteUserStore` (SQLite WAL 0600, username cifrado via `crypto.vault` + blind index — nunca pickle, CWE-502) |
| `web.auth.users` | `await create(username, password, scopes=())` — valida, faz hash scrypt e salva |
| `web.auth.hasher` | `hash` / `verify` / `needs_rehash` — instancia `crypto.hasher_type:<tipo>` (padrão `scrypt`) |
| `web.auth.sessions` | `create(user, fingerprint)` → token; `resolve(token, fingerprint)`; `revoke(token, fingerprint)` (denylist); `apply_cookie` / `clear_cookie` |
| `web.auth.service` | `authenticate(u, p)`, `login(u, p, fingerprint)` → (user, session_token, grant), `logout(request)` revoga no servidor, `resolve_request(request)` |
| `web.auth.rate_limiter` | `check(key)` / `hit(key)` por `IP:username` (rate_key — UA não entra na chave); login estourado → 429 |
| `web.auth.fingerprinter` | `of(request)` → sha256(`ip|user-agent`); `trusted_proxies` habilita `X-Forwarded-For` só de proxy confiável |
| `web.auth.authorizer` | `allows(user, scopes)` / `require(user, scopes)`; `'*'` é coringa |
| `web.auth.guard` | por request: `require(['admin'])` levanta `PermissionDeniedError` |
| `web.auth.csrf` / `web.auth.grants` | referências a `crypto.csrf` / `crypto.grants` |

## Middlewares (cadeia FIFO do logos-web)

- `web.middleware.auth` — valida o cookie `logos_session` e injeta
  `web.auth.user` / `web.auth.session` no contexto do request (None se anônimo).
- `web.middleware.auth.required` — bloqueia anônimos: 401 JSON, ou redirect 303
  para o login em GET/HEAD (`WebAuthModule(login_redirect=True)`).

Adicione os nomes à lista `middlewares=` do `WebModule`, depois de exception/logging.

## Fluxo de login (JSON)

1. `GET /auth/login` → `{"csrf_token": ...}` + cookie `logos_csrf` (não-HttpOnly).
2. `POST /auth/login` com `username`, `password`, `csrf_token` (form ou JSON;
   também aceita header `X-CSRF-Token`) → 413 se o body passar de `max_body_bytes`,
   valida CSRF double-submit (comparação em tempo constante + HMAC + janela temporal,
   escopo amarrado ao fingerprint do request) → 200 com `{"user": ..., "grant": ...}`
   e cookie `logos_session` (HttpOnly, SameSite=Lax, token efêmero AES-256-GCM
   com AAD = fingerprint IP+UA do request). Credenciais erradas → 401 genérico;
   limite de falhas por fingerprint+username estourado → 429.
3. Requests seguintes: o middleware resolve a sessão pelo cookie. Cookie
   adulterado/expirado ou fingerprint divergente = anônimo.
4. `GET /auth/me` → usuário autenticado (401 se anônimo). `POST /auth/logout`
   (com CSRF) **revoga o token no servidor** (denylist) e limpa os cookies.

## Permissões por rota (declarativo)

Sem decorator: declare na própria rota e o `ScopedMethod` valida sozinho:

```yaml
routes:
  admin:   { path: /admin,   endpoint: meu.ep:handle, scopes: [admin] }
  perfil:  { path: /perfil,  endpoint: meu.ep:perfil, auth: true }
```

`WebAuthModule(routes_yaml='routes.yml', login_redirect=True)` registra o
`ScopedYamlRouteRegister` (com login_redirect, GET anônimo → 303 pro login).
ATENÇÃO: o `YamlRouteRegister` padrão do logos-web ignora `auth`/`scopes`.
Hierarquia por `.`: `admin` cobre `admin.catalog`; `*` coringa; filho não cobre pai.

## Comando CLI de criação de usuário

`logos auth:user:create --username admin --scopes '*'` — senha via prompt
getpass (recomendado), env `LOGOS_USER_PASSWORD` ou `--password` (fica no
histórico do shell). Nunca imprime senha/hash; username duplicado/senha curta
→ exit 1. Funciona com o store persistente (`user_store_path`).

## SSO: provedor (IdP) e cliente de outros SSO

- **Provedor (IdP)**: `WebAuthModule(oauth_clients={'app1': {'client_secret': '...',
  'redirect_uris': ['https://app1.example/cb'], 'scopes': ['openid', 'profile', 'email']}})`
  expõe `GET {sso_prefix}/authorize`, `POST {sso_prefix}/token`,
  `GET {sso_prefix}/userinfo` (padrão `/oauth/...`). Fluxo authorization code +
  PKCE S256 single-use; `id_token` via `crypto.token_factory` 'signed' quando o
  `CryptoModule` tem `signing_key` (sem ela, só `access_token`). `client_secret`
  também pode vir da env `SSO_CLIENT_<ID>_SECRET`.
- **Cliente de outros SSO**: `WebAuthModule(oauth_providers={'google': {...}})`
  expõe `/auth/oauth/<provider>/login|callback` (detalhes no README).
- Os dois combinam: o login do IdP aceita provedores externos (federação).

## Regras inegociáveis

- Sessão é token efêmero do `crypto.ephemeral` com AAD no fingerprint — nunca
  bearer token puro nem sessão server-side com segredo fraco.
- Senha nunca em texto: hash via `crypto.hasher_type` (scrypt padrão), verify em
  tempo constante; usuário inexistente faz verify contra hash dummy (anti-timing).
- Toda mudança de comportamento exige teste novo (`uv run pytest -q`); fontes
  `.py` em CRLF; contratos ABC em `abstract.py`; erros de domínio em
  `AuthError(ValueError)` (`errors.py`).
