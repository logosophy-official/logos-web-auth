# logos-web-auth

Módulo de **autenticação e autorização** para o [`logos-web`](https://github.com/logosophy/logos-web),
como recursos CDI. Todas as camadas criptográficas vêm do
[`logos-crypto`](https://github.com/logosophy/logos-crypto): hash de senhas
(scrypt/PBKDF2), sessões stateless AES-256-GCM com binding ao fingerprint do
request, CSRF signed double-submit e grants efêmeros (AAD = fingerprint) para
autorização fina por pedido.

## Composição

```python
import secrets
from logos_cdi.application import Application
from logos_crypto import CryptoModule
from logos_web import WebModule
from logos_web_auth import WebAuthModule

app = Application(modules=[
    CryptoModule(secret_key=secrets.token_bytes(32)),   # o secret nunca entra no contexto
    WebModule(middlewares=[
        'web.middleware.exception',
        'web.middleware.logging',
        'web.middleware.auth',            # injeta web.auth.user no request
        # 'web.middleware.auth.required', # 401/redirect quando anônimo
    ]),
    WebAuthModule(),
])
```

O `WebAuthModule` registra as rotas `GET/POST /auth/login`, `POST /auth/logout`
e `GET /auth/me` (JSON) encadeadas no `web.router_register` existente.

## Recursos

| Recurso | Contrato | Notas |
|---|---|---|
| `web.auth.user_store` | `AbstractUserStore` | padrão em memória; sobrescreva com o seu (banco) |
| `web.auth.users` | `AbstractUserService` | `create(username, password, scopes)` com hash scrypt |
| `web.auth.hasher` | `AbstractHasher` | instancia `crypto.hasher_type:<tipo>` (padrão `scrypt`) |
| `web.auth.sessions` | `AbstractSessionService` | cookie `logos_session` HttpOnly, AAD = fingerprint IP+UA |
| `web.auth.service` | `AbstractAuthService` | `authenticate` / `login` / `resolve_request` |
| `web.auth.authorizer` | `AbstractAuthorizer` | escopos da sessão; `'*'` = coringa |
| `web.auth.guard` | — | por request: `require(['admin'])` levanta `PermissionDeniedError` |
| `web.auth.csrf`, `web.auth.grants` | — | referências a `crypto.csrf` / `crypto.grants` |
| `web.middleware.auth`, `web.middleware.auth.required` | `AbstractMiddleware` | cadeia FIFO do logos-web |
| `web.auth.controller` | — | endpoints JSON de login/logout/me |

## Fluxo

1. **Registro**: `await app.get('web.auth.users').create('alice', 'senha-...', scopes=['profile:read'])`.
2. **Login**: `GET /auth/login` devolve `csrf_token` (e seta o cookie
   `logos_csrf`); `POST /auth/login` (form ou JSON com `username`, `password`,
   `csrf_token`) valida o CSRF (double-submit + HMAC + janela temporal), verifica
   a senha em tempo constante e devolve o cookie de sessão `logos_session`
   (token efêmero AES-256-GCM, AAD = fingerprint do request) + um **grant**
   efêmero com os escopos do usuário. Credenciais inválidas → 401 genérico.
3. **Request autenticado**: o middleware `web.middleware.auth` valida o cookie
   e injeta `web.auth.user` / `web.auth.session` no contexto do request.
   Cookie inválido/expirado/fingerprint divergente = anônimo.
4. **Autorização**: `await context.get('web.auth.guard').require(['admin'])`
   (levanta `PermissionDeniedError`) ou `web.middleware.auth.required` para
   bloquear rotas inteiras. O grant efêmero do login pode ser usado para
   delegação fina via `crypto.grants.validate(grant, fingerprint)`.
5. **Logout**: `POST /auth/logout` (com CSRF) limpa os cookies. A revogação
   imediata por denylist de `jti` é extensão store-backed (futuro
   logos-security) — aqui a sessão é stateless e morre no TTL.

## Desenvolvimento

- Gerenciador: `uv` (build wheel only); Python >= 3.14; fontes `.py` em CRLF.
- `logos-crypto` entra por path local (`../logos-crypto`) até ser publicado no
  Gemfury — ver comentário no `pyproject.toml`.
- Testes: `uv run pytest -q` (unitário + integração CDI + e2e com `TestClient`).
- Publicação: tag `v*` dispara publish no Gemfury (CI), depois de publicar o
  `logos-crypto` e trocar o source no `pyproject.toml`.
