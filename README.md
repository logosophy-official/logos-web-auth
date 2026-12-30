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
| `web.auth.sessions` | `AbstractSessionService` | cookie `logos_session` HttpOnly, AAD = fingerprint IP+UA; `revoke()` (denylist em memória) |
| `web.auth.service` | `AbstractAuthService` | `authenticate` / `login` / `logout` (revoga no servidor) / `resolve_request` |
| `web.auth.rate_limiter` | `RateLimiter` | janela por `IP:username` (rate_key); `attempt`/`release` atômicos (concorrência não fura o limite) → 429 (`max_login_attempts`, `login_window_seconds`); trocar de User-Agent não reseta |
| `web.auth.fingerprinter` | `Fingerprinter` | sha256(`ip|user-agent`); `trusted_proxies` habilita `X-Forwarded-For` só de proxies confiáveis — usa o IP **rightmost-untrusted** da lista (o leftmost é spoofável pelo cliente) |
| `web.auth.authorizer` | `AbstractAuthorizer` | escopos da sessão; `'*'` = coringa |
| `web.auth.guard` | — | por request: `require(['admin'])` levanta `PermissionDeniedError` |
| `web.auth.csrf`, `web.auth.grants` | — | referências a `crypto.csrf` / `crypto.grants` |
| `web.middleware.auth`, `web.middleware.auth.required` | `AbstractMiddleware` | cadeia FIFO do logos-web |
| `web.auth.controller` | — | endpoints JSON de login/logout/me |

## Fluxo

1. **Registro**: `await app.get('web.auth.users').create('alice', 'senha-...', scopes=['profile:read'])`.
2. **Login**: `GET /auth/login` devolve `csrf_token` (e seta o cookie
   `logos_csrf`); `POST /auth/login` (form ou JSON com `username`, `password`,
   `csrf_token`) rejeita body acima de `max_body_bytes` (413), valida o CSRF
   (double-submit + HMAC + janela temporal, escopo amarrado ao fingerprint do
   request), verifica a senha em tempo constante e devolve o cookie de sessão
   `logos_session` (token efêmero AES-256-GCM, AAD = fingerprint do request) +
   um **grant** efêmero com os escopos do usuário. Credenciais inválidas → 401
   genérico; limite de falhas por `IP:username` estourado → 429 (trocar de
   User-Agent não reseta o limite).
3. **Request autenticado**: o middleware `web.middleware.auth` valida o cookie
   e injeta `web.auth.user` / `web.auth.session` no contexto do request.
   Cookie inválido/expirado/revogado/fingerprint divergente = anônimo.
4. **Autorização**: `await context.get('web.auth.guard').require(['admin'])`
   (levanta `PermissionDeniedError`) ou `web.middleware.auth.required` para
   bloquear rotas inteiras. O grant efêmero do login pode ser usado para
   delegação fina via `crypto.grants.validate(grant, fingerprint)`.
5. **Logout**: `POST /auth/logout` (com CSRF) **revoga o token no servidor**
   (denylist de hash do token até o TTL) e limpa os cookies — token copiado
   antes do logout não funciona mais. A denylist é em memória (vale por
   processo); em produção multi-worker use `redis_url` (ver abaixo) para store
   compartilhado em Redis.

## Rate limit e revogação compartilhados (Redis, multi-worker)

Por padrão, o rate limit de login e a denylist de revogação de sessão ficam em
memória (valem por processo). Em produção com múltiplos workers, configure
`redis_url` para compartilhar os dois entre todos os processos:

```python
WebAuthModule(redis_url='redis://localhost:6379/0')
# ou via env: LOGOS_REDIS_URL=redis://localhost:6379/0
```

Com `redis_url` configurado:

- `web.auth.rate_limiter` vira `RedisRateLimiter` — janela deslizante em ZSET
  por chave, com atomicidade via script Lua no Redis (requisições concorrentes
  em workers diferentes não furam o limite, CWE-362). As chaves recebem
  `EXPIRE = window`, então nada acumula (CWE-770).
- `web.auth.revocation_store` vira `RedisRevocationStore` — a denylist de logout
  passa a valer em todos os workers (`SETEX` com TTL = TTL da sessão, CWE-613).

Requer o extra opcional: `uv add logos-web-auth[redis]` (ou `pip install redis>=5`).
Se `redis_url` é informado mas o pacote `redis` não está instalado, a aplicação
falha explicitamente na subida (fail-closed). Sem `redis_url`, o comportamento
em memória é preservado (retrocompatível).

## Store persistente de usuários (SQLite, à prova de dump)

Para não recriar usuários a cada subida do servidor:

```python
WebAuthModule(user_store_path='data/users.db')   # default: MemoryUserStore
```

`SqliteUserStore` (`store.py`): arquivo único SQLite com WAL, `BEGIN IMMEDIATE`
+ lock, permissão `0600`. **À prova de dump**: o username não fica em texto
claro — só o blind index (HMAC via `crypto.vault.blind_index`) para busca exata
e o valor cifrado (`crypto.vault.seal`, AAD = id do usuário, anti-swapping de
linhas). A senha fica só como hash scrypt.

> **Nunca pickle para persistência**: desserializar pickle executa código
> arbitrário (CWE-502) — um arquivo comprometido vira RCE. SQLite é a escolha
> segura (transacional, sem servidor, stdlib).

Criar o primeiro usuário (uma vez só), direto pelo CLI do logos:

```bash
# senha via prompt (sem echo, com confirmação) — recomendado:
LOGOS_APP_URL=main:app uv run logos auth:user:create --username admin --scopes '*'
# ou via env (evite --password em texto claro: fica no histórico do shell):
LOGOS_APP_URL=main:app LOGOS_USER_PASSWORD='...' uv run logos auth:user:create --username admin --scopes '*'
```

O comando (`cli.command:auth:user:create`, em `commands.py`) nunca imprime nem
loga a senha ou o hash; falhas (username duplicado, senha curta) saem com
`erro: ...` no stderr e exit code 1. Ctrl+C sai limpo com exit 130.

**Escolha interativa de escopos**: omitindo `--scopes`, o comando lista os
escopos do projeto (coletados das rotas via `web.router_register` + dos
usuários do store, igual ao `logos auth:scopes`) e você escolhe por número ou
nome (`1,3`, `admin`, `admin.catalog, profile:read`; vazio = nenhum escopo):

```
escopos disponíveis no projeto:
  1) admin
  2) admin.catalog
  3) profile:read
escopos> 1,3
```

**`logos auth:scopes`** — lista todos os escopos do projeto: rotas com
permissão declarada, escopos distintos nas rotas e escopos em uso pelos
usuários (auditoria rápida de permissões).

## Login via OAuth2/OIDC (opcional)

```python
WebAuthModule(oauth_providers={
    'google': {
        'client_id': '...',
        # client_secret pode vir da env OAUTH_GOOGLE_CLIENT_SECRET
        'authorize_url': 'https://accounts.google.com/o/oauth2/v2/auth',
        'token_url': 'https://oauth2.googleapis.com/token',
        'userinfo_url': 'https://openidconnect.googleapis.com/v1/userinfo',
        'jwks_url': 'https://www.googleapis.com/oauth2/v3/certs',
        'issuer': 'https://accounts.google.com',
        'scopes': 'openid email profile',
    },
})
```

Fluxo **Authorization Code + PKCE (S256)**, seguro por construção:

- `GET /auth/oauth/<provider>/login` → gera `state` efêmero (AES-256-GCM, AAD =
  fingerprint do request, TTL 10 min) com o `code_verifier` dentro, grava em
  cookie HttpOnly e redireciona ao provedor
- `GET /auth/oauth/<provider>/callback` → valida state (cookie == query,
  assinatura, TTL, **single-use via denylist**), troca o code **server-to-server**
  (o `client_secret` nunca vai pro browser), valida `id_token` (assinatura via
  JWKS, `iss`/`aud`/`exp`/`nonce`) ou cai no userinfo com Bearer
- Vínculo de conta: por `(provider, sub)`; se não houver, por **email
  verificado**; se não, cria usuário novo (username derivado do email, sem senha).
  Email não verificado → recusado (anti account-takeover)
- Emite a sessão normal (cookie `logos_session`) e redireciona para `next` —
  só paths relativos (anti open redirect)

Rotas literais por provider configurado (`/auth/oauth/<provider>/...`); provider
não configurado → 404. Vínculos ficam em `web.auth.oauth.identities`
(`MemoryOAuthIdentityStore` ou `SqliteOAuthIdentityStore` com email cifrado via
`crypto.vault`, igual ao user store).

## Atuar como SSO / IdP (OAuth2 + OIDC provider)

Com `oauth_clients={...}` o próprio logos-web-auth vira **provedor de identidade**:
seus outros apps fazem login aqui (SSO interno). Para usar **outros** SSO
(Google, Keycloak, Auth0...), use `oauth_providers` acima — dá para combinar os
dois: o login do IdP também aceita login por provedores externos (federação).

```python
WebAuthModule(
    oauth_clients={
        'app1': {
            'client_secret': '...',  # ou env SSO_CLIENT_APP1_SECRET
            'redirect_uris': ['https://app1.example/cb'],  # allowlist, match exato
            'scopes': ['openid', 'profile', 'email'],
        },
    },
    sso_issuer='https://auth.meusite.com',  # vira o iss do id_token
    # sso_prefix='/oauth' (padrão), sso_code_ttl=60, sso_access_ttl=3600
)
```

Endpoints (prefixo `sso_prefix`, padrão `/oauth`):

- `GET /oauth/authorize?client_id=...&redirect_uri=...&response_type=code&scope=...&state=...&code_challenge=...&code_challenge_method=S256&nonce=...`
  — sem sessão, redireciona (303) para `/auth/login?next=...` e volta ao authorize
  depois do login; com sessão, 303 para o `redirect_uri` com `code` + `state`
- `POST /oauth/token` (form: `grant_type=authorization_code`, `code`, `redirect_uri` —
  obrigatório e idêntico ao do authorize, `client_id`, `client_secret`, `code_verifier`;
  com rate limit por IP → 429) → `{"access_token", "token_type": "Bearer",
  "expires_in", "scope"}` e, se o `CryptoModule` tiver `signing_key`, também `id_token`
  assinado via `crypto.token_factory` 'signed' (clientes logos validam com
  `await token_factory.validate('signed', id_token)`; clientes externos não-logos não
  têm como validar Ed25519 sem a chave pública). Sem `signing_key` emite só
  `access_token` (modo OAuth2 puro, sem OIDC)
- `GET /oauth/userinfo` com `Authorization: Bearer <access_token>` → claims filtrados
  pelo escopo: `sub` sempre; `preferred_username` (profile/openid); `email` +
  `email_verified` (email) — `email_verified` só é `true` quando o email foi
  confirmado por provedor externo (vínculo OAuth); usuário criado local não
  tem email verificado

Segurança: `redirect_uri` conferido contra a allowlist exata (anti open redirect →
400 `invalid_redirect_uri`); `client_secret` comparado com `hmac.compare_digest`
(401 `invalid_client`); code efêmero de TTL curto (60s) e **single-use**
(denylist de sha256(code) — replay → 400 `invalid_grant`); PKCE S256 obrigatório
por padrão (`require_pkce=False` no client desliga); escopos pedidos precisam
estar dentro dos escopos do client (400 `invalid_scope`); body do token limitado
por `max_body_bytes` (413).

## Permissões por rota (declarativo, sem tocar no logos-web)

Declare `auth`/`scopes` na própria rota — o handler fica limpo e a validação é
automática no request via `ScopedMethod` + `web.auth.guard` (401 anônimo,
403 sem escopo; com `login_redirect`, GET anônimo recebe 303 para o login).

```yaml
# routes.yml — use o ScopedYamlRouteRegister (o YamlRouteRegister padrão do
# logos-web IGNORA auth/scopes e deixaria a rota pública!)
routes:
  admin:
    path: /admin
    methods: [GET]
    endpoint: meu.endpoint.admin:handle
    scopes: [admin]        # exige login + escopo 'admin'
  perfil:
    path: /perfil
    endpoint: meu.endpoint.perfil:handle
    auth: true             # só exige login
  aberto:
    path: /aberto
    endpoint: meu.endpoint.aberto:handle   # sem auth/scopes: público
```

```python
# no módulo da app:
WebAuthModule(routes_yaml='routes.yml', login_redirect=True)

# ou programático:
from logos_web_auth.references import ScopedMethod
router.add_route('/admin', ['GET'],
                 ScopedMethod('meu.endpoint.admin', 'handle', scopes=('admin',)),
                 name='admin')
```

**Hierarquia de escopos por `.`**: `admin` cobre `admin.catalog` (pai cobre
filho, em qualquer profundidade); `'*'` é coringa total; filho nunca cobre pai;
`:` não é hierárquico (`profile:read` não cobre `profile:write`).

## Desenvolvimento

- Gerenciador: `uv` (build wheel only); Python >= 3.14; fontes `.py` em CRLF.
- `logos-crypto` entra por path local (`../logos-crypto`) até ser publicado no
  Gemfury — ver comentário no `pyproject.toml`.
- Testes: `uv run pytest -q` (unitário + integração CDI + e2e com `TestClient`).
- Publicação: tag `v*` dispara publish no Gemfury (CI), depois de publicar o
  `logos-crypto` e trocar o source no `pyproject.toml`.
