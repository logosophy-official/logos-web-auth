from __future__ import annotations

import os
from typing import Any, Mapping, Optional, Sequence

from logos_cdi.application import AbstractModule
from logos_cdi.builder import ContextBuilder
from logos_cdi.references import CurrentContext, Decorated, Reference
from logos_web.reference import NextMiddlewareReference, OptionalReference


class WebAuthModule(AbstractModule):
    """Registra, de forma declarativa, o sistema de autenticação e autorização.

    Toda criptografia vem do logos-crypto via CDI (`crypto.hasher_type:*`,
    `crypto.ephemeral`, `crypto.csrf`, `crypto.grants`) — este módulo só
    compõe: store de usuários, hash de senhas, sessão em cookie com denylist
    de revogação, rate limit de login, CSRF amarrado ao fingerprint, serviço de
    login/logout, authorizer de escopos, guard por request, middlewares e as
    rotas de auth. O `logos-web` continua sem saber nada de autenticação.
    """

    def __init__(self, *, cookie_name: str = 'logos_session', session_ttl: int = 8 * 3600,
                 secure_cookies: bool = True, bind_to_fingerprint: bool = True,
                 trusted_proxies: Sequence[str] = (),
                 hasher_type: str = 'scrypt', min_password_length: int = 8,
                 max_login_attempts: int = 5, login_window_seconds: int = 900,
                 max_ip_login_attempts: Optional[int] = None,
                 max_body_bytes: int = 16384,
                 csrf_enabled: bool = True, csrf_cookie: str = 'logos_csrf',
                 csrf_scope: str = 'auth:login', grant_ttl: int = 300,
                 login_path: str = '/auth/login', logout_path: str = '/auth/logout',
                 me_path: str = '/auth/me', login_redirect: bool = False,
                 register_routes: bool = True, routes_yaml: Optional[str] = None,
                 user_store_path: Optional[str] = None,
                 oauth_providers: Optional[Mapping[str, Mapping[str, Any]]] = None,
                 oauth_prefix: str = '/auth/oauth',
                 oauth_clients: Optional[Mapping[str, Mapping[str, Any]]] = None,
                 sso_prefix: str = '/oauth', sso_issuer: str = '',
                 sso_code_ttl: int = 60, sso_access_ttl: int = 3600,
                 redis_url: Optional[str] = None,
                 base_url: Optional[str] = None) -> None:
        super().__init__()
        # redis_url também pode vir da env LOGOS_REDIS_URL (ex.: redis://localhost:6379/0)
        self.redis_url = redis_url or os.environ.get('LOGOS_REDIS_URL') or None
        # base_url pública (ex.: https://app.example.com) — usada para montar o
        # redirect_uri do fluxo OAuth cliente quando o provider não configura um
        # (nunca derivamos do Host header, CWE-601); também pode vir de LOGOS_BASE_URL
        self.base_url = base_url or os.environ.get('LOGOS_BASE_URL') or ''
        # 2º nível de rate limit por IP puro: default = 10x o limite por usuário
        self.max_ip_login_attempts = max_ip_login_attempts if max_ip_login_attempts is not None else max_login_attempts * 10
        self.cookie_name = cookie_name
        self.session_ttl = session_ttl
        self.secure_cookies = secure_cookies
        self.bind_to_fingerprint = bind_to_fingerprint
        self.trusted_proxies = tuple(trusted_proxies)
        self.hasher_type = hasher_type
        self.min_password_length = min_password_length
        self.max_login_attempts = max_login_attempts
        self.login_window_seconds = login_window_seconds
        self.max_body_bytes = max_body_bytes
        self.csrf_enabled = csrf_enabled
        self.csrf_cookie = csrf_cookie
        self.csrf_scope = csrf_scope
        self.grant_ttl = grant_ttl
        self.login_path = login_path
        self.logout_path = logout_path
        self.me_path = me_path
        self.login_redirect = login_redirect
        self.register_routes = register_routes
        self.routes_yaml = routes_yaml
        self.user_store_path = user_store_path
        self.oauth_providers = oauth_providers or {}
        self.oauth_prefix = oauth_prefix
        self.oauth_clients = oauth_clients or {}
        self.sso_prefix = sso_prefix
        self.sso_issuer = sso_issuer
        self.sso_code_ttl = sso_code_ttl
        self.sso_access_ttl = sso_access_ttl

    def define_context(self, context: Any) -> Any:
        builder = ContextBuilder(context)
        if self.user_store_path:
            builder.add_singleton('web.auth.user_store', 'logos_web_auth.store.SqliteUserStore', {
                'path': self.user_store_path,
                'vault': Reference('crypto.vault'),
            })
        else:
            builder.add_singleton('web.auth.user_store', 'logos_web_auth.users.MemoryUserStore', {})
        # Rate limiter e denylist de revogação: em memória por processo (padrão)
        # ou compartilhados em Redis quando redis_url está configurado — o que
        # faz o limite de login e o logout valer entre todos os workers (CWE-770,
        # CWE-613 em deploy multi-worker).
        if self.redis_url:
            builder.add_singleton('web.auth.redis', 'logos_web_auth.redis_store.make_redis_client', {
                'url': self.redis_url,
            })
            rate_limiter_class = 'logos_web_auth.redis_store.RedisRateLimiter'
            rate_limiter_params = {
                'client': Reference('web.auth.redis'),
                'max_attempts': self.max_login_attempts,
                'window_seconds': self.login_window_seconds,
            }
            ip_limiter_params = {
                'client': Reference('web.auth.redis'),
                'max_attempts': self.max_ip_login_attempts,
                'window_seconds': self.login_window_seconds,
            }
            builder.add_singleton('web.auth.revocation_store', 'logos_web_auth.redis_store.RedisRevocationStore', {
                'client': Reference('web.auth.redis'),
            })
            builder.add_singleton('web.auth.single_use_store', 'logos_web_auth.redis_store.RedisSingleUseStore', {
                'client': Reference('web.auth.redis'),
            })
            sessions_extra = {'revocation_store': Reference('web.auth.revocation_store')}
            single_use_ref: Any = Reference('web.auth.single_use_store')
        else:
            if os.environ.get('LOGOS_ENV', '').lower() == 'production':
                import logging
                logging.getLogger('logos_web_auth').warning(
                    'LOGOS_ENV=production sem LOGOS_REDIS_URL: rate limit, denylist de '
                    'revogação e single-use de codes/states ficam por processo — em '
                    'multi-worker, configure redis_url para compartilhar entre workers'
                )
            rate_limiter_class = 'logos_web_auth.ratelimit.RateLimiter'
            rate_limiter_params = {
                'max_attempts': self.max_login_attempts,
                'window_seconds': self.login_window_seconds,
            }
            ip_limiter_params = {
                'max_attempts': self.max_ip_login_attempts,
                'window_seconds': self.login_window_seconds,
            }
            sessions_extra = {}
            builder.add_singleton('web.auth.single_use_store', 'logos_web_auth.redis_store.InMemorySingleUseStore', {})
            single_use_ref = Reference('web.auth.single_use_store')
        builder = (
            builder
            .add_singleton('web.auth.hasher', 'logos_web_auth.hashing.HasherService', {
                'context': Reference('context'),
                'hasher_type': self.hasher_type,
            })
            .add_singleton('web.auth.users', 'logos_web_auth.users.UserService', {
                'store': Reference('web.auth.user_store'),
                'hasher': Reference('web.auth.hasher'),
                'min_password_length': self.min_password_length,
            })
            .add_singleton('web.auth.fingerprinter', 'logos_web_auth.fingerprint.Fingerprinter', {
                'trusted_proxies': self.trusted_proxies,
            })
            .add_singleton('web.auth.rate_limiter', rate_limiter_class, rate_limiter_params)
            .add_singleton('web.auth.ip_rate_limiter', rate_limiter_class, ip_limiter_params)
            .add_singleton('web.auth.sessions', 'logos_web_auth.sessions.SessionService', {
                'ephemeral': Reference('crypto.ephemeral'),
                'user_store': Reference('web.auth.user_store'),
                'cookie_name': self.cookie_name,
                'ttl': self.session_ttl,
                'secure': self.secure_cookies,
                'bind_to_fingerprint': self.bind_to_fingerprint,
                **sessions_extra,
            })
            .add_reference('web.auth.csrf', 'crypto.csrf')
            .add_reference('web.auth.grants', 'crypto.grants')
            .add_singleton('web.auth.service', 'logos_web_auth.service.AuthService', {
                'user_store': Reference('web.auth.user_store'),
                'hasher': Reference('web.auth.hasher'),
                'sessions': Reference('web.auth.sessions'),
                'grants': Reference('crypto.grants'),
                'cookie_name': self.cookie_name,
                'grant_ttl': self.grant_ttl,
                'limiter': Reference('web.auth.rate_limiter'),
                'ip_limiter': Reference('web.auth.ip_rate_limiter'),
                'fingerprinter': Reference('web.auth.fingerprinter'),
            })
            .add_singleton('web.auth.authorizer', 'logos_web_auth.authorizer.Authorizer', {})
            .add_service('web.auth.guard', 'logos_web_auth.authorizer.Guard', {
                'user': OptionalReference('web.auth.user'),
                'authorizer': Reference('web.auth.authorizer'),
            })
            .add_service('web.auth.controller', 'logos_web_auth.controller.AuthController', {
                'auth': Reference('web.auth.service'),
                'csrf': Reference('crypto.csrf'),
                'sessions': Reference('web.auth.sessions'),
                'user': OptionalReference('web.auth.user'),
                'context': CurrentContext(),
                'fingerprinter': Reference('web.auth.fingerprinter'),
                'csrf_enabled': self.csrf_enabled,
                'csrf_cookie': self.csrf_cookie,
                'csrf_scope': self.csrf_scope,
                'secure': self.secure_cookies,
                'max_body_bytes': self.max_body_bytes,
            })
            .add_context_singleton('web.middleware.auth', 'logos_web_auth.middleware.AuthenticationMiddleware', {
                'nested': NextMiddlewareReference(),
                'service': Reference('web.auth.service'),
            })
            .add_context_singleton('web.middleware.auth.required', 'logos_web_auth.middleware.RequireAuthMiddleware', {
                'nested': NextMiddlewareReference(),
                'service': Reference('web.auth.service'),
                'login_path': self.login_path if self.login_redirect else None,
                'public_paths': (self.login_path,),
            })
            .add_service('cli.command:auth:user:create', 'logos_web_auth.commands.CreateUserCommand', {
                'users': Reference('web.auth.users'),
                'store': Reference('web.auth.user_store'),
                'register': OptionalReference('web.router_register'),
            })
            .add_service('cli.command:auth:scopes', 'logos_web_auth.commands.ListScopesCommand', {
                'store': Reference('web.auth.user_store'),
                'register': OptionalReference('web.router_register'),
            })
        )
        if self.oauth_clients:
            builder.add_group('web.auth.sso.client', r'^web\.auth\.sso\.client\:(?P<name>.*)', lazy=True)
            for name, config in self.oauth_clients.items():
                builder.add_service(f'web.auth.sso.client:{name}', 'logos_web_auth.sso.SsoClient', {
                    'client_id': name,
                    **config,
                })
            builder.add_singleton('web.auth.sso', 'logos_web_auth.sso.SsoService', {
                'context': Reference('context'),
                'auth': Reference('web.auth.service'),
                'user_store': Reference('web.auth.user_store'),
                'ephemeral': Reference('crypto.ephemeral'),
                'token_factory': Reference('crypto.token_factory'),
                'prefix': self.sso_prefix,
                'issuer': self.sso_issuer,
                'code_ttl': self.sso_code_ttl,
                'access_ttl': self.sso_access_ttl,
                'login_path': self.login_path,
                'limiter': Reference('web.auth.rate_limiter'),
                'fingerprinter': Reference('web.auth.fingerprinter'),
                'single_use': single_use_ref,
            })
            builder.add_service('web.auth.sso.controller', 'logos_web_auth.sso_controller.SsoController', {
                'service': Reference('web.auth.sso'),
            })
        if self.oauth_providers:
            builder.add_group('web.auth.oauth.provider', r'^web\.auth\.oauth\.provider\:(?P<name>.*)', lazy=True)
            for name, config in self.oauth_providers.items():
                builder.add_service(f'web.auth.oauth.provider:{name}', 'logos_web_auth.oauth.OAuthProvider', {
                    'name': name,
                    **config,
                })
            if self.user_store_path:
                builder.add_singleton('web.auth.oauth.identities', 'logos_web_auth.oauth_store.SqliteOAuthIdentityStore', {
                    'path': self.user_store_path,
                    'vault': Reference('crypto.vault'),
                })
            else:
                builder.add_singleton('web.auth.oauth.identities', 'logos_web_auth.oauth_store.MemoryOAuthIdentityStore', {})
            builder.add_singleton('web.auth.oauth', 'logos_web_auth.oauth.OAuthService', {
                'context': Reference('context'),
                'ephemeral': Reference('crypto.ephemeral'),
                'sessions': Reference('web.auth.sessions'),
                'user_store': Reference('web.auth.user_store'),
                'identities': Reference('web.auth.oauth.identities'),
                'fingerprinter': Reference('web.auth.fingerprinter'),
                'limiter': Reference('web.auth.rate_limiter'),
                'path_prefix': self.oauth_prefix,
                'secure': self.secure_cookies,
                'single_use': single_use_ref,
                'base_url': self.base_url,
            })
            builder.add_service('web.auth.oauth.controller', 'logos_web_auth.oauth_controller.OAuthController', {
                'service': Reference('web.auth.oauth'),
                'prefix': self.oauth_prefix,
            })
        # chain de registers: auth -> sso (IdP) -> oauth (cliente) -> yaml; o último elo vira web.router_register
        elos = []
        if self.register_routes:
            elos.append(('logos_web_auth.register.AuthRouteRegister', {
                'login_path': self.login_path, 'logout_path': self.logout_path, 'me_path': self.me_path,
            }))
        if self.oauth_clients:
            elos.append(('logos_web_auth.register.SsoRouteRegister', {'prefix': self.sso_prefix}))
        if self.oauth_providers:
            elos.append(('logos_web_auth.register.OAuthRouteRegister', {
                'prefix': self.oauth_prefix, 'providers': tuple(self.oauth_providers),
            }))
        if self.routes_yaml:
            elos.append(('logos_web_auth.register.ScopedYamlRouteRegister', {
                'path': self.routes_yaml,
                'login_path': self.login_path if self.login_redirect else None,
            }))
        for index, (class_path, params) in enumerate(elos):
            name = 'web.router_register' if index == len(elos) - 1 else f'web.auth.chain.{index}'
            parent = Decorated(context) if index == 0 else Reference(f'web.auth.chain.{index - 1}')
            builder.add_service(name, class_path, {'parent': parent, **params})
        return builder.build()
