from __future__ import annotations

import asyncio
import getpass
import json
import os
import sys
from argparse import ArgumentParser

from logos_cli.abstract import AbstractCommand

from logos_web.abstract import AbstractRouteRegister
from logos_web.reference import OptionalReference
from logos_web_auth.abstract import AbstractUserService, AbstractUserStore
from logos_web_auth.errors import AuthError
from logos_web_auth.references import ScopedMethod


class CreateUserCommand(AbstractCommand):
    """`logos auth:user:create`: cria usuário no store configurado (persistente
    se `user_store_path`).

    Escopos: `--scopes a,b` (ex.: admin,profile:read; `*` = superusuário) ou, se
    omitido, menu interativo com os escopos do projeto (coletados das rotas via
    web.router_register + dos usuários do store) — escolha por número ou nome.

    A senha nunca é impressa nem logada: vem de `--password` (evite — fica no
    histórico do shell), da env `LOGOS_USER_PASSWORD`, ou de prompt getpass
    sem echo com confirmação. A saída usa `public_dict()` (sem hash nem senha).
    """

    def __init__(self, users: AbstractUserService, store: AbstractUserStore = None,
                 register=None) -> None:
        super().__init__()
        self._users = users
        self._store = store
        self._register = register

    def define_arguments(self, argument_parser: ArgumentParser) -> None:
        argument_parser.add_argument('--username', required=True, help='username do novo usuário')
        argument_parser.add_argument('--password', default=None,
                                     help='senha em texto claro (evite: fica no histórico do shell); '
                                          'prefira LOGOS_USER_PASSWORD ou o prompt interativo')
        argument_parser.add_argument('--scopes', default=None,
                                     help='escopos separados por vírgula (ex.: admin,profile:read; * = superusuário); '
                                          'omitido = menu interativo com os escopos do projeto')
        super().define_arguments(argument_parser)

    def _read_password(self) -> str:
        password = self.arguments.password or os.environ.get('LOGOS_USER_PASSWORD')
        if password:
            return password
        first = getpass.getpass('Senha: ')
        second = getpass.getpass('Confirme a senha: ')
        if first != second:
            raise AuthError('senhas não conferem')
        if not first:
            raise AuthError('senha vazia')
        return first

    async def _available_scopes(self) -> list[str]:
        """Escopos do projeto: declarados nas rotas (ScopedMethod) + em uso pelos usuários."""
        scopes: set[str] = set()
        if self._register is not None:
            class _Collector:
                def __init__(self):
                    self.rows = []

                def add_route(self, path, methods, endpoint, name=None):
                    self.rows.append(endpoint)
                    return self

            collector = _Collector()
            self._register.define_routes(collector)
            for endpoint in collector.rows:
                if isinstance(endpoint, ScopedMethod) and endpoint.require_auth:
                    scopes.update(endpoint.scopes)
        if self._store is not None:
            for user in await self._store.list_all():
                scopes.update(user.scopes)
        return sorted(scopes)

    async def _choose_scopes(self) -> tuple[str, ...]:
        available = await self._available_scopes()
        if available:
            print('escopos disponíveis no projeto:')
            for index, scope in enumerate(available, 1):
                print(f'  {index}) {scope}')
        else:
            print('nenhum escopo declarado nas rotas/usuários ainda.')
        print('escolha por número ou nome, separado por vírgula/espaço (vazio = nenhum escopo):')
        while True:
            raw = input('escopos> ').strip()
            if not raw:
                return ()
            chosen: list[str] = []
            valid = True
            for part in raw.replace(',', ' ').split():
                if part.isdigit():
                    if available and 1 <= int(part) <= len(available):
                        chosen.append(available[int(part) - 1])
                    else:
                        valid = False  # número sem menu numérico disponível
                elif part in available or not available:
                    chosen.append(part)
                else:
                    valid = False
            if valid:
                return tuple(dict.fromkeys(chosen))
            print(f'opção inválida; disponíveis: {available if available else "nenhum declarado — digite o nome do escopo"}')

    def execute(self) -> None:
        args = self.arguments
        try:
            if args.scopes is not None:
                scopes = tuple(s.strip() for s in args.scopes.split(',') if s.strip())
            else:
                scopes = asyncio.run(self._choose_scopes())
            password = self._read_password()
            user = asyncio.run(self._users.create(args.username, password, scopes=scopes))
        except AuthError as error:
            print(f'erro: {error}', file=sys.stderr)
            raise SystemExit(1) from error
        except KeyboardInterrupt:
            # Ctrl+C (ex.: no prompt): saída limpa, sem traceback, exit 130
            print('\ninterrompido (Ctrl+C) — usuário não criado', file=sys.stderr)
            raise SystemExit(130) from None
        except EOFError:
            # sem terminal interativo (stdin fechado): saída limpa, sem traceback
            print('\nentrada encerrada (sem terminal interativo?) — usuário não criado', file=sys.stderr)
            raise SystemExit(1) from None
        print(f'usuário criado: {json.dumps(user.public_dict(), ensure_ascii=False)}')


class ListScopesCommand(AbstractCommand):
    """`logos auth:scopes`: coleta todos os escopos do projeto — os declarados
    nas rotas (auth/scopes do YAML ou ScopedMethod, via web.router_register) e
    os em uso pelos usuários do store. Auditoria rápida de permissões."""

    def __init__(self, store: AbstractUserStore,
                 register: OptionalReference = None) -> None:
        super().__init__()
        self._store = store
        self._register = register

    def execute(self) -> None:
        try:
            asyncio.run(self._run())
        except KeyboardInterrupt:
            print('\ninterrompido (Ctrl+C)', file=sys.stderr)
            raise SystemExit(130) from None

    async def _run(self) -> None:
        route_scopes: set[str] = set()
        if self._register is not None:
            class _Collector:
                def __init__(self):
                    self.rows = []

                def add_route(self, path, methods, endpoint, name=None):
                    self.rows.append((path, tuple(methods), name, endpoint))
                    return self

            collector = _Collector()
            self._register.define_routes(collector)
            print('rotas com permissão declarada:')
            found = False
            for path, methods, name, endpoint in collector.rows:
                if isinstance(endpoint, ScopedMethod) and endpoint.require_auth:
                    found = True
                    label = ','.join(endpoint.scopes) if endpoint.scopes else '(só login)'
                    print(f'  {name or path}  {path} {"/".join(methods)}  ->  {label}')
                    route_scopes.update(endpoint.scopes)
            if not found:
                print('  (nenhuma rota com auth/scopes declarados)')
        print(f'escopos distintos nas rotas: {sorted(route_scopes) if route_scopes else "nenhum"}')

        users = sorted(await self._store.list_all(), key=lambda u: u.username)
        used = sorted({scope for user in users for scope in user.scopes})
        print(f'escopos em uso pelos usuários ({len(users)}): {used if used else "nenhum"}')
        for user in users:
            print(f'  {user.username}: {",".join(user.scopes) if user.scopes else "-"}')
