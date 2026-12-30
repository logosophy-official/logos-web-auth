from __future__ import annotations

import asyncio
import getpass
import json
import os
import sys
from argparse import ArgumentParser

from logos_cli.abstract import AbstractCommand

from logos_web_auth.abstract import AbstractUserService
from logos_web_auth.errors import AuthError


class CreateUserCommand(AbstractCommand):
    """`logos auth:user:create`: cria usuário no store configurado (persistente
    se `user_store_path`).

    A senha nunca é impressa nem logada: vem de `--password` (evite — fica no
    histórico do shell), da env `LOGOS_USER_PASSWORD`, ou de prompt getpass
    sem echo com confirmação. A saída usa `public_dict()` (sem hash nem senha).
    """

    def __init__(self, users: AbstractUserService) -> None:
        super().__init__()
        self._users = users

    def define_arguments(self, argument_parser: ArgumentParser) -> None:
        argument_parser.add_argument('--username', required=True, help='username do novo usuário')
        argument_parser.add_argument('--password', default=None,
                                     help='senha em texto claro (evite: fica no histórico do shell); '
                                          'prefira LOGOS_USER_PASSWORD ou o prompt interativo')
        argument_parser.add_argument('--scopes', default='',
                                     help='escopos separados por vírgula (ex.: admin,profile:read; use * para superusuário)')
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

    def execute(self) -> None:
        args = self.arguments
        scopes = tuple(s.strip() for s in args.scopes.split(',') if s.strip()) if args.scopes else ()
        try:
            password = self._read_password()
            user = asyncio.run(self._users.create(args.username, password, scopes=scopes))
        except AuthError as error:
            print(f'erro: {error}', file=sys.stderr)
            raise SystemExit(1) from error
        except KeyboardInterrupt:
            # Ctrl+C (ex.: no prompt getpass): saída limpa, sem traceback, exit 130
            print('\ninterrompido (Ctrl+C) — usuário não criado', file=sys.stderr)
            raise SystemExit(130) from None
        print(f'usuário criado: {json.dumps(user.public_dict(), ensure_ascii=False)}')
