import asyncio
import sys
from argparse import ArgumentParser

import pytest

from logos_cdi.application import Application
from logos_crypto import CryptoModule
from logos_web_auth import WebAuthModule
from logos_web_auth.commands import CreateUserCommand


def make_app(secret_key, **module_kwargs):
    return Application(modules=[
        CryptoModule(secret_key=secret_key),
        WebAuthModule(**module_kwargs),
    ])


def run_command(app, monkeypatch, argv, env=None):
    """Simula `logos auth:user:create ...`: monta o parser e executa com argv.
    Síncrono de propósito: execute() chama asyncio.run (não pode haver loop ativo)."""
    monkeypatch.setattr(sys, 'argv', ['logos', 'auth:user:create'] + argv)
    monkeypatch.delenv('LOGOS_USER_PASSWORD', raising=False)
    for key, value in (env or {}).items():
        monkeypatch.setenv(key, value)
    command = app.get('cli.command:auth:user:create')
    assert isinstance(command, CreateUserCommand)
    parser = ArgumentParser()
    command.define_arguments(parser)
    command.execute()
    return command


def test_comando_registrado(app):
    assert isinstance(app.get('cli.command:auth:user:create'), CreateUserCommand)


def test_cria_usuario_com_scopes(app, monkeypatch, capsys):
    run_command(app, monkeypatch, ['--username', 'bob', '--password', 'senha-segura-1', '--scopes', 'admin, profile:read'])
    user = asyncio.run(app.get('web.auth.user_store').get_by_username('bob'))
    assert user is not None
    assert list(user.scopes) == ['admin', 'profile:read']
    assert user.password_hash.startswith('scrypt$')

    out = capsys.readouterr().out
    assert 'bob' in out
    assert 'scrypt' not in out          # hash não vaza no output
    assert 'senha-segura-1' not in out  # senha não vaza no output


def test_senha_via_env(app, monkeypatch):
    run_command(app, monkeypatch, ['--username', 'carol'], env={'LOGOS_USER_PASSWORD': 'env-senha-123'})
    service = app.get('web.auth.service')
    user, token, _ = asyncio.run(service.login('carol', 'env-senha-123', fingerprint='fp'))
    assert user.username == 'carol'
    assert token


def test_senha_via_prompt_getpass(app, monkeypatch):
    monkeypatch.setattr('logos_web_auth.commands.getpass.getpass', lambda prompt='': 'prompt-senha-9')
    run_command(app, monkeypatch, ['--username', 'dave'])
    service = app.get('web.auth.service')
    user, _, _ = asyncio.run(service.login('dave', 'prompt-senha-9', fingerprint='fp'))
    assert user.username == 'dave'


def test_prompt_senhas_diferentes_falha(app, monkeypatch, capsys):
    calls = iter(['senha-aaa', 'senha-bbb'])
    monkeypatch.setattr('logos_web_auth.commands.getpass.getpass', lambda prompt='': next(calls))
    with pytest.raises(SystemExit) as exc:
        run_command(app, monkeypatch, ['--username', 'erin'])
    assert exc.value.code == 1
    assert 'não conferem' in capsys.readouterr().err
    assert asyncio.run(app.get('web.auth.user_store').get_by_username('erin')) is None


def test_usuario_duplicado_falha_com_exit_1(app, monkeypatch, capsys):
    run_command(app, monkeypatch, ['--username', 'bob', '--password', 'senha-segura-1'])
    with pytest.raises(SystemExit) as exc:
        run_command(app, monkeypatch, ['--username', 'bob', '--password', 'outra-senha-22'])
    assert exc.value.code == 1
    assert 'já existe' in capsys.readouterr().err


def test_senha_curta_rejeitada(app, monkeypatch, capsys):
    with pytest.raises(SystemExit) as exc:
        run_command(app, monkeypatch, ['--username', 'frank', '--password', 'curta'])
    assert exc.value.code == 1
    assert 'curta' in capsys.readouterr().err


def test_comando_persiste_no_store_sqlite(secret_key, tmp_path, monkeypatch):
    """Usuário criado pelo comando sobrevive a um 'restart' (nova Application)."""
    db = str(tmp_path / 'users.db')
    app1 = make_app(secret_key, user_store_path=db)
    run_command(app1, monkeypatch, ['--username', 'admin', '--password', 'senha-admin-1', '--scopes', '*'])

    app2 = make_app(secret_key, user_store_path=db)
    service = app2.get('web.auth.service')
    user, token, _ = asyncio.run(service.login('admin', 'senha-admin-1', fingerprint='fp'))
    assert user.username == 'admin'
    assert '*' in user.scopes
    assert token


def test_keyboard_interrupt_sai_limpo_com_130(app, monkeypatch, capsys):
    """Ctrl+C no prompt: sem traceback, mensagem limpa no stderr, exit 130."""
    def raise_ctrl_c(prompt=''):
        raise KeyboardInterrupt

    monkeypatch.setattr('logos_web_auth.commands.getpass.getpass', raise_ctrl_c)
    with pytest.raises(SystemExit) as exc:
        run_command(app, monkeypatch, ['--username', 'gina'])
    assert exc.value.code == 130
    err = capsys.readouterr().err
    assert 'interrompido' in err
    assert 'Traceback' not in err
    assert asyncio.run(app.get('web.auth.user_store').get_by_username('gina')) is None


def test_descoberta_pelo_group_do_cli(secret_key):
    from logos_cli import CLIModule

    app = Application(modules=[CLIModule(), CryptoModule(secret_key=secret_key), WebAuthModule()])
    commands = app.get('cli.command').commands
    assert 'auth:user:create' in set(commands)
    assert isinstance(commands['auth:user:create'], CreateUserCommand)
