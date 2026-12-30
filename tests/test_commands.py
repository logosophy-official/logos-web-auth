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


def run_command(app, monkeypatch, argv, env=None, interactive_scopes=False):
    """Simula `logos auth:user:create ...`: monta o parser e executa com argv.
    Síncrono de propósito: execute() chama asyncio.run (não pode haver loop ativo).
    Sem interactive_scopes, passa `--scopes ''` para não cair no menu interativo."""
    if not interactive_scopes and '--scopes' not in argv:
        argv = argv + ['--scopes', '']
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


def make_scoped_app(secret_key, tmp_path):
    from tests.test_scoped import ROUTES_YML, build_app

    routes = tmp_path / 'routes.yml'
    routes.write_text(ROUTES_YML, encoding='utf-8')
    return build_app(secret_key, routes)


def test_scopes_interativo_escolhe_por_numero(secret_key, tmp_path, monkeypatch, capsys):
    app = make_scoped_app(secret_key, tmp_path)
    asyncio.run(app.get('web.auth.users').create('alice', 'senha-segura-123', scopes=['profile:read']))
    monkeypatch.setattr('builtins.input', lambda prompt='': '1')
    run_command(app, monkeypatch, ['--username', 'novo', '--password', 'senha-nova-1'], interactive_scopes=True)
    out = capsys.readouterr().out
    assert 'escopos disponíveis no projeto:' in out
    assert '1) admin' in out  # available = ['admin', 'admin.catalog', 'profile:read']
    user = asyncio.run(app.get('web.auth.user_store').get_by_username('novo'))
    assert list(user.scopes) == ['admin']


def test_scopes_interativo_por_nomes_e_multiplos(secret_key, tmp_path, monkeypatch):
    app = make_scoped_app(secret_key, tmp_path)
    asyncio.run(app.get('web.auth.users').create('alice', 'senha-segura-123', scopes=['profile:read']))
    monkeypatch.setattr('builtins.input', lambda prompt='': 'admin.catalog, profile:read')
    run_command(app, monkeypatch, ['--username', 'multi', '--password', 'senha-multi-1'], interactive_scopes=True)
    user = asyncio.run(app.get('web.auth.user_store').get_by_username('multi'))
    assert list(user.scopes) == ['admin.catalog', 'profile:read']


def test_scopes_interativo_vazio_cria_sem_escopos(secret_key, tmp_path, monkeypatch):
    app = make_scoped_app(secret_key, tmp_path)
    monkeypatch.setattr('builtins.input', lambda prompt='': '')
    run_command(app, monkeypatch, ['--username', 'semescopo', '--password', 'senha-escopo-1'], interactive_scopes=True)
    user = asyncio.run(app.get('web.auth.user_store').get_by_username('semescopo'))
    assert list(user.scopes) == []


def test_scopes_interativo_repergunta_se_invalido(secret_key, tmp_path, monkeypatch):
    app = make_scoped_app(secret_key, tmp_path)
    answers = iter(['99', '2'])
    monkeypatch.setattr('builtins.input', lambda prompt='': next(answers))
    run_command(app, monkeypatch, ['--username', 'retry', '--password', 'senha-retry-1'], interactive_scopes=True)
    user = asyncio.run(app.get('web.auth.user_store').get_by_username('retry'))
    assert list(user.scopes) == ['admin.catalog']  # opção 2 da lista ordenada


def test_scopes_arg_nao_abre_menu(secret_key, tmp_path, monkeypatch):
    app = make_scoped_app(secret_key, tmp_path)

    def input_proibido(prompt=''):
        raise AssertionError('não deveria perguntar escopos com --scopes informado')

    monkeypatch.setattr('builtins.input', input_proibido)
    run_command(app, monkeypatch, ['--username', 'direto', '--password', 'senha-direta-1', '--scopes', 'admin'])
    user = asyncio.run(app.get('web.auth.user_store').get_by_username('direto'))
    assert list(user.scopes) == ['admin']


def test_scopes_interativo_sem_disponiveis_rejeita_numero(app, monkeypatch):
    """Sem escopos declarados, número puro não vira escopo literal."""
    answers = iter(['1', 'meu.escopo'])
    monkeypatch.setattr('builtins.input', lambda prompt='': next(answers))
    run_command(app, monkeypatch, ['--username', 'livre', '--password', 'senha-livre-1'], interactive_scopes=True)
    user = asyncio.run(app.get('web.auth.user_store').get_by_username('livre'))
    assert list(user.scopes) == ['meu.escopo']


def test_eof_sem_tty_sai_limpo(app, monkeypatch, capsys):
    def raise_eof(prompt=''):
        raise EOFError

    monkeypatch.setattr('builtins.input', raise_eof)
    with pytest.raises(SystemExit) as exc:
        run_command(app, monkeypatch, ['--username', 'semtty', '--password', 'senha-tty-1'], interactive_scopes=True)
    assert exc.value.code == 1
    err = capsys.readouterr().err
    assert 'entrada encerrada' in err
    assert 'Traceback' not in err
    assert asyncio.run(app.get('web.auth.user_store').get_by_username('semtty')) is None


def test_descoberta_pelo_group_do_cli(secret_key):
    from logos_cli import CLIModule

    app = Application(modules=[CLIModule(), CryptoModule(secret_key=secret_key), WebAuthModule()])
    commands = app.get('cli.command').commands
    assert 'auth:user:create' in set(commands)
    assert isinstance(commands['auth:user:create'], CreateUserCommand)
    assert 'auth:scopes' in set(commands)


def run_scopes_command(app, monkeypatch, capsys):
    monkeypatch.setattr(sys, 'argv', ['logos', 'auth:scopes'])
    command = app.get('cli.command:auth:scopes')
    parser = ArgumentParser()
    command.define_arguments(parser)
    command.execute()
    return capsys.readouterr().out


def test_auth_scopes_lista_rotas_e_usuarios(secret_key, tmp_path, monkeypatch, capsys):
    from tests.test_scoped import ROUTES_YML, build_app

    routes = tmp_path / 'routes.yml'
    routes.write_text(ROUTES_YML, encoding='utf-8')
    app = build_app(secret_key, routes)
    asyncio.run(app.get('web.auth.users').create('alice', 'senha-segura-123', scopes=['profile:read']))
    asyncio.run(app.get('web.auth.users').create('admin', 'senha-admin-789', scopes=['admin']))

    out = run_scopes_command(app, monkeypatch, capsys)
    assert '/admin' in out and 'admin' in out
    assert '/admin/catalogo' in out and 'admin.catalog' in out
    assert '/perfil' in out and '(só login)' in out
    assert "escopos distintos nas rotas: ['admin', 'admin.catalog']" in out
    assert 'alice: profile:read' in out
    assert 'admin: admin' in out


def test_auth_scopes_sem_rotas_scoped_lista_so_usuarios(app, monkeypatch, capsys):
    asyncio.run(app.get('web.auth.users').create('alice', 'senha-segura-123', scopes=['profile:read']))
    out = run_scopes_command(app, monkeypatch, capsys)
    assert 'nenhuma rota com auth/scopes' in out
    assert 'escopos distintos nas rotas: nenhum' in out
    assert 'alice: profile:read' in out
