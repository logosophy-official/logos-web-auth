from logos_web_auth.urls import safe_redirect_path


def test_aceita_path_relativo():
    assert safe_redirect_path('/painel') == '/painel'
    assert safe_redirect_path('/') == '/'
    assert safe_redirect_path('/a/b?c=d') == '/a/b?c=d'


def test_bloqueia_esquema_e_protocol_relative():
    assert safe_redirect_path('https://evil.example/') == '/'
    assert safe_redirect_path('//evil.example/') == '/'
    assert safe_redirect_path('http://evil.example') == '/'


def test_bloqueia_backslash_no_inicio():
    # browsers normalizam '\' para '/' em URLs: '/\evil' viraria '//evil'
    assert safe_redirect_path('/\\evil.example') == '/'
    assert safe_redirect_path('/\\') == '/'


def test_bloqueia_caracteres_de_controle():
    assert safe_redirect_path('/\tevil') == '/'
    assert safe_redirect_path('/a\rb') == '/'
    assert safe_redirect_path('/a\nb') == '/'
    assert safe_redirect_path('/\x7f') == '/'


def test_bloqueia_vazio_e_relativo():
    assert safe_redirect_path(None) == '/'
    assert safe_redirect_path('') == '/'
    assert safe_redirect_path('evil') == '/'
    assert safe_redirect_path('painel') == '/'


def test_default_customizado():
    assert safe_redirect_path('//evil.example', default='/login') == '/login'
    assert safe_redirect_path(None, default='') == ''
