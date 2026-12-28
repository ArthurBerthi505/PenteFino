"""Regras de análise de código: o que cada uma pega e o que deixa passar."""

import re
from pathlib import Path

import pytest

from fake_secrets import FAKE
from pentefino.core import engine, rules
from pentefino.core.models import Severity
from pentefino.scanners.base import SourceFile
from pentefino.scanners.redact import redact
from pentefino.scanners.static import StaticScanner, valid_cpf


def scan(path: str, content: str) -> list[tuple[str, int]]:
    found = StaticScanner().scan_file(SourceFile(path, content))
    return [(finding.rule_id, finding.line) for finding in found]


def found_rules(path: str, content: str) -> set[str]:
    return {rule for rule, _ in scan(path, content)}


@pytest.mark.parametrize(
    ("rule", "code"),
    [
        ("python-sql-injection", 'cursor.execute(f"SELECT * FROM users WHERE id = {uid}")'),
        ("python-sql-injection", "cursor.execute('SELECT * FROM users WHERE id = ' + uid)"),
        ("python-sql-injection", "cursor.execute('SELECT * FROM t WHERE a = %s' % value)"),
        ("python-sql-injection", "cursor.execute('SELECT * FROM t WHERE a = {}'.format(a))"),
        ("python-sql-injection", "q = f'DELETE FROM t WHERE id = {x}'\ndb.execute(q)"),
        (
            "python-sql-injection",
            "q = 'SELECT * FROM t WHERE 1=1'\nq += ' AND n = ' + n\ndb.raw(q)",
        ),
        (
            "python-sql-injection",
            "from sqlalchemy import text\ntext(f'SELECT * FROM t WHERE a={a}')",
        ),
        ("python-eval", "eval(entrada)"),
        ("python-eval", "def f(code):\n    exec(code)"),
        ("python-pickle", "import pickle\npickle.loads(dados)"),
        ("python-pickle", "from pickle import loads as carregar\ncarregar(dados)"),
        ("python-pickle", "import pickle as p\np.load(arquivo)"),
        ("python-yaml-load", "import yaml\nyaml.load(texto)"),
        ("python-yaml-load", "import yaml\nyaml.load(texto, Loader=yaml.Loader)"),
        ("python-weak-password-hash", "import hashlib\nhashlib.md5(senha.encode())"),
        ("python-weak-password-hash", "import hashlib\nhashlib.sha1(user.password.encode())"),
        ("python-weak-password-hash", "import hashlib\nhashlib.new('md5', data['password'])"),
        ("python-shell-injection", "import subprocess\nsubprocess.run(f'ping {h}', shell=True)"),
        ("python-os-system", "import os\nos.system('rm ' + nome)"),
        ("python-tls-verify-off", "import requests\nrequests.get(url, verify=False)"),
        ("python-jwt-no-verify", "import jwt\njwt.decode(t, verify=False)"),
        ("python-jwt-no-verify", "import jwt\njwt.decode(t, options={'verify_signature': False})"),
        ("python-flask-debug", "app.run(host='0.0.0.0', debug=True)"),
        (
            "python-template-injection",
            "from flask import render_template_string\nrender_template_string('Oi ' + n)",
        ),
        ("python-path-traversal", "from flask import request\nopen(request.args['f'])"),
        ("python-ssrf", "import requests\nurl = request.args.get('u')\nrequests.get(url)"),
        ("python-open-redirect", "from flask import redirect\nredirect(request.args['next'])"),
        ("lgpd-dado-pessoal-em-log", "print(user.cpf)"),
        ("lgpd-dado-pessoal-em-log", "logger.info(f'senha {password}')"),
        ("lgpd-dado-pessoal-em-log", "logging.debug('t %s', access_token)"),
    ],
)
def test_python_rule_finds(rule: str, code: str) -> None:
    assert rule in found_rules("app.py", code)


@pytest.mark.parametrize(
    "code",
    [
        "cursor.execute('SELECT * FROM users WHERE id = %s', (uid,))",
        "cursor.execute('SELECT * FROM ' + TABLE + ' WHERE id = 1')",
        "cursor.execute('SELECT * FROM t WHERE id IN (%s)' % ','.join('?' * len(ids)))",
        'cursor.execute(f"SELECT * FROM t WHERE id = {int(uid)}")',
        "cursor.execute(query)",
        "sql = 'SELECT 1'\ncursor.execute(sql)",
        "eval('2 + 2')",
        "model.eval()",
        "import pickle\npickle.loads(b'fixo')",
        "import yaml\nyaml.safe_load(texto)",
        "import yaml\nyaml.load(texto, Loader=yaml.SafeLoader)",
        "import yaml\nyaml.load(texto, yaml.CSafeLoader)",
        "import hashlib\nhashlib.sha1(conteudo)",
        "import subprocess\nsubprocess.run(['ping', host])",
        "import subprocess\nsubprocess.run('ls -la', shell=True)",
        "requests.get(url, verify=True)",
        "jwt.decode(t, chave, algorithms=['HS256'])",
        "app.run()",
        "open(caminho)",
        "print('Digite sua senha')",
        "print(token_count)",
        "logger.info('%s', len(password))",
        "# eval(entrada)",
        "exemplo = 'eval(entrada)'",
    ],
)
def test_python_safe_code(code: str) -> None:
    assert scan("app.py", code) == []


def test_python_input_raises_the_severity() -> None:
    local = "cursor.execute(f'SELECT * FROM t WHERE a = {a}')"
    remote = "a = request.args['a']\ncursor.execute(f'SELECT * FROM t WHERE a = {a}')"

    scanner = StaticScanner()

    assert [f.severity for f in scanner.scan_file(SourceFile("a.py", local))] == [Severity.HIGH]
    assert [f.severity for f in scanner.scan_file(SourceFile("a.py", remote))] == [
        Severity.CRITICAL
    ]


def test_python_django_debug_only_in_settings() -> None:
    assert "python-django-debug" in found_rules("proj/settings.py", "DEBUG = True")
    assert scan("proj/outro.py", "DEBUG = True") == []


def test_invalid_python_is_reported_not_fatal(tmp_path: Path) -> None:
    (tmp_path / "velho.py").write_text("eval x\n")

    result = engine.scan(tmp_path, history=False, dependencies=False)

    assert result.findings == []
    assert any("velho.py" in warning for warning in result.warnings)


def test_pathological_python_finishes_quickly() -> None:
    code = "x = input()\n" + "x = x + x\n" * 60 + "eval(x)\n"

    assert "python-eval" in found_rules("a.py", code)


@pytest.mark.parametrize(
    ("rule", "code"),
    [
        ("js-sql-injection", "db.query(`SELECT * FROM users WHERE email = '${email}'`)"),
        ("js-sql-injection", 'db.query("SELECT * FROM users WHERE id = " + id)'),
        ("js-sql-injection", "db.query(\n  'SELECT * FROM t WHERE a = ' +\n  req.query.a\n)"),
        ("js-sql-injection", "models.sequelize.query(`SELECT * FROM P WHERE n LIKE '%${q}%'`)"),
        ("js-sql-injection", "prisma.$queryRawUnsafe(`SELECT * FROM t WHERE a = ${a}`)"),
        ("js-eval", "eval(code)"),
        ("js-new-function", "new Function('a', corpo)"),
        ("js-inner-html", "el.innerHTML = nome"),
        ("js-inner-html", "el.innerHTML += '<li>' + item + '</li>'"),
        ("js-inner-html", "el.innerHTML = `<b>${user.name}</b>`"),
        ("js-insert-adjacent-html", "el.insertAdjacentHTML('beforeend', html)"),
        ("js-document-write", "document.write(location.hash)"),
        ("js-react-dangerous-html", "<div dangerouslySetInnerHTML={{ __html: post.body }} />"),
        ("js-angular-bypass-security", "this.sanitizer.bypassSecurityTrustHtml(product.desc)"),
        ("js-weak-password-hash", "const h = crypto.createHash('md5').update(password)"),
        ("js-md5", "const etag = crypto.createHash('md5').update(body)"),
        ("js-command-injection", "const { exec } = require('child_process')\nexec('ls ' + dir)"),
        ("js-nosql-where", "db.orders.find({ $where: `this.id === '${id}'` })"),
        ("js-tls-verify-off", "new https.Agent({ rejectUnauthorized: false })"),
        ("js-jwt-none", "jwt.verify(t, k, { algorithms: ['none'] })"),
        ("lgpd-dado-pessoal-em-log-js", "console.log(user.password)"),
        ("lgpd-dado-pessoal-em-log-js", "logger.info(`cpf ${cpf}`)"),
    ],
)
def test_javascript_rule_finds(rule: str, code: str) -> None:
    assert rule in found_rules("app.ts", code)


@pytest.mark.parametrize(
    "code",
    [
        "db.query('SELECT * FROM users WHERE id = ?', [id])",
        "sql`SELECT * FROM users WHERE id = ${id}`",
        "prisma.$queryRaw`SELECT * FROM users WHERE id = ${id}`",
        "db.query(`SELECT * FROM ${TABLE} WHERE id = 1`)",
        "const msg = `Select a file from the list ${name}`",
        "throw new Error(`failed to delete from ${folder}`)",
        "el.innerHTML = ''",
        "el.innerHTML = '<b>fixo</b>'",
        "const vazio = '<p>nada</p>'\nel.innerHTML = vazio",
        "el.innerHTML = DOMPurify.sanitize(html)",
        "el.textContent = nome",
        "if (el.innerHTML === nome) {}",
        "// el.innerHTML = nome",
        "const s = 'eval(codigo)'",
        "/* eval(x) */",
        "const m = /eval(x)/.exec(texto)",
        "regex.exec(linha)",
        "crypto.createHash('sha256').update(password)",
        "console.log('Senha alterada')",
        "console.log(password.length)",
        "console.log(tokenService.count())",
        "<p>Don't stop</p>",
    ],
)
def test_javascript_safe_code(code: str) -> None:
    assert scan("app.tsx", code) == []


def test_javascript_input_raises_the_severity() -> None:
    code = "const { q } = req.query\ndb.query(`SELECT * FROM t WHERE a = '${q}'`)"

    findings = list(StaticScanner().scan_file(SourceFile("a.js", code)))

    assert [(f.severity, f.line) for f in findings] == [(Severity.CRITICAL, 2)]


@pytest.mark.parametrize(
    ("rule", "code"),
    [
        (
            "php-sql-injection",
            "$id = $_REQUEST[ 'id' ];\n"
            "$query  = \"SELECT first_name FROM users WHERE user_id = '$id';\";",
        ),
        ("php-sql-injection", "$q = 'SELECT * FROM t WHERE a = ' . $a;"),
        ("php-command-injection", "$out = shell_exec( 'ping  -c 4 ' . $target );"),
        ("php-eval", "eval($code);"),
        ("php-xss", "$html .= '<pre>Hello ' . $_GET[ 'name' ] . '</pre>';"),
        ("php-xss", 'echo "<p>$_GET[name]</p>";'),
        ("php-file-inclusion", "include( $file );"),
        ("php-path-from-request", "$file = $_GET[ 'page' ];"),
        ("php-unserialize", "unserialize($_COOKIE['d']);"),
        ("php-weak-password-hash", "$pass = md5( $pass );"),
        ("php-weak-password-hash", "$h = sha1($_POST['password']);"),
    ],
)
def test_php_rule_finds(rule: str, code: str) -> None:
    assert rule in found_rules("index.php", f"<?php\n{code}\n?>")


@pytest.mark.parametrize(
    "code",
    [
        "$data = $db->prepare( 'SELECT first_name FROM users WHERE user_id = (:id) LIMIT 1;' );",
        "$pdo->exec('DELETE FROM sessions');",
        "shell_exec('ping -c 4 ' . escapeshellarg($ip));",
        "shell_exec('uptime');",
        "echo htmlspecialchars($_GET['name']);",
        "$page = $_GET['page'] ?? 'home';\n$x = 1;",
        "require_once DVWA_ROOT . 'dvwa/includes/page.inc.php';",
        "$h = md5($conteudo);",
        "// eval($code);",
        "# eval($code);",
    ],
)
def test_php_safe_code(code: str) -> None:
    found = found_rules("index.php", f"<?php\n{code}\n?>")

    assert found - {"php-path-from-request"} == set()


def test_html_around_php_is_not_code() -> None:
    page = "<p>Don't eval(this)</p>\n<?php eval($x); ?>\n<p>it's eval(that)</p>\n"

    assert scan("index.php", page) == [("php-eval", 2)]


@pytest.mark.parametrize(
    ("cpf", "valid"),
    [
        ("529.982.247-25", True),
        ("529.982.247-24", False),
        ("111.111.111-11", False),
        ("123.456.789-09", False),
        ("000.000.000-00", False),
    ],
)
def test_cpf_check_digits(cpf: str, valid: bool) -> None:
    assert valid_cpf(cpf) is valid


def test_cpf_is_found_and_masked() -> None:
    findings = list(
        StaticScanner().scan_file(SourceFile("seed.sql", "INSERT ('Ana', '529.982.247-25');"))
    )

    assert [f.rule_id for f in findings] == ["lgpd-cpf-no-codigo"]
    assert "529" not in findings[0].snippet


@pytest.mark.parametrize(
    "path",
    [
        "tests/app.py",
        "test_app.py",
        "src/app.test.ts",
        "vendor/lib.php",
        "static/dist/bundle.js",
        "a.min.js",
        "notas.md",
    ],
)
def test_tests_and_third_party_files_are_left_out(path: str) -> None:
    assert scan(path, "eval(x)\n# cpf 529.982.247-25") == []


@pytest.mark.parametrize(
    ("line", "hidden"),
    [
        (
            f"cursor.execute('SELECT 1 WHERE k = ' + x, key='{FAKE['aws_access_key_id']}')",
            FAKE["aws_access_key_id"],
        ),
        (f"password = '{FAKE['generic_password']}'", FAKE["generic_password"]),
        ("if senha == 'abacaxi':", "abacaxi"),
        ("db.query(\"SELECT * FROM u WHERE password = 'hunter2' AND id=\" + id)", "hunter2"),
        ("conectar('postgres://app:s3nh4@banco/db')", "s3nh4"),
        ("login('529.982.247-25')", "529.982"),
    ],
)
def test_snippet_never_shows_sensitive_values(line: str, hidden: str) -> None:
    assert hidden not in redact(line)


# Montado em tempo de execução, para o arquivo não parecer ter uma senha.
HIDDEN = "Zq9" + "ocultar"


# Nenhum destes textos tem formato de segredo: quem esconde é o contexto da linha.
@pytest.mark.parametrize(
    "template",
    [
        'requests.get(url, auth=("admin", "@"), verify=False)',
        'auth=("admin", "@key")',
        'os.system("mysqldump -p@ banco > dump.sql")',
        'os.system("mysqldump -u root -p@ " + db)',
        'requests.get("https://:@@host/x", verify=False)',
        'DB_PASSWORD = "frase @ com espacos"; eval(x)',
        'password = "@$1"',
        'password = "@"',
        'subprocess.run(f"curl -u admin:@ {url}", shell=True)',
        'requests.get("https://api.x.com/a?token=@", verify=False)',
        'smtp.login("eu@dominio.com", "@")',
        '$conn = mysqli_connect("localhost", "root", "@");',
        'password = """@',
        'password = request.form.get("password", "@")',
        'log.info(f"senha @ {x}")',
    ],
)
def test_snippet_masks_literals_on_sensitive_lines(template: str) -> None:
    # O marcador é o `@` que não faz parte de um endereço ou de um e-mail.
    line = re.sub(r"@(?!host|dominio)", HIDDEN, template)

    assert HIDDEN in line
    assert HIDDEN not in redact(line)


@pytest.mark.parametrize(
    "line",
    [
        'password = request.args["password"]',
        'token = os.environ.get("API_TOKEN")',
        'eval(data["password"])',
        "os.system('ping ' + request.args['host'])",
    ],
)
def test_snippet_keeps_the_code_readable(line: str) -> None:
    assert redact(line) == line


def test_snippet_keeps_the_shape_of_sql_and_interpolations() -> None:
    query = """run(f"SELECT * FROM u WHERE login='{user}' AND senha='{senha}'")"""

    assert redact(query) == query
    assert redact('log.info(f"senha: {senha}")') == 'log.info(f"****{senha}")'


def test_ignore_id_survives_moved_lines_and_hides_nothing_else(tmp_path: Path) -> None:
    (tmp_path / "a.py").write_text("eval(x)\n")
    first = engine.scan(tmp_path, history=False, dependencies=False).findings[0]
    (tmp_path / ".pentefinoignore").write_text(f"id:{first.id}\n")
    (tmp_path / "a.py").write_text("\n\neval(x)\neval(y)\n")

    result = engine.scan(tmp_path, history=False, dependencies=False)

    assert [f.line for f in result.findings] == [4]
    assert [f.line for f in result.ignored] == [3]


def test_every_builtin_rule_explains_and_shows_a_fix() -> None:
    loaded = rules.load_builtin()

    assert len(loaded) > 40
    for rule in loaded:
        assert rule.explanation and rule.remediation and rule.example, rule.id


@pytest.mark.parametrize(
    "text",
    [
        "nada",
        "rules: [{id: a}]",
        "rules: [{id: a, language: cobol, title: t, severity: low, explanation: e,"
        " remediation: r}]",
        "rules: [{id: a, language: python, title: t, severity: enorme, explanation: e,"
        " remediation: r}]",
        "rules: [{id: a, language: python, title: t, severity: low, explanation: e,"
        " remediation: r, match: {cal: [eval]}}]",
        "rules: [{id: a, language: javascript, title: t, severity: low, explanation: e,"
        " remediation: r, match: {regex: '('}}]",
    ],
)
def test_broken_rule_files_are_rejected(text: str) -> None:
    with pytest.raises(rules.RuleError):
        rules.parse(text)
