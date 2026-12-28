"""Mascara segredos e dados pessoais nos trechos de código que aparecem nos relatórios.

Os achados de análise de código mostram a linha com problema, e essa linha pode ter uma senha ou
um CPF. Nada disso pode sair no relatório nem ser guardado.

Não dá para adivinhar quais textos são segredo (uma senha pode ser curta, ter espaços ou parecer
uma palavra). Por isso, em uma linha que fala de senha, chave ou login, todo texto entre aspas é
mascarado, menos o que claramente faz parte do código: o nome de um campo, o comando SQL e as
variáveis interpoladas.
"""

import re

from pentefino.scanners.generic import find_generic, shannon_entropy
from pentefino.scanners.secrets import RULES

MASK = "****"
MAX_SNIPPET = 160

_CPF = re.compile(r"(?<![\d.])\d{3}\.\d{3}\.\d{3}-\d{2}(?![\d-])")
_URL_PASSWORD = re.compile(r"(?P<start>://[^/\s:@\"']{0,100}:)[^/\s@\"']{1,200}(?=@)")
_SENSITIVE_LINE = re.compile(
    r"(?i)password|passwd|pass(?:phrase)?(?![a-z])|pwd|senha|secret|token|api_?key|credential|"
    r"auth|login|connect|sshpass|\bpdo\b"
)
_LONG_TOKEN = re.compile(r"[A-Za-z0-9+_=-]{32,}")
_STRING = re.compile(r""""(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|`(?:\\.|[^`\\])*`""")
# Senha passada a um comando: `-pSENHA` do MySQL e `-u usuario:senha`.
_MYSQL = re.compile(r"(?i)\b(?:mysql|mysqldump|mysqladmin|mariadb)\b")
_MYSQL_PASSWORD = re.compile(r"(?P<start>(?<![\w-])-p)[^\s\"'`;|&]+")
_USER_PASSWORD = re.compile(
    r"(?P<start>(?<![\w-])(?:-u|--user)(?:\s+|=)[^\s:\"'`]{1,100}:)[^\s\"'`;|&]+"
)
_SQL = re.compile(r"(?i)^\s*(?:select|insert|update|delete)\s")
# Casa cada par de aspas em ordem, para não juntar o fim de um valor com o começo do próximo.
_SQL_VALUE = re.compile(r"'[^']*'|\"[^\"]*\"")
_PLACEHOLDER = re.compile(r"(\$?\{[^{}]*\})")
_FIELD_NAME = re.compile(r"[A-Za-z_][\w.-]{0,63}")


def _is_key(before: str, value: str, after: str) -> bool:
    """O texto é o nome de um campo, como em `args["password"]`, e não um valor."""
    if not _FIELD_NAME.fullmatch(value):
        return False
    before, after = before.rstrip(), after.lstrip()
    if re.search(r"[\w)\]]\[$", before) and after.startswith("]"):
        return True
    if before.endswith(("get(", "getenv(")):
        return True
    return after.startswith(":") and before.endswith(("{", ","))


def _mask_sql_value(match: re.Match[str]) -> str:
    quoted = match[0]
    if len(quoted) <= 2 or "{" in quoted:
        return quoted
    return f"{quoted[0]}{MASK}{quoted[0]}"


def _mask_literal(match: re.Match[str]) -> str:
    literal, line = match[0], match.string
    quote, value = literal[0], literal[1:-1]
    before = line[: match.start()]
    if not value or _is_key(before, value, line[match.end() :]):
        return literal
    if _SQL.match(value):
        inner = _SQL_VALUE.sub(_mask_sql_value, value)
        return f"{quote}{inner}{quote}"
    interpolated = quote == "`" or re.search(r"(?i)(?<![\w])(?:f|rf|fr)$", before)
    if interpolated and _PLACEHOLDER.search(value):
        parts = _PLACEHOLDER.split(value)
        # As posições ímpares são as variáveis; o resto pode ser parte de um segredo.
        inner = "".join(part if i % 2 or not part else MASK for i, part in enumerate(parts))
        return f"{quote}{inner}{quote}"
    return f"{quote}{MASK}{quote}"


def _mask_open_quote(text: str) -> str:
    """Uma aspa que não fecha na linha (início de um texto de várias linhas)."""
    rest = _STRING.sub(lambda m: " " * len(m[0]), text)
    found = re.search(r"[\"'`]", rest)
    return text if found is None else text[: found.end()] + MASK


def redact(line: str) -> str:
    """Devolve a linha sem segredos nem CPF, aparada e com tamanho limitado."""
    text = line.strip()
    sensitive = bool(_SENSITIVE_LINE.search(text))
    for rule in RULES:
        if "secret" in rule.pattern.groupindex:
            for match in reversed(list(rule.pattern.finditer(text))):
                start, end = match.span("secret")
                text = text[:start] + MASK + text[end:]
    for found in find_generic("linha.py", text):
        text = text.replace(found.value, MASK)
    text = _URL_PASSWORD.sub(rf"\g<start>{MASK}", text)
    if _MYSQL.search(text):
        text = _MYSQL_PASSWORD.sub(rf"\g<start>{MASK}", text)
    text = _USER_PASSWORD.sub(rf"\g<start>{MASK}", text)
    if sensitive:
        text = _mask_open_quote(_STRING.sub(_mask_literal, text))
    text = _LONG_TOKEN.sub(
        lambda m: MASK if shannon_entropy(m[0]) > 4 else m[0],
        text,
    )
    text = _CPF.sub("***.***.***-**", text)
    if len(text) > MAX_SNIPPET:
        text = text[: MAX_SNIPPET - 1] + "…"
    return text
