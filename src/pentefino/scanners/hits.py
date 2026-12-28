"""O que os analisadores de código devolvem, e as palavras que eles reconhecem em comum."""

import re
from dataclasses import dataclass

from pentefino.core.rules import Rule

SQL = re.compile(
    r"(?is)\bselect\b.{0,300}?\bfrom\b\s+[\w`\"\[{$%]"
    r"|\binsert\s+(?:ignore\s+)?into\b"
    r"|\bupdate\b\s+[\w`\"\[{$%.]+\s+set\b"
    r"|\bdelete\s+from\b"
    r"|\bdrop\s+table\b"
    r"|\bunion\s+(?:all\s+)?select\b"
)
# Sem as palavras-chave em maiúsculas nem um pedaço de SQL, "select a file from" é só uma frase.
_SQL_SHAPE = re.compile(
    r"\b(?:SELECT|INSERT|UPDATE|DELETE|DROP|UNION)\b"
    r"|(?i:\bwhere\b|\bvalues\s*\(|\bjoin\b|\blimit\b|\border\s+by\b|select\s+\*|[=<>]\s*['\"$%?{:])"
)

PASSWORD_WORDS = frozenset({"password", "passwd", "pwd", "senha", "pass"})
PERSONAL_WORDS = PASSWORD_WORDS | {"secret", "token", "cpf", "rg", "cartao", "cvv"}
_PERSONAL_PAIRS = frozenset({("credit", "card"), ("card", "number"), ("numero", "cartao")})
_CAMEL = re.compile(r"(?<=[a-z0-9])(?=[A-Z])")


@dataclass(frozen=True, slots=True)
class Hit:
    rule: Rule
    line: int
    from_input: bool = False
    """O valor perigoso vem visivelmente de quem usa o programa."""


def looks_like_sql(text: str) -> bool:
    return bool(SQL.search(text) and _SQL_SHAPE.search(text))


def words(name: str) -> list[str]:
    """`userPassword` e `user_password` viram `["user", "password"]`."""
    return [part for part in re.split(r"[_\W]+", _CAMEL.sub("_", name).lower()) if part]


def is_password_name(name: str) -> bool:
    return any(part in PASSWORD_WORDS for part in words(name)) or "senha" in name.lower()


def is_personal_name(name: str) -> bool:
    """A última palavra é que diz o que a variável guarda: `token_count` é uma contagem."""
    parts = words(name)
    if not parts:
        return False
    return parts[-1] in PERSONAL_WORDS or tuple(parts[-2:]) in _PERSONAL_PAIRS
