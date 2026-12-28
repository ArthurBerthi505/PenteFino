"""Segredos sem formato conhecido: um nome suspeito com um valor que parece aleatório.

Só o valor não basta (hashes e identificadores também parecem aleatórios), nem só o nome (quase
todo código tem um `password` que não guarda senha nenhuma). É preciso os dois.
"""

import math
import re
from collections import Counter
from collections.abc import Iterator, Sequence
from dataclasses import dataclass
from pathlib import PurePosixPath

GENERIC_RULE_ID = "generic-secret"
MIN_LENGTH = 8
MIN_ENTROPY = 3.0
"""Bits por caractere. Oito caracteres diferentes dão exatamente 3."""

_WORDS = (
    r"(?i:password|passwd|pwd|senha|secret|token|api[_-]?key|access[_-]?key|private[_-]?key"
    r"|auth[_-]?key|credential|db[_-]?pass)"
)
_KEYWORD = re.compile(_WORDS)
# Os limites de repetição evitam que uma linha enorme (código minificado) trave a análise.
_NAME = r"(?<![A-Za-z0-9_.-])(?P<name>[A-Za-z0-9_.-]{0,60}?" + _WORDS + r"[A-Za-z0-9_.-]{0,60})"
_QUOTED = re.compile(
    _NAME + r"[\"']?"
    r"(?:[ \t]{0,8}:[ \t]{0,8}(?:str|string|String)\b)?"  # anotação de tipo
    r"[ \t]{0,20}(?::=|=>|=|:)[ \t]{0,20}"
    r"[bru]?(?P<quote>[\"'`])(?P<value>[^\"'`\r\n]{8,512})(?P=quote)"
)
# Sem aspas só em arquivos de configuração: em código, seria uma expressão.
_BARE = re.compile(
    r"^[ \t]{0,40}(?:export[ \t]+|-[ \t]+)?"
    + _NAME
    + r"[ \t]{0,20}[=:][ \t]{0,20}(?P<value>[^\s\"'`]{8,512})"
    r"(?:[ \t]{1,20}(?:[#;][^\n]*)?)?\r?$",
    re.MULTILINE,
)
_CONFIG_SUFFIXES = frozenset(
    {".cfg", ".conf", ".env", ".ini", ".properties", ".toml", ".yaml", ".yml"}
)

# Nomes que falam *sobre* um segredo, sem guardá-lo.
_ABOUT = re.compile(
    r"(?i)[_.-]?(?:url|uri|path|file|dir|name|field|header|id|type|endpoint|env|var|prefix|suffix"
    r"|regex|pattern|label|message|msg|error|hint|help|input|placeholder|expiry|expires|expiration"
    r"|ttl|length|len|policy|algorithm|param|column|selector)$"
)
_PLACEHOLDER = re.compile(
    r"(?i)example|exemplo|change[_-]?me|placeholder|dummy|replace|insert|insira|your|sua[_-]|seu[_-]"
    r"|x{4,}|\*{3,}|\.{3,}|\$\{|\$\(|\{\{|\{[a-z0-9_]*\}|<[^>]*>|%\(|%[sd]|^\$[A-Za-z_]"
)
_REGEX = re.compile(r"\(\?[:=!<]|\\[swdbSWDB]|\[\^|\[[A-Za-z0-9]-[A-Za-z0-9]")
_PATH = re.compile(r"^(?:\.{0,2}|~)/|^[\w./-]+\.[a-z]{1,5}$")
_DIGIT_OR_SYMBOL = re.compile(r"[^A-Za-z_.:/ -]")


@dataclass(frozen=True, slots=True)
class GenericMatch:
    name: str
    value: str
    start: int


def shannon_entropy(text: str) -> float:
    """Quão imprevisível é cada caractere, em bits."""
    total = len(text)
    return -sum(n / total * math.log2(n / total) for n in Counter(text).values())


def looks_secret(name: str, value: str) -> bool:
    return not (
        len(value) < MIN_LENGTH
        or any(char.isspace() for char in value)  # frases e mensagens de tela
        or "://" in value
        or _ABOUT.search(name)
        or _PLACEHOLDER.search(value)
        or _PATH.search(value)
        or _REGEX.search(value)
        or not _DIGIT_OR_SYMBOL.search(value)  # só palavras: `X-Auth-Token`
        or shannon_entropy(value) < MIN_ENTROPY
    )


def _lines_with_keyword(content: str) -> list[tuple[int, int]]:
    """Nenhum padrão cruza linhas, então só estas precisam ser olhadas: é bem mais rápido."""
    lines: list[tuple[int, int]] = []
    stop = -1
    for match in _KEYWORD.finditer(content):
        if match.start() <= stop:
            continue
        begin = content.rfind("\n", 0, match.start()) + 1
        stop = content.find("\n", match.start())
        if stop == -1:
            stop = len(content)
        lines.append((begin, stop))
    return lines


def find_generic(
    path: str, content: str, taken: Sequence[tuple[int, int]] = ()
) -> Iterator[GenericMatch]:
    """`taken` são os trechos já tratados pelas regras de cada provedor."""
    pure = PurePosixPath(path)
    patterns = [_QUOTED]
    if pure.suffix.lower() in _CONFIG_SUFFIXES or pure.name.startswith(".env"):
        patterns.append(_BARE)

    lines = _lines_with_keyword(content)
    for pattern in patterns:
        for match in (m for begin, stop in lines for m in pattern.finditer(content, begin, stop)):
            start, end = match.span("value")
            if any(start < other_end and other_start < end for other_start, other_end in taken):
                continue
            if looks_secret(match["name"], match["value"]):
                yield GenericMatch(match["name"], match["value"], match.start("name"))
