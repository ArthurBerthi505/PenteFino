"""Análise de JavaScript/TypeScript e PHP sobre o código separado pelo `lexer`.

A pergunta central é se um valor é fixo ou montado: `el.innerHTML = "<b>ok</b>"` não é problema,
`el.innerHTML = nome` é.
"""

import re
from bisect import bisect_right
from collections.abc import Iterator, Sequence
from pathlib import PurePosixPath

from pentefino.core.rules import Match, Rule
from pentefino.scanners.hits import Hit, is_password_name, is_personal_name, looks_like_sql
from pentefino.scanners.lexer import Literal, Source, lex

_MAX_EXPRESSION = 4_000
_OPENING = "([{"
_CLOSING = ")]}"
_CONTINUES = "+.=(,&|?:*-/"

_USER_INPUT = {
    "javascript": re.compile(
        r"\breq(?:uest)?\.(?:body|query|params|headers|cookies)\b"
        r"|\blocation\.(?:search|hash|href|pathname)\b"
        r"|\bdocument\.(?:URL|location|referrer|cookie)\b"
        r"|\bwindow\.name\b|\bprocess\.argv\b"
    ),
    "php": re.compile(r"\$_(?:GET|POST|REQUEST|COOKIE|SERVER|FILES)\b"),
}
# Conversões cujo resultado não carrega mais o texto original.
_SAFE_CALLS = {
    "javascript": ("Number", "parseInt", "parseFloat", "Boolean", "encodeURIComponent"),
    "php": ("intval", "floatval"),
}
_IDENTIFIER = {
    "javascript": re.compile(r"(?<![\w$.])[A-Za-z_$][\w$]*"),
    "php": re.compile(r"\$[A-Za-z_]\w*"),
}
# Um nome, e se ele continua em um acesso ou chamada. Em PHP o `.` junta textos, não acessa.
_ANY_NAME = {
    "javascript": re.compile(r"[A-Za-z_$][\w$]*(?P<next>\s*[.(\[])?"),
    "php": re.compile(r"\$?[A-Za-z_]\w*(?P<next>\s*(?:\(|->|\[))?"),
}
_KEY = re.compile(r"\[\s*[\"'](?P<key>\w{1,60})[\"']\s*\]")
_NOT_VALUES = frozenset(
    {"true", "false", "null", "undefined", "NaN", "Infinity", "new", "await", "typeof", "void"}
    | {"return", "echo", "print", "const", "let", "var", "as"}
)
_CONSTANT = re.compile(r"^\$?[A-Z][A-Z0-9_]+$")
_ASSIGNMENT = {
    "javascript": re.compile(r"(?<![\w$.])(?P<name>[A-Za-z_$][\w$]*)[ \t]*\+?=(?![=>])"),
    "php": re.compile(r"(?P<name>\$[A-Za-z_]\w*)[ \t]*\.?=(?![=>])"),
}
_DESTRUCTURING = re.compile(r"\b(?:const|let|var)\s*\{(?P<names>[^{}]{0,300})\}\s*=(?!=)")
_PASSWORD_CONTEXT = re.compile(r"(?i)passw|senha|\bpwd\b|\$pass\b")


def _expression_end(skeleton: str, start: int, *, stop_at_comma: bool = False) -> int:
    depth = 0
    end = min(len(skeleton), start + _MAX_EXPRESSION)
    index = start
    while index < end:
        char = skeleton[index]
        if char in _OPENING:
            depth += 1
        elif char in _CLOSING:
            if depth == 0:
                break
            depth -= 1
        elif depth == 0:
            if char == ";" or (stop_at_comma and char == ","):
                break
            if char == "\n" and not _continues(skeleton, start, index):
                break
        index += 1
    return index


def _continues(skeleton: str, start: int, newline: int) -> bool:
    """Se a expressão segue na linha de baixo."""
    before = skeleton[start:newline].rstrip()
    if not before or before[-1] in _CONTINUES:
        return True
    after = skeleton[newline : newline + 200].lstrip()
    return after[:1] in ("+", ".", "?", ":")


def _expression_start(skeleton: str, position: int) -> int:
    depth = 0
    start = max(0, position - _MAX_EXPRESSION)
    index = position - 1
    while index >= start:
        char = skeleton[index]
        if char in _CLOSING:
            depth += 1
        elif char in _OPENING:
            if depth == 0:
                break
            depth -= 1
        elif depth == 0:
            if char in "=,;:>":
                break
            if char == "\n":
                before = skeleton[start:index].rstrip()
                after = skeleton[index:position].lstrip()
                if not (before[-1:] in tuple("+.=(,&|?") or after[:1] in ("+", ".")):
                    break
        index -= 1
    return index + 1


def _arguments(skeleton: str, start: int) -> list[tuple[int, int]]:
    """Os argumentos de uma chamada, a partir da posição seguinte ao `(`."""
    spans: list[tuple[int, int]] = []
    while len(spans) < 8:
        end = _expression_end_in_call(skeleton, start)
        if skeleton[start:end].strip():
            spans.append((start, end))
        if end >= len(skeleton) or skeleton[end] != ",":
            break
        start = end + 1
    return spans


def _expression_end_in_call(skeleton: str, start: int) -> int:
    """Dentro de parênteses, a quebra de linha não encerra o argumento."""
    depth = 0
    end = min(len(skeleton), start + _MAX_EXPRESSION)
    index = start
    while index < end:
        char = skeleton[index]
        if char in _OPENING:
            depth += 1
        elif char in _CLOSING:
            if depth == 0:
                break
            depth -= 1
        elif depth == 0 and char == ",":
            break
        index += 1
    return index


class _Analyzer:
    def __init__(self, language: str, content: str, source: Source) -> None:
        self.language = language
        self.content = content
        self.source = source
        self.newlines = [match.start() for match in re.finditer("\n", content)]
        self.starts = [literal.start for literal in source.literals]
        self.user_input = _USER_INPUT[language]
        names = "|".join((*_SAFE_CALLS[language],))
        self.safe_call = re.compile(rf"(?<![\w$.])(?:{names})\s*\(")
        self.tainted: set[str] = set()
        self.constants: set[str] = set()
        self._follow_assignments()

    def line(self, position: int) -> int:
        return bisect_right(self.newlines, position) + 1

    def literals_in(self, start: int, end: int) -> Sequence[Literal]:
        low = bisect_right(self.starts, start - 1)
        high = bisect_right(self.starts, end - 1)
        return self.source.literals[low:high]

    def _without(self, text: str, pattern: re.Pattern[str]) -> str:
        """Apaga as chamadas que casam com `pattern`, com os argumentos."""
        for match in reversed(list(pattern.finditer(text))):
            end = _expression_end_in_call(text, match.end())
            while end < len(text) and text[end] == ",":
                end = _expression_end_in_call(text, end + 1)
            text = text[: match.start()] + " " * (end + 1 - match.start()) + text[end + 1 :]
        return text

    def names(self, start: int, end: int, sanitizers: Sequence[str] = ()) -> list[str]:
        """Variáveis usadas no trecho, sem contar o que passou por uma limpeza."""
        text = self._without(self.source.skeleton[start:end], self.safe_call)
        if sanitizers:
            listed = "|".join(re.escape(name) for name in sanitizers)
            text = self._without(text, re.compile(rf"(?<![\w$])(?:{listed})\s*\("))
        identifier = _IDENTIFIER[self.language]
        found = identifier.findall(text)
        if self.language == "php":
            # O que é interpolado em um texto entre aspas não passou por função de limpeza.
            for literal in self.literals_in(start, end):
                found += [name for p in literal.interpolations for name in identifier.findall(p)]
        return [n for n in found if n not in _NOT_VALUES and not _CONSTANT.match(n)]

    def is_dynamic(self, start: int, end: int, sanitizers: Sequence[str] = ()) -> bool:
        return any(name not in self.constants for name in self.names(start, end, sanitizers))

    def is_tainted(self, start: int, end: int, sanitizers: Sequence[str] = ()) -> bool:
        text = self._without(self.source.code[start:end], self.safe_call)
        if sanitizers:
            listed = "|".join(re.escape(name) for name in sanitizers)
            text = self._without(text, re.compile(rf"(?<![\w$])(?:{listed})\s*\("))
        if self.user_input.search(text):
            return True
        return any(name in self.tainted for name in self.names(start, end, sanitizers))

    def _follow_assignments(self) -> None:
        """Marca as variáveis que recebem dados de fora e as que só recebem valores fixos."""
        skeleton = self.source.skeleton
        changing: set[str] = set()
        for match in _ASSIGNMENT[self.language].finditer(skeleton):
            name = match["name"]
            end = _expression_end(skeleton, match.end(), stop_at_comma=True)
            if self.names(match.end(), end):
                changing.add(name)
            else:
                self.constants.add(name)
            if self.is_tainted(match.end(), end):
                self.tainted.add(name)
        if self.language == "javascript":
            for match in _DESTRUCTURING.finditer(skeleton):
                end = _expression_end(skeleton, match.end(), stop_at_comma=True)
                if self.is_tainted(match.end(), end):
                    for item in match["names"].split(","):
                        if name := item.split(":")[-1].split("=")[0].strip():
                            self.tainted.add(name)
        self.constants -= changing | self.tainted

    def _in_code(self, position: int) -> bool:
        """Falso quando a posição está dentro de um texto."""
        return self.source.skeleton[position] == self.source.code[position]

    def _context(self, position: int) -> str:
        line = self.line(position) - 1
        first = self.newlines[line - 4] + 1 if line >= 4 else 0
        last = self.newlines[line + 3] if line + 3 < len(self.newlines) else len(self.content)
        return self.source.code[first:last]

    def sql(self, rule: Rule) -> Iterator[Hit]:
        skeleton = self.source.skeleton
        seen: set[int] = set()
        for literal in self.source.literals:
            if not looks_like_sql(literal.text):
                continue
            if literal.quote == "`" and self._is_tagged(literal.start):
                continue  # sql`... ${x}` passa o valor como parâmetro
            start = _expression_start(skeleton, literal.start)
            if start in seen:
                continue
            seen.add(start)
            end = max(_expression_end(skeleton, start, stop_at_comma=True), literal.end)
            if self.is_dynamic(start, end):
                yield Hit(rule, self.line(literal.start), self.is_tainted(start, end))

    def _is_tagged(self, start: int) -> bool:
        before = self.source.code[max(0, start - 40) : start]
        if not before or not (before[-1].isalnum() or before[-1] in "_$)]"):
            return False
        return "Unsafe" not in before

    def apply(self, rule: Rule) -> Iterator[Hit]:
        spec = rule.match
        if spec.requires and spec.requires not in self.content:
            return
        if spec.sql:
            yield from self.sql(rule)
        elif spec.call_regex:
            for match in spec.call_regex.finditer(self.source.code):
                if self._in_code(match.start()):
                    yield from self._call(rule, match)
        elif spec.assign_regex:
            for match in spec.assign_regex.finditer(self.source.code):
                if self._in_code(match.start()):
                    end = _expression_end(self.source.skeleton, match.end())
                    yield from self._value(rule, match.start(), [(match.end(), end)])
        elif spec.regex:
            yield from self._plain(rule, spec)

    def _call(self, rule: Rule, match: re.Match[str]) -> Iterator[Hit]:
        spans = _arguments(self.source.skeleton, match.end())
        if rule.match.argument not in ("password", "personal-data"):
            spans = spans[rule.match.position :][:1]  # -1 é o último argumento
        yield from self._value(rule, match.start(), spans)

    def _value(self, rule: Rule, position: int, spans: list[tuple[int, int]]) -> Iterator[Hit]:
        kind = rule.match.argument
        sanitizers = rule.match.sanitizers
        line = self.line(position)
        if kind == "any":
            yield Hit(rule, line)
            return
        for start, end in spans:
            tainted = self.is_tainted(start, end, sanitizers)
            if kind == "dynamic":
                found = self.is_dynamic(start, end, sanitizers)
            elif kind == "user-input":
                found = tainted
            else:
                found = self._mentions(start, end, kind)
            if found:
                yield Hit(rule, line, tainted)
                return

    def _mentions(self, start: int, end: int, kind: str) -> bool:
        texts = [self.source.skeleton[start:end]]
        texts += [p for lit in self.literals_in(start, end) for p in lit.interpolations]
        check = is_password_name if kind == "password" else is_personal_name
        # Só o fim de um acesso guarda o valor: em `password.length` não é a senha que aparece.
        names = [
            match[0]
            for text in texts
            for match in _ANY_NAME[self.language].finditer(text)
            if not match["next"]
        ]
        names += [match["key"] for match in _KEY.finditer(self.source.code[start:end])]
        return any(check(name) for name in names)

    def _plain(self, rule: Rule, spec: Match) -> Iterator[Hit]:
        assert spec.regex is not None  # noqa: S101 - garantido por quem chama
        for match in spec.regex.finditer(self.source.code):
            if not self._in_code(match.start()):
                continue
            if spec.unless and spec.unless.search(match[0]):
                continue
            wanted = spec.context or spec.unless_context
            if wanted:
                near = bool(_PASSWORD_CONTEXT.search(self._context(match.start())))
                if near != bool(spec.context):
                    continue
            start, end = match.span()
            yield Hit(rule, self.line(start), self.is_tainted(start, end))


def analyze(path: str, content: str, rules: Sequence[Rule], language: str) -> list[Hit]:
    pure = PurePosixPath(path)
    source = lex(content, php=language == "php")
    analyzer = _Analyzer(language, content, source)
    hits: list[Hit] = []
    for rule in rules:
        if rule.match.files and not any(pure.match(glob) for glob in rule.match.files):
            continue
        hits.extend(analyzer.apply(rule))
    return hits
