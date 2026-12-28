"""Análise de código: aplica as regras de `pentefino/rules` a cada arquivo.

Arquivos de teste, de terceiros e minificados ficam de fora: uma falha neles não chega a quem usa
o sistema, e o ruído esconderia o que importa. A busca por segredos continua olhando tudo.
"""

import re
from collections.abc import Iterator
from pathlib import PurePosixPath

from pentefino.core import rules
from pentefino.core.models import Finding, ScanResult
from pentefino.scanners import python_code, text_code
from pentefino.scanners.base import BaseScanner, SourceFile
from pentefino.scanners.hits import Hit
from pentefino.scanners.redact import redact

MAX_CODE_BYTES = 500_000
_MAX_LINE = 5_000

_LANGUAGES = {
    ".py": "python",
    ".pyw": "python",
    ".js": "javascript",
    ".jsx": "javascript",
    ".mjs": "javascript",
    ".cjs": "javascript",
    ".ts": "javascript",
    ".tsx": "javascript",
    ".vue": "javascript",
    ".svelte": "javascript",
    ".php": "php",
    ".phtml": "php",
}
# Onde as regras que valem para qualquer linguagem também procuram.
_DATA_SUFFIXES = frozenset(
    {".cfg", ".csv", ".env", ".ini", ".json", ".sql", ".toml", ".txt", ".xml", ".yaml", ".yml"}
)
_TEST_DIRS = frozenset(
    {"__mocks__", "__tests__", "cypress", "e2e", "fixtures", "spec", "specs", "test", "tests"}
)
_VENDOR_DIRS = frozenset(
    {"bower_components", "build", "dist", "external", "site-packages", "third_party", "vendor"}
)
_TEST_FILE = re.compile(
    r"^test_.*\.py$|^conftest\.py$|_test\.(?:py|php)$|\.(?:test|spec)\.[cm]?[jt]sx?$|Test\.php$"
)
_EXAMPLE_CPFS = frozenset({"12345678909"})


def valid_cpf(text: str) -> bool:
    """Confere os dois dígitos verificadores."""
    digits = [int(char) for char in text if char.isdigit()]
    if len(digits) != 11 or len(set(digits)) == 1:
        return False
    if "".join(map(str, digits)) in _EXAMPLE_CPFS:
        return False
    for size in (9, 10):
        total = sum(d * w for d, w in zip(digits[:size], range(size + 1, 1, -1), strict=True))
        if total * 10 % 11 % 10 != digits[size]:
            return False
    return True


_VALIDATORS = {"cpf": valid_cpf}


def is_test(path: PurePosixPath) -> bool:
    return bool(_TEST_DIRS.intersection(path.parts[:-1]) or _TEST_FILE.search(path.name))


class StaticScanner(BaseScanner):
    name = "static"

    def __init__(self) -> None:
        self.unreadable: list[str] = []

    def scan_file(self, file: SourceFile) -> Iterator[Finding]:
        path = PurePosixPath(file.path)
        language = _LANGUAGES.get(path.suffix.lower())
        data = path.suffix.lower() in _DATA_SUFFIXES or path.name.startswith(".env")
        if language is None and not data:
            return
        if is_test(path) or _VENDOR_DIRS.intersection(path.parts[:-1]):
            return
        content = file.content
        if len(content) > MAX_CODE_BYTES or ".min." in path.name:
            return
        lines = content.split("\n")
        if any(len(line) > _MAX_LINE for line in lines):
            return

        hits: list[Hit] = []
        if language == "python":
            found = python_code.analyze(file.path, content, rules.by_language("python"))
            if found is None:
                self.unreadable.append(file.path)
            else:
                hits = found
        elif language is not None:
            hits = text_code.analyze(file.path, content, rules.by_language(language), language)
        hits.extend(self._anywhere(content))

        seen: set[tuple[str, int]] = set()
        for hit in sorted(hits, key=lambda h: (h.line, h.rule.id, not h.from_input)):
            if (hit.rule.id, hit.line) in seen:
                continue
            seen.add((hit.rule.id, hit.line))
            yield self._finding(file.path, lines[hit.line - 1], hit)

    def _anywhere(self, content: str) -> Iterator[Hit]:
        for rule in rules.by_language("any"):
            pattern = rule.match.regex
            if pattern is None:
                continue
            validator = _VALIDATORS.get(rule.match.validate or "")
            for match in pattern.finditer(content):
                if validator is None or validator(match[0]):
                    yield Hit(rule, content.count("\n", 0, match.start()) + 1)

    def _finding(self, path: str, line: str, hit: Hit) -> Finding:
        rule = hit.rule
        severity = rule.severity
        if hit.from_input and rule.severity_on_input is not None:
            severity = rule.severity_on_input
        snippet = redact(line)
        return Finding(
            rule_id=rule.id,
            title=rule.title,
            severity=severity,
            path=path,
            line=hit.line,
            snippet=snippet,
            explanation=rule.explanation,
            remediation=rule.remediation,
            example=rule.example,
            reference=rule.reference,
            # Os dois vêm do trecho já mascarado: o `id` vai para um arquivo versionado.
            fingerprint=f"{path}:{hit.line}:{snippet}",
            anchor=f"{path}:{' '.join(snippet.split())}",
        )

    def report(self, result: ScanResult) -> None:
        if not self.unreadable:
            return
        total = len(self.unreadable)
        shown = ", ".join(self.unreadable[:3]) + ("…" if total > 3 else "")
        result.warnings.append(
            f"{total} arquivo(s) Python com erro de sintaxe ficaram sem análise de código: {shown}."
        )
