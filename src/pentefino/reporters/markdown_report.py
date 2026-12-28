"""Relatório em Markdown, para comentários em Pull Requests e resumos de CI.

Nomes de arquivo e trechos vêm do código analisado: são neutralizados para não virarem menções,
links ou HTML no comentário.
"""

import re

from pentefino.core import scoring
from pentefino.core.models import Finding, ScanResult

MARKER = "<!-- pentefino -->"
"""Permite à GitHub Action atualizar o mesmo comentário em vez de criar outro."""
MAX_FINDINGS = 40


def _text(value: str) -> str:
    """Texto fora de um bloco de código."""
    value = " ".join(value.split())
    value = value.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    value = value.replace("@", "@&#8203;")
    return re.sub(r"([\\`*_\[\]|~])", r"\\\1", value)


def _code(value: str) -> str:
    cleaned = " ".join(value.split()).replace("`", "'").replace("|", "¦")
    return f"`{cleaned}`"


def _where(finding: Finding) -> str:
    return finding.path if not finding.line else f"{finding.path}:{finding.line}"


def render(result: ScanResult) -> str:
    lines = [MARKER, "## PenteFino"]
    grade = scoring.grade(result)
    if grade:
        partial = " (parcial)" if grade.partial else ""
        lines.append(f"**Nota {grade.letter}** · {grade.score} de 100{partial}")
    lines.append("")
    lines += [f"> ⚠️ {_text(warning)}" for warning in result.warnings]

    if not result.findings:
        lines.append("Nenhum problema foi encontrado nas verificações feitas.")
        return "\n".join(lines) + "\n"

    shown = result.findings[:MAX_FINDINGS]
    lines += ["", "| Gravidade | Problema | Onde |", "| --- | --- | --- |"]
    lines += [f"| {f.severity.label} | {_text(f.title)} | {_code(_where(f))} |" for f in shown]
    if len(result.findings) > len(shown):
        lines.append(f"\n…e mais {len(result.findings) - len(shown)} achado(s).")

    lines += ["", "### Como corrigir", ""]
    described: set[str] = set()
    for finding in shown:
        if finding.rule_id in described:
            continue
        described.add(finding.rule_id)
        lines += [
            f"<details><summary>{_text(finding.title)}</summary>",
            "",
            _text(finding.explanation),
            "",
            f"**Correção:** {_text(finding.remediation)}",
        ]
        if finding.example:
            lines += ["", "~~~~", finding.example.replace("~~~~", "~~~"), "~~~~"]
        lines += ["", "</details>"]
    return "\n".join(lines) + "\n"
