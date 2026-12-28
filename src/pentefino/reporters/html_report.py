"""Relatório em HTML, em um arquivo só, para abrir no navegador, enviar ou imprimir em PDF.

Tudo que vem do código analisado é escapado, e a página não carrega nem executa nada de fora.
"""

from datetime import date
from html import escape

from pentefino.core import scoring
from pentefino.core.models import Finding, ScanResult, Severity

_STYLE = """
:root{--bg:#f7f7f5;--card:#fff;--text:#1c1b19;--muted:#66635c;--line:#e3e1da;--code:#f0efea}
@media(prefers-color-scheme:dark){:root{--bg:#161614;--card:#1f1f1c;--text:#ecebe6;
--muted:#a5a298;--line:#33322d;--code:#2a2925}}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--text);
font:16px/1.55 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif}
main{max-width:860px;margin:0 auto;padding:32px 20px}
h1{margin:0 0 4px;font-size:1.5rem}h2{font-size:1.15rem;margin:32px 0 12px}
h3{font-size:1rem;margin:0;overflow-wrap:anywhere}
.muted{color:var(--muted);margin:0}
.summary{display:flex;gap:24px;align-items:center;flex-wrap:wrap;background:var(--card);
border:1px solid var(--line);border-radius:12px;padding:20px;margin:20px 0}
.grade{width:96px;height:96px;border-radius:50%;display:flex;align-items:center;
justify-content:center;font-size:3rem;font-weight:700;color:#fff}
.A{background:#1a7f37}.B{background:#4d7c0f}.C{background:#9a6700}.D{background:#bc4c00}
.F{background:#b42318}
.card{background:var(--card);border:1px solid var(--line);border-left:5px solid;
border-radius:10px;padding:16px 18px;margin:0 0 14px;break-inside:avoid}
.critical{border-left-color:#b42318}.high{border-left-color:#d9480f}
.medium{border-left-color:#b7791f}.low{border-left-color:#1d6fa5}.info{border-left-color:#8a877e}
.tag{display:inline-block;font-size:.72rem;font-weight:700;text-transform:uppercase;
border:1px solid var(--line);border-radius:999px;padding:1px 9px;margin-right:8px}
pre{background:var(--code);border-radius:8px;padding:10px 12px;margin:8px 0;
white-space:pre-wrap;overflow-wrap:anywhere;font:13px/1.5 ui-monospace,Consolas,monospace}
.label{font-weight:600}p{margin:8px 0}
.warning{border-left:4px solid #b7791f;padding:6px 12px;background:var(--card)}
@media print{body{background:#fff}main{max-width:none;padding:0}}
"""


def _finding(finding: Finding) -> str:
    severity = finding.severity.name.lower()
    where = finding.path if not finding.line else f"{finding.path}:{finding.line}"
    origin = ""
    if finding.commit:
        state = "Já está no histórico" if finding.current else "Só no histórico"
        origin = (
            f'<p class="muted">{state}: commit {escape(finding.commit[:7])} '
            f"({escape(finding.commit_date or '')}).</p>"
        )
    example = ""
    if finding.example:
        example = f'<p class="label">Exemplo</p><pre>{escape(finding.example)}</pre>'
    reference = f" · {escape(finding.reference)}" if finding.reference else ""
    return (
        f'<article class="card {severity}">'
        f'<h3><span class="tag">{escape(finding.severity.label)}</span>'
        f"{escape(finding.title)}</h3>"
        f'<p class="muted">{escape(where)}</p>'
        f"<pre>{escape(finding.snippet)}</pre>"
        f"{origin}"
        f'<p><span class="label">Por quê:</span> {escape(finding.explanation)}</p>'
        f'<p><span class="label">Como corrigir:</span> {escape(finding.remediation)}</p>'
        f"{example}"
        f'<p class="muted">id:{escape(finding.id)}{reference}</p>'
        "</article>"
    )


def render(result: ScanResult, target: str, *, today: date | None = None) -> str:
    grade = scoring.grade(result)
    badge = ""
    headline = "Nada foi analisado, então não há nota."
    if grade:
        badge = f'<div class="grade {grade.letter}" role="img" aria-label="Nota {grade.letter}">'
        badge += f"{grade.letter}</div>"
        headline = f"Nota {grade.letter} · {grade.score} de 100"
        if grade.partial:
            headline += " (parcial: nem tudo pôde ser verificado)"

    counts = [
        f"{total} {severity.label}{'s' if total > 1 and severity is not Severity.INFO else ''}"
        for severity in sorted(Severity, reverse=True)
        if (total := sum(f.severity is severity for f in result.findings))
    ]
    checked = []
    if result.url:
        checked.append(f"endereço {result.url}")
    else:
        checked.append(f"{result.files_scanned} arquivo(s)")
    if result.commits_scanned is not None:
        checked.append(f"{result.commits_scanned} commit(s)")
    if result.dependencies_checked is not None:
        checked.append(f"{result.dependencies_checked} dependência(s)")
    if result.ignored:
        checked.append(f"{len(result.ignored)} achado(s) ignorado(s)")

    warnings = "".join(f'<p class="warning">{escape(w)}</p>' for w in result.warnings)
    findings = "".join(_finding(f) for f in result.findings)
    if not findings:
        findings = "<p>Nenhum problema foi encontrado nas verificações feitas.</p>"

    return (
        '<!doctype html><html lang="pt-BR"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width,initial-scale=1">'
        '<meta http-equiv="Content-Security-Policy" '
        "content=\"default-src 'none'; style-src 'unsafe-inline'\">"
        f"<title>PenteFino · {escape(target)}</title><style>{_STYLE}</style></head><body><main>"
        "<h1>Relatório de segurança</h1>"
        f'<p class="muted">{escape(target)} · {(today or date.today()):%d/%m/%Y} · PenteFino</p>'
        f'<section class="summary">{badge}<div><p class="label">{escape(headline)}</p>'
        f"<p>{escape(', '.join(counts) or 'nenhum achado')}</p>"
        f'<p class="muted">Conferido: {escape(", ".join(checked))}.</p></div></section>'
        f"{warnings}<h2>Achados</h2>{findings}"
        '<p class="muted">Uma análise automática encontra erros comuns. Não achar nada não prova '
        "que o sistema é seguro.</p></main></body></html>"
    )
