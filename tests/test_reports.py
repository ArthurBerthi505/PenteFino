"""Nota, relatórios em HTML e Markdown, e o comando `site`."""

import json
from datetime import date
from pathlib import Path

import httpx
import pytest
from typer.testing import CliRunner

from pentefino.cli import app
from pentefino.core import fetch, scoring
from pentefino.core.models import Finding, ScanResult, Severity
from pentefino.reporters import html_report, markdown_report

runner = CliRunner()

HOSTILE = "<img src=x onerror=alert(1)> @alguem | `x` [link](http://mau)"


def finding(severity: Severity, rule: str = "r", **extra: object) -> Finding:
    values: dict[str, object] = {
        "rule_id": rule,
        "title": "Título",
        "severity": severity,
        "path": "a.py",
        "line": 1,
        "snippet": "x",
        "explanation": "porque sim",
        "remediation": "faça assim",
    }
    values.update(extra)
    return Finding(**values)  # type: ignore[arg-type]


@pytest.mark.parametrize(
    ("severities", "letter"),
    [
        ([], "A"),
        ([Severity.LOW], "A"),
        ([Severity.MEDIUM], "B"),
        ([Severity.HIGH], "B"),
        ([Severity.HIGH, Severity.HIGH], "C"),
        ([Severity.CRITICAL], "D"),
        ([Severity.CRITICAL, Severity.CRITICAL], "F"),
    ],
)
def test_grade_for_different_rules(severities: list[Severity], letter: str) -> None:
    findings = [finding(severity, rule=str(i)) for i, severity in enumerate(severities)]

    assert scoring.letter(scoring.score(findings)) == letter


def test_repeating_one_rule_weighs_less_than_many_rules() -> None:
    same = [finding(Severity.MEDIUM) for _ in range(30)]
    different = [finding(Severity.MEDIUM, rule=str(i)) for i in range(30)]

    assert scoring.score(same) == 79
    assert scoring.score(different) == 0


def test_no_grade_when_nothing_was_analyzed() -> None:
    assert scoring.grade(ScanResult()) is None
    assert scoring.grade(ScanResult(url="https://x", incomplete=True)) is None


def test_incomplete_scan_gives_a_partial_grade() -> None:
    grade = scoring.grade(ScanResult(files_scanned=1, incomplete=True))

    assert grade is not None
    assert grade.partial


def test_html_escapes_everything_from_the_code() -> None:
    result = ScanResult(
        files_scanned=1,
        findings=[finding(Severity.HIGH, path=HOSTILE, snippet=HOSTILE, title=HOSTILE)],
        warnings=[HOSTILE],
    )

    page = html_report.render(result, HOSTILE, today=date(2026, 12, 28))

    assert "<img" not in page
    assert "default-src 'none'" in page
    assert "28/12/2026" in page
    assert "Nota B" in page


def test_markdown_neutralizes_mentions_and_html() -> None:
    result = ScanResult(files_scanned=1, findings=[finding(Severity.HIGH, title=HOSTILE)])

    text = markdown_report.render(result)

    assert text.startswith(markdown_report.MARKER)
    assert "<img" not in text
    assert "@alguem" not in text
    assert "[link](" not in text


def test_markdown_limits_the_number_of_rows() -> None:
    result = ScanResult(files_scanned=1, findings=[finding(Severity.LOW)] * 100)

    text = markdown_report.render(result)

    assert "e mais 60 achado(s)" in text


@pytest.mark.parametrize(
    ("output_format", "expected"),
    [("html", "<!doctype html>"), ("markdown", "## PenteFino"), ("terminal", "Nota D")],
)
def test_report_to_a_file(tmp_path: Path, output_format: str, expected: str) -> None:
    (tmp_path / "a.py").write_text("cursor.execute('SELECT * FROM t WHERE a=' + request.args['a'])")
    target = tmp_path / "saida"

    result = runner.invoke(
        app, ["scan", str(tmp_path), "-f", output_format, "-o", str(target), "--no-deps"]
    )

    assert result.exit_code == 1
    assert expected in target.read_text(encoding="utf-8")


def test_fail_on_lowers_the_bar(tmp_path: Path) -> None:
    (tmp_path / "a.py").write_text("eval(x)")

    assert runner.invoke(app, ["scan", str(tmp_path)]).exit_code == 0
    assert runner.invoke(app, ["scan", str(tmp_path), "--fail-on", "high"]).exit_code == 1


def test_no_code_skips_code_analysis(tmp_path: Path) -> None:
    (tmp_path / "a.py").write_text("eval(x)")

    result = runner.invoke(app, ["scan", str(tmp_path), "--no-code", "-f", "json"])

    assert json.loads(result.output)["findings"] == []


def fake_site(monkeypatch: pytest.MonkeyPatch) -> None:
    def handle(request: httpx.Request) -> httpx.Response:
        if request.url.scheme == "http":
            return httpx.Response(301, headers={"Location": "https://exemplo.com/"})
        return httpx.Response(200, headers={"Content-Type": "application/json"})

    monkeypatch.setattr(fetch, "default_transport", lambda: httpx.MockTransport(handle))


def test_site_command(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    fake_site(monkeypatch)
    monkeypatch.chdir(tmp_path)

    result = runner.invoke(app, ["site", "exemplo.com", "-f", "json"])
    report = json.loads(result.output)

    assert result.exit_code == 0
    assert report["url"] == "https://exemplo.com"
    assert report["grade"]["letter"] == "B"
    assert {f["rule_id"] for f in report["findings"]} == {"web-sem-hsts", "web-sem-nosniff"}


def test_site_findings_can_be_ignored(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    fake_site(monkeypatch)
    monkeypatch.chdir(tmp_path)
    first = json.loads(runner.invoke(app, ["site", "exemplo.com", "-f", "json"]).output)
    (tmp_path / ".pentefinoignore").write_text(f"id:{first['findings'][0]['id']}\n")

    report = json.loads(runner.invoke(app, ["site", "exemplo.com", "-f", "json"]).output)

    assert len(report["findings"]) == 1
    assert len(report["ignored"]) == 1


def test_unreachable_site_exits_3(monkeypatch: pytest.MonkeyPatch) -> None:
    def handle(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("recusado", request=request)

    monkeypatch.setattr(fetch, "default_transport", lambda: httpx.MockTransport(handle))

    result = runner.invoke(app, ["site", "exemplo.com"])

    assert result.exit_code == 3
    assert "não foi analisado" in result.output
    assert "Nota" not in result.output
