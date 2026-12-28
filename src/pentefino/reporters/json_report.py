"""Relatório em JSON, para integração com outras ferramentas."""

import json
from dataclasses import asdict

from pentefino.core import scoring
from pentefino.core.models import ScanResult


def render(result: ScanResult) -> str:
    # ASCII com escapes: não depende da codificação do terminal ou do redirecionamento.
    grade = scoring.grade(result)
    data = {"grade": asdict(grade) if grade else None, **result.to_dict()}
    return json.dumps(data, indent=2)
