"""Logs em JSON e, se configurado, erros no Sentry. Nunca com código ou dados analisados."""

import json
import logging
from typing import Any

from pentefino_server.config import Settings

log = logging.getLogger("pentefino_server")
_FIELDS = ("scan_id", "status", "seconds", "findings")


class JsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        data: dict[str, Any] = {
            "time": self.formatTime(record),
            "level": record.levelname,
            "message": record.getMessage(),
        }
        data.update({name: getattr(record, name) for name in _FIELDS if hasattr(record, name)})
        if record.exc_info:
            data["error"] = self.formatException(record.exc_info)
        return json.dumps(data, ensure_ascii=False)


def setup(settings: Settings) -> None:
    if not log.handlers:
        handler = logging.StreamHandler()
        handler.setFormatter(JsonFormatter())
        log.addHandler(handler)
        log.setLevel(logging.INFO)
    if settings.sentry_dsn:
        import sentry_sdk

        sentry_sdk.init(
            settings.sentry_dsn,
            # Só o erro e a pilha: nada do pedido, do usuário ou do que estava sendo analisado.
            # Os parâmetros da URL ficam de fora porque o retorno do login traz um código.
            data_collection={
                "user_info": False,
                "cookies": {"mode": "off"},
                "http_headers": {"request": {"mode": "off"}},
                "http_bodies": [],
                "url_query_params": {"mode": "off"},
                "database_query_data": False,
                "queues": False,
                "gen_ai": {"inputs": False, "outputs": False},
                "stack_frame_variables": False,
            },
        )
