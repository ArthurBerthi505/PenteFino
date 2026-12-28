"""Conexão com o banco (PostgreSQL em produção, SQLite para desenvolver e testar)."""

import os
from typing import Any

from sqlalchemy import Engine, create_engine, event
from sqlalchemy.orm import Session, sessionmaker

SessionFactory = sessionmaker[Session]


def normalize_url(url: str) -> str:
    """Aceita o `postgres://` que os provedores entregam e usa o psycopg 3."""
    for prefix in ("postgres://", "postgresql://"):
        if url.startswith(prefix):
            return "postgresql+psycopg://" + url.removeprefix(prefix)
    return url


def make_engine(url: str) -> Engine:
    url = normalize_url(url)
    # `hide_parameters`: um erro do banco não leva dados do pedido para o log.
    if not url.startswith("sqlite"):
        # Mais conexões do que threads da API, para uma requisição lenta não faltar às outras.
        # Na Vercel há várias instâncias, cada uma com poucas conexões, e um agrupador na frente
        # do banco: por isso não se preparam comandos no servidor.
        serverless = bool(os.environ.get("VERCEL"))
        return create_engine(
            url,
            pool_pre_ping=True,
            pool_size=2 if serverless else 10,
            max_overflow=8 if serverless else 40,
            connect_args={"prepare_threshold": None} if serverless else {},
            hide_parameters=True,
        )

    engine = create_engine(url, connect_args={"check_same_thread": False}, hide_parameters=True)

    @event.listens_for(engine, "connect")
    def enforce_foreign_keys(connection: Any, record: Any) -> None:
        # Sem isto o SQLite não apaga em cascata, e excluir a conta deixaria dados para trás.
        connection.execute("PRAGMA foreign_keys=ON")

    return engine


def make_session_factory(url: str) -> SessionFactory:
    return sessionmaker(make_engine(url), expire_on_commit=False)
