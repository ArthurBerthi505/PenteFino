"""Ambiente do Alembic. A URL do banco vem da configuração passada por `migrate.py`."""

from alembic import context
from sqlalchemy import create_engine, pool

from pentefino_server.models import Base

url = context.config.get_main_option("sqlalchemy.url")
if not url:
    raise RuntimeError("use `python -m pentefino_server.migrate`")

engine = create_engine(url, poolclass=pool.NullPool)
with engine.connect() as connection:
    context.configure(connection=connection, target_metadata=Base.metadata, render_as_batch=True)
    with context.begin_transaction():
        context.run_migrations()
