"""`python -m pentefino_server.migrate`: cria ou atualiza as tabelas."""

from alembic import command
from alembic.config import Config

from pentefino_server.config import Settings
from pentefino_server.db import normalize_url


def upgrade(database_url: str) -> None:
    config = Config()
    config.set_main_option("script_location", "pentefino_server:migrations")
    url = normalize_url(database_url).replace("%", "%%")
    config.set_main_option("sqlalchemy.url", url)
    command.upgrade(config, "head")


if __name__ == "__main__":
    upgrade(Settings.from_env().database_url)
