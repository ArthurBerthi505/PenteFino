"""Roda na compilação da Vercel: atualiza as tabelas, mas só na publicação de produção.

Uma publicação de teste (preview) nunca altera o banco.
"""

import os

from pentefino_server.migrate import upgrade


def main() -> None:
    # O Neon entrega um endereço direto para migrações e outro, agrupado, para a aplicação.
    url = os.environ.get("DATABASE_URL_UNPOOLED") or os.environ.get("DATABASE_URL")
    if os.environ.get("VERCEL_ENV") != "production" or not url:
        print("Banco não alterado: não é produção ou não há DATABASE_URL.")
        return
    upgrade(url)
    print("Banco atualizado.")


if __name__ == "__main__":
    main()
