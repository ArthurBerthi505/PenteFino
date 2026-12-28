# Imagem da API, do worker e da migração. O contexto de build é a raiz do repositório.
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates git \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --uid 10001 --home-dir /nonexistent pentefino

WORKDIR /app
# As dependências primeiro, com os hashes conferidos, para aproveitar o cache.
COPY server/requirements.txt ./
RUN pip install --require-hashes -r requirements.txt

COPY pyproject.toml README.md LICENSE ./
COPY src ./src
COPY server/pyproject.toml server/README.md ./server/
COPY server/src ./server/src
RUN pip install --no-deps . ./server

USER pentefino
EXPOSE 8000
CMD ["uvicorn", "pentefino_server.app:create_app", "--factory", "--host", "0.0.0.0", "--port", "8000", "--no-server-header", "--no-access-log"]
