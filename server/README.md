# PenteFino: plataforma web

Entra com o GitHub, escolhe um repositório público (ou um domínio seu) e vê o relatório no
navegador, com a nota ao longo do tempo.

```
navegador ──► web (Next.js) ──► API (FastAPI) ──► fila (Redis) ──► worker ──► clone + CLI
                                     │                                │
                                     └──────────── PostgreSQL ◄───────┘
```

- A API nunca analisa: ela confere a permissão no GitHub e coloca o número da análise na fila.
- O worker clona sem nenhum token (só repositórios públicos), roda a CLI em um processo separado
  com limites de CPU, memória e tempo, grava os achados e apaga o clone.
- O banco guarda só o arquivo, a linha, o tipo e o trecho já mascarado de cada achado.

Como hospedar: [docs/hospedagem.md](../docs/hospedagem.md).

## Desenvolver

Na raiz do repositório:

```bash
pip install -e ".[dev]" -e "./server[dev]"
```

Crie um [OAuth App no GitHub](https://github.com/settings/developers) com o retorno em
`http://localhost:3000/api/auth/callback` e defina as variáveis de ambiente:

```bash
export PENTEFINO_ENV=development
export GITHUB_CLIENT_ID=...
export GITHUB_CLIENT_SECRET=...
python -m pentefino_server.migrate
uvicorn pentefino_server.app:create_app --factory --port 8000
```

Sem `PENTEFINO_REDIS_URL`, as análises rodam em uma thread da própria API e o banco é um SQLite
na pasta atual. Os testes não usam rede: `cd server && pytest`.
