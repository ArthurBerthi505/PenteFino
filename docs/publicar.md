# Publicar no PyPI

Publicar é definitivo: uma versão enviada ao PyPI não pode ser substituída, só marcada como
retirada. O nome `pentefino` só fica reservado na primeira publicação.

Antes, confira localmente:

```bash
pip install build twine
python -m build
twine check --strict dist/*
```

## Opção 1: pelo GitHub Actions, sem guardar token

1. Crie a conta em <https://pypi.org/account/register/> e ative a verificação em duas etapas.
2. Em <https://pypi.org/manage/account/publishing/>, adicione um *pending publisher*:
   - PyPI Project Name: `pentefino`
   - Owner: `ArthurBerthi505`
   - Repository name: `PenteFino`
   - Workflow name: `release.yml`
   - Environment name: `pypi`
3. Crie a tag e envie:

```bash
git tag v0.1.0
git push origin v0.1.0
```

Depende do GitHub Actions estar funcionando na conta.

## Opção 2: da sua máquina, com um token

1. Crie a conta e, em <https://pypi.org/manage/account/token/>, um token de API. Ele aparece uma
   vez só. Não o coloque em arquivo nenhum do projeto.
2. Gere e envie o pacote. O `twine` pergunta o token na hora:

```bash
python -m build
twine upload dist/*
```

Depois da primeira publicação, troque o token por um limitado ao projeto `pentefino`.

## A cada versão

Mude `__version__` em `src/pentefino/__init__.py`, faça o merge e só então crie a tag.
