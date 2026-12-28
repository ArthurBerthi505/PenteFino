"""Ponto de entrada da Vercel, que procura um `main.py` com uma variável `app`."""

from pentefino_server.app import create_app

app = create_app()
