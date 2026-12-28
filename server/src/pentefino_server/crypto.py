"""Cifra dos tokens do GitHub."""

from cryptography.fernet import Fernet, InvalidToken


def encrypt(key: str, value: str) -> str:
    return Fernet(key).encrypt(value.encode()).decode("ascii")


def decrypt(key: str, value: str) -> str | None:
    """`None` se a chave mudou ou o dado foi alterado: o usuário precisa entrar de novo."""
    try:
        return Fernet(key).decrypt(value.encode("ascii")).decode()
    except (InvalidToken, ValueError):
        return None
