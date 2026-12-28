"""`python -m pentefino_server.keygen`: gera a chave que cifra os tokens."""

from cryptography.fernet import Fernet

if __name__ == "__main__":
    print(Fernet.generate_key().decode())
