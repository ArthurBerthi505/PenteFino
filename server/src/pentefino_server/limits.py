"""Limites para operações que ficam esperando alguém de fora."""

import threading
from collections.abc import Hashable, Iterator
from contextlib import contextmanager


class Gate:
    """Uma operação por chave e, no total, no máximo `total` ao mesmo tempo.

    Vale para um processo da API. Sem isto, poucos pedidos lentos ocupariam todas as threads.
    """

    def __init__(self, total: int) -> None:
        self.total = total
        self._busy: set[Hashable] = set()
        self._lock = threading.Lock()

    @contextmanager
    def enter(self, key: Hashable) -> Iterator[bool]:
        """Entrega `False` quando não há vaga; quem chama recusa o pedido."""
        with self._lock:
            free = key not in self._busy and len(self._busy) < self.total
            if free:
                self._busy.add(key)
        try:
            yield free
        finally:
            if free:
                with self._lock:
                    self._busy.discard(key)
