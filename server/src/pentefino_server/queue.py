"""Onde as análises esperam. A API nunca analisa: ela só enfileira o número da análise."""

from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from typing import Protocol

from redis import Redis
from rq import Queue

QUEUE_NAME = "pentefino"
JOB = "pentefino_server.worker.run_scan_job"


class JobQueue(Protocol):
    def enqueue(self, scan_id: int) -> None: ...


class RedisQueue:
    """Produção: um worker separado consome a fila."""

    def __init__(self, url: str, timeout: int) -> None:
        self.queue = Queue(QUEUE_NAME, connection=Redis.from_url(url))
        self.timeout = timeout

    def enqueue(self, scan_id: int) -> None:
        # Folga sobre os limites internos, para o worker conseguir registrar a falha.
        self.queue.enqueue(JOB, scan_id, job_timeout=self.timeout * 2 + 60)


class ThreadQueue:
    """Desenvolvimento, sem Redis: uma análise por vez em uma thread."""

    def __init__(self, run: Callable[[int], None]) -> None:
        self.run = run
        self.pool = ThreadPoolExecutor(max_workers=1, thread_name_prefix="scan")

    def enqueue(self, scan_id: int) -> None:
        self.pool.submit(self.run, scan_id)
