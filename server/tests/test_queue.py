"""A fila de produção: o que a API grava é o que o worker do RQ consegue executar."""

from typing import cast

import fakeredis
import pytest
from redis import Redis

from pentefino_server import queue, worker


def test_redis_queue_stores_an_executable_job(monkeypatch: pytest.MonkeyPatch) -> None:
    server = fakeredis.FakeServer()

    def fake_from_url(url: str) -> Redis:
        return cast(Redis, fakeredis.FakeRedis(server=server))

    monkeypatch.setattr(Redis, "from_url", fake_from_url)

    redis_queue = queue.RedisQueue("redis://fila:6379/0", timeout=600)
    redis_queue.enqueue(7)

    (job,) = redis_queue.queue.jobs
    assert job.func is worker.run_scan_job
    assert job.args == (7,)
    assert job.timeout == 1260
    assert job.origin == "pentefino"
