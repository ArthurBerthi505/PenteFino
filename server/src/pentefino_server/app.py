"""Monta a API. `uvicorn pentefino_server.app:create_app --factory`."""

from collections.abc import Awaitable, Callable
from functools import partial

from fastapi import FastAPI, Request, Response
from fastapi.responses import JSONResponse

from pentefino import __version__
from pentefino_server import logs, vercel_scan
from pentefino_server.api import account, auth, repositories, scans, sites
from pentefino_server.api.deps import Services
from pentefino_server.config import Settings
from pentefino_server.db import SessionFactory, make_session_factory
from pentefino_server.domains import Verifier
from pentefino_server.explain import Explainer
from pentefino_server.github import GitHub, GitHubError
from pentefino_server.limits import Gate
from pentefino_server.queue import BackgroundQueue, JobQueue, RedisQueue, ThreadQueue
from pentefino_server.worker import Worker

CSRF_HEADER = "x-pentefino"
_SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
MAX_VERIFICATIONS = 8
_HEADERS = {
    "Cache-Control": "no-store",
    "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'",
    "Referrer-Policy": "no-referrer",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
}


def _queue(settings: Settings, sessions: SessionFactory) -> JobQueue:
    if settings.vercel:
        scanner = partial(
            vercel_scan.scan_repository_named, settings.git_url, timeout=settings.scan_timeout
        )
        return BackgroundQueue(Worker(settings, sessions, repositories=scanner).run)
    if settings.redis_url:
        return RedisQueue(settings.redis_url, settings.scan_timeout)
    return ThreadQueue(Worker(settings, sessions).run)


def create_app(
    settings: Settings | None = None,
    *,
    sessions: SessionFactory | None = None,
    github: GitHub | None = None,
    queue: JobQueue | None = None,
    verifier: Verifier | None = None,
    explainer: Explainer | None = None,
) -> FastAPI:
    settings = (settings or Settings.from_env()).for_api()
    logs.setup(settings)
    sessions = sessions or make_session_factory(settings.database_url)
    docs = "/api/docs" if settings.development else None
    app = FastAPI(
        title="PenteFino",
        version=__version__,
        docs_url=docs,
        redoc_url=None,
        openapi_url="/api/openapi.json" if settings.development else None,
    )
    app.state.services = Services(
        settings=settings,
        sessions=sessions,
        github=github or GitHub(settings),
        queue=queue or _queue(settings, sessions),
        verifier=verifier or Verifier(),
        explainer=explainer or Explainer(),
        verifications=Gate(MAX_VERIFICATIONS),
    )

    @app.middleware("http")
    async def protect(
        request: Request, call_next: Callable[[Request], Awaitable[Response]]
    ) -> Response:
        response: Response
        origin = request.headers.get("origin")
        # Outro site não consegue mandar o cabeçalho próprio sem permissão de CORS, que não há.
        if request.method not in _SAFE_METHODS and (
            request.headers.get(CSRF_HEADER) != "1"
            or (origin is not None and origin != settings.origin)
        ):
            response = JSONResponse({"detail": "pedido recusado"}, 403)
        else:
            response = await call_next(request)
        for name, value in _HEADERS.items():
            if not (settings.development and request.url.path == "/api/docs"):
                response.headers.setdefault(name, value)
        return response

    @app.exception_handler(GitHubError)
    async def github_failed(request: Request, error: GitHubError) -> JSONResponse:
        return JSONResponse({"detail": str(error)}, error.status)

    @app.get("/api/health")
    def health() -> dict[str, str]:
        return {"status": "ok", "version": __version__}

    for module in (auth, account, repositories, sites, scans):
        app.include_router(module.router)
    return app
