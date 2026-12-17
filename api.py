"""Application composition. Run with ``uvicorn api:create_app --factory``."""

import asyncio
import logging
from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse, Response
from prometheus_client import CONTENT_TYPE_LATEST
from starlette.concurrency import run_in_threadpool
from starlette.exceptions import HTTPException

from bootstrap import bootstrap
from errors import ControlPlaneError
from health import ReadinessStatus, readiness
from metrics import Metrics, MetricsMiddleware
from models import ErrorResponse
from routes import build_router
from service import PeerService
from settings import Settings
from storage import Store
from storage_lock import directory_lock
from telemetry import Telemetry
from version import VERSION
from wireguard import WireGuard

logger = logging.getLogger(__name__)


async def reconciliation_loop(service: PeerService, stop: asyncio.Event) -> None:
    while not stop.is_set():
        try:
            await asyncio.wait_for(
                stop.wait(), timeout=service.settings.reconcile_interval
            )
        except TimeoutError:
            try:
                await run_in_threadpool(service.reconcile)
            except ControlPlaneError:
                logger.warning("WireGuard reconciliation will be retried")


def create_node() -> FastAPI:
    """Container entry point; direct ASGI users supply an existing interface."""
    return create_app(bootstrap_network=True)


def create_app(
    settings: Settings | None = None,
    service: PeerService | None = None,
    telemetry: Telemetry | None = None,
    *,
    bootstrap_network: bool = False,
) -> FastAPI:
    configured = settings or (
        service.settings if service is not None else Settings.load()
    )
    if service is None:
        service = PeerService(
            configured,
            Store(
                configured.data_dir / "peers.sqlite3",
                configured.interface,
                str(configured.server_address),
                configured.data_dir / "peers.json",
            ),
            WireGuard(configured.interface, configured.command_timeout),
        )
    node = service
    collector = Metrics(configured.interface)
    sampler = telemetry or Telemetry(node)

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncGenerator[None]:
        configured.data_dir.mkdir(parents=True, exist_ok=True)
        with directory_lock(configured.data_dir):
            if bootstrap_network:
                await run_in_threadpool(bootstrap, configured)
            async with running():
                yield

    @asynccontextmanager
    async def running() -> AsyncGenerator[None]:
        await run_in_threadpool(node.initialize)
        await run_in_threadpool(sampler.sample_system)
        await run_in_threadpool(sampler.sample_vpn)
        stop = asyncio.Event()
        task = asyncio.create_task(reconciliation_loop(node, stop))
        sampling_tasks = [
            asyncio.create_task(sampler.loop(component, stop))
            for component in ("vpn", "system")
        ]
        try:
            yield
        finally:
            stop.set()
            await task
            await asyncio.gather(*sampling_tasks)
            # Best effort: capture traffic since the last tick on a clean stop.
            await run_in_threadpool(sampler.sample_vpn)

    app = FastAPI(title="WireGuard API", version=VERSION, lifespan=lifespan)
    app.state.service = node
    app.state.metrics = collector
    app.state.telemetry = sampler
    app.add_middleware(MetricsMiddleware, metrics=collector)
    app.include_router(build_router(node, sampler))

    @app.exception_handler(ControlPlaneError)
    async def control_error(request: Request, exc: ControlPlaneError) -> JSONResponse:
        return JSONResponse(
            status_code=exc.status_code,
            content={"code": exc.code, "detail": str(exc)},
        )

    @app.exception_handler(HTTPException)
    async def http_error(request: Request, exc: HTTPException) -> JSONResponse:
        return JSONResponse(
            status_code=exc.status_code,
            content={"code": "http_error", "detail": str(exc.detail)},
            headers=exc.headers,
        )

    @app.exception_handler(RequestValidationError)
    async def validation_error(
        request: Request, exc: RequestValidationError
    ) -> JSONResponse:
        # Validation payloads can contain submitted credentials. Publish locations,
        # never echo values or the body, and keep the public error schema stable.
        locations = ", ".join(
            ".".join(map(str, error["loc"])) for error in exc.errors()
        )
        return JSONResponse(
            status_code=422,
            content={
                "code": "invalid_input",
                "detail": f"Invalid request: {locations}",
            },
        )

    @app.exception_handler(Exception)
    async def unexpected_error(request: Request, exc: Exception) -> JSONResponse:
        logger.error("Unhandled control-plane error (%s)", type(exc).__name__)
        return JSONResponse(
            status_code=500,
            content={"code": "internal_error", "detail": "Internal Server Error"},
        )

    @app.get("/livez", tags=["monitoring"])
    async def live() -> dict[str, str]:
        return {"status": "alive", "version": VERSION}

    @app.get(
        "/readyz",
        response_model=ReadinessStatus,
        responses={503: {"model": ReadinessStatus}},
        tags=["monitoring"],
    )
    def ready(response: Response) -> ReadinessStatus:
        result = readiness(node)
        response.status_code = 200 if result.status == "ready" else 503
        return result

    @app.get(
        "/metrics", response_class=Response, responses={503: {"model": ErrorResponse}}
    )
    def metrics() -> Response:
        try:
            snapshot = node.snapshot()
            pending = node.store.pending_count()
        except ControlPlaneError:
            snapshot = None
            pending = -1
        return Response(
            content=collector.render(snapshot, pending),
            headers={"Content-Type": CONTENT_TYPE_LATEST},
        )

    return app
