"""Authenticated, versioned HTTP contracts over the peer service."""

import hmac
from collections.abc import Callable, Coroutine
from typing import Annotated, Any, override
from uuid import UUID

from fastapi import APIRouter, Depends, Header, HTTPException, Query, Request, Response
from fastapi.responses import JSONResponse
from fastapi.routing import APIRoute
from fastapi.security import APIKeyHeader

import errors
from models import (
    ConfigTemplate,
    CreateResult,
    ErrorResponse,
    PeerCreate,
    PeerListQuery,
    PeerPage,
    PeerPatch,
    PeerUsageStats,
    PeerView,
    PskActivation,
    PskPreparation,
    ServerView,
    SystemInfo,
    VpnStats,
)
from service import PeerService
from storage import OperationRecord
from telemetry import Telemetry

WindowSeconds = Annotated[int, Query(ge=1, le=3600)]


def _pending_headers(location: str) -> dict[str, str]:
    return {"Location": location, "Retry-After": "5"}


def _peer_change_response(peer: PeerView, response: Response) -> PeerView:
    if not peer.applied:
        response.status_code = 202
        response.headers.update(_pending_headers(f"/v1/peers/{peer.id}"))
    return peer


def _conflict_response(*conflicts: type[errors.ConflictError]) -> dict[str, object]:
    examples = {
        error.code: {"value": {"code": error.code, "detail": error.default_detail}}
        for error in conflicts
    }
    return {
        "model": ErrorResponse,
        "description": "Conflict. Use `code` to identify the cause.",
        "content": {"application/json": {"examples": examples}},
    }


def build_router(service: PeerService, telemetry: Telemetry) -> APIRouter:
    scheme = APIKeyHeader(name="X-API-Token", auto_error=False)

    def authenticate(token: str | None) -> None:
        if token is None:
            raise HTTPException(status_code=401, detail="API token required")
        if not hmac.compare_digest(
            token.encode(), service.settings.api_token.get_secret_value().encode()
        ):
            raise HTTPException(status_code=403, detail="Invalid authentication token")

    class AuthenticatedRoute(APIRoute):
        @override
        def get_route_handler(
            self,
        ) -> Callable[[Request], Coroutine[Any, Any, Response]]:
            handler = super().get_route_handler()

            async def authenticated(request: Request) -> Response:
                # FastAPI parses the body before resolving dependencies.
                authenticate(await scheme(request))
                return await handler(request)

            return authenticated

    router = APIRouter(
        prefix="/v1",
        route_class=AuthenticatedRoute,
        dependencies=[Depends(scheme)],  # Expose the security scheme in OpenAPI.
        responses={
            code: {"model": ErrorResponse} for code in (401, 403, 404, 409, 422, 503)
        },
    )

    @router.get("/peers", response_model=PeerPage, tags=["peers"])
    def list_peers(query: Annotated[PeerListQuery, Query()]) -> PeerPage:
        """Match all supplied filters before paging in ascending UUID order.

        Name and external ID are trimmed. Omit filters to list every peer.
        Pass `next_cursor` as `after` with the same filters for the next page.
        """
        return service.list(query)

    @router.post(
        "/peers",
        response_model=CreateResult,
        status_code=201,
        responses={
            200: {"model": CreateResult},
            202: {"model": CreateResult},
            409: _conflict_response(
                errors.AddressPoolExhaustedError,
                errors.AddressAlreadyReservedError,
                errors.PublicKeyAlreadyExistsError,
                errors.ExternalIdAlreadyReservedError,
                errors.IdempotencyKeyMismatchError,
                errors.IdempotencyPeerRevokedError,
            ),
        },
        tags=["peers"],
    )
    def create_peer(
        body: PeerCreate,
        request: Request,
        response: Response,
        idempotency_key: Annotated[
            str,
            Header(alias="Idempotency-Key", pattern=r"^[A-Za-z0-9_.:-]{1,128}$"),
        ],
    ) -> CreateResult:
        if request.query_params:
            raise errors.InputError("Peer creation does not accept query parameters")
        result = service.create(body, idempotency_key)
        response.headers["Cache-Control"] = "no-store"
        location = f"/v1/peers/{result.peer.id}"
        if result.operation.status == "pending":
            response.status_code = 202
            response.headers.update(_pending_headers(location))
        else:
            response.headers["Location"] = location
            if result.replayed:
                response.status_code = 200
        return result

    @router.get("/peers/{peer_id}", response_model=PeerView, tags=["peers"])
    def get_peer(peer_id: UUID) -> PeerView:
        return service.get(str(peer_id))

    @router.patch(
        "/peers/{peer_id}",
        response_model=PeerView,
        responses={
            409: _conflict_response(
                errors.ExternalIdAlreadyReservedError, errors.PeerDeletingError
            ),
        },
        tags=["peers"],
    )
    def patch_peer(peer_id: UUID, body: PeerPatch) -> PeerView:
        """Edit metadata without changing access. Deleting peers cannot be edited."""
        return service.patch(str(peer_id), body)

    access_responses: dict[int | str, dict[str, Any]] = {
        202: {
            "model": PeerView,
            "description": "Intent saved. Poll the peer at Location for verification.",
        },
        409: _conflict_response(
            errors.PeerCreationPendingError,
            errors.PeerDeletingError,
            errors.PskChangePendingError,
            errors.AccessChangePendingError,
        ),
    }

    @router.post(
        "/peers/{peer_id}/suspend",
        response_model=PeerView,
        responses=access_responses,
        tags=["peers"],
    )
    def suspend_peer(peer_id: UUID, response: Response) -> PeerView:
        """Suspend access while retaining the profile, reservation and usage.

        Repeat to retry or verify absence. Only `suspended` with `applied: true`
        confirms that the peer is off the interface.
        """
        return _peer_change_response(
            service.change_access(str(peer_id), suspend=True), response
        )

    @router.post(
        "/peers/{peer_id}/resume",
        response_model=PeerView,
        responses=access_responses,
        tags=["peers"],
    )
    def resume_peer(peer_id: UUID, response: Response) -> PeerView:
        """Restore the existing address, public key and PSK without issuing credentials.

        Repeat to retry or verify installation. Wait for `active` with `applied: true`.
        """
        return _peer_change_response(
            service.change_access(str(peer_id), suspend=False), response
        )

    @router.get(
        "/peers/{peer_id}/stats", response_model=PeerUsageStats, tags=["statistics"]
    )
    def peer_stats(
        peer_id: UUID,
        response: Response,
        activity_window_seconds: WindowSeconds = 180,
    ) -> PeerUsageStats:
        """Return totals and sampled rates. A handshake or RX marks activity."""
        response.headers["Cache-Control"] = "no-store"
        return telemetry.peer_stats(str(peer_id), activity_window_seconds)

    @router.delete(
        "/peers/{peer_id}",
        status_code=204,
        response_model=None,
        responses={202: {"model": OperationRecord}},
        tags=["peers"],
    )
    def delete_peer(peer_id: UUID) -> Response:
        operation = service.delete(str(peer_id))
        if operation.status == "pending":
            return JSONResponse(
                content=operation_to_json(operation),
                status_code=202,
                headers=_pending_headers(f"/v1/operations/{operation.id}"),
            )
        return Response(status_code=204)

    @router.get(
        "/peers/{peer_id}/config-template",
        response_model=ConfigTemplate,
        tags=["peers"],
    )
    def template(peer_id: UUID) -> ConfigTemplate:
        return ConfigTemplate(config=service.template(str(peer_id)))

    @router.post(
        "/peers/{peer_id}/psk/prepare",
        response_model=PskPreparation,
        responses={
            409: _conflict_response(
                errors.PeerNotActiveError,
                errors.PskAlreadyPreparedError,
                errors.PskAlreadyEnabledError,
                errors.PskChangePendingError,
            ),
        },
        tags=["peers"],
    )
    def prepare_psk(peer_id: UUID, response: Response) -> PskPreparation:
        """Return a one-time client configuration without changing the tunnel."""
        response.headers["Cache-Control"] = "no-store"
        return service.prepare_psk(str(peer_id))

    @router.put(
        "/peers/{peer_id}/psk",
        response_model=PeerView,
        responses={
            202: {"model": PeerView},
            409: _conflict_response(
                errors.PeerNotActiveError, errors.PskPreparationMismatchError
            ),
        },
        tags=["peers"],
    )
    def activate_psk(
        peer_id: UUID, body: PskActivation, response: Response
    ) -> PeerView:
        """Apply a previously prepared PSK. Poll the peer if pending."""
        return _peer_change_response(
            service.change_psk(str(peer_id), body.preparation_id), response
        )

    @router.delete(
        "/peers/{peer_id}/psk",
        response_model=PeerView,
        responses={
            202: {"model": PeerView},
            409: _conflict_response(errors.PeerNotActiveError),
        },
        tags=["peers"],
    )
    def disable_psk(peer_id: UUID, response: Response) -> PeerView:
        """Discard a preparation or remove the active PSK. Poll the peer if pending."""
        return _peer_change_response(service.change_psk(str(peer_id), None), response)

    @router.get("/server", response_model=ServerView, tags=["server"])
    def server() -> ServerView:
        return service.server()

    @router.get("/stats", response_model=VpnStats, tags=["statistics"])
    def stats(
        response: Response,
        handshake_window_seconds: WindowSeconds = 180,
    ) -> VpnStats:
        response.headers["Cache-Control"] = "no-store"
        return telemetry.stats(handshake_window_seconds)

    @router.get("/system", response_model=SystemInfo, tags=["statistics"])
    def system(response: Response) -> SystemInfo:
        response.headers["Cache-Control"] = "no-store"
        return telemetry.system()

    @router.get(
        "/operations/{operation_id}",
        response_model=OperationRecord,
        tags=["operations"],
    )
    def operation(operation_id: UUID) -> OperationRecord:
        return service.operation(str(operation_id))

    return router


def operation_to_json(operation: OperationRecord) -> dict[str, str | float | None]:
    # This explicit projection makes the error/secret boundary reviewable.
    return {
        "id": operation.id,
        "peer_id": operation.peer_id,
        "kind": operation.kind,
        "status": operation.status,
        "public_key": operation.public_key,
        "address": operation.address,
        "error": operation.error,
        "created_at": operation.created_at,
        "request_key": operation.request_key,
        "fingerprint": operation.fingerprint,
    }
