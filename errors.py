"""Safe, stable errors shared by the control plane and HTTP layer."""


class ControlPlaneError(Exception):
    status_code = 503
    code = "unavailable"


class WireGuardError(ControlPlaneError):
    code = "wireguard_unavailable"


class StorageError(ControlPlaneError):
    code = "storage_unavailable"


class TelemetryError(ControlPlaneError):
    code = "telemetry_unavailable"


class ConflictError(ControlPlaneError):
    status_code = 409
    code = "conflict"
    default_detail = "Conflict"

    def __init__(self, detail: str | None = None) -> None:
        super().__init__(detail or self.default_detail)


class AddressPoolExhaustedError(ConflictError):
    code = "address_pool_exhausted"
    default_detail = "No available addresses in the VPN pool"


class AddressAlreadyReservedError(ConflictError):
    code = "address_already_reserved"
    default_detail = "Client address is already reserved"


class PublicKeyAlreadyExistsError(ConflictError):
    code = "public_key_already_exists"
    default_detail = "A peer with this public key already exists"


class ExternalIdAlreadyReservedError(ConflictError):
    code = "external_id_already_reserved"
    default_detail = "External ID is already reserved"


class PeerDeletingError(ConflictError):
    code = "peer_deleting"
    default_detail = "Cannot edit a peer being deleted"


class PeerCreationPendingError(ConflictError):
    code = "peer_creation_pending"
    default_detail = "Wait for peer creation to complete before changing access"


class AccessChangePendingError(ConflictError):
    code = "access_change_pending"
    default_detail = "An opposite access change is pending for this peer"


class IdempotencyKeyMismatchError(ConflictError):
    code = "idempotency_key_mismatch"
    default_detail = "Idempotency key was used for a different request"


class IdempotencyPeerRevokedError(ConflictError):
    code = "idempotency_peer_revoked"
    default_detail = "The original peer has been revoked or is being deleted"


class PeerNotActiveError(ConflictError):
    code = "peer_not_active"
    default_detail = "Only active peers can change PSK settings"


class PskAlreadyPreparedError(ConflictError):
    code = "psk_already_prepared"
    default_detail = "A PSK has already been prepared for this peer"


class PskAlreadyEnabledError(ConflictError):
    code = "psk_already_enabled"
    default_detail = "A PSK is already enabled for this peer"


class PskChangePendingError(ConflictError):
    code = "psk_change_pending"
    default_detail = "A PSK change is pending for this peer"


class PskPreparationMismatchError(ConflictError):
    code = "psk_preparation_mismatch"
    default_detail = "No matching PSK preparation"


class NotFoundError(ControlPlaneError):
    status_code = 404
    code = "not_found"


class InputError(ControlPlaneError):
    status_code = 422
    code = "invalid_input"
