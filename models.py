"""Public contracts: only one-time client configurations carry secrets."""

from ipaddress import IPv4Address
from typing import Literal, Self
from uuid import UUID

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    StrictBool,
    StrictStr,
    field_validator,
    model_validator,
)

from keys import validate_nonzero_key
from peer_metadata import DnsAddress, PeerMetadata, ShortText
from storage import OperationRecord, PeerState
from wireguard import PeerStats


class PeerCreate(PeerMetadata):
    """Metadata is trimmed before length checks. Omitted or null fields start unset."""

    model_config = ConfigDict(
        json_schema_extra={
            "examples": [
                {
                    "key_mode": "generated",
                    "name": "Office laptop",
                    "description": "Assigned to IT",
                    "external_id": "asset-42",
                }
            ]
        }
    )

    key_mode: Literal["generated", "external"]
    public_key: StrictStr | None = None
    address: IPv4Address | None = None
    use_psk: StrictBool = Field(
        default=True, description="Omit to use WG_PSK_DEFAULT (normally true)."
    )

    @field_validator("address", mode="before")
    @classmethod
    def address_type(cls, value: object) -> object:
        if value is not None and not isinstance(value, (str, IPv4Address)):
            raise ValueError("Expected an IPv4 address string")
        return value

    @field_validator("public_key")
    @classmethod
    def valid_key(cls, value: str | None) -> str | None:
        return None if value is None else validate_nonzero_key(value)

    @model_validator(mode="after")
    def valid_mode(self) -> Self:
        if (self.key_mode == "external") != (self.public_key is not None):
            raise ValueError("external mode requires a key; generated mode forbids one")
        return self


class PeerPatch(PeerMetadata):
    """Send at least one field. Omit a field to keep it or send null to clear it.

    For example, `{"description": null}` clears just the notes.
    Strings are trimmed before length checks.
    """

    model_config = ConfigDict(
        json_schema_extra={
            "minProperties": 1,
            "examples": [{"name": "Travel laptop"}],
        }
    )

    @model_validator(mode="after")
    def require_edit(self) -> Self:
        if not self.model_fields_set:
            raise ValueError("Provide at least one metadata field")
        return self


class PeerView(BaseModel):
    id: str
    name: str | None
    description: str | None
    external_id: str | None
    dns: DnsAddress | None
    effective_dns: DnsAddress
    public_key: str
    address: str
    state: PeerState
    created_at: float
    applied: bool = Field(
        description=(
            "Verified WireGuard state: installed with the expected address and PSK "
            "when active, absent when suspended. False during transitions."
        )
    )
    psk_enabled: bool
    observation: PeerStats | None


class PeerListQuery(BaseModel):
    limit: int = Field(default=50, ge=1, le=100)
    after: UUID | None = Field(
        default=None, description="Exclusive UUID cursor. Repeat the same filters."
    )
    name: ShortText | None = Field(
        default=None,
        description="Literal substring, Unicode case-insensitive. % and _ are literal.",
    )
    external_id: ShortText | None = Field(
        default=None, description="Exact, case-sensitive integration ID."
    )
    address: IPv4Address | None = Field(
        default=None, description="Exact IPv4 address without a prefix length."
    )
    state: PeerState | None = Field(
        default=None, description="Exact public peer state, including transitions."
    )
    psk_enabled: StrictBool | None = Field(
        default=None, description="Desired PSK setting. Use lowercase true or false."
    )

    @field_validator("psk_enabled", mode="before")
    @classmethod
    def parse_psk_enabled(cls, value: object) -> object:
        if value == "true":
            return True
        if value == "false":
            return False
        return value


class PeerPage(BaseModel):
    items: list[PeerView]
    next_cursor: str | None


class CreateResult(BaseModel):
    peer: PeerView
    operation: OperationRecord
    private_key: str | None = Field(default=None, repr=False)
    client_config: str | None = Field(default=None, repr=False)
    replayed: bool = False


class ConfigTemplate(BaseModel):
    config: str


class PskPreparation(BaseModel):
    preparation_id: UUID
    client_config: str = Field(repr=False)


class PskActivation(BaseModel):
    model_config = ConfigDict(extra="forbid")

    preparation_id: UUID


class ServerView(BaseModel):
    public_key: str
    endpoint: str
    interface: str
    address: str
    pool: str
    capacity: int
    reserved: int
    available: int


class ErrorResponse(BaseModel):
    code: str
    detail: str


class SampleInfo(BaseModel):
    sampled_at: float
    age_seconds: float
    interval_seconds: float | None


class PeerCounts(BaseModel):
    registered: int
    active: int
    pending: int
    deleting: int
    suspending: int
    suspended: int
    resuming: int
    suspended_present: int = Field(
        description="Suspended peers unexpectedly present on the interface."
    )
    applied: int
    observed: int
    unmanaged: int


class HandshakeSummary(BaseModel):
    recent: int
    never: int
    latest_at: int | None
    window_seconds: int


class TrafficSummary(BaseModel):
    scope: Literal["current_interface"] = "current_interface"
    rx_bytes: int
    tx_bytes: int
    rx_bytes_per_second: float | None
    tx_bytes_per_second: float | None


class PeerUsageStats(BaseModel):
    """Sampled traffic from the server's perspective, accumulated for one UUID."""

    last_handshake_at: int | None
    last_seen_at: float | None
    rx_bytes_total: int
    tx_bytes_total: int
    rx_bytes_per_second: float | None
    tx_bytes_per_second: float | None
    recently_active: bool


class PoolSummary(BaseModel):
    network: str
    capacity: int
    reserved: int
    available: int


class VpnStats(BaseModel):
    version: str
    uptime_seconds: float
    sample: SampleInfo
    peers: PeerCounts
    handshakes: HandshakeSummary
    traffic: TrafficSummary
    pool: PoolSummary
    pending_operations: int


class CpuInfo(BaseModel):
    source: Literal["cgroup_v1", "cgroup_v2", "unavailable"]
    status: Literal["available", "warming_up", "unavailable"]
    capacity_cores: float | None
    total_usage_seconds: float | None
    used_cores: float | None
    usage_percent: float | None


class MemoryInfo(BaseModel):
    source: Literal["cgroup_v1", "cgroup_v2", "unavailable"]
    used_bytes: int | None
    limit_bytes: int | None
    capacity_bytes: int | None
    usage_percent: float | None


class DiskInfo(BaseModel):
    scope: Literal["data_filesystem"] = "data_filesystem"
    total_bytes: int
    used_bytes: int
    free_bytes: int
    usage_percent: float


class RuntimeInfo(BaseModel):
    os: str
    kernel: str
    architecture: str
    python_version: str
    api_version: str
    uptime_seconds: float


class SystemInfo(BaseModel):
    status: Literal["available", "partial"]
    resource_scope: Literal["current_cgroup"] = "current_cgroup"
    sample: SampleInfo
    cpu: CpuInfo
    memory: MemoryInfo
    disk: DiskInfo | None
    runtime: RuntimeInfo
