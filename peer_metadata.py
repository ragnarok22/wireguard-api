"""Canonical peer metadata shared by HTTP input and SQLite inventory checks."""

from ipaddress import IPv4Address
from typing import Annotated

from pydantic import (
    AfterValidator,
    BaseModel,
    ConfigDict,
    Field,
    StrictStr,
    StringConstraints,
)

_Text = Annotated[
    str,
    StringConstraints(
        strict=True, strip_whitespace=True, min_length=1, pattern=r"^[^\x00]+$"
    ),
]
ShortText = Annotated[_Text, Field(max_length=128)]
_Description = Annotated[_Text, Field(max_length=1024)]


def _ipv4_dns(value: str) -> str:
    """Accept one IPv4 literal, never a hostname or config fragment."""
    return str(IPv4Address(value))


DnsAddress = Annotated[
    StrictStr, AfterValidator(_ipv4_dns), Field(json_schema_extra={"format": "ipv4"})
]


class PeerMetadata(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    name: ShortText | None = Field(default=None, description="Device display name.")
    description: _Description | None = Field(
        default=None, description="Operator notes."
    )
    external_id: ShortText | None = Field(
        default=None,
        description=(
            "Case-sensitive integration ID. Unique until cleared, replaced, "
            "or the peer's deletion is verified."
        ),
    )
    dns: DnsAddress | None = Field(
        default=None, description="IPv4 resolver override; null inherits CLIENT_DNS."
    )
