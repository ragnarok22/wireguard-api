"""Canonical peer metadata shared by HTTP input and SQLite inventory checks."""

from typing import Annotated

from pydantic import BaseModel, ConfigDict, Field, StringConstraints

_Text = Annotated[
    str,
    StringConstraints(
        strict=True, strip_whitespace=True, min_length=1, pattern=r"^[^\x00]+$"
    ),
]
_ShortText = Annotated[_Text, Field(max_length=128)]
_Description = Annotated[_Text, Field(max_length=1024)]


class PeerMetadata(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    name: _ShortText | None = Field(default=None, description="Device display name.")
    description: _Description | None = Field(
        default=None, description="Operator notes."
    )
    external_id: _ShortText | None = Field(
        default=None,
        description=(
            "Case-sensitive integration ID. Unique until cleared, replaced, "
            "or the peer's deletion is verified."
        ),
    )
