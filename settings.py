"""Validated node configuration, loaded explicitly rather than during import."""

import os
import re
from collections.abc import Mapping
from ipaddress import IPv4Address, IPv4Interface
from pathlib import Path
from typing import Annotated, Self

from dotenv import load_dotenv
from pydantic import (
    AfterValidator,
    BaseModel,
    ConfigDict,
    Field,
    SecretStr,
    field_validator,
)

from networking import is_interface_name

Mtu = Annotated[int, Field(ge=576, le=9000)]


def interface_name(value: str) -> str:
    if not is_interface_name(value):
        raise ValueError("Expected a Linux interface name of at most 15 characters")
    return value


InterfaceName = Annotated[str, AfterValidator(interface_name)]


class NodeBinding(BaseModel):
    model_config = ConfigDict(
        frozen=True, extra="forbid", allow_inf_nan=False, hide_input_in_errors=True
    )

    interface: InterfaceName = "wg0"
    server_address: IPv4Interface = IPv4Interface("10.13.13.1/24")

    @field_validator("server_address")
    @classmethod
    def valid_network(cls, value: IPv4Interface) -> IPv4Interface:
        network = value.network
        if network.prefixlen < 16 or value.ip in (
            network.network_address,
            network.broadcast_address,
        ):
            raise ValueError("Expected a usable server address in an IPv4 /16–/30 pool")
        return value


class Settings(NodeBinding):
    api_token: SecretStr
    server_endpoint: str
    listen_port: int = Field(default=51820, ge=1, le=65535)
    mtu: Mtu = 1420
    client_mtu: Mtu | None = None
    mss_clamping: bool = True
    psk_default: bool = True
    data_dir: Path = Path("/config")
    dns: IPv4Address = IPv4Address("1.1.1.1")
    egress_interface: InterfaceName | None = None
    command_timeout: float = Field(default=5, gt=0, le=60)
    reconcile_interval: float = Field(default=5, gt=0, le=300)
    snapshot_ttl: float = Field(default=1, ge=0, le=30)
    telemetry_interval: float = Field(default=1, ge=0.1, le=30)

    @field_validator("api_token")
    @classmethod
    def token_required(cls, value: SecretStr) -> SecretStr:
        token = value.get_secret_value()
        if not token.strip() or token == "default_token_change_me":
            raise ValueError("API_TOKEN must be a nonempty, non-default secret")
        return value

    @property
    def pool_capacity(self) -> int:
        """Exclude the network address, broadcast address and server."""
        return self.server_address.network.num_addresses - 3

    @field_validator("client_mtu", mode="before")
    @classmethod
    def automatic_client_mtu(cls, value: object) -> object:
        if isinstance(value, str) and value.strip().lower() in ("", "auto"):
            return None
        return value

    @field_validator("server_endpoint")
    @classmethod
    def valid_endpoint(cls, value: str) -> str:
        host, separator, port = value.partition(":")
        if not separator:
            port = "51820"
        if (
            not host
            or len(host) > 253
            or any(
                re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?", label)
                is None
                for label in host.split(".")
            )
            or not port.isascii()
            or not port.isdecimal()
            or not 1 <= int(port) <= 65535
            or host.lower() == "vpn.example.com"
        ):
            raise ValueError(
                "SERVER_ENDPOINT must be a real IPv4 host or hostname:port"
            )
        # Numeric dotted hosts must be valid IPv4, rather than a mistyped address.
        if re.fullmatch(r"[0-9.]+", host):
            IPv4Address(host)
        return f"{host.lower()}:{int(port)}"

    @classmethod
    def load(cls) -> Self:
        load_dotenv()
        return cls.from_environment(os.environ)

    @classmethod
    def from_environment(cls, environment: Mapping[str, str]) -> Self:
        names = {
            "api_token": "API_TOKEN",
            "server_endpoint": "SERVER_ENDPOINT",
            "interface": "WG_INTERFACE",
            "server_address": "WG_SERVER_ADDRESS",
            "listen_port": "WG_LISTEN_PORT",
            "mtu": "WG_MTU",
            "client_mtu": "CLIENT_MTU",
            "mss_clamping": "WG_MSS_CLAMPING",
            "psk_default": "WG_PSK_DEFAULT",
            "data_dir": "WG_DATA_DIR",
            "dns": "CLIENT_DNS",
            "egress_interface": "WG_EGRESS_INTERFACE",
            "command_timeout": "WG_COMMAND_TIMEOUT",
            "reconcile_interval": "WG_RECONCILE_INTERVAL",
            "snapshot_ttl": "WG_SNAPSHOT_TTL",
            "telemetry_interval": "WG_TELEMETRY_INTERVAL",
        }
        return cls.model_validate(
            {
                field: environment[name]
                for field, name in names.items()
                if name in environment
            }
        )
