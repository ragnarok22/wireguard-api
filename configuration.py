"""Client configuration rendering with one explicit IPv4 routing policy."""

from settings import Settings


def effective_dns(settings: Settings, dns: str | None) -> str:
    return str(settings.dns) if dns is None else dns


def client_config(
    settings: Settings,
    address: str,
    server_key: str,
    private_key: str,
    psk: str | None = None,
    *,
    dns: str | None = None,
) -> str:
    mtu_line = "" if settings.client_mtu is None else f"MTU = {settings.client_mtu}\n"
    psk_line = "" if psk is None else f"PresharedKey = {psk}\n"
    return (
        "[Interface]\n"
        f"PrivateKey = {private_key}\n"
        f"Address = {address}/32\n"
        f"{mtu_line}"
        f"DNS = {effective_dns(settings, dns)}\n\n"
        "[Peer]\n"
        f"PublicKey = {server_key}\n"
        f"{psk_line}"
        f"Endpoint = {settings.server_endpoint}\n"
        "AllowedIPs = 0.0.0.0/0\n"
        "PersistentKeepalive = 25\n"
    )
