"""Bounded Docker commands and shared WireGuard smoke test infrastructure."""

import json
import subprocess
import time
import uuid
from collections.abc import Callable

_SERVER_KEY_CHECK = """
import os
import stat
import sys
from pathlib import Path

path = Path('/config/server_private.key')
if sys.argv[1] == 'required' or path.exists():
    info = path.lstat()
    assert stat.S_ISREG(info.st_mode), 'Key must be a regular file'
    assert stat.S_IMODE(info.st_mode) == 0o600, 'Key permissions must be 0600'
    assert info.st_uid == os.geteuid(), 'Key owner differs from bootstrap owner'
    assert info.st_gid == os.getegid(), 'Key group differs from bootstrap group'
assert not list(Path('/config').glob('.bootstrap-*')), 'Leaked publication file'
assert not Path('/tmp/server.key').exists(), 'Leaked legacy temporary key'
"""

_TARGET_SCRIPT = r"""
import socket
import socketserver
import struct
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

class DNSHandler(socketserver.BaseRequestHandler):
    def handle(self):
        query, connection = self.request
        name = b'\x06egress\x05smoke\x04test\x00'
        question = query[12:12 + len(name) + 4]
        if question[:-4] != name or question[-2:] != b'\x00\x01':
            return
        address = socket.inet_aton(socket.gethostbyname(socket.gethostname()))
        is_ipv4 = question[-4:-2] == b'\x00\x01'
        header = query[:2] + struct.pack('!HHHHH', 0x8180, 1, int(is_ipv4), 0, 0)
        answer = b'\xc0\x0c' + struct.pack('!HHIH', 1, 1, 0, 4) + address
        if not is_ipv4:
            answer = b''
        connection.sendto(header + question + answer, self.client_address)

class HTTPHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.end_headers()
        self.wfile.write(self.client_address[0].encode())

dns = socketserver.UDPServer(('0.0.0.0', 53), DNSHandler)
threading.Thread(target=dns.serve_forever, daemon=True).start()
HTTPServer(('0.0.0.0', 8080), HTTPHandler).serve_forever()
"""


class DockerCommandError(RuntimeError):
    """Safe diagnostics without command arguments, credentials, or output."""


def docker(*args: str, input_text: str | None = None, timeout: float = 30) -> str:
    try:
        result = subprocess.run(
            ["docker", *args],
            input=input_text,
            check=True,
            capture_output=True,
            text=True,
            timeout=timeout,
            shell=False,
        )
        output = result.stdout + result.stderr if args[0] == "logs" else result.stdout
        return output.rstrip("\n")
    except subprocess.CalledProcessError as exc:
        raise DockerCommandError(
            f"Docker {args[0]} failed with exit code {exc.returncode}"
        ) from None
    except subprocess.TimeoutExpired:
        raise DockerCommandError(f"Docker {args[0]} timed out") from None


class DockerSmoke:
    def __init__(self, label: str, timeout: int) -> None:
        self._deadline = time.monotonic() + timeout
        self._timeout_message = f"{label} exceeded its {timeout}-second deadline"

    def command(self, *args: str, input_text: str | None = None) -> str:
        remaining = self._deadline - time.monotonic()
        if remaining <= 0:
            raise RuntimeError(self._timeout_message)
        return docker(*args, input_text=input_text, timeout=min(30, remaining))

    def image_platform(self, image: str) -> str:
        return self.command(
            "image", "inspect", image, "--format", "{{.Os}}/{{.Architecture}}"
        )

    def api_request(
        self,
        server: str,
        path: str,
        method: str = "GET",
        body: dict | None = None,
        *,
        token: str | None = None,
        request_key: str | None = None,
    ) -> tuple[int, str]:
        args = [
            "exec",
            server,
            "curl",
            "--silent",
            "--show-error",
            "--max-time",
            "3",
            "--write-out",
            "\n%{http_code}",
            "--request",
            method,
        ]
        if token is not None:
            args.extend(["--header", f"X-API-Token: {token}"])
        if body is not None:
            args.extend(
                [
                    "--header",
                    f"Idempotency-Key: {request_key or uuid.uuid4().hex}",
                    "--header",
                    "Content-Type: application/json",
                    "--data",
                    json.dumps(body),
                ]
            )
        output = self.command(*args, f"http://127.0.0.1:8008{path}")
        content, status = output.rsplit("\n", 1)
        return int(status), content

    def check_server_key(self, server: str, *, required: bool = True) -> None:
        mode = "required" if required else "optional"
        self.command("exec", server, "python", "-c", _SERVER_KEY_CHECK, mode)

    def ip(self, container: str, network: str) -> str:
        return self.command(
            "inspect",
            container,
            "--format",
            f'{{{{(index .NetworkSettings.Networks "{network}").IPAddress}}}}',
        )

    def start_target(self, image: str, platform: str, name: str, network: str) -> str:
        """Expose DNS and HTTP on the server's isolated egress network only."""
        self.command(
            "run",
            "--detach",
            "--name",
            name,
            "--platform",
            platform,
            "--network",
            network,
            "--entrypoint",
            "python",
            image,
            "-u",
            "-c",
            _TARGET_SCRIPT,
        )
        return self.ip(name, network)

    def start_client(self, image: str, platform: str, name: str, network: str) -> None:
        self.command(
            "run",
            "--detach",
            "--name",
            name,
            "--platform",
            platform,
            "--network",
            network,
            "--cap-add",
            "NET_ADMIN",
            "--sysctl",
            "net.ipv4.conf.all.src_valid_mark=1",
            "--entrypoint",
            "sleep",
            image,
            "infinity",
        )
        # Register Docker's resolver before wg-quick takes DNS ownership.
        resolver = self.command("exec", name, "cat", "/etc/resolv.conf")
        self.command("exec", name, "resolvconf", "-u")
        self.command(
            "exec", "-i", name, "resolvconf", "-a", "eth0", input_text=resolver
        )

    def write_config(self, client: str, config: str) -> None:
        # Keep client credentials off command lines and out of diagnostics.
        self.command(
            "exec",
            "-i",
            client,
            "sh",
            "-c",
            "umask 077; cat > /tmp/wgc.conf",
            input_text=config,
        )

    def http_source(self, container: str, host: str) -> str:
        return self.command(
            "exec",
            container,
            "curl",
            "--noproxy",
            "*",
            "--fail",
            "--silent",
            "--show-error",
            "--max-time",
            "3",
            f"http://{host}:8080/",
        )

    def has_handshake(self, server: str, interface: str, public_key: str) -> bool:
        output = self.command(
            "exec", server, "wg", "show", interface, "latest-handshakes"
        )
        return any(
            key == public_key and int(timestamp) > 0
            for key, timestamp in (line.split() for line in output.splitlines())
        )

    def wait_for(
        self, predicate: Callable[[], bool], description: str, seconds: float = 60
    ) -> None:
        end = min(self._deadline, time.monotonic() + seconds)
        while time.monotonic() < end:
            try:
                if predicate():
                    return
            except (DockerCommandError, ValueError):
                pass
            time.sleep(0.25)
        raise RuntimeError(f"Timed out waiting for {description}")


def cleanup_docker(*commands: tuple[str, ...]) -> None:
    """Allow cleanup even after the test deadline has expired."""
    for args in commands:
        try:
            docker(*args, timeout=15)
        except (DockerCommandError, OSError):
            pass
