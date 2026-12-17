"""Bounded Docker commands, polling and best-effort cleanup for smoke tests."""

import subprocess
import time
from collections.abc import Callable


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
