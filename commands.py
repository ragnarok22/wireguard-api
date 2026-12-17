"""Bounded subprocess execution for the bootstrap and WireGuard adapters."""

import subprocess


def run_command(
    args: list[str], *, timeout: float, input_text: str | None = None
) -> str:
    """Return stdout. Callers handle exit codes and sanitize command failures."""
    return subprocess.run(
        args,
        input=input_text,
        check=True,
        capture_output=True,
        text=True,
        timeout=timeout,
        shell=False,
    ).stdout
