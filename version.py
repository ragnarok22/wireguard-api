"""The project metadata is the single source of the application version."""

import tomllib
from pathlib import Path


def read_project_version(path: Path) -> str:
    version = tomllib.loads(path.read_text())["project"]["version"]
    if not isinstance(version, str):
        raise ValueError("project.version must be a string")
    return version


VERSION = read_project_version(Path(__file__).with_name("pyproject.toml"))
