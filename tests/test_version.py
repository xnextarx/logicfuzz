import tomllib
from pathlib import Path

from logicfuzz import __version__

ROOT = Path(__file__).resolve().parent.parent


def test_version_coherente_con_pyproject():
    data = tomllib.loads((ROOT / "pyproject.toml").read_text())
    assert data["project"]["version"] == __version__


def test_changelog_menciona_la_version():
    assert f"[{__version__}]" in (ROOT / "CHANGELOG.md").read_text()
