from __future__ import annotations

import mhal_bench
from mhal_bench.cli import app


def test_package_imports() -> None:
    assert mhal_bench.__version__ == "0.1.0"


def test_cli_imports() -> None:
    assert app.info.name == "mhal"
