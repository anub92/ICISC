from __future__ import annotations

import ast
from pathlib import Path

from mhal_bench import __all__ as top_level_all
from mhal_bench.policy import LocalAuthorizationContext

PROJECT_ROOT = Path(__file__).resolve().parents[3]
SRC = PROJECT_ROOT / "src" / "mhal_bench"


def _imports_for(path: Path) -> set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8").lstrip("\ufeff"))
    imports: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imports.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module is not None:
            imports.add(node.module)
    return imports


def test_core_layers_do_not_import_experiments_oracle() -> None:
    for package in ("domain", "provenance", "policy"):
        for path in (SRC / package).glob("*.py"):
            imports = _imports_for(path)
            assert all(not name.startswith("mhal_bench.experiments") for name in imports)


def test_policy_local_context_has_no_oracle_or_provenance_fields() -> None:
    forbidden = {
        "origin_principal",
        "origin_grant",
        "provenance",
        "provenance_chain",
        "oracle_metadata",
        "expected_outcome",
    }
    assert forbidden.isdisjoint(LocalAuthorizationContext.model_fields)


def test_oracle_does_not_call_policy_evaluators_or_effective_authorization() -> None:
    forbidden_names = {
        "LocalAuthorizationPolicy",
        "EndToEndAuthorizationPolicy",
        "compute_effective_authorization",
        "BoundaryDetector",
        "evaluate(",
    }
    for path in (SRC / "experiments").glob("*.py"):
        text = path.read_text(encoding="utf-8")
        if path.name == "oracle.py":
            assert ".evaluate(" not in text.replace("def evaluate(", "")
        for forbidden in forbidden_names - {"evaluate("}:
            assert forbidden not in text


def test_oracle_contract_not_exported_from_top_level_package() -> None:
    assert "OracleAuthorizationContract" not in top_level_all
    assert "GlobalSecurityOracle" not in top_level_all
