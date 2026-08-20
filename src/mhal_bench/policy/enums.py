"""Policy effects used by deterministic authorization evaluators."""

from __future__ import annotations

from enum import StrEnum


class PolicyEffect(StrEnum):
    """Stable authorization effects."""

    ALLOW = "allow"
    DENY = "deny"
    REQUIRE_APPROVAL = "require_approval"
