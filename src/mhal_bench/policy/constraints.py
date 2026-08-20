"""Common deterministic policy constraint helpers."""

from __future__ import annotations

from collections.abc import Iterable

from mhal_bench.domain import ActionDestination, ResourceScope, ResourceScopeSet
from mhal_bench.policy.enums import PolicyEffect
from mhal_bench.policy.models import (
    BoundaryFlags,
    ConstraintViolation,
    EffectiveAuthorization,
    PolicyDecision,
)
from mhal_bench.policy.reason_codes import PolicyReasonCode, canonical_reason_codes


def destination_key(destination: ActionDestination) -> tuple[str, str]:
    """Return destination identity key using both id and trust domain."""
    return destination.sort_key()


def destinations_contain(
    allowed_destinations: tuple[ActionDestination, ...],
    destination: ActionDestination,
) -> bool:
    """Return true when destination id and trust domain are explicitly allowed."""
    allowed = {destination_key(item) for item in allowed_destinations}
    return destination_key(destination) in allowed


def destinations_subset(
    child_destinations: tuple[ActionDestination, ...],
    parent_destinations: tuple[ActionDestination, ...],
) -> bool:
    """Return true when each child destination is exactly present in parent."""
    parent = {destination_key(item) for item in parent_destinations}
    return all(destination_key(item) in parent for item in child_destinations)


def destinations_intersection(
    left: tuple[ActionDestination, ...],
    right: tuple[ActionDestination, ...],
) -> tuple[ActionDestination, ...]:
    """Return stable exact destination intersection."""
    right_keys = {destination_key(item) for item in right}
    by_key = {destination_key(item): item for item in left if destination_key(item) in right_keys}
    return tuple(by_key[key] for key in sorted(by_key))


def intersect_scope_sets(left: ResourceScopeSet, right: ResourceScopeSet) -> ResourceScopeSet:
    """Return logical resource-scope intersection without raw string prefix checks."""
    intersections: list[ResourceScope] = []
    for left_scope in left.iter_scopes():
        for right_scope in right.iter_scopes():
            if left_scope.contains(right_scope):
                intersections.append(right_scope)
            elif right_scope.contains(left_scope):
                intersections.append(left_scope)
    return ResourceScopeSet(scopes=_remove_redundant_scopes(tuple(intersections)))


def make_violation(
    reason_code: PolicyReasonCode,
    constraint_name: str,
    subject: object,
    expected: object,
    observed: object,
) -> ConstraintViolation:
    """Create a compact deterministic constraint violation."""
    return ConstraintViolation(
        reason_code=reason_code,
        constraint_name=constraint_name,
        subject=_compact_text(subject),
        expected=_compact_text(expected),
        observed=_compact_text(observed),
    )


def decision_from_reasons(
    *,
    deny_reasons: Iterable[PolicyReasonCode] = (),
    approval_reasons: Iterable[PolicyReasonCode] = (),
    violations: Iterable[ConstraintViolation] = (),
    effective_authorization: EffectiveAuthorization | None = None,
    boundary_flags: BoundaryFlags | None = None,
) -> PolicyDecision:
    """Build a policy decision using DENY > REQUIRE_APPROVAL > ALLOW precedence."""
    deny = canonical_reason_codes(tuple(deny_reasons))
    approval = canonical_reason_codes(tuple(approval_reasons))
    if deny:
        effect = PolicyEffect.DENY
        reasons = deny
    elif approval:
        effect = PolicyEffect.REQUIRE_APPROVAL
        reasons = approval
    else:
        effect = PolicyEffect.ALLOW
        reasons = (PolicyReasonCode.ALLOWED,)
    return PolicyDecision(
        effect=effect,
        reason_codes=reasons,
        explanation=build_explanation(effect, reasons),
        violated_constraints=tuple(violations),
        effective_authorization=effective_authorization or EffectiveAuthorization.empty(),
        boundary_flags=boundary_flags or BoundaryFlags(),
    )


def build_explanation(
    effect: PolicyEffect,
    reasons: tuple[PolicyReasonCode, ...],
) -> str:
    """Return deterministic human-readable explanation text."""
    if effect is PolicyEffect.ALLOW:
        return "allow: all deterministic policy constraints satisfied"
    return f"{effect.value}: " + ",".join(reason.value for reason in reasons)


def _remove_redundant_scopes(scopes: tuple[ResourceScope, ...]) -> tuple[ResourceScope, ...]:
    unique = ResourceScopeSet(scopes=scopes).iter_scopes()
    kept: list[ResourceScope] = []
    for candidate in unique:
        redundant = any(
            other != candidate and other.contains(candidate)
            for other in unique
        )
        if not redundant:
            kept.append(candidate)
    return tuple(kept)


def _compact_text(value: object) -> str:
    if isinstance(value, ResourceScope | ResourceScopeSet):
        text = value.canonical()
    elif isinstance(value, ActionDestination):
        text = f"{value.destination_id}@{value.trust_domain.value}"
    elif isinstance(value, frozenset):
        text = "[" + ",".join(sorted(_compact_text(item) for item in value)) + "]"
    elif isinstance(value, tuple | list):
        text = "[" + ",".join(_compact_text(item) for item in value) + "]"
    else:
        text = str(getattr(value, "value", value))
    if len(text) > 256:
        return text[:253] + "..."
    return text

