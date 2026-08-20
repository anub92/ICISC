from __future__ import annotations

from mhal_bench.policy import PolicyEffect, PolicyReasonCode
from mhal_bench.provenance import InMemoryReplayRegistry
from tests.unit.policy.helpers import BASE_TIME, e2e_context, e2e_policy, employee_root, verifier


def test_invalid_provenance_denies_and_does_not_consume_replay_registry() -> None:
    root = employee_root()
    tampered = root.model_copy(update={"integrity_tag": "f" * 64})
    registry = InMemoryReplayRegistry()
    decision = e2e_policy().evaluate(e2e_context(chain=(tampered,)))
    assert decision.effect is PolicyEffect.DENY
    assert PolicyReasonCode.PROVENANCE_INVALID in decision.reason_codes
    assert not decision.effective_authorization.verified
    assert len(registry) == 0
    assert not verifier().verify_and_consume(tampered, registry, now=BASE_TIME).ok
    assert len(registry) == 0
