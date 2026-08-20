from __future__ import annotations

from mhal_bench.provenance import (
    child_path_hash,
    claims_hash,
    record_hash,
    root_path_hash,
    signing_payload_from_claims,
)
from tests.unit.provenance.helpers import child_record, root_record


def test_claims_root_path_and_record_hash_are_lower_hex() -> None:
    root = root_record()
    claims_digest = claims_hash(root)
    assert len(claims_digest) == 64
    assert claims_digest == claims_digest.lower()
    assert root.path_hash == root_path_hash(claims_digest)
    assert len(record_hash(root)) == 64


def test_child_path_hash_uses_parent_path_hash_and_child_claims() -> None:
    root = root_record()
    child = child_record(root)
    assert child.path_hash == child_path_hash(root.path_hash, claims_hash(child))
    assert child.parent_record_hash == record_hash(root)


def test_record_hash_includes_integrity_tag() -> None:
    root = root_record()
    changed_tag = root.model_copy(update={"integrity_tag": "f" * 64})
    assert record_hash(root) != record_hash(changed_tag)


def test_signing_payload_excludes_integrity_tag_and_includes_path_hash() -> None:
    root = root_record()
    payload = signing_payload_from_claims(root.to_claims(), root.path_hash)
    assert payload["path_hash"] == root.path_hash
    assert "integrity_tag" not in payload
