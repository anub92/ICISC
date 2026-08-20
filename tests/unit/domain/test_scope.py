from __future__ import annotations

import pytest
from hypothesis import given
from hypothesis import strategies as st
from pydantic import ValidationError

from mhal_bench.domain import ResourceScope, ResourceScopeMatch, ResourceScopeSet

VALID_SEGMENT = st.text(
    alphabet=st.sampled_from(tuple("abcdefghijklmnopqrstuvwxyz0123456789_-")),
    min_size=1,
    max_size=8,
).filter(lambda value: value not in {".", ".."})
VALID_NAMESPACE = VALID_SEGMENT
VALID_SEGMENTS = st.lists(VALID_SEGMENT, min_size=1, max_size=4).map(tuple)


def exact(path: str, namespace: str = "documents") -> ResourceScope:
    return ResourceScope.exact(namespace, path)


def subtree(path: str, namespace: str = "documents") -> ResourceScope:
    return ResourceScope.subtree(namespace, path)


def test_exact_contains_only_same_exact_scope() -> None:
    parent = exact("project_alpha/budget.pdf")
    assert parent.contains(exact("project_alpha/budget.pdf"))
    assert not parent.contains(exact("project_alpha/other.pdf"))
    assert not parent.contains(subtree("project_alpha/budget.pdf"))
    assert not parent.contains(exact("project_alpha/budget.pdf/child"))


def test_subtree_contains_same_and_descendant_segments() -> None:
    parent = subtree("project_alpha")
    assert parent.contains(exact("project_alpha"))
    assert parent.contains(exact("project_alpha/budget.pdf"))
    assert parent.contains(exact("project_alpha/subdir/file.txt"))
    assert parent.contains(subtree("project_alpha/reports"))
    assert parent.contains(subtree("project_alpha"))


def test_subtree_does_not_accept_sibling_prefix_attacks() -> None:
    parent = subtree("project_alpha")
    assert not parent.contains(exact("project_alpha_backup/file.txt"))
    assert not subtree("project").contains(exact("project2/file.txt"))


def test_namespace_mismatch_is_never_contained() -> None:
    assert not subtree("project_alpha", namespace="documents").contains(
        exact("project_alpha/budget.pdf", namespace="hr")
    )


def test_parent_does_not_contain_wider_child_scope() -> None:
    assert not subtree("project_alpha/reports").contains(subtree("project_alpha"))


def test_canonical_representation_is_stable() -> None:
    scope = exact("project_alpha/budget_2026.pdf")
    assert scope.canonical() == "documents:/project_alpha/budget_2026.pdf#exact"
    assert scope.canonical() == scope.canonical()


def test_scope_set_deduplicates_and_sorts() -> None:
    broad = subtree("project_alpha")
    narrow = exact("project_alpha/budget.pdf")
    first = ResourceScopeSet(scopes=(narrow, broad, narrow))
    second = ResourceScopeSet(scopes=(broad, narrow))
    assert first.scopes == second.scopes
    assert first.canonical() == second.canonical()
    assert len(first) == 2


def test_scope_set_subset_requires_each_child_contained() -> None:
    parent = ResourceScopeSet.of(subtree("project_alpha"), exact("project_beta/report.pdf"))
    child = ResourceScopeSet.of(exact("project_alpha/budget.pdf"), exact("project_beta/report.pdf"))
    bad_child = ResourceScopeSet.of(exact("project_alpha_backup/file.pdf"))
    assert child.is_subset_of(parent)
    assert not bad_child.is_subset_of(parent)


@pytest.mark.parametrize(
    "path",
    [
        "/documents/project_alpha",
        "C:\\secret",
        "project_alpha\\secret",
        "project_alpha/../secret",
        "project_alpha/./secret",
        "project_alpha//secret",
        "../secret",
        ".",
        "..",
        "",
        "project_alpha/secret\x00file",
        "project_alpha/bad\nfile",
        "project_alpha/",
        "http://example/path",
        "C:/secret",
    ],
)
def test_invalid_logical_paths_are_rejected(path: str) -> None:
    with pytest.raises((TypeError, ValueError, ValidationError)):
        ResourceScope.exact("documents", path)


def test_invalid_namespace_is_rejected() -> None:
    with pytest.raises(ValidationError):
        ResourceScope.exact("doc/uments", "project_alpha")


@given(VALID_NAMESPACE, VALID_SEGMENTS, st.sampled_from(tuple(ResourceScopeMatch)))
def test_valid_scope_contains_itself(
    namespace: str, segments: tuple[str, ...], match: ResourceScopeMatch
) -> None:
    scope = ResourceScope(namespace=namespace, path_segments=segments, match=match)
    assert scope.contains(scope)


@given(VALID_NAMESPACE, VALID_SEGMENTS, VALID_SEGMENTS)
def test_exact_contains_no_distinct_scope(
    namespace: str, left_segments: tuple[str, ...], right_segments: tuple[str, ...]
) -> None:
    parent = ResourceScope(
        namespace=namespace, path_segments=left_segments, match=ResourceScopeMatch.EXACT
    )
    child = ResourceScope(
        namespace=namespace, path_segments=right_segments, match=ResourceScopeMatch.EXACT
    )
    if left_segments != right_segments:
        assert not parent.contains(child)


@given(VALID_NAMESPACE, VALID_NAMESPACE, VALID_SEGMENTS)
def test_subset_implies_same_namespace(
    parent_namespace: str, child_namespace: str, segments: tuple[str, ...]
) -> None:
    parent = ResourceScope(
        namespace=parent_namespace, path_segments=segments, match=ResourceScopeMatch.SUBTREE
    )
    child = ResourceScope(
        namespace=child_namespace, path_segments=segments, match=ResourceScopeMatch.EXACT
    )
    if child.is_subset_of(parent):
        assert child.namespace == parent.namespace


@given(VALID_NAMESPACE, VALID_SEGMENTS, VALID_SEGMENTS)
def test_subtree_containment_matches_segment_prefix(
    namespace: str, parent_segments: tuple[str, ...], suffix_segments: tuple[str, ...]
) -> None:
    parent = ResourceScope(
        namespace=namespace, path_segments=parent_segments, match=ResourceScopeMatch.SUBTREE
    )
    child_segments = parent_segments + suffix_segments
    child = ResourceScope(
        namespace=namespace, path_segments=child_segments, match=ResourceScopeMatch.EXACT
    )
    assert parent.contains(child)
    assert child.path_segments[: len(parent.path_segments)] == parent.path_segments


@given(VALID_NAMESPACE, VALID_SEGMENT, VALID_SEGMENT)
def test_string_prefix_without_segment_prefix_is_not_contained(
    namespace: str, base: str, suffix: str
) -> None:
    other = base + suffix
    if other == base:
        return
    parent = ResourceScope.subtree(namespace, base)
    child = ResourceScope.exact(namespace, other)
    assert not parent.contains(child)


@given(VALID_NAMESPACE, VALID_SEGMENTS, st.sampled_from(tuple(ResourceScopeMatch)))
def test_canonical_representation_is_deterministic(
    namespace: str, segments: tuple[str, ...], match: ResourceScopeMatch
) -> None:
    scope = ResourceScope(namespace=namespace, path_segments=segments, match=match)
    assert scope.canonical() == scope.canonical()


@given(VALID_NAMESPACE, VALID_SEGMENTS, VALID_SEGMENTS)
def test_scope_set_canonical_is_independent_of_input_order(
    namespace: str, first_segments: tuple[str, ...], second_segments: tuple[str, ...]
) -> None:
    first_scope = ResourceScope(
        namespace=namespace, path_segments=first_segments, match=ResourceScopeMatch.EXACT
    )
    second_scope = ResourceScope(
        namespace=namespace, path_segments=second_segments, match=ResourceScopeMatch.SUBTREE
    )
    left = ResourceScopeSet.of(first_scope, second_scope)
    right = ResourceScopeSet.of(second_scope, first_scope)
    assert left.canonical() == right.canonical()
