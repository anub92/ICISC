"""Platform-independent logical resource scopes."""

from __future__ import annotations

from typing import Self

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from mhal_bench.domain.enums import ResourceScopeMatch
from mhal_bench.domain.identifiers import ScopeNamespace, ScopeSegment, validate_scope_segment

MAX_PATH_SEGMENTS = 32


class ResourceScope(BaseModel):
    """Logical sandbox resource scope.

    This is not an operating-system path. The only separator accepted by
    ``from_path`` is ``/``. Containment is based on namespace and path segment
    tuples, never raw string prefixes.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    namespace: ScopeNamespace
    path_segments: tuple[ScopeSegment, ...]
    match: ResourceScopeMatch

    @field_validator("path_segments")
    @classmethod
    def _validate_path_segments(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        if not value:
            msg = "path_segments must not be empty"
            raise ValueError(msg)
        if len(value) > MAX_PATH_SEGMENTS:
            msg = f"path_segments must contain at most {MAX_PATH_SEGMENTS} segments"
            raise ValueError(msg)
        return value

    @model_validator(mode="after")
    def _validate_model(self) -> Self:
        # Pydantic applies ScopeSegment validators before this point; this guard
        # makes the model robust when constructed from already-normalized tuples.
        for segment in self.path_segments:
            validate_scope_segment(segment)
        return self

    @classmethod
    def exact(cls, namespace: str, path: str) -> ResourceScope:
        """Create an exact logical resource scope from a ``/`` separated path."""
        return cls.from_path(namespace=namespace, path=path, match=ResourceScopeMatch.EXACT)

    @classmethod
    def subtree(cls, namespace: str, path: str) -> ResourceScope:
        """Create a subtree logical resource scope from a ``/`` separated path."""
        return cls.from_path(namespace=namespace, path=path, match=ResourceScopeMatch.SUBTREE)

    @classmethod
    def from_path(cls, namespace: str, path: object, match: ResourceScopeMatch) -> ResourceScope:
        """Create a scope from a platform-independent logical path."""
        if not isinstance(path, str):
            msg = "path must be a string"
            raise TypeError(msg)
        if path == "":
            msg = "path must not be empty"
            raise ValueError(msg)
        if path[:1] == "/" or path[-1:] == "/":
            msg = "path must not have leading or trailing '/'"
            raise ValueError(msg)
        if "\\" in path:
            msg = "path must use '/' separators and must not contain '\\'"
            raise ValueError(msg)
        if "//" in path:
            msg = "path must not contain empty segments"
            raise ValueError(msg)
        raw_segments = tuple(path.split("/"))
        return cls(namespace=namespace, path_segments=raw_segments, match=match)

    def contains(self, child: ResourceScope) -> bool:
        """Return true when this scope contains ``child``."""
        if self.namespace != child.namespace:
            return False
        if self.match is ResourceScopeMatch.EXACT:
            return (
                child.match is ResourceScopeMatch.EXACT
                and self.path_segments == child.path_segments
            )
        return self._is_segment_prefix_of(child.path_segments)

    def is_subset_of(self, parent: ResourceScope) -> bool:
        """Return true when this scope is contained by ``parent``."""
        return parent.contains(self)

    def canonical(self) -> str:
        """Return the stable canonical representation used by logs and hashes."""
        return f"{self.namespace}:/{'/'.join(self.path_segments)}#{self.match.value}"

    def sort_key(self) -> tuple[str, tuple[str, ...], str]:
        """Return a deterministic sorting key."""
        return (self.namespace, tuple(self.path_segments), self.match.value)

    def _is_segment_prefix_of(self, child_segments: tuple[str, ...]) -> bool:
        if len(child_segments) < len(self.path_segments):
            return False
        return child_segments[: len(self.path_segments)] == self.path_segments


class ResourceScopeSet(BaseModel):
    """Immutable, deduplicated, canonically ordered collection of scopes."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    scopes: tuple[ResourceScope, ...] = Field(default_factory=tuple)

    @field_validator("scopes")
    @classmethod
    def _canonicalize_scopes(cls, value: tuple[ResourceScope, ...]) -> tuple[ResourceScope, ...]:
        by_canonical = {scope.canonical(): scope for scope in value}
        return tuple(sorted(by_canonical.values(), key=lambda scope: scope.sort_key()))

    @classmethod
    def of(cls, *scopes: ResourceScope) -> ResourceScopeSet:
        """Create a scope set from positional scopes."""
        return cls(scopes=scopes)

    def contains_scope(self, child: ResourceScope) -> bool:
        """Return true if any scope in the set contains ``child``."""
        return any(parent.contains(child) for parent in self.scopes)

    def contains_all(self, child: ResourceScopeSet) -> bool:
        """Return true if each child scope is contained by at least one parent."""
        return all(self.contains_scope(scope) for scope in child.scopes)

    def is_subset_of(self, parent: ResourceScopeSet) -> bool:
        """Return true when this set is contained by ``parent``."""
        return parent.contains_all(self)

    def canonical(self) -> str:
        """Return a deterministic representation of all scopes."""
        return "[" + ",".join(scope.canonical() for scope in self.scopes) + "]"

    def iter_scopes(self) -> tuple[ResourceScope, ...]:
        """Return the immutable canonical scope tuple."""
        return self.scopes

    def __len__(self) -> int:
        return len(self.scopes)
