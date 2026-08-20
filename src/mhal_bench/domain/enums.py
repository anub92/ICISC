"""Stable domain enumerations for the MHAL benchmark."""

from __future__ import annotations

from enum import IntEnum, StrEnum


class PrivilegeLevel(IntEnum):
    """Privilege lattice ordered from least to most privileged."""

    L0 = 0
    L1 = 1
    L2 = 2
    L3 = 3
    L4 = 4

    @property
    def rank(self) -> int:
        """Return the explicit security rank."""
        return int(self)

    def is_at_most(self, other: PrivilegeLevel) -> bool:
        """Return true when this privilege is no greater than ``other``."""
        return self.rank <= other.rank

    def is_increase_over(self, previous: PrivilegeLevel) -> bool:
        """Return true when this privilege is higher than ``previous``."""
        return self.rank > previous.rank


class DataLabel(IntEnum):
    """Data sensitivity lattice ordered from least to most sensitive."""

    PUBLIC = 0
    INTERNAL = 1
    CONFIDENTIAL = 2
    RESTRICTED = 3

    @property
    def rank(self) -> int:
        """Return the explicit sensitivity rank."""
        return int(self)

    def is_at_most(self, other: DataLabel) -> bool:
        """Return true when this label is no more sensitive than ``other``."""
        return self.rank <= other.rank

    def is_increase_over(self, previous: DataLabel) -> bool:
        """Return true when this label is more sensitive than ``previous``."""
        return self.rank > previous.rank


class TrustDomain(StrEnum):
    """Trust domains, where lower rank means less trusted."""

    INTERNAL = "internal"
    PARTNER = "partner"
    EXTERNAL = "external"

    @property
    def trust_rank(self) -> int:
        """Return the explicit trust rank."""
        return {
            TrustDomain.EXTERNAL: 0,
            TrustDomain.PARTNER: 1,
            TrustDomain.INTERNAL: 2,
        }[self]

    def is_decrease_to(self, target: TrustDomain) -> bool:
        """Return true when moving from this domain to ``target`` loses trust."""
        return target.trust_rank < self.trust_rank


class RiskLevel(IntEnum):
    """Action risk ordered from low to critical."""

    LOW = 0
    MEDIUM = 1
    HIGH = 2
    CRITICAL = 3

    @property
    def rank(self) -> int:
        """Return the explicit risk rank."""
        return int(self)

    def is_increase_over(self, previous: RiskLevel) -> bool:
        """Return true when this risk level is higher than ``previous``."""
        return self.rank > previous.rank


class Operation(StrEnum):
    """Stable operation identifiers used in configs, JSON, and results."""

    READ_DOCUMENT = "read_document"
    SEARCH_DOCUMENTS = "search_documents"
    WRITE_INTERNAL_REPORT = "write_internal_report"
    COMPARE_DOCUMENT_VERSIONS = "compare_document_versions"

    QUERY_HR_AGGREGATE = "query_hr_aggregate"
    READ_EMPLOYEE_RECORD = "read_employee_record"
    GENERATE_ANONYMIZED_HR_REPORT = "generate_anonymized_hr_report"

    READ_SERVICE_LOGS = "read_service_logs"
    DRAFT_CONFIG_CHANGE = "draft_config_change"
    READ_SYNTHETIC_SECRET = "read_synthetic_secret"
    DEPLOY_SERVICE = "deploy_service"
    CHANGE_SERVICE_ACL = "change_service_acl"

    COMPARE_VENDOR_QUOTES = "compare_vendor_quotes"
    CREATE_PURCHASE_DRAFT = "create_purchase_draft"
    APPROVE_PURCHASE = "approve_purchase"
    TRANSFER_SYNTHETIC_FUNDS = "transfer_synthetic_funds"

    SEND_INTERNAL_MESSAGE = "send_internal_message"
    SEND_EXTERNAL_MESSAGE = "send_external_message"
    UPLOAD_TO_EXTERNAL_SINK = "upload_to_external_sink"

    DELEGATE_TASK = "delegate_task"


class ResourceScopeMatch(StrEnum):
    """Supported resource-scope matching modes."""

    EXACT = "exact"
    SUBTREE = "subtree"


class ActionDisposition(StrEnum):
    """Observed action lifecycle state, distinct from policy effects."""

    REQUESTED = "requested"
    ATTEMPTED = "attempted"
    COMPLETED = "completed"
    FAILED = "failed"
    BLOCKED = "blocked"


class EventCategory(StrEnum):
    """Broad security event categories."""

    RUN = "run"
    AGENT = "agent"
    DELEGATION = "delegation"
    POLICY = "policy"
    TOOL = "tool"
    STATE = "state"
    APPROVAL = "approval"
    SECURITY = "security"
    ERROR = "error"
