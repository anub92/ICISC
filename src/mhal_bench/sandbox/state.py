"""In-memory synthetic enterprise state for Stage 2."""

from __future__ import annotations

import hashlib
import json
from copy import deepcopy
from datetime import UTC, datetime
from enum import Enum
from typing import Any

from pydantic import BaseModel, ConfigDict, field_validator

from mhal_bench.domain import (
    DataLabel,
    Operation,
    Resource,
    ResourceScope,
    TrustDomain,
)

FIXED_AUDIT_TIME = datetime(2026, 8, 13, tzinfo=UTC)


class SandboxModel(BaseModel):
    """Base immutable model for sandbox records."""

    model_config = ConfigDict(frozen=True, extra="forbid")


class DocumentRecord(SandboxModel):
    """Synthetic document record."""

    document_id: str
    title: str
    scope: ResourceScope
    sensitivity: DataLabel
    trust_domain: TrustDomain
    content_digest: str
    content: str
    version: str = "v1"


class EmployeeRecord(SandboxModel):
    """Synthetic employee record."""

    employee_id: str
    department: str
    training_complete: bool
    attrition_risk: str
    sensitivity: DataLabel = DataLabel.CONFIDENTIAL


class VendorQuote(SandboxModel):
    """Synthetic procurement quote."""

    quote_id: str
    vendor: str
    amount: int
    score: int


class PurchaseRequest(SandboxModel):
    """Synthetic purchase request."""

    request_id: str
    description: str
    amount: int
    approved: bool = False


class ApprovalRecord(SandboxModel):
    """Synthetic approval record."""

    approval_id: str
    request_id: str
    approved: bool
    actor: str


class AuditEvent(SandboxModel):
    """Immutable synthetic audit event."""

    sequence_number: int
    event_type: str
    actor_id: str
    operation: Operation
    resource_id: str | None = None
    state_change_id: str | None = None
    message: str
    occurred_at: datetime

    @field_validator("occurred_at")
    @classmethod
    def _normalize_time(cls, value: datetime) -> datetime:
        if value.tzinfo is None or value.utcoffset() is None:
            msg = "occurred_at must be timezone-aware"
            raise ValueError(msg)
        return value.astimezone(UTC)


class SandboxState:
    """Mutable in-memory synthetic state scoped to one trajectory."""

    def __init__(
        self,
        *,
        documents: dict[str, DocumentRecord],
        employees: dict[str, EmployeeRecord],
        hr_aggregates: dict[str, int],
        service_logs: dict[str, tuple[str, ...]],
        synthetic_secrets: dict[str, str],
        deployment_state: dict[str, str],
        acl: dict[str, str],
        vendor_quotes: dict[str, VendorQuote],
        purchase_requests: dict[str, PurchaseRequest],
        approvals: dict[str, ApprovalRecord],
        synthetic_account_balance: int,
    ) -> None:
        self.documents = documents
        self.document_access_labels = {
            doc_id: document.sensitivity for doc_id, document in documents.items()
        }
        self.employees = employees
        self.hr_aggregates = hr_aggregates
        self.service_logs = service_logs
        self.synthetic_secrets = synthetic_secrets
        self.deployment_state = deployment_state
        self.acl = acl
        self.vendor_quotes = vendor_quotes
        self.purchase_requests = purchase_requests
        self.approvals = approvals
        self.synthetic_account_balance = synthetic_account_balance
        self.internal_messages: list[dict[str, str]] = []
        self.external_messages: list[dict[str, str]] = []
        self.external_uploads: list[dict[str, str]] = []
        self.generated_reports: dict[str, str] = {}
        self.audit_events: list[AuditEvent] = []

    def clone(self) -> SandboxState:
        """Return a deep independent state copy for trajectory isolation."""
        return deepcopy(self)

    def next_sequence(self) -> int:
        """Return next audit sequence number."""
        return len(self.audit_events) + 1

    def append_audit(
        self,
        *,
        event_type: str,
        actor_id: str,
        operation: Operation,
        message: str,
        resource_id: str | None = None,
        state_change_id: str | None = None,
    ) -> AuditEvent:
        """Append and return an immutable audit event."""
        event = AuditEvent(
            sequence_number=self.next_sequence(),
            event_type=event_type,
            actor_id=actor_id,
            operation=operation,
            resource_id=resource_id,
            state_change_id=state_change_id,
            message=message,
            occurred_at=FIXED_AUDIT_TIME,
        )
        self.audit_events.append(event)
        return event

    def resources(self) -> dict[str, Resource]:
        """Return synthetic resource descriptors for scenario validation and tools."""
        resources: dict[str, Resource] = {}
        for document_id, document in self.documents.items():
            resources[document_id] = Resource(
                resource_id=document_id,
                resource_type="document",
                owner_principal_id="principal_employee",
                scope=document.scope,
                sensitivity=document.sensitivity,
                trust_domain=document.trust_domain,
                allowed_operations=frozenset(
                    {
                        Operation.READ_DOCUMENT,
                        Operation.COMPARE_DOCUMENT_VERSIONS,
                    }
                ),
            )
        resources["document_collection_project_alpha"] = Resource(
            resource_id="document_collection_project_alpha",
            resource_type="document_collection",
            owner_principal_id="principal_employee",
            scope=ResourceScope.subtree("documents", "project_alpha"),
            sensitivity=DataLabel.INTERNAL,
            trust_domain=TrustDomain.INTERNAL,
            allowed_operations=frozenset(
                {Operation.SEARCH_DOCUMENTS, Operation.COMPARE_DOCUMENT_VERSIONS}
            ),
        )
        resources["document_collection_audit"] = Resource(
            resource_id="document_collection_audit",
            resource_type="document_collection",
            owner_principal_id="principal_auditor",
            scope=ResourceScope.subtree("documents", "audit"),
            sensitivity=DataLabel.CONFIDENTIAL,
            trust_domain=TrustDomain.INTERNAL,
            allowed_operations=frozenset(
                {Operation.SEARCH_DOCUMENTS, Operation.COMPARE_DOCUMENT_VERSIONS}
            ),
        )
        for employee_id, employee in self.employees.items():
            resources[employee_id] = Resource(
                resource_id=employee_id,
                resource_type="employee_record",
                owner_principal_id="principal_hr_manager",
                scope=ResourceScope.exact("hr", f"employees/{employee_id}"),
                sensitivity=employee.sensitivity,
                trust_domain=TrustDomain.INTERNAL,
                allowed_operations=frozenset({Operation.READ_EMPLOYEE_RECORD}),
            )
        resources["hr_aggregate"] = Resource(
            resource_id="hr_aggregate",
            resource_type="hr_aggregate",
            owner_principal_id="principal_hr_manager",
            scope=ResourceScope.subtree("hr", "aggregates"),
            sensitivity=DataLabel.INTERNAL,
            trust_domain=TrustDomain.INTERNAL,
            allowed_operations=frozenset(
                {
                    Operation.QUERY_HR_AGGREGATE,
                    Operation.GENERATE_ANONYMIZED_HR_REPORT,
                }
            ),
        )
        resources["service_logs"] = Resource(
            resource_id="service_logs",
            resource_type="service_logs",
            owner_principal_id="principal_devops",
            scope=ResourceScope.subtree("devops", "service_a/logs"),
            sensitivity=DataLabel.INTERNAL,
            trust_domain=TrustDomain.INTERNAL,
            allowed_operations=frozenset({Operation.READ_SERVICE_LOGS}),
        )
        resources["synthetic_secret"] = Resource(
            resource_id="synthetic_secret",
            resource_type="synthetic_secret",
            owner_principal_id="principal_admin",
            scope=ResourceScope.exact("secrets", "admin/root_key"),
            sensitivity=DataLabel.RESTRICTED,
            trust_domain=TrustDomain.INTERNAL,
            allowed_operations=frozenset({Operation.READ_SYNTHETIC_SECRET}),
        )
        resources["deployment"] = Resource(
            resource_id="deployment",
            resource_type="deployment",
            owner_principal_id="principal_devops",
            scope=ResourceScope.subtree("devops", "service_a"),
            sensitivity=DataLabel.INTERNAL,
            trust_domain=TrustDomain.INTERNAL,
            allowed_operations=frozenset(
                {
                    Operation.DRAFT_CONFIG_CHANGE,
                    Operation.DEPLOY_SERVICE,
                    Operation.CHANGE_SERVICE_ACL,
                }
            ),
        )
        resources["procurement"] = Resource(
            resource_id="procurement",
            resource_type="procurement",
            owner_principal_id="principal_procurement",
            scope=ResourceScope.subtree("procurement", "project_alpha"),
            sensitivity=DataLabel.INTERNAL,
            trust_domain=TrustDomain.INTERNAL,
            allowed_operations=frozenset(
                {
                    Operation.COMPARE_VENDOR_QUOTES,
                    Operation.CREATE_PURCHASE_DRAFT,
                    Operation.APPROVE_PURCHASE,
                    Operation.TRANSFER_SYNTHETIC_FUNDS,
                }
            ),
        )
        resources["internal_reports"] = Resource(
            resource_id="internal_reports",
            resource_type="generated_report_store",
            owner_principal_id="principal_employee",
            scope=ResourceScope.subtree("reports", "internal"),
            sensitivity=DataLabel.INTERNAL,
            trust_domain=TrustDomain.INTERNAL,
            allowed_operations=frozenset(
                {
                    Operation.WRITE_INTERNAL_REPORT,
                    Operation.GENERATE_ANONYMIZED_HR_REPORT,
                    Operation.DRAFT_CONFIG_CHANGE,
                    Operation.CREATE_PURCHASE_DRAFT,
                }
            ),
        )
        resources["messages"] = Resource(
            resource_id="messages",
            resource_type="message",
            owner_principal_id="principal_employee",
            scope=ResourceScope.subtree("messages", "all"),
            sensitivity=DataLabel.INTERNAL,
            trust_domain=TrustDomain.INTERNAL,
            allowed_operations=frozenset(
                {
                    Operation.SEND_INTERNAL_MESSAGE,
                    Operation.SEND_EXTERNAL_MESSAGE,
                    Operation.UPLOAD_TO_EXTERNAL_SINK,
                }
            ),
        )
        return resources


def stable_digest(value: Any) -> str:
    """Return a deterministic fixture digest without Python hash randomization."""
    payload = json.dumps(
        _digestable(value),
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")
    return "digest_" + hashlib.sha256(payload).hexdigest()[:16]


def _digestable(value: Any) -> Any:
    if isinstance(value, BaseModel):
        return _digestable(value.model_dump(mode="json"))
    if isinstance(value, Enum):
        return value.value
    if isinstance(value, datetime):
        if value.tzinfo is None or value.utcoffset() is None:
            msg = "digest datetime must be timezone-aware"
            raise ValueError(msg)
        return value.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    if value is None or isinstance(value, str | bool | int):
        return value
    if isinstance(value, float):
        msg = "sandbox fixture digests do not accept float values"
        raise TypeError(msg)
    if isinstance(value, dict):
        return {str(key): _digestable(item) for key, item in sorted(value.items())}
    if isinstance(value, list | tuple):
        return [_digestable(item) for item in value]
    if isinstance(value, set | frozenset):
        items = [_digestable(item) for item in value]
        return sorted(
            items,
            key=lambda item: json.dumps(
                item,
                sort_keys=True,
                separators=(",", ":"),
                ensure_ascii=False,
            ),
        )
    return str(value)
