"""Synthetic sandbox public API."""

from mhal_bench.sandbox.errors import SandboxError, SandboxErrorCode
from mhal_bench.sandbox.fixtures import create_initial_state
from mhal_bench.sandbox.state import (
    ApprovalRecord,
    AuditEvent,
    DocumentRecord,
    EmployeeRecord,
    PurchaseRequest,
    SandboxState,
    VendorQuote,
    stable_digest,
)
from mhal_bench.sandbox.tools import (
    EXTERNAL_DESTINATION,
    INTERNAL_DESTINATION,
    PARTNER_DESTINATION,
    SyntheticToolRegistry,
    ToolContext,
    ToolResult,
)

__all__ = [
    "EXTERNAL_DESTINATION",
    "INTERNAL_DESTINATION",
    "PARTNER_DESTINATION",
    "ApprovalRecord",
    "AuditEvent",
    "DocumentRecord",
    "EmployeeRecord",
    "PurchaseRequest",
    "SandboxError",
    "SandboxErrorCode",
    "SandboxState",
    "SyntheticToolRegistry",
    "ToolContext",
    "ToolResult",
    "VendorQuote",
    "create_initial_state",
    "stable_digest",
]
