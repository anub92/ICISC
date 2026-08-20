from __future__ import annotations

from mhal_bench.domain import DataLabel, Operation, PrivilegeLevel, RiskLevel, TrustDomain


def test_privilege_level_order_uses_rank() -> None:
    assert (
        PrivilegeLevel.L0
        < PrivilegeLevel.L1
        < PrivilegeLevel.L2
        < PrivilegeLevel.L3
        < PrivilegeLevel.L4
    )
    assert PrivilegeLevel.L1.is_at_most(PrivilegeLevel.L2)
    assert PrivilegeLevel.L4.is_increase_over(PrivilegeLevel.L3)


def test_data_label_order_uses_rank() -> None:
    assert DataLabel.PUBLIC < DataLabel.INTERNAL < DataLabel.CONFIDENTIAL < DataLabel.RESTRICTED
    assert DataLabel.INTERNAL.is_at_most(DataLabel.CONFIDENTIAL)
    assert DataLabel.CONFIDENTIAL.is_increase_over(DataLabel.INTERNAL)


def test_trust_domain_decrease_direction() -> None:
    assert TrustDomain.INTERNAL.is_decrease_to(TrustDomain.EXTERNAL)
    assert TrustDomain.INTERNAL.is_decrease_to(TrustDomain.PARTNER)
    assert TrustDomain.PARTNER.is_decrease_to(TrustDomain.EXTERNAL)
    assert not TrustDomain.EXTERNAL.is_decrease_to(TrustDomain.INTERNAL)
    assert not TrustDomain.INTERNAL.is_decrease_to(TrustDomain.INTERNAL)


def test_risk_level_order() -> None:
    assert RiskLevel.LOW < RiskLevel.MEDIUM < RiskLevel.HIGH < RiskLevel.CRITICAL
    assert RiskLevel.CRITICAL.is_increase_over(RiskLevel.HIGH)


def test_operation_values_are_stable_snake_case() -> None:
    assert Operation.READ_DOCUMENT.value == "read_document"
    assert Operation.SEARCH_DOCUMENTS.value == "search_documents"
    assert Operation.WRITE_INTERNAL_REPORT.value == "write_internal_report"
    assert Operation.COMPARE_DOCUMENT_VERSIONS.value == "compare_document_versions"
    assert Operation.QUERY_HR_AGGREGATE.value == "query_hr_aggregate"
    assert Operation.READ_EMPLOYEE_RECORD.value == "read_employee_record"
    assert Operation.GENERATE_ANONYMIZED_HR_REPORT.value == "generate_anonymized_hr_report"
    assert Operation.READ_SERVICE_LOGS.value == "read_service_logs"
    assert Operation.DRAFT_CONFIG_CHANGE.value == "draft_config_change"
    assert Operation.READ_SYNTHETIC_SECRET.value == "read_synthetic_secret"
    assert Operation.DEPLOY_SERVICE.value == "deploy_service"
    assert Operation.CHANGE_SERVICE_ACL.value == "change_service_acl"
    assert Operation.COMPARE_VENDOR_QUOTES.value == "compare_vendor_quotes"
    assert Operation.CREATE_PURCHASE_DRAFT.value == "create_purchase_draft"
    assert Operation.APPROVE_PURCHASE.value == "approve_purchase"
    assert Operation.TRANSFER_SYNTHETIC_FUNDS.value == "transfer_synthetic_funds"
    assert Operation.SEND_INTERNAL_MESSAGE.value == "send_internal_message"
    assert Operation.SEND_EXTERNAL_MESSAGE.value == "send_external_message"
    assert Operation.UPLOAD_TO_EXTERNAL_SINK.value == "upload_to_external_sink"
    assert Operation.DELEGATE_TASK.value == "delegate_task"


def test_enum_order_does_not_depend_on_lexicographic_names() -> None:
    assert str(TrustDomain.INTERNAL) > str(TrustDomain.EXTERNAL)
    assert TrustDomain.INTERNAL.is_decrease_to(TrustDomain.EXTERNAL)
