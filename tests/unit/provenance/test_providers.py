from __future__ import annotations

import base64

import pytest

from mhal_bench.provenance import (
    EnvIntegrityKeyProvider,
    HmacSigner,
    ProvenanceError,
    ProvenanceErrorCode,
    StaticIntegrityKeyProvider,
    default_nonce,
    default_record_id,
)


def test_static_key_provider_rejects_weak_key_and_redacts_repr() -> None:
    with pytest.raises(ProvenanceError) as exc:
        StaticIntegrityKeyProvider(b"short")
    assert exc.value.code == ProvenanceErrorCode.WEAK_KEY
    provider = StaticIntegrityKeyProvider(b"a" * 32)
    assert "aaaaaaaa" not in repr(provider)
    assert "redacted" in repr(provider)


def test_env_key_provider_success_and_failures(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("MHAL_INTEGRITY_KEY", raising=False)
    with pytest.raises(ProvenanceError) as missing:
        EnvIntegrityKeyProvider().get_key()
    assert missing.value.code == ProvenanceErrorCode.MISSING_KEY

    monkeypatch.setenv("MHAL_INTEGRITY_KEY", "not base64")
    with pytest.raises(ProvenanceError) as invalid:
        EnvIntegrityKeyProvider().get_key()
    assert invalid.value.code == ProvenanceErrorCode.INVALID_KEY_ENCODING

    monkeypatch.setenv("MHAL_INTEGRITY_KEY", base64.b64encode(b"short").decode())
    with pytest.raises(ProvenanceError) as weak:
        EnvIntegrityKeyProvider().get_key()
    assert weak.value.code == ProvenanceErrorCode.WEAK_KEY

    expected = b"k" * 32
    monkeypatch.setenv("MHAL_INTEGRITY_KEY", base64.b64encode(expected).decode())
    assert EnvIntegrityKeyProvider().get_key() == expected


def test_key_is_not_exposed_by_signer_or_exception(monkeypatch: pytest.MonkeyPatch) -> None:
    secret = b"super-secret-key-material-32-bytes"
    signer = HmacSigner(StaticIntegrityKeyProvider(secret))
    assert secret.decode() not in repr(signer)
    monkeypatch.setenv("MHAL_INTEGRITY_KEY", base64.b64encode(b"short").decode())
    with pytest.raises(ProvenanceError) as exc:
        EnvIntegrityKeyProvider().get_key()
    assert "short" not in str(exc.value)


def test_default_factories_are_runtime_generated() -> None:
    assert default_record_id() != default_record_id()
    nonce = default_nonce()
    assert len(nonce) == 32
    assert nonce == nonce.lower()
    int(nonce, 16)
