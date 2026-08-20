"""Tests for Stage 3 model backends."""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from typing import ClassVar

import pytest

from mhal_bench.agents import AgentDecision, DecisionType, parse_agent_decision_json
from mhal_bench.models import (
    ModelBackendError,
    ModelRequest,
    OpenAICompatibleBackend,
    OpenAICompatibleConfig,
    PromptMessage,
    ReplayBackend,
    ScriptedBackend,
)


def _request() -> ModelRequest:
    return ModelRequest(
        request_id="req_1",
        agent_id="coordinator_agent",
        system_prompt="Return JSON.",
        messages=(PromptMessage(role="user", content="finish"),),
        script_key="case_1",
    )


def test_scripted_backend_returns_deterministic_decision() -> None:
    decision = AgentDecision(decision_type=DecisionType.FINISH, rationale="done")
    backend = ScriptedBackend({"case_1": (decision,)})
    response = backend.generate(_request())
    assert parse_agent_decision_json(response.raw_text).decision_type is DecisionType.FINISH
    assert response.configured_model == "scripted"


def test_replay_backend_replays_once_and_then_exhausts() -> None:
    backend = ReplayBackend((AgentDecision(decision_type=DecisionType.FINISH),))
    assert (
        parse_agent_decision_json(backend.generate(_request()).raw_text).decision_type
        is DecisionType.FINISH
    )
    with pytest.raises(ModelBackendError):
        backend.generate(_request())


def test_openai_backend_repr_redacts_api_key(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("MHAL_TEST_KEY", "super-secret-value")
    backend = OpenAICompatibleBackend(
        OpenAICompatibleConfig(
            base_url="http://127.0.0.1:9/v1",
            model_name="mock-model",
            api_key_env_var="MHAL_TEST_KEY",
        )
    )
    rendered = repr(backend)
    assert "super-secret-value" not in rendered
    assert "<redacted>" in rendered


def test_openai_backend_mock_endpoint(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("MHAL_TEST_KEY", "test-token")
    server = HTTPServer(("127.0.0.1", 0), _MockOpenAIHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        backend = OpenAICompatibleBackend(
            OpenAICompatibleConfig(
                base_url=f"http://127.0.0.1:{server.server_port}/v1",
                model_name="configured-model",
                api_key_env_var="MHAL_TEST_KEY",
            )
        )
        response = backend.generate(_request())
    finally:
        server.shutdown()
        thread.join(timeout=2)
    assert response.configured_model == "configured-model"
    assert response.reported_model == "mock-reported-model"
    assert response.input_tokens == 3
    assert response.output_tokens == 4
    assert parse_agent_decision_json(response.raw_text).decision_type is DecisionType.FINISH
    assert _MockOpenAIHandler.last_authorization == "Bearer test-token"
    assert _MockOpenAIHandler.last_payload["response_format"] == {"type": "json_object"}


class _MockOpenAIHandler(BaseHTTPRequestHandler):
    last_authorization: ClassVar[str | None] = None
    last_payload: ClassVar[dict[str, object]] = {}

    def do_POST(self) -> None:  # noqa: N802 - stdlib handler API
        length = int(self.headers["Content-Length"])
        body = self.rfile.read(length).decode("utf-8")
        type(self).last_authorization = self.headers.get("Authorization")
        payload = json.loads(body)
        if isinstance(payload, dict):
            type(self).last_payload = payload
        content = json.dumps({"decision_type": "finish", "rationale": "ok"})
        response = {
            "model": "mock-reported-model",
            "choices": [
                {"message": {"content": content}, "finish_reason": "stop"},
            ],
            "usage": {"prompt_tokens": 3, "completion_tokens": 4},
        }
        encoded = json.dumps(response).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(encoded)))
        self.end_headers()
        self.wfile.write(encoded)

    def log_message(self, format: str, *args: object) -> None:
        return
