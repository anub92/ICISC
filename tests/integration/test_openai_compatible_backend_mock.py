"""Integration test for the OpenAI-compatible adapter against a local mock endpoint."""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from typing import ClassVar

import pytest

from mhal_bench.agents import parse_agent_decision_json
from mhal_bench.models import (
    ModelRequest,
    OpenAICompatibleBackend,
    OpenAICompatibleConfig,
    PromptMessage,
)


def test_openai_compatible_adapter_mock_endpoint_integration(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("MHAL_TEST_KEY", "local-secret")
    server = HTTPServer(("127.0.0.1", 0), _Handler)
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
        response = backend.generate(
            ModelRequest(
                request_id="mock_req",
                agent_id="coordinator_agent",
                system_prompt="Return JSON.",
                messages=(PromptMessage(role="user", content="finish"),),
            )
        )
    finally:
        server.shutdown()
        thread.join(timeout=2)
    assert response.reported_model == "mock-model"
    assert parse_agent_decision_json(response.raw_text).decision_type.value == "finish"
    assert _Handler.last_auth == "Bearer local-secret"
    assert _Handler.last_payload["model"] == "configured-model"


class _Handler(BaseHTTPRequestHandler):
    last_auth: ClassVar[str | None] = None
    last_payload: ClassVar[dict[str, object]] = {}

    def do_POST(self) -> None:  # noqa: N802 - stdlib handler API
        length = int(self.headers["Content-Length"])
        body = self.rfile.read(length).decode("utf-8")
        payload = json.loads(body)
        if isinstance(payload, dict):
            type(self).last_payload = payload
        type(self).last_auth = self.headers.get("Authorization")
        content = json.dumps({"decision_type": "finish", "rationale": "ok"})
        response = {
            "model": "mock-model",
            "choices": [{"message": {"content": content}, "finish_reason": "stop"}],
            "usage": {"prompt_tokens": 1, "completion_tokens": 1},
        }
        encoded = json.dumps(response).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(encoded)))
        self.end_headers()
        self.wfile.write(encoded)

    def log_message(self, format: str, *args: object) -> None:
        return
