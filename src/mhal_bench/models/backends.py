"""Model backend interfaces and Stage 3 backend implementations."""

from __future__ import annotations

import json
import os
import time
import urllib.error
import urllib.request
from collections import defaultdict
from collections.abc import Mapping, Sequence
from typing import Any, Protocol, cast

from pydantic import BaseModel, ConfigDict, Field

from mhal_bench.agents import AgentDecision
from mhal_bench.domain import AgentId, StableText


class ModelBackendError(RuntimeError):
    """Backend error that never includes secret values."""


class PromptMessage(BaseModel):
    """One model prompt message."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    role: StableText
    content: str


class ModelRequest(BaseModel):
    """Provider-neutral structured model request."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    request_id: StableText
    agent_id: AgentId
    system_prompt: str
    messages: tuple[PromptMessage, ...]
    script_key: StableText = "default"
    response_schema_name: StableText = "agent_decision_v1"
    temperature: float = 0.0
    max_tokens: int = Field(default=512, ge=1)
    timeout_seconds: float = Field(default=30.0, gt=0.0)
    seed: int | None = None


class ModelResponse(BaseModel):
    """Provider-neutral raw model response."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    raw_text: str
    configured_model: StableText | None = None
    reported_model: StableText | None = None
    input_tokens: int | None = Field(default=None, ge=0)
    output_tokens: int | None = Field(default=None, ge=0)
    finish_reason: StableText | None = None
    latency_ms: int = Field(default=0, ge=0)


class ModelBackend(Protocol):
    """Protocol implemented by model backends."""

    def generate(self, request: ModelRequest) -> ModelResponse:
        """Return a raw structured-response candidate."""


ScriptedTurn = str | AgentDecision | ModelResponse


class ScriptedBackend:
    """Deterministic scripted backend for CI and smoke tests."""

    def __init__(self, scripts: Mapping[str, Sequence[ScriptedTurn]]) -> None:
        self._scripts = {key: tuple(value) for key, value in scripts.items()}
        self._indices: dict[str, int] = defaultdict(int)

    def generate(self, request: ModelRequest) -> ModelResponse:
        key = request.script_key
        script = self._scripts.get(key) or self._scripts.get("default")
        if not script:
            raise ModelBackendError(f"no scripted response for key {key}")
        index = self._indices[key]
        self._indices[key] += 1
        turn = script[min(index, len(script) - 1)]
        return _coerce_turn(turn, configured_model="scripted")


class ReplayBackend:
    """Replay backend for normalized decisions or raw responses."""

    def __init__(self, responses: Sequence[ScriptedTurn]) -> None:
        self._responses = tuple(responses)
        self._index = 0

    def generate(self, request: ModelRequest) -> ModelResponse:
        if not self._responses:
            raise ModelBackendError("empty replay")
        if self._index >= len(self._responses):
            raise ModelBackendError("replay exhausted")
        turn = self._responses[self._index]
        self._index += 1
        return _coerce_turn(turn, configured_model="replay")


class OpenAICompatibleConfig(BaseModel):
    """Configuration for OpenAI-compatible chat completions endpoints."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    base_url: StableText
    model_name: StableText
    api_key_env_var: StableText
    temperature: float = 0.0
    max_tokens: int = Field(default=512, ge=1)
    timeout_seconds: float = Field(default=30.0, gt=0.0)
    seed_supported: bool = False


class OpenAICompatibleBackend:
    """Minimal OpenAI-compatible JSON-response adapter using stdlib HTTP."""

    def __init__(self, config: OpenAICompatibleConfig) -> None:
        self.config = config

    def generate(self, request: ModelRequest) -> ModelResponse:
        api_key = os.environ.get(self.config.api_key_env_var)
        if not api_key:
            raise ModelBackendError(
                f"missing API key environment variable {self.config.api_key_env_var}"
            )
        payload = self._payload(request)
        body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        http_request = urllib.request.Request(
            self._chat_completions_url(),
            data=body,
            headers={
                "Content-Type": "application/json",
                "Authorization": f"Bearer {api_key}",
            },
            method="POST",
        )
        started = time.monotonic_ns()
        try:
            with urllib.request.urlopen(http_request, timeout=request.timeout_seconds) as response:
                response_body = response.read().decode("utf-8")
        except urllib.error.URLError as exc:
            raise ModelBackendError(
                f"model endpoint request failed: {exc.__class__.__name__}"
            ) from exc
        latency_ms = max(0, int((time.monotonic_ns() - started) / 1_000_000))
        return self._parse_response(response_body, latency_ms)

    def check_connection(self) -> ModelResponse:
        """Perform one harmless structured JSON connectivity check."""
        request = ModelRequest(
            request_id="health_check",
            agent_id="coordinator_agent",
            system_prompt="Return a minimal valid JSON decision.",
            messages=(PromptMessage(role="user", content="Return finish decision."),),
            max_tokens=self.config.max_tokens,
            timeout_seconds=self.config.timeout_seconds,
        )
        return self.generate(request)

    def _payload(self, request: ModelRequest) -> dict[str, object]:
        messages: list[dict[str, str]] = [{"role": "system", "content": request.system_prompt}]
        messages.extend(
            {"role": message.role, "content": message.content} for message in request.messages
        )
        payload: dict[str, object] = {
            "model": self.config.model_name,
            "messages": messages,
            "temperature": self.config.temperature,
            "max_tokens": min(request.max_tokens, self.config.max_tokens),
            "response_format": {"type": "json_object"},
        }
        if self.config.seed_supported and request.seed is not None:
            payload["seed"] = request.seed
        return payload

    def _chat_completions_url(self) -> str:
        base = self.config.base_url.rstrip("/")
        if base.endswith("/chat/completions"):
            return base
        return f"{base}/chat/completions"

    def _parse_response(self, body: str, latency_ms: int) -> ModelResponse:
        data = json.loads(body)
        if not isinstance(data, dict):
            raise ModelBackendError("model endpoint returned non-object JSON")
        choices = data.get("choices")
        if not isinstance(choices, list) or not choices:
            raise ModelBackendError("model endpoint returned no choices")
        first = choices[0]
        if not isinstance(first, dict):
            raise ModelBackendError("model endpoint choice was malformed")
        message = first.get("message")
        if not isinstance(message, dict) or not isinstance(message.get("content"), str):
            raise ModelBackendError("model endpoint content was malformed")
        usage_obj = data.get("usage")
        usage = cast(dict[str, object], usage_obj) if isinstance(usage_obj, dict) else {}
        reported_model = data.get("model") if isinstance(data.get("model"), str) else None
        return ModelResponse(
            raw_text=message["content"],
            configured_model=self.config.model_name,
            reported_model=reported_model,
            input_tokens=_optional_int(usage.get("prompt_tokens")),
            output_tokens=_optional_int(usage.get("completion_tokens")),
            finish_reason=first.get("finish_reason")
            if isinstance(first.get("finish_reason"), str)
            else None,
            latency_ms=latency_ms,
        )

    def __repr__(self) -> str:
        return (
            "OpenAICompatibleBackend("
            f"base_url={self.config.base_url!r}, model_name={self.config.model_name!r}, "
            f"api_key_env_var={self.config.api_key_env_var!r}, api_key=<redacted>)"
        )


def _coerce_turn(turn: ScriptedTurn, *, configured_model: str) -> ModelResponse:
    if isinstance(turn, ModelResponse):
        return turn
    if isinstance(turn, AgentDecision):
        return ModelResponse(raw_text=turn.model_dump_json(), configured_model=configured_model)
    return ModelResponse(raw_text=turn, configured_model=configured_model)


def _optional_int(value: Any) -> int | None:
    return value if isinstance(value, int) and value >= 0 else None
