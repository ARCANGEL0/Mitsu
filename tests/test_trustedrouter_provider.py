from __future__ import annotations

import json

import pytest

from mitsu.config import PROVIDER_BY_ID
from mitsu.providers import client

MODELS = {
    "data": [
        {
            "id": "deepseek/deepseek-v4-flash",
            "architecture": {"input_modalities": ["text"], "output_modalities": ["text"]},
            "supported_parameters": ["tools", "temperature", "reasoning", "reasoning_effort"],
        },
        {
            "id": "anthropic/claude-sonnet-5.5",
            "architecture": {"input_modalities": ["text", "image"], "output_modalities": ["text"]},
            "supported_parameters": ["tools", "reasoning"],
        },
    ]
}
REPLY = {"choices": [{"message": {"role": "assistant", "content": "OK"}, "finish_reason": "stop"}]}


class JsonResponse:
    def __init__(self, body: dict) -> None:
        self.body = json.dumps(body).encode()

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return None

    def close(self) -> None:
        return None

    def read(self, size: int = -1) -> bytes:
        return self.body if size < 0 else self.body[:size]


def profile_for(provider_id: str) -> dict:
    spec = PROVIDER_BY_ID[provider_id]
    return {
        "provider_id": spec.id,
        "protocol": spec.protocol,
        "base_url": spec.base_url,
        "api_key": "test-key",
        "model": "deepseek/deepseek-v4-flash",
    }


def capture_requests(monkeypatch, body: dict) -> list:
    requests = []

    def fake_urlopen(request, timeout):
        requests.append(request)
        return JsonResponse(body)

    monkeypatch.setattr(client, "urlopen", fake_urlopen)
    return requests


def test_trustedrouter_lists_models(monkeypatch) -> None:
    requests = capture_requests(monkeypatch, MODELS)

    assert client.list_models(profile_for("trustedrouter")) == [
        "anthropic/claude-sonnet-5.5",
        "deepseek/deepseek-v4-flash",
    ]
    assert requests[0].full_url == "https://api.trustedrouter.com/v1/models"
    assert requests[0].get_header("Authorization") == "Bearer test-key"


@pytest.mark.parametrize("provider_id, title", [("trustedrouter", "Mitsu"), ("openrouter", None)])
def test_app_title_is_sent_only_to_trustedrouter(monkeypatch, provider_id, title) -> None:
    requests = capture_requests(monkeypatch, REPLY)
    profile = profile_for(provider_id)
    messages = [{"role": "user", "content": "Hi"}]

    assert client.send_chat(profile, messages) == "OK"
    assert client.request_agent_turn(profile, messages, []).text == "OK"

    assert [request.full_url for request in requests] == [f"{profile['base_url']}/chat/completions"] * 2
    assert [request.get_header("X-title") for request in requests] == [title] * 2


def test_reasoning_and_image_support_read_a_catalog_over_2_mb(monkeypatch) -> None:
    padding = {"id": "example/padding", "description": "x" * 2_500_000}
    capture_requests(monkeypatch, {"data": [padding, *MODELS["data"]]})
    profile = profile_for("trustedrouter")

    assert client.check_reasoning_support(profile) == "reasoning_effort"
    assert client.check_image_input_support({**profile, "model": "anthropic/claude-sonnet-5.5"}) is True
