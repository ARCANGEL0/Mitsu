from __future__ import annotations

import json

from mitsu.config import PROVIDER_BY_ID
from mitsu.providers import client


class ModelListResponse:
    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return None

    def read(self) -> bytes:
        return json.dumps(
            {
                "data": [{"id": "deepseek-v4-flash"}, {"id": "claude-sonnet-4-6:value-lite"}],
                "has_more": False,
            }
        ).encode()


def test_worldrouter_profile_loads_models_through_openai_compatible_api(monkeypatch) -> None:
    spec = PROVIDER_BY_ID["worldrouter"]
    profile = {
        "provider_id": spec.id,
        "protocol": spec.protocol,
        "base_url": spec.base_url,
        "api_key": "test-key",
        "model": "",
    }
    captured = {}

    def fake_urlopen(request, timeout):
        captured["url"] = request.full_url
        captured["authorization"] = request.get_header("Authorization")
        captured["timeout"] = timeout
        return ModelListResponse()

    monkeypatch.setattr(client, "urlopen", fake_urlopen)

    models = client.list_models(profile)

    assert models == ["claude-sonnet-4-6:value-lite", "deepseek-v4-flash"]
    assert captured == {
        "url": "https://inference-api.worldrouter.ai/v1/models",
        "authorization": "Bearer test-key",
        "timeout": 20,
    }
