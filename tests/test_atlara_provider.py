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
                "data": [{"id": "GLM-5.3"}, {"id": "DeepSeek-V4.1-Flash"}],
                "has_more": False,
            }
        ).encode()


def test_atlara_profile_loads_models_through_openai_compatible_api(monkeypatch) -> None:
    spec = PROVIDER_BY_ID["atlara"]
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

    assert models == ["DeepSeek-V4.1-Flash", "GLM-5.3"]
    assert captured == {
        "url": "https://api.atlara.ai/v1/models",
        "authorization": "Bearer test-key",
        "timeout": 20,
    }
