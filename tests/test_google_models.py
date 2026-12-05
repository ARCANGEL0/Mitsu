from __future__ import annotations

from typing import Any

import pytest
from mitsu.providers import client, google_cloud


def _assert_no_retired_models(models: list[str]) -> None:
    assert all("gemini-2.0" not in model and "gemini-2.5" not in model for model in models)


def test_google_account_models_use_current_vertex_ids(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(google_cloud, "_gcloud", lambda *_: "test-value")

    models = client.list_models({"provider_id": "google", "auth_method": "account"})

    assert models == [
        "google/gemini-3.8-flash",
        "google/gemini-3.5-flash",
        "google/gemini-3.5-flash-lite",
    ]
    _assert_no_retired_models(models)


def test_google_api_key_models_use_current_gemini_api_ids() -> None:
    models = client.list_models({"provider_id": "google", "auth_method": "api_key"})

    assert models == ["gemini-3.8-flash", "gemini-3.6-flash", "gemini-3.5-flash-lite"]
    _assert_no_retired_models(models)


@pytest.mark.parametrize(
    ("saved_model", "expected_model"),
    [
        (None, "google/gemini-3.8-flash"),
        ("google/gemini-3.5-flash", "google/gemini-3.5-flash"),
        ("google/gemini-2.5-flash", "google/gemini-3.8-flash"),
        ("gemini-3.6-flash", "google/gemini-3.8-flash"),
    ],
)
def test_google_account_connection_uses_current_default_or_saved_model(
    monkeypatch: pytest.MonkeyPatch,
    saved_model: str | None,
    expected_model: str,
) -> None:
    monkeypatch.setattr(google_cloud, "_gcloud", lambda *_: "test-value")
    sent_profiles: list[dict[str, Any]] = []

    def capture_profile(profile: dict[str, Any], _messages: list[dict[str, Any]]) -> str:
        sent_profiles.append(profile)
        return "OK"

    monkeypatch.setattr(client, "send_chat", capture_profile)
    profile = {"provider_id": "google", "auth_method": "account"}
    if saved_model is not None:
        profile["model"] = saved_model
    original_profile = dict(profile)

    client.test_connection(profile)

    assert sent_profiles[0]["model"] == expected_model
    assert profile == original_profile
