"""HTTP helpers for the asset and verification tests."""

from __future__ import annotations

from typing import Any

from fastapi.testclient import TestClient

from app.modules.assets.probes import challenge_value

ASSETS_URL = "/api/v1/assets"


def asset_url(asset_id: object) -> str:
    return f"{ASSETS_URL}/{asset_id}"


def challenge_url(asset_id: object) -> str:
    return f"{ASSETS_URL}/{asset_id}/verify/challenge"


def verify_url(asset_id: object) -> str:
    return f"{ASSETS_URL}/{asset_id}/verify"


def verifications_url(asset_id: object) -> str:
    return f"{ASSETS_URL}/{asset_id}/verifications"


def csrf(client: TestClient) -> dict[str, str]:
    return {"X-CSRF-Token": client.cookies.get("cybershield_csrf", "")}


def create_asset(
    client: TestClient,
    *,
    hostname: str = "example.com",
    asset_type: str = "website",
    scheme: str = "https",
    name: str | None = None,
    notes: str | None = None,
) -> dict[str, Any]:
    """Create an asset through the API and return its representation."""
    payload: dict[str, Any] = {
        "type": asset_type,
        "hostname": hostname,
        "scheme": scheme,
        "authorization_attestation": True,
    }
    if name is not None:
        payload["name"] = name
    if notes is not None:
        payload["notes"] = notes
    response = client.post(ASSETS_URL, json=payload, headers=csrf(client))
    assert response.status_code == 201, response.text
    body: dict[str, Any] = response.json()
    return body


def issue_challenge(client: TestClient, asset_id: object, method: str = "dns_txt") -> dict[str, Any]:
    """Issue a challenge and return the response, which is the only place the value appears."""
    response = client.post(challenge_url(asset_id), json={"method": method}, headers=csrf(client))
    assert response.status_code == 201, response.text
    body: dict[str, Any] = response.json()
    return body


def token_of(challenge: dict[str, Any]) -> str:
    """The raw token from an issue response."""
    prefix = "cybershield-verification="
    value = challenge["value"]
    assert value.startswith(prefix), value
    return value[len(prefix) :]


def published(challenge: dict[str, Any]) -> str:
    """The exact value the owner publishes for a challenge."""
    return challenge_value(token_of(challenge))


def attempt(client: TestClient, asset_id: object, verification_id: object) -> Any:
    return client.post(verify_url(asset_id), json={"verification_id": str(verification_id)}, headers=csrf(client))
