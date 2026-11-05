import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient

import main


def test_create_if_missing_creates_once_and_never_overwrites(tmp_path, monkeypatch):
    monkeypatch.setattr(main, "_storage_root", lambda: tmp_path)
    first, created = main.create_json_if_missing("5801890325", "Token_123", "[]")
    second, created_again = main.create_json_if_missing(
        "5801890325", "Token_123", '[{"remarks":"replacement"}]'
    )
    assert created is True
    assert created_again is False
    assert first.path_id == second.path_id == "5801890325"
    assert main.read_json("5801890325", "Token_123") == "[]"


def test_create_if_missing_rejects_path_traversal(tmp_path, monkeypatch):
    monkeypatch.setattr(main, "_storage_root", lambda: tmp_path)
    with pytest.raises(HTTPException) as error:
        main.create_json_if_missing("../outside", "token", "[]")
    assert error.value.status_code == 400
    assert not (tmp_path.parent / "outside").exists()


def test_create_if_missing_reports_storage_permission_error(tmp_path, monkeypatch):
    monkeypatch.setattr(main, "_storage_root", lambda: tmp_path)
    original_open = type(tmp_path).open

    def denied_open(self, *args, **kwargs):
        if self.name == "token":
            raise PermissionError("permission denied")
        return original_open(self, *args, **kwargs)

    monkeypatch.setattr(type(tmp_path), "open", denied_open)
    with pytest.raises(PermissionError):
        main.create_json_if_missing("path", "token", "[]")


def test_restore_api_is_atomic_and_does_not_overwrite(tmp_path, monkeypatch):
    monkeypatch.setattr(main, "_storage_root", lambda: tmp_path)
    monkeypatch.setattr(main, "_service_token", lambda: "")
    client = TestClient(main.app)
    route = "/api/restore/json/5801890325/Token_123"
    first = client.post(route, json={"content": '["original"]'})
    second = client.post(route, json={"content": '["replacement"]'})
    assert first.status_code == 200
    assert first.json()["created"] is True
    assert second.status_code == 200
    assert second.json()["created"] is False
    assert main.read_json("5801890325", "Token_123") == '["original"]'


def test_restore_api_requires_configured_api_token(tmp_path, monkeypatch):
    monkeypatch.setattr(main, "_storage_root", lambda: tmp_path)
    monkeypatch.setattr(main, "_service_token", lambda: "restore-secret")
    client = TestClient(main.app)
    route = "/api/restore/json/path/token"
    denied = client.post(route, json={"content": "[]"})
    allowed = client.post(
        route,
        headers={"Authorization": "Bearer restore-secret"},
        json={"content": '["protected"]'},
    )
    assert denied.status_code == 401
    assert allowed.status_code == 200
    assert allowed.json()["created"] is True
    assert main.read_json("path", "token") == '["protected"]'


def test_legacy_restore_api_uses_legacy_root_and_is_idempotent(tmp_path, monkeypatch):
    monkeypatch.setattr(main, "_legacy_storage_root", lambda: tmp_path)
    monkeypatch.setattr(main, "_service_token", lambda: "")
    client = TestClient(main.app)
    route = "/api/restore/legacy-json/path/token"
    first = client.post(route, json={"content": '["legacy-original"]'})
    repeated = client.post(route, json={"content": '["legacy-replacement"]'})
    assert first.status_code == repeated.status_code == 200
    assert first.json()["created"] is True
    assert repeated.json()["created"] is False
    assert main.read_json("path", "token", legacy=True) == '["legacy-original"]'


@pytest.mark.parametrize(
    "url",
    [
        "/keys/5801890325/Token_123",
        "/keys-v2/5801890325/Token_123/39f1d932c143baead54dd31425898c7e",
    ],
)
def test_public_routes_serve_restored_file_for_both_link_formats(
    tmp_path, monkeypatch, url
):
    monkeypatch.setattr(main, "_storage_root", lambda: tmp_path)
    monkeypatch.setattr(main, "_device_check_base_url", lambda: "")
    main.create_json_if_missing("5801890325", "Token_123", '["vless://saved"]')
    response = TestClient(main.app).get(url)
    assert response.status_code == 200
    assert response.text == '["vless://saved"]'


def test_keys_v2_forwards_device_token_and_honors_device_rejection(
    tmp_path, monkeypatch
):
    monkeypatch.setattr(main, "_storage_root", lambda: tmp_path)
    monkeypatch.setattr(main, "_device_check_base_url", lambda: "https://dashboard.internal")
    main.create_json_if_missing("5801890325", "Token_123", '["saved"]')
    checked = {}

    def reject_device(path_id, token, request, device_token="", enforce_device_limit=True):
        checked.update(
            path_id=path_id,
            token=token,
            device_token=device_token,
            enforce_device_limit=enforce_device_limit,
        )
        return {"allowed": False, "content": "device-blocked", "profile_title": "Blocked"}

    monkeypatch.setattr(main, "check_device", reject_device)
    response = TestClient(main.app).get(
        "/keys-v2/5801890325/Token_123/39f1d932c143baead54dd31425898c7e"
    )
    assert response.status_code == 200
    assert response.text == "device-blocked"
    assert checked == {
        "path_id": "5801890325",
        "token": "Token_123",
        "device_token": "39f1d932c143baead54dd31425898c7e",
        "enforce_device_limit": True,
    }
