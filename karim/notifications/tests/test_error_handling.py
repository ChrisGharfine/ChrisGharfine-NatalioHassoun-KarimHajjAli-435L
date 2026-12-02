"""Tests for the HTTP error handling shared by my services (requirement 5).

Run against the notifications app, but the handlers come from
``app_factory`` and behave the same in all three services.

:author: Karim Hajj Ali
"""

import pytest

from testkit import ADMIN, ANALYST, PREFIX, auth, make_client

pytestmark = [pytest.mark.db, pytest.mark.usefixtures("clean_db")]


@pytest.fixture
def client(upstream, monkeypatch):
    import config
    monkeypatch.setattr(config, "ENABLE_FAULT_ROUTE", True)
    return make_client("notifications")


def test_500_hides_the_details_but_gives_an_error_id(client, caplog):
    response = client.get(PREFIX + "/diagnostics/fault", headers=auth(ADMIN))
    body = response.get_json()
    assert response.status_code == 500
    assert body["code"] == "INTERNAL_ERROR"
    assert len(body["error_id"]) == 12
    # The exception carried a fake password; it must not reach the client.
    assert "not-a-real-secret" not in response.get_data(as_text=True)
    assert "Traceback" not in response.get_data(as_text=True)
    # The operator can still find it in the log by the id.
    assert body["error_id"] in caplog.text


def test_fault_route_is_admin_only(client):
    response = client.get(PREFIX + "/diagnostics/fault", headers=auth(ANALYST))
    assert response.status_code == 403


def test_fault_route_does_not_exist_unless_switched_on(upstream, monkeypatch):
    import config
    monkeypatch.setattr(config, "ENABLE_FAULT_ROUTE", False)
    plain = make_client("notifications")
    response = plain.get(PREFIX + "/diagnostics/fault", headers=auth(ADMIN))
    assert response.status_code == 404


def test_database_outage_is_503_not_500(client, monkeypatch):
    import psycopg

    import services.notifications_api as api

    def database_down(*args, **kwargs):
        raise psycopg.OperationalError("connection refused")

    monkeypatch.setattr(api, "get_notifications_by_user", database_down)
    response = client.get(PREFIX + "/notifications/user/%d" % ANALYST,
                          headers=auth(ANALYST))
    assert response.status_code == 503
    assert response.get_json()["code"] == "SERVICE_UNAVAILABLE"
    assert "connection refused" not in response.get_data(as_text=True)


@pytest.mark.parametrize("path, headers, expected, code", [
    ("/notifications/1", None, 401, "AUTHENTICATION_REQUIRED"),
    ("/notifications/99999", "admin", 404, "NOT_FOUND"),
    ("/no/such/route", "admin", 404, "NOT_FOUND"),
])
def test_every_error_uses_the_same_envelope(client, path, headers, expected, code):
    response = client.get(PREFIX + path,
                          headers=auth(ADMIN) if headers else None)
    body = response.get_json()
    assert response.status_code == expected
    assert body["status"] == "error"
    assert body["code"] == code
    assert isinstance(body["message"], str) and body["message"]


def test_wrong_method_is_405(client):
    response = client.patch(PREFIX + "/notifications/1", headers=auth(ADMIN))
    assert response.status_code == 405
