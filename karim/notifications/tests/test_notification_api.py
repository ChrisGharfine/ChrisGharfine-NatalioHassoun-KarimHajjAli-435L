"""API tests for Service 8 (Notification and Alert Management).

Sprint II requirement 2. Covers the six public endpoints and the internal
delivery endpoint other services post to, including its idempotency rules.

:author: Karim Hajj Ali
"""

import uuid

import pytest

from models import Notification, ValidationError
from testkit import (ADMIN, ANALYST, ANALYST_2, AUDITOR, DELETED, EMPLOYEE,
                     PREFIX, auth, make_client, query, service_headers)

pytestmark = [pytest.mark.db, pytest.mark.usefixtures("clean_db")]

URL = PREFIX + "/notifications"
INTERNAL = PREFIX + "/internal/notifications"


@pytest.fixture
def client(upstream):
    """Test client for the notifications service.

    :param upstream: Users doubles.
    :type upstream: testkit.Upstream
    :return: A Flask test client.
    :rtype: flask.testing.FlaskClient
    """
    return make_client("notifications")


def notify(client, user_id=ANALYST, severity="Low", **overrides):
    """Create a notification through the admin endpoint.

    :param client: The test client.
    :type client: flask.testing.FlaskClient
    :param user_id: Recipient.
    :type user_id: int
    :param severity: Severity level.
    :type severity: str
    :param overrides: Other fields to change.
    :type overrides: object
    :return: The response.
    :rtype: flask.Response
    """
    body = {"user_id": user_id, "title": "Access review due",
            "message": "Please review your access rights.",
            "notification_type": "System Notification", "severity": severity}
    body.update(overrides)
    return client.post(URL, headers=auth(ADMIN), json=body)


# -- model rules (no HTTP) ----------------------------------------------------------

@pytest.mark.parametrize("field, value", [
    ("notification_type", "Carrier Pigeon"),
    ("message", "   "),
    ("severity", "urgent"),
    ("user_id", "abc"),
])
def test_model_rejects_bad_fields(field, value):
    fields = {"user_id": 2, "title": "t", "message": "m",
              "notification_type": "Security Alert", "severity": "Low"}
    fields[field] = value
    with pytest.raises(ValidationError):
        Notification(**fields).validate()


# -- public endpoints ------------------------------------------------------------------

def test_create_starts_unread(client):
    response = notify(client)
    assert response.status_code == 201
    assert response.get_json()["notification"]["status"] == "Unread"


@pytest.mark.parametrize("user_id, expected", [(999, 404), (DELETED, 409)])
def test_create_checks_the_recipient(client, user_id, expected):
    assert notify(client, user_id=user_id).status_code == expected


def test_empty_inbox_is_200_with_zero(client):
    body = client.get(URL + "/user/%d" % AUDITOR, headers=auth(ADMIN)).get_json()
    assert body["count"] == 0
    assert body["notifications"] == []


def test_users_only_see_their_own_inbox(client):
    notify(client, user_id=ANALYST)
    assert client.get(URL + "/user/%d" % ANALYST,
                      headers=auth(ANALYST)).status_code == 200
    assert client.get(URL + "/user/%d" % ANALYST,
                      headers=auth(ANALYST_2)).status_code == 403
    assert client.get(URL + "/user/%d" % ANALYST,
                      headers=auth(AUDITOR)).status_code == 200


def test_mark_read_keeps_the_first_read_date(client):
    nid = notify(client).get_json()["notification"]["notification_id"]
    first = client.put(URL + "/%d/read" % nid, headers=auth(ANALYST)).get_json()
    second = client.put(URL + "/%d/read" % nid, headers=auth(ANALYST)).get_json()
    assert first["notification"]["status"] == "Read"
    assert first["notification"]["read_date"] == second["notification"]["read_date"]


def test_auditor_cannot_mark_read(client):
    nid = notify(client).get_json()["notification"]["notification_id"]
    assert client.put(URL + "/%d/read" % nid,
                      headers=auth(AUDITOR)).status_code == 403


def test_analyst_search_is_scoped_to_their_own_inbox(client):
    notify(client, user_id=ANALYST)
    notify(client, user_id=EMPLOYEE)
    body = client.get(URL + "/search?user_id=%d" % EMPLOYEE,
                      headers=auth(ANALYST)).get_json()
    assert body["filters_applied"]["user_id"] == ANALYST
    assert all(n["user_id"] == ANALYST for n in body["notifications"])


def test_only_admin_deletes(client):
    nid = notify(client).get_json()["notification"]["notification_id"]
    assert client.delete(URL + "/%d" % nid, headers=auth(ANALYST)).status_code == 403
    assert client.delete(URL + "/%d" % nid, headers=auth(ADMIN)).status_code == 200
    assert client.get(URL + "/%d" % nid, headers=auth(ADMIN)).status_code == 404


# -- internal delivery endpoint and idempotency ----------------------------------------

ALERT = {"user_id": ANALYST, "actor_user_id": ADMIN,
         "title": "Incident assigned",
         "message": "Incident 4 was assigned to you.",
         "notification_type": "Incident Assignment", "severity_level": "High"}


def test_internal_needs_service_credentials(client):
    assert client.post(INTERNAL, json=ALERT).status_code == 401
    bad = service_headers(key="wrong")
    assert client.post(INTERNAL, headers=bad, json=ALERT).status_code == 401


def test_user_token_is_not_a_service_credential(client):
    headers = dict(auth(ADMIN), **{"Idempotency-Key": str(uuid.uuid4())})
    assert client.post(INTERNAL, headers=headers, json=ALERT).status_code == 401


def test_caller_may_only_raise_its_own_type(client):
    wrong = dict(ALERT, notification_type="Vulnerability Alert")
    response = client.post(INTERNAL, headers=service_headers("incidents"),
                           json=wrong)
    assert response.status_code == 403


def test_idempotency_key_must_be_a_uuid(client):
    headers = service_headers(idempotency="not-a-uuid")
    assert client.post(INTERNAL, headers=headers, json=ALERT).status_code == 400


def test_identical_retry_creates_nothing_new(client):
    key = str(uuid.uuid4())
    first = client.post(INTERNAL, headers=service_headers(idempotency=key),
                        json=ALERT)
    retry = client.post(INTERNAL, headers=service_headers(idempotency=key),
                        json=ALERT)
    assert first.status_code == 201
    assert retry.status_code == 200
    assert retry.get_json()["data"]["duplicate"] is True
    assert query("SELECT count(*) AS n FROM notifications")[0]["n"] == 1


def test_changed_payload_under_same_key_is_a_conflict(client):
    key = str(uuid.uuid4())
    client.post(INTERNAL, headers=service_headers(idempotency=key), json=ALERT)
    changed = dict(ALERT, title="Something else")
    response = client.post(INTERNAL, headers=service_headers(idempotency=key),
                           json=changed)
    assert response.status_code == 409
    assert response.get_json()["code"] == "IDEMPOTENCY_CONFLICT"


def test_internal_endpoint_is_rate_limited_per_service(client, monkeypatch):
    from resilience import rate_limit
    monkeypatch.setitem(rate_limit.LIMITER.rules, "internal_notification", (2, 60))
    codes = [client.post(INTERNAL, headers=service_headers(), json=ALERT).status_code
             for _ in range(3)]
    assert codes == [201, 201, 429]
