"""API tests for Service 3 (Incident Management), Sprint II requirement 2.

Requests go through the real Flask app, the real JWT check, the real SQL and
the real outboxes, against the dedicated ``karim_pytest`` database. Only
Natalio's Users and Chris's Assets are replaced by doubles (the ``upstream``
fixture), so these tests do not depend on their services running.

:author: Karim Hajj Ali
"""

import pytest

from testkit import (ADMIN, ANALYST, AUDITOR, DELETED, EMPLOYEE, PREFIX,
                     SUSPENDED, auth, make_client, query, token_for)

pytestmark = [pytest.mark.db, pytest.mark.usefixtures("clean_db")]

URL = PREFIX + "/incidents"


@pytest.fixture
def client(upstream):
    """Test client for the incidents service with doubles in place.

    :param upstream: Users/Assets doubles.
    :type upstream: testkit.Upstream
    :return: A Flask test client.
    :rtype: flask.testing.FlaskClient
    """
    return make_client("incidents")


@pytest.fixture
def incident(client):
    """An incident created by the admin, sitting at Open.

    :param client: The test client.
    :type client: flask.testing.FlaskClient
    :return: The stored incident.
    :rtype: dict
    """
    response = client.post(URL, headers=auth(ADMIN), json={
        "title": "Ransomware on the file server",
        "description": "Encryption activity was flagged overnight.",
        "category": "Malware Infection", "severity": "Critical",
        "affected_asset": 2})
    assert response.status_code == 201, response.get_json()
    return response.get_json()["incident"]


# -- authentication and authorization ---------------------------------------

def test_no_token_gives_401(client):
    response = client.get(URL)
    assert response.status_code == 401
    assert response.get_json()["code"] == "AUTHENTICATION_REQUIRED"


def test_expired_token_gives_401(client):
    import time
    token = token_for(ADMIN, exp=int(time.time()) - 60)
    response = client.get(URL, headers={"Authorization": "Bearer " + token})
    assert response.status_code == 401


@pytest.mark.parametrize("user", [SUSPENDED, DELETED])
def test_inactive_accounts_get_401(client, user):
    assert client.get(URL, headers=auth(user)).status_code == 401


def test_wrong_role_gives_403(client):
    response = client.get(URL, headers=auth(EMPLOYEE))
    assert response.status_code == 403
    assert response.get_json()["code"] == "FORBIDDEN"


def test_refusals_are_written_to_the_audit_outbox(client):
    client.get(URL, headers=auth(EMPLOYEE))
    rows = query("SELECT action FROM karim_audit_outbox")
    assert {"action": "unauthorized_access"} in rows


def test_users_service_outage_gives_503_not_access(client, upstream):
    upstream.users_down = True
    response = client.get(URL, headers=auth(ADMIN))
    assert response.status_code == 503


# -- create ------------------------------------------------------------------

def test_admin_creates_an_incident(incident):
    assert incident["status"] == "Open"
    assert incident["reporter_id"] == ADMIN
    # Timestamps carry a timezone, as team integration v1 requires.
    assert "+00:00" in incident["creation_date"]


def test_creation_queues_an_audit_event(incident):
    rows = query("SELECT action, user_id FROM karim_audit_outbox")
    assert {"action": "incident_created", "user_id": ADMIN} in rows


def test_employee_is_always_their_own_reporter(client):
    response = client.post(URL, headers=auth(EMPLOYEE), json={
        "title": "Phishing email", "description": "Asked for my password.",
        "category": "Phishing Attack", "severity": "Medium",
        "reporter": ADMIN})
    assert response.status_code == 201
    assert response.get_json()["incident"]["reporter_id"] == EMPLOYEE


def test_invalid_severity_gives_400(client):
    response = client.post(URL, headers=auth(ADMIN), json={
        "title": "t", "description": "d", "category": "c",
        "severity": "Catastrophic"})
    assert response.status_code == 400
    assert response.get_json()["code"] == "INVALID_INPUT"


def test_body_that_is_not_an_object_gives_400(client):
    response = client.post(URL, headers=auth(ADMIN), json=["not", "an", "object"])
    assert response.status_code == 400


def test_unknown_asset_gives_404(client):
    response = client.post(URL, headers=auth(ADMIN), json={
        "title": "t", "description": "d", "category": "c",
        "severity": "Low", "affected_asset": 999})
    assert response.status_code == 404


def test_assets_service_outage_gives_503(client, upstream):
    upstream.assets_down = True
    response = client.post(URL, headers=auth(ADMIN), json={
        "title": "t", "description": "d", "category": "c",
        "severity": "Low", "affected_asset": 2})
    assert response.status_code == 503
    assert query("SELECT count(*) AS n FROM incidents")[0]["n"] == 0


# -- read --------------------------------------------------------------------

def test_list_returns_count_and_complete_array(client, incident):
    body = client.get(URL, headers=auth(AUDITOR)).get_json()
    assert body["count"] == len(body["incidents"]) == 1
    assert body["count_by_status"] == {"Open": 1}


def test_unknown_incident_gives_404(client):
    assert client.get(URL + "/999", headers=auth(ADMIN)).status_code == 404


def test_employee_cannot_read_someone_elses_incident(client, incident):
    response = client.get(URL + "/%d" % incident["incident_id"],
                          headers=auth(EMPLOYEE))
    assert response.status_code == 403


# -- assignment ----------------------------------------------------------------

def test_assignment_also_queues_a_notification(client, incident):
    response = client.put(URL + "/%d/assign" % incident["incident_id"],
                          headers=auth(ADMIN), json={"analyst_id": ANALYST})
    assert response.status_code == 200
    assert response.get_json()["incident"]["assigned_analyst_id"] == ANALYST

    queued = query("SELECT recipient_user_id, notification_type "
                   "FROM karim_notification_outbox")
    assert queued == [{"recipient_user_id": ANALYST,
                       "notification_type": "Incident Assignment"}]


@pytest.mark.parametrize("target, expected", [
    (EMPLOYEE, 400),      # not a security analyst
    (SUSPENDED, 400),     # analyst, but not active
    (999, 404),           # does not exist
])
def test_assignment_target_is_checked(client, incident, target, expected):
    response = client.put(URL + "/%d/assign" % incident["incident_id"],
                          headers=auth(ADMIN), json={"analyst_id": target})
    assert response.status_code == expected


def test_analyst_cannot_assign(client, incident):
    response = client.put(URL + "/%d/assign" % incident["incident_id"],
                          headers=auth(ANALYST), json={"analyst_id": ANALYST})
    assert response.status_code == 403


# -- status lifecycle ----------------------------------------------------------

def test_full_lifecycle_and_resolution_date(client, incident):
    path = URL + "/%d/status" % incident["incident_id"]
    for status in ("Under Investigation", "Mitigated", "Resolved", "Closed"):
        response = client.put(path, headers=auth(ANALYST),
                              json={"status": status})
        assert response.status_code == 200, response.get_json()
    final = response.get_json()["incident"]
    assert final["status"] == "Closed"
    assert final["resolution_date"] is not None


def test_skipping_a_step_gives_400(client, incident):
    response = client.put(URL + "/%d/status" % incident["incident_id"],
                          headers=auth(ANALYST), json={"status": "Closed"})
    assert response.status_code == 400
    assert "Under Investigation" in response.get_json()["message"]


def test_missing_status_gives_400(client, incident):
    response = client.put(URL + "/%d/status" % incident["incident_id"],
                          headers=auth(ANALYST), json={})
    assert response.status_code == 400


# -- notes ---------------------------------------------------------------------

def test_notes_are_returned_with_the_incident(client, incident):
    path = URL + "/%d/notes" % incident["incident_id"]
    for text in ("Host isolated.", "Memory image captured."):
        assert client.post(path, headers=auth(ANALYST),
                           json={"note_content": text}).status_code == 201

    body = client.get(URL + "/%d" % incident["incident_id"],
                      headers=auth(ADMIN)).get_json()
    notes = [n["note_content"] for n in body["incident"]["investigation_notes"]]
    assert notes == ["Host isolated.", "Memory image captured."]


def test_empty_note_gives_400(client, incident):
    response = client.post(URL + "/%d/notes" % incident["incident_id"],
                           headers=auth(ANALYST), json={"note_content": "  "})
    assert response.status_code == 400


# -- rate limiting (enhancement 2) ----------------------------------------------

def test_assignment_is_rate_limited(client, incident, monkeypatch):
    from resilience import rate_limit
    monkeypatch.setitem(rate_limit.LIMITER.rules, "incident_assign", (2, 60))
    path = URL + "/%d/assign" % incident["incident_id"]

    codes = [client.put(path, headers=auth(ADMIN),
                        json={"analyst_id": ANALYST}).status_code
             for _ in range(3)]
    assert codes == [200, 200, 429]

    refused = client.put(path, headers=auth(ADMIN), json={"analyst_id": ANALYST})
    assert refused.get_json()["code"] == "RATE_LIMITED"
    assert int(refused.headers["Retry-After"]) >= 1
