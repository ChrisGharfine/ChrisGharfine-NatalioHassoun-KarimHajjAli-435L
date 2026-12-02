"""Tests for delivery to the third-party provider (enhancement 3).

The provider's HTTP answers are faked here so every outcome can be produced
on demand: accepted, rejected key, outage, open circuit. The real mock
provider in ``karim/mock_provider`` is used for the live demonstration.

:author: Karim Hajj Ali
"""

import pytest
import requests

from testkit import ADMIN, ANALYST, PREFIX, auth, make_client, query

pytestmark = [pytest.mark.db, pytest.mark.usefixtures("clean_db")]

URL = PREFIX + "/notifications"


class FakeResponse:
    """Just enough of ``requests.Response`` for the provider client."""

    def __init__(self, status_code, body=None):
        self.status_code = status_code
        self._body = body

    def json(self):
        if self._body is None:
            raise ValueError("no body")
        return self._body


@pytest.fixture
def provider(monkeypatch):
    """Switch the provider on and capture what would be sent.

    :param monkeypatch: pytest's monkeypatch fixture.
    :type monkeypatch: pytest.MonkeyPatch
    :return: Controls for the fake provider.
    :rtype: dict
    """
    import config
    from outbox import provider_outbox

    monkeypatch.setattr(config, "PROVIDER_URL", "http://provider.test")
    monkeypatch.setenv("KARIM_PROVIDER_API_KEY", "test-provider-key")
    state = {"answer": FakeResponse(202, {"id": "msg_1", "status": "queued"}),
             "sent": []}

    def fake_request(dependency, method, url, **kwargs):
        state["sent"].append({"url": url, "json": kwargs.get("json"),
                              "headers": kwargs.get("headers")})
        answer = state["answer"]
        if isinstance(answer, Exception):
            raise answer
        return answer

    monkeypatch.setattr(provider_outbox, "guarded_request", fake_request)
    return state


@pytest.fixture
def client(upstream):
    return make_client("notifications")


def create(client, severity):
    response = client.post(URL, headers=auth(ADMIN), json={
        "user_id": ANALYST, "title": "Critical vulnerability on asset 2",
        "message": "CVE-2024-3094 was found on a server you own.",
        "notification_type": "Security Alert", "severity": severity})
    assert response.status_code == 201
    return response.get_json()["notification"]["notification_id"]


def deliveries():
    return query("SELECT status, attempts, provider_message_id, last_error "
                 "FROM karim_provider_deliveries ORDER BY delivery_id")


@pytest.mark.parametrize("severity, queued", [
    ("Critical", 1), ("High", 1), ("Medium", 0), ("Low", 0)])
def test_only_serious_alerts_are_queued(client, provider, severity, queued):
    create(client, severity)
    assert len(deliveries()) == queued


def test_nothing_is_queued_when_the_provider_is_off(client):
    create(client, "Critical")
    assert deliveries() == []


def test_accepted_message_is_marked_sent_with_receipt(client, provider):
    from outbox.provider_outbox import deliver_pending
    create(client, "Critical")
    result = deliver_pending()
    assert result["sent"] == 1
    assert deliveries()[0]["status"] == "sent"
    assert deliveries()[0]["provider_message_id"] == "msg_1"
    # The credential goes in a header, never in the message body.
    sent = provider["sent"][0]
    assert sent["headers"]["X-Api-Key"] == "test-provider-key"
    assert "test-provider-key" not in str(sent["json"])


def test_rejected_credential_fails_without_retrying(client, provider):
    from outbox.provider_outbox import deliver_pending
    provider["answer"] = FakeResponse(401, {"error": "invalid key"})
    create(client, "Critical")
    deliver_pending()
    row = deliveries()[0]
    assert row["status"] == "failed"
    assert "401" in row["last_error"]


def test_outage_is_retried_later(client, provider):
    from outbox.provider_outbox import deliver_pending
    provider["answer"] = FakeResponse(503)
    create(client, "Critical")
    deliver_pending()
    row = deliveries()[0]
    assert row["status"] == "pending"
    assert row["attempts"] == 1
    # The backoff pushed the next attempt into the future, so an immediate
    # second pass does not hammer the provider.
    assert deliver_pending()["attempted"] == 0


@pytest.mark.parametrize("failure", [requests.Timeout("slow"),
                                     requests.ConnectionError("down")])
def test_network_failures_are_retried(client, provider, failure):
    from outbox.provider_outbox import deliver_pending
    provider["answer"] = failure
    create(client, "High")
    deliver_pending()
    assert deliveries()[0]["status"] == "pending"


def test_gives_up_after_the_maximum_attempts(client, provider, monkeypatch):
    import config
    from outbox.provider_outbox import deliver_pending
    monkeypatch.setattr(config, "PROVIDER_MAX_ATTEMPTS", 2)
    provider["answer"] = FakeResponse(503)
    create(client, "Critical")
    deliver_pending()
    query("UPDATE karim_provider_deliveries SET next_attempt_at = now() "
          "RETURNING 1")
    deliver_pending()
    row = deliveries()[0]
    assert row["status"] == "failed"
    assert "gave up after 2 attempts" in row["last_error"]


def test_missing_api_key_is_a_visible_failure(client, provider, monkeypatch):
    from outbox.provider_outbox import deliver_pending
    monkeypatch.delenv("KARIM_PROVIDER_API_KEY")
    create(client, "Critical")
    deliver_pending()
    assert deliveries()[0]["status"] == "failed"
    assert provider["sent"] == []


def test_delivery_status_endpoint(client, provider):
    from outbox.provider_outbox import deliver_pending
    nid = create(client, "Critical")
    deliver_pending()
    body = client.get(URL + "/%d/deliveries" % nid, headers=auth(ADMIN)).get_json()
    assert body["count"] == 1
    assert body["deliveries"][0]["status"] == "sent"
    # Analysts cannot see delivery internals.
    assert client.get(URL + "/%d/deliveries" % nid,
                      headers=auth(ANALYST)).status_code == 403
