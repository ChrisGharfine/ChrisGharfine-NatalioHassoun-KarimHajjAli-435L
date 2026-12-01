import pytest
from services.chris_support.auth import Role
from services.threats.schemas import ThreatType, normalize_indicator


@pytest.mark.parametrize("severity,urgency", [("low", "Queue"), ("critical", "Escalate")])
def test_recommendation_uses_persisted_severity_and_type(api_clients, auth_headers, threat_body, severity, urgency):
    client = api_clients["threats"]
    created = client.post("/threats", json=threat_body | {"severity": severity}, headers=auth_headers())
    assert created.status_code == 201
    path = "/threats/%s/recommendation" % created.json()["id"]
    result = client.get(path, headers=auth_headers(Role.ANALYST))
    assert result.status_code == 200
    assert result.json()["priority"] == severity
    assert result.json()["action"].startswith(urgency)
    assert "DNS" in result.json()["action"]
    assert client.get(path, headers=auth_headers(Role.EMPLOYEE)).status_code == 403
    assert client.get("/threats/999999/recommendation", headers=auth_headers()).status_code == 404


def test_normalization_cache_keeps_type_specific_validation():
    assert normalize_indicator(ThreatType.DOMAIN, "LAB.Example.") == "lab.example"
    with pytest.raises(ValueError):
        normalize_indicator(ThreatType.IP_ADDRESS, "LAB.Example.")
