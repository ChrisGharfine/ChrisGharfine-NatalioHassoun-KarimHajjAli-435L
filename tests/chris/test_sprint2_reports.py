import httpx
import pytest
from services.chris_support.auth import Role


@pytest.mark.parametrize("rows,priority", [([], 0), ([
    {"incident_id": 1, "severity": "Critical", "status": "Open"},
    {"incident_id": 2, "severity": "High", "status": "Closed"},
    {"incident_id": 3, "severity": "High", "status": "Under Investigation"},
], 2)])
def test_incident_workload(reports_client, auth_headers, rows, priority):
    body = {"status": "success", "count": len(rows), "incidents": rows}
    client, transport = reports_client(lambda _: httpx.Response(200, json=body))
    with client, transport:
        result = client.get("/reports/incident-workload", headers=auth_headers(Role.AUDITOR))
        assert result.status_code == 200
        report = result.json()
        assert report["active_high_priority"] == priority
        matrix = report["by_status_and_severity"]
        assert len(matrix) == 5 and all(len(counts) == 4 for counts in matrix.values())
        assert sum(sum(counts.values()) for counts in matrix.values()) == len(rows)
        filtered = client.get("/reports/incident-workload?severity=critical", headers=auth_headers())
        assert filtered.status_code == 200
        critical = sum(row["severity"] == "Critical" for row in rows)
        assert filtered.json()["active_high_priority"] == critical
        assert sum(sum(counts.values()) for counts in filtered.json()["by_status_and_severity"].values()) == critical
        assert client.get("/reports/incident-workload", headers=auth_headers(Role.EMPLOYEE)).status_code == 403


def test_workload_fails_closed_on_source_outage(reports_client, auth_headers):
    client, transport = reports_client(lambda _: httpx.Response(503))
    with client, transport:
        assert client.get("/reports/incident-workload", headers=auth_headers()).status_code == 503
