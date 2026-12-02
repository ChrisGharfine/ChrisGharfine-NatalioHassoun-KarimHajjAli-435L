"""Unit tests for the incident business rules. No database, no HTTP.

Service 3 (Incident Management), Sprint II requirement 2.

These check the validation in :class:`models.Incident` and the lifecycle in
:class:`models.IncidentWorkflow` directly, so a broken rule is caught even
if the API layer around it changes.

:author: Karim Hajj Ali
"""

import pytest

from models import Incident, IncidentWorkflow, ValidationError


def make_incident(**overrides):
    """Build an incident with sensible defaults, overriding some fields.

    :param overrides: Fields to change.
    :type overrides: object
    :return: An unvalidated incident.
    :rtype: models.Incident
    """
    fields = {"title": "Ransomware on the file server",
              "description": "Encryption activity was flagged.",
              "category": "Malware Infection", "severity": "Critical",
              "reporter_id": 1, "asset_id": 2}
    fields.update(overrides)
    return Incident(**fields)


class TestIncidentValidation:

    def test_a_complete_incident_is_valid(self):
        incident = make_incident()
        incident.validate()
        row = incident.to_row()
        assert row["severity"] == "Critical"
        assert row["asset_id"] == 2

    def test_text_fields_are_trimmed(self):
        incident = make_incident(title="   Phishing email   ")
        incident.validate()
        assert incident.to_row()["title"] == "Phishing email"

    @pytest.mark.parametrize("field", ["title", "description", "category"])
    def test_required_text_fields_cannot_be_missing(self, field):
        with pytest.raises(ValidationError) as caught:
            make_incident(**{field: None}).validate()
        assert field in caught.value.message

    @pytest.mark.parametrize("blank", ["", "   ", "\t"])
    def test_blank_title_is_rejected(self, blank):
        with pytest.raises(ValidationError):
            make_incident(title=blank).validate()

    @pytest.mark.parametrize("severity", ["Low", "Medium", "High", "Critical"])
    def test_every_documented_severity_is_accepted(self, severity):
        make_incident(severity=severity).validate()

    @pytest.mark.parametrize("severity", ["critical", "Severe", "", None, 4])
    def test_unknown_severity_is_rejected(self, severity):
        # Severities are Title Case on purpose; "critical" is not accepted.
        with pytest.raises(ValidationError) as caught:
            make_incident(severity=severity).validate()
        assert "severity" in caught.value.message

    def test_asset_is_optional(self):
        incident = make_incident(asset_id=None)
        incident.validate()
        assert incident.to_row()["asset_id"] is None

    def test_numeric_string_asset_id_is_converted(self):
        incident = make_incident(asset_id="2")
        incident.validate()
        assert incident.to_row()["asset_id"] == 2

    @pytest.mark.parametrize("bad", ["abc", 0, -3, True])
    def test_bad_asset_id_is_rejected(self, bad):
        with pytest.raises(ValidationError):
            make_incident(asset_id=bad).validate()

    @pytest.mark.parametrize("bad", [None, "x", 0])
    def test_bad_reporter_is_rejected(self, bad):
        with pytest.raises(ValidationError):
            make_incident(reporter_id=bad).validate()


class TestIncidentLifecycle:

    workflow = IncidentWorkflow()

    @pytest.mark.parametrize("current, requested", [
        ("Open", "Under Investigation"),
        ("Under Investigation", "Mitigated"),
        ("Mitigated", "Resolved"),
        ("Resolved", "Closed"),
    ])
    def test_each_forward_step_is_allowed(self, current, requested):
        self.workflow.check_transition(current, requested)

    @pytest.mark.parametrize("current, requested", [
        ("Open", "Closed"),
        ("Open", "Resolved"),
        ("Under Investigation", "Closed"),
        ("Mitigated", "Open"),
    ])
    def test_skipping_or_going_back_is_refused(self, current, requested):
        with pytest.raises(ValidationError) as caught:
            self.workflow.check_transition(current, requested)
        # The message tells the user what they can do instead.
        assert self.workflow.next_allowed(current) in caught.value.message

    def test_closed_is_the_end_of_the_lifecycle(self):
        assert self.workflow.next_allowed("Closed") is None
        with pytest.raises(ValidationError, match="end of the lifecycle"):
            self.workflow.check_transition("Closed", "Open")

    def test_moving_to_the_same_status_is_refused(self):
        with pytest.raises(ValidationError, match="already"):
            self.workflow.check_transition("Open", "Open")

    def test_unknown_status_is_refused(self):
        with pytest.raises(ValidationError, match="not a valid"):
            self.workflow.check_transition("Open", "Pending")
