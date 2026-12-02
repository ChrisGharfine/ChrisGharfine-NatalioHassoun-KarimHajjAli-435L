from services.chris_support.repository import Repository

from .models import Threat
from .schemas import Recommendation, ThreatType


RESPONSE_ACTIONS = {
    ThreatType.DOMAIN: "Review DNS and proxy records for matching connections.",
    ThreatType.IP_ADDRESS: "Review network flow records for matching peers.",
    ThreatType.FILE_HASH: "Check endpoint telemetry for matching file hashes.",
    ThreatType.MALWARE_SIGNATURE: "Review endpoint detections matching the signature.",
    ThreatType.OTHER: "Correlate the indicator with recent security events.",
}


class ThreatService:
    def __init__(self, session):
        self.repository = Repository(session, Threat)
        self.session = session

    def create(self, data, actor):
        record = Threat(**data.model_dump(mode="json"))
        self.session.add(record)
        return self.repository.save(record, actor=actor, service="threats", action="created")

    def update(self, identifier, data, actor):
        record = self.repository.get(identifier)
        for key, value in data.model_dump(mode="json", exclude_unset=True).items():
            setattr(record, key, value)
        return self.repository.save(record, actor=actor, service="threats", action="updated")

    def delete(self, identifier, actor):
        record = self.repository.get(identifier)
        self.session.delete(record)
        self.repository.save(record, actor=actor, service="threats", action="deleted")

    def search(self, filters):
        conditions = []
        for key, value in filters.model_dump(mode="json", exclude_none=True).items():
            column = getattr(Threat, key)
            if key in {"source", "threat_value"}:
                conditions.append(column.icontains(value, autoescape=True))
            else:
                conditions.append(column == value)
        return self.repository.all(*conditions)

    def recommendation(self, identifier):
        threat = self.repository.get(identifier)
        urgency = "Escalate to incident response now." if threat.severity in {"high", "critical"} else "Queue for analyst review."
        return Recommendation(threat_id=threat.id, priority=threat.severity,
                              action=f"{urgency} {RESPONSE_ACTIONS[threat.threat_type]}",
                              rationale=f"Recorded severity is {threat.severity} and indicator type is {threat.threat_type}.")
