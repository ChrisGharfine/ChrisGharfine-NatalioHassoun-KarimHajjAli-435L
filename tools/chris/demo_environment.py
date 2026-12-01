"""Create/reuse private credentials for the isolated Docker and Postman demo."""
import json
import secrets
import time
from pathlib import Path

import jwt

ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / ".chris-runtime/sprint2"


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    config = OUT / "demo.env"
    if not config.exists():
        password = secrets.token_hex(24)
        keys = {s: secrets.token_hex(32) for s in ("assets", "threats", "reports", "incidents", "vulnerabilities")}
        with config.open("x", encoding="utf-8") as file:
            file.write(f"CHRIS_JWT_VERIFICATION_KEY={secrets.token_hex(32)}\n"
                       f"CHRIS_SERVICE_TOKENS='{json.dumps(keys)}'\nCHRIS_POSTGRES_PASSWORD={password}\n"
                       f"CHRIS_DATABASE_URL=postgresql+psycopg://security:{password}@postgres/security\n"
                       "CHRIS_POSTGRES_PORT=55436\n")
    values = dict(line.split("=", 1) for line in config.read_text(encoding="utf-8-sig").splitlines() if "=" in line)
    now = int(time.time())
    variables = []
    for name, subject in [("admin", "1"), ("employee", "3"), ("outage", "90")]:
        token = jwt.encode({"sub": subject, "type": "access", "iat": now, "exp": now + 3600,
                            "aud": "security-sprint1-services", "iss": "security-sprint1-users"},
                           values["CHRIS_JWT_VERIFICATION_KEY"], algorithm="HS256")
        variables.append({"key": name, "value": token, "enabled": True, "type": "secret"})
    (OUT / "postman.local.json").write_text(json.dumps({"name": "Chris disposable Sprint II",
        "_postman_variable_scope": "environment", "values": variables}), encoding="utf-8")


if __name__ == "__main__":
    main()
