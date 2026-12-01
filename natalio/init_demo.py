"""Generate credentials for a fresh local coursework database without printing them."""
import base64
import json
from pathlib import Path
import secrets

def secret():
    return secrets.token_urlsafe(32)

def main():
    path=Path(".env.natalio")
    if path.exists():
        print("Using existing .env.natalio")
        return
    password=secret()
    env={
        "NATALIO_ENV_FILE":".env.natalio","NATALIO_DB_PASSWORD":password,
        "NATALIO_DATABASE_URL":f"postgresql+psycopg://security:{password}@db:5432/natalio",
        "NATALIO_MFA_KEY":base64.urlsafe_b64encode(secrets.token_bytes(32)).decode(),
        "NATALIO_DEMO_FAULTS":"1","NATALIO_ENV":"coursework-demo",
        "JWT_SECRET_KEY":secret(),"SERVICE_TOKENS":json.dumps({s:secret() for s in ("users","logs","playbooks")},separators=(",",":")),
        "ADMIN_USERNAME":"natalio_admin","ADMIN_EMAIL":"natalio@example.org","ADMIN_FULL_NAME":"Natalio Demo",
        "ADMIN_PASSWORD":"Aa1!"+secret(),"ADMIN_DEPARTMENT":"Security"}
    with path.open("x",encoding="utf-8") as out:
        for k,v in env.items():
            print(f"{k}='{v}'",file=out)
    print("Created private demo settings in .env.natalio.")

if __name__=="__main__":
    main()
