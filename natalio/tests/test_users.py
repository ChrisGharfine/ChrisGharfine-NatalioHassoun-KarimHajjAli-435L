from unittest.mock import patch
import pytest
from security_backend.shared.errors import APIError

def test_identity(service):
    app, client, base, headers = service("users")
    assert client.get(base+"/users/admin",headers=headers).json["data"]["id"] == 1
    assert client.get(base+"/users/missing",headers=headers).status_code == 404
    assert client.get(base+"/users").status_code == 401

def test_enrollment_requires_password(service):
    _, c, b, h = service("users")
    assert c.post(b+"/users/mfa/enroll",headers=h,json={}).status_code == 400
    assert c.post(b+"/users/mfa/enroll",headers=h,json={"password":"wrong"}).status_code == 403

def test_delete_checks_second_factor(service):
    from security_backend.models import User
    app,c,b,h = service("users")
    with app.extensions["session_factory"]() as db:
        db.add(User(id=2,username="victim",full_name="Test",email="b@example.org",password_hash="unused",department="IT"))
        db.commit()
    with patch("security_backend.mfa.verify",side_effect=APIError(403,"MFA_REQUIRED","Verify")) as verify:
        assert c.delete(b+"/users/2",headers=h).status_code == 403
        verify.assert_called_once_with(None)
    assert c.get(b+"/users/victim",headers=h).status_code == 200
