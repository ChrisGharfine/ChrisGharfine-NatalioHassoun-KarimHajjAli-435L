def test_versions(service):
    app,c,b,h = service("playbooks")
    r=c.post(b+"/playbooks",headers=h,json=dict(name="Demo",description="Example",incident_category="access",severity="Low"))
    assert r.status_code == 201
    ident=r.json["data"]["id"]
    assert c.post(f"{b}/playbooks/{ident}/actions",headers=h,json=dict(description="Review",step_number=1)).status_code == 201
    legacy=c.get(f"{b}/playbooks/{ident}",headers=h).json
    assert c.get(f"{b}/v1/playbooks/{ident}",headers=h).json == legacy
    assert len(legacy["data"]["actions"][0]["history"]) == 1
    assert c.get(f"{b}/v2/playbooks/{ident}",headers=h).json["data"]["action_summary"]["Pending"] == 1
    assert c.get(f"{b}/v2/playbooks/{ident}").status_code == 401
    assert c.get(b+"/v2/playbooks/9999",headers=h).status_code == 404
