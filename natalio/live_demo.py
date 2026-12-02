"""Run inside the Users container on the isolated demo stack."""
import os
import time
import uuid
import pyotp
import requests

prefix="/api/natalio-hassoun"
origins={"users":"http://users:8001","logs":"http://logs:8005","playbooks":"http://playbooks:8009"}
def call(service,method,path,status,token=None,body=None,headers=None):
    h=dict(headers or {})
    if token:
        h["Authorization"]="Bearer "+token
    r=requests.request(method,origins[service]+prefix+path,json=body,headers=h,timeout=12)
    print(method,path,r.status_code,flush=True)
    assert r.status_code==status,(service,path,r.status_code,r.text[:180] if r.status_code>=400 else "unexpected success")
    return r.json().get("data")

def main():
    admin=call("users","POST","/users/login",200,body={"identifier":os.environ["ADMIN_USERNAME"],"password":os.environ["ADMIN_PASSWORD"]})["access_token"]
    name="demo"+uuid.uuid4().hex[:12]
    password="Aa1!"+uuid.uuid4().hex
    def account(suffix,role,token=None):
        username=name+suffix
        return call("users","POST","/users/register",201,token,dict(username=username,full_name="Demo Account",
            email=username+"@example.org",department="Security",role=role,password=password))
    # A new demo administrator makes every run independent of previous enrollments.
    operator=account("admin","security_administrator",admin)
    token=call("users","POST","/users/login",200,body=dict(identifier=operator["username"],password=password))["access_token"]
    employee=account("employee","regular_employee")
    employee_token=call("users","POST","/users/login",200,body=dict(identifier=employee["username"],password=password))["access_token"]
    for svc,resource in (("users","users"),("logs","logs"),("playbooks","playbooks")):
        path="/"+resource
        call(svc,"GET",path,401)
        call(svc,"GET",path,403,employee_token)
        call(svc,"POST",path+("/login" if svc=="users" else ""),400,token,{})
        call(svc,"GET",path+("/absent-demo-user" if svc=="users" else "/2147483647"),404,token)
        call(svc,"GET","/diagnostics/fault",500,token)
    delete="/users/"+str(employee["id"])
    call("users","DELETE",delete,403,token)
    otp=pyotp.parse_uri(call("users","POST","/users/mfa/enroll",201,token,{"password":password})["provisioning_uri"])
    call("users","POST","/users/mfa/confirm",403,token,{"code":"invalid"})
    code=otp.now()
    call("users","POST","/users/mfa/confirm",200,token,{"code":code})
    call("users","DELETE",delete,403,token,headers={"X-MFA-Code":code})
    while otp.now()==code:
        time.sleep(0.25)
    call("users","DELETE",delete,200,token,headers={"X-MFA-Code":otp.now()})
    book=call("playbooks","POST","/playbooks",201,token,dict(name="Demo",description="Review",incident_category="Access",severity="Low"))
    item="/playbooks/"+str(book["id"])
    call("playbooks","POST",item+"/actions",201,token,{"description":"Review login","step_number":1})
    assert call("playbooks","GET",item,200,token)==call("playbooks","GET","/v1"+item,200,token)
    assert call("playbooks","GET","/v2"+item,200,token)["action_summary"]["Pending"]==1

if __name__=="__main__":
    main()
