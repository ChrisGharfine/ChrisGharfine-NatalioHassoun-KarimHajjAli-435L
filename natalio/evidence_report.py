import html
import os
import re
import subprocess
import textwrap
from pathlib import Path
from docx import Document
from docx.shared import Inches

e=Path("evidence")
doc=Document("natalio/Natalio_Sprint_II_Report_Draft.docx")
ansi=re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")
def read(name):
    return [ansi.sub("",l).replace("\t","    ") for l in (e/name).read_text(errors="replace").splitlines()]
def lines(name, regex, n=16):
    return [l for l in read(name) if re.search(regex,l,re.I)][:n]
def shot(anchor, name, service, requirement, description, output):
    assert output, name
    plain="\n".join(piece for l in output for piece in textwrap.wrap(l, 117, replace_whitespace=False, drop_whitespace=False) or [""])
    height=120+plain.count("\n")*21+24
    p=e/f"{name}.html"
    img=e/f"{name}.png"
    p.write_text(f"""<!doctype html><meta charset=utf-8><style>body{{margin:0;padding:25px;background:#101923;color:#ecf3f7;font:17px monospace}}header{{color:#a1d9ed;font-weight:bold;border-bottom:1px solid #537481;padding-bottom:14px}}pre{{line-height:21px;white-space:pre}}</style><header>Natalio Hassoun &nbsp; / &nbsp; {html.escape(service)} &nbsp; / &nbsp; {html.escape(requirement)}</header><pre>{html.escape(plain)}</pre>""")
    subprocess.run(["google-chrome","--headless","--no-sandbox","--disable-gpu","--hide-scrollbars",
        "--window-size=1280,"+str(height),"--screenshot="+str(img.resolve()),p.resolve().as_uri()],
        check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    p.unlink()
    picture=anchor.insert_paragraph_before()
    picture.paragraph_format.keep_with_next=True
    picture.add_run().add_picture(str(img),width=Inches(6.25))
    caption=anchor.insert_paragraph_before(f"Natalio Hassoun | {service} | {requirement} | {description}. Captured from GitHub Actions execution.",style="Normal")
    caption.runs[0].italic=True

headings=[p for p in doc.paragraphs if p.text=="Evidence to insert"]
assert len(headings)==4
for i,(svc,pretty,port) in enumerate([("users","Users",8001),("logs","Logs",8005),("playbooks","Playbooks",8009)],1):
    anchor=headings[i]
    b=read(f"{svc}-build-tests.txt")
    shot(anchor,f"{svc}-build",pretty,"PyBuilder and Pytest","Build targets, test execution, coverage total and package contents",[
        f"$ make -C natalio/{svc} build test",
        *[l for l in b if re.search(r"pyb |Building |BUILD SUCCESS|package|pytest|passed in|^TOTAL|Archive:",l,re.I)][:14],
        *[l for l in b if re.search(r"\s+(security_backend/(?:app|"+svc+r")\.py|natalio/"+svc+"/Dockerfile)$",l)][:4]])
    before=f"{svc}-before.txt"; after=f"{svc}-after.txt"
    profile=[]
    for label,fn in [("Before",before),("After",after)]:
        header=next(l for l in read(fn) if "SQL statements" in l)
        profile += [label+"  "+header[header.find("median"):],
                    *lines(fn,r"function calls|Timer unit|Total time:|RSS samples",4)]
    shot(anchor,f"{svc}-profile",pretty,"Profiling","Original and optimized workloads with CPU, line timing and memory summaries",profile)
    state=[l for l in read("container-status.txt") if str(port) in l]
    image=[l for l in read("docker-build.txt") if re.search(r"naming to .*"+svc+r"(?:\s|$)|"+svc+r".*(?:Built|Started|Recreated)",l,re.I)][-5:]
    service_logs=lines("service-logs.txt",r"^"+svc+r"(?:\s|-) .*|^"+svc+r"-",4)
    shot(anchor,f"{svc}-docker",pretty,"Docker","Image build, port mapping, service logs and status after restart",[
        "$ docker compose up -d --build",*image,"$ docker compose ps",*state[:1],"$ docker compose logs "+svc,*service_logs,"$ docker compose restart "+svc,"$ docker compose ps",*state[-1:]])
    d=read("http-demo.txt")
    if svc=="users":
        relevant=[l for l in d if re.search(r"mfa|^DELETE /users/",l)]
        shot(anchor,"users-mfa",pretty,"MFA","Enrollment, invalid and valid confirmation, rejected code reuse and deletion with a fresh code",relevant)
    elif svc=="logs":
        matches=[l for l in read("runtime-events.txt") if "demonstration_fault" in l]
        shot(anchor,"logs-tracking",pretty,"Runtime error tracking","Collector output from the controlled exception",matches[:2])
    else:
        relevant=[l for l in d if re.search(r"^GET /(?:v[12]/)?playbooks/[0-9]+ 200$",l)]
        shot(anchor,"playbooks-versions",pretty,"API versioning","Legacy, v1 and v2 routes for the same playbook",relevant)
    anchor.text="Postman desktop evidence to add"
    nxt=anchor._p.getnext()
    if nxt is not None:
        from docx.text.paragraph import Paragraph
        Paragraph(nxt,anchor._parent).text="Insert the Postman Desktop figures for 400, 401, 403, 404, 500 and 503 here. Each figure should show the request, status and response body."
headings[0].text="Execution evidence"
from docx.text.paragraph import Paragraph
Paragraph(headings[0]._p.getnext(),headings[0]._parent).text="The figures below show actual GitHub Actions output from the build, test, profiling and Docker runs. Complete the desktop screenshots in the individual service sections."
doc.save(e/"Natalio_Sprint_II_Execution_Evidence.docx")
