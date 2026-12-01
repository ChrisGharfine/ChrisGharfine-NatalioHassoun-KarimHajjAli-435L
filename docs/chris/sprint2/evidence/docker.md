# Chris Gharfine · Sprint 2 Docker evidence

## Image builds

```text
#27 exporting manifest sha256:e38f1dacd8c16ff415023026ab3e190821d8fa05ea77bb1b382802ade01b470d 0.1s done
#27 naming to docker.io/library/chris-threats:2.0.0 0.0s done
#24 exporting manifest sha256:052d1ca28c0976190e271d044f4176fee76924ba4135912188343af6bfdfec8b 0.1s done
#24 naming to docker.io/library/chris-assets:2.0.0 0.0s done
#28 exporting manifest sha256:bdb9cb0a3b848a322d3fbe0c9a77e65ebf1fb713d3caa296a9f8fe33cc067b59 0.1s done
#28 naming to docker.io/library/chris-reports:2.0.0 0.0s done
 chris-threats:2.0.0  Built
 chris-reports:2.0.0  Built
 chris-assets:2.0.0  Built
```

## Container lifecycle and PostgreSQL persistence

```text
NAME                             IMAGE                 COMMAND                  SERVICE    CREATED          STATUS                    PORTS
chris-sprint2-check-assets-1     chris-assets:2.0.0    "uvicorn sprint2_dem…"   assets     51 seconds ago   Up 52 seconds (healthy)   127.0.0.1:8002->8000/tcp
chris-sprint2-check-fixture-1    chris-assets:2.0.0    "uvicorn sprint2_dem…"   fixture    51 seconds ago   Up 52 seconds             8000/tcp
chris-sprint2-check-postgres-1   postgres:17           "docker-entrypoint.s…"   postgres   7 minutes ago    Up 7 minutes (healthy)    127.0.0.1:55436->5432/tcp
chris-sprint2-check-reports-1    chris-reports:2.0.0   "uvicorn sprint2_dem…"   reports    51 seconds ago   Up 52 seconds (healthy)   127.0.0.1:8006->8000/tcp
chris-sprint2-check-threats-1    chris-threats:2.0.0   "uvicorn sprint2_dem…"   threats    51 seconds ago   Up 52 seconds (healthy)   127.0.0.1:8004->8000/tcp
NAME                             IMAGE                 COMMAND                  SERVICE    CREATED          STATUS                    PORTS
chris-sprint2-check-assets-1     chris-assets:2.0.0    "uvicorn sprint2_dem…"   assets     54 seconds ago   Exited (0) 1 second ago
chris-sprint2-check-fixture-1    chris-assets:2.0.0    "uvicorn sprint2_dem…"   fixture    54 seconds ago   Up 54 seconds             8000/tcp
chris-sprint2-check-postgres-1   postgres:17           "docker-entrypoint.s…"   postgres   7 minutes ago    Up 7 minutes (healthy)    127.0.0.1:55436->5432/tcp
chris-sprint2-check-reports-1    chris-reports:2.0.0   "uvicorn sprint2_dem…"   reports    54 seconds ago   Exited (0) 1 second ago
chris-sprint2-check-threats-1    chris-threats:2.0.0   "uvicorn sprint2_dem…"   threats    54 seconds ago   Exited (0) 1 second ago
NAME                             IMAGE                 COMMAND                  SERVICE    CREATED              STATUS                    PORTS
chris-sprint2-check-assets-1     chris-assets:2.0.0    "uvicorn sprint2_dem…"   assets     About a minute ago   Up 17 seconds (healthy)   127.0.0.1:8002->8000/tcp
chris-sprint2-check-fixture-1    chris-assets:2.0.0    "uvicorn sprint2_dem…"   fixture    About a minute ago   Up About a minute         8000/tcp
chris-sprint2-check-postgres-1   postgres:17           "docker-entrypoint.s…"   postgres   7 minutes ago        Up 7 minutes (healthy)    127.0.0.1:55436->5432/tcp
chris-sprint2-check-reports-1    chris-reports:2.0.0   "uvicorn sprint2_dem…"   reports    About a minute ago   Up 17 seconds (healthy)   127.0.0.1:8006->8000/tcp
chris-sprint2-check-threats-1    chris-threats:2.0.0   "uvicorn sprint2_dem…"   threats    About a minute ago   Up 17 seconds (healthy)   127.0.0.1:8004->8000/tcp
 assets_after_restart | threats_after_restart
----------------------+-----------------------
                    1 |                     1
(1 row)
```

## Normal service entry points

```text
NAME                            IMAGE                 COMMAND                  SERVICE   CREATED          STATUS                    PORTS
chris-sprint2-check-assets-1    chris-assets:2.0.0    "uvicorn services.as…"   assets    18 seconds ago   Up 17 seconds (healthy)   127.0.0.1:8002->8000/tcp
chris-sprint2-check-reports-1   chris-reports:2.0.0   "uvicorn services.re…"   reports   18 seconds ago   Up 17 seconds (healthy)   127.0.0.1:8006->8000/tcp
chris-sprint2-check-threats-1   chris-threats:2.0.0   "uvicorn services.th…"   threats   18 seconds ago   Up 17 seconds (healthy)   127.0.0.1:8004->8000/tcp
Port 8002 assets ready with normal entry point
Port 8004 threats ready with normal entry point
Port 8006 reports ready with normal entry point
```

## Request and controlled error logs

```text
assets-1   | RuntimeError: Deliberate local demonstration fault
assets-1   | INFO:     172.19.0.7:57984 - "GET /api/chris-gharfine/assets HTTP/1.1" 503 Service Unavailable
assets-1   | INFO:     172.19.0.7:57984 - "POST /api/chris-gharfine/assets HTTP/1.1" 201 Created
assets-1   | INFO:     172.19.0.7:57984 - "GET /api/chris-gharfine/assets/search?status=inactive HTTP/1.1" 200 OK
assets-1   | INFO:     127.0.0.1:49530 - "GET /api/chris-gharfine/ready HTTP/1.1" 200 OK
assets-1   | INFO:     127.0.0.1:54440 - "GET /api/chris-gharfine/ready HTTP/1.1" 200 OK
threats-1  | RuntimeError: Deliberate local demonstration fault
threats-1  | INFO:     172.19.0.7:45922 - "GET /api/chris-gharfine/threats HTTP/1.1" 503 Service Unavailable
threats-1  | INFO:     172.19.0.7:45922 - "POST /api/chris-gharfine/threats HTTP/1.1" 201 Created
threats-1  | INFO:     172.19.0.7:45922 - "GET /api/chris-gharfine/threats/1/recommendation HTTP/1.1" 200 OK
threats-1  | INFO:     127.0.0.1:49538 - "GET /api/chris-gharfine/ready HTTP/1.1" 200 OK
threats-1  | INFO:     127.0.0.1:54448 - "GET /api/chris-gharfine/ready HTTP/1.1" 200 OK
reports-1  | RuntimeError: Deliberate local demonstration fault
reports-1  | INFO:     172.19.0.7:58436 - "GET /api/chris-gharfine/reports/incident-workload HTTP/1.1" 503 Service Unavailable
reports-1  | INFO:     172.19.0.7:58436 - "GET /api/chris-gharfine/reports/incident-workload HTTP/1.1" 200 OK
reports-1  | INFO:     127.0.0.1:49552 - "GET /api/chris-gharfine/ready HTTP/1.1" 200 OK
reports-1  | INFO:     127.0.0.1:54458 - "GET /api/chris-gharfine/ready HTTP/1.1" 200 OK
```
