"""Local Sentry envelope receiver for the controlled coursework demo."""
import gzip
import json
import zlib
from flask import Flask, request, abort
app=Flask(__name__)
app.config["MAX_CONTENT_LENGTH"]=1024*1024

@app.post("/api/1/envelope/")
def receive():
    raw=request.get_data()
    encoding=request.headers.get("Content-Encoding","")
    if encoding=="gzip":
        raw=gzip.decompress(raw)
    elif encoding=="deflate":
        raw=zlib.decompress(raw)
    elif encoding:
        abort(415)
    lines=raw.splitlines()
    if len(lines)<3:
        abort(400)
    value=json.loads(lines[2])
    if "exception" in value:
        print(json.dumps({k:value.get(k) for k in ("event_id","environment","tags","exception")}),flush=True)
    return "",200
