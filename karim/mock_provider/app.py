"""A local stand-in for a third-party email/SMS provider.

Sprint II, part of enhancement 3. Owner: Karim Hajj Ali.

The spec allows "a local/mock equivalent" of an email, SMS or chat provider.
This behaves like a small version of a real one such as SendGrid or Twilio:

* ``POST /v1/messages`` accepts a message, checks the API key, and answers
  ``202`` with a message id.
* ``GET  /v1/messages`` lists what was received, so a demo can prove the
  alert actually arrived.
* ``PUT  /v1/mode`` switches between behaviours, to demonstrate failure
  handling without editing code:

  * ``ok``: accept everything (default)
  * ``fail``: answer 503, like a provider outage
  * ``slow``: wait longer than the caller's timeout
  * ``reject``: answer 400, like a message the provider refuses

Messages are appended to a JSON lines file in ``MOCK_PROVIDER_DATA_DIR`` so
they survive a container restart when that folder is a volume.

Run it locally with::

    MOCK_PROVIDER_API_KEY=some-key python karim/mock_provider/app.py

:author: Karim Hajj Ali
"""

import hmac
import json
import os
import threading
import time
import uuid
from datetime import datetime, timezone

from flask import Flask, jsonify, request

app = Flask("mock_provider")

MODES = ("ok", "fail", "slow", "reject")
_state = {"mode": os.environ.get("MOCK_PROVIDER_MODE", "ok")}
_lock = threading.Lock()

DATA_DIR = os.environ.get("MOCK_PROVIDER_DATA_DIR",
                          os.path.join(os.path.dirname(__file__), "data"))
STORE = os.path.join(DATA_DIR, "messages.jsonl")


def _key_ok():
    """Check the caller's API key in constant time.

    :return: ``True`` if the key matches the configured one.
    :rtype: bool
    """
    expected = os.environ.get("MOCK_PROVIDER_API_KEY", "")
    given = request.headers.get("X-Api-Key", "")
    return bool(expected) and hmac.compare_digest(given.encode(),
                                                  expected.encode())


def _unauthorized():
    """Standard answer for a missing or wrong key.

    :return: A ``401`` response.
    :rtype: tuple
    """
    return jsonify({"error": "invalid or missing API key"}), 401


@app.route("/health", methods=["GET"])
def health():
    """Liveness check.

    :return: ``200`` with the current mode.
    :rtype: flask.Response
    """
    return jsonify({"status": "ok", "service": "mock-provider",
                    "mode": _state["mode"]}), 200


@app.route("/v1/messages", methods=["POST"])
def send_message():
    """Accept one message for delivery.

    :return: ``202`` with a message id, or an error matching the mode.
    :rtype: flask.Response
    """
    if not _key_ok():
        return _unauthorized()

    mode = _state["mode"]
    if mode == "fail":
        return jsonify({"error": "provider temporarily unavailable"}), 503
    if mode == "slow":
        time.sleep(float(os.environ.get("MOCK_PROVIDER_SLOW_SECONDS", "8")))
    if mode == "reject":
        return jsonify({"error": "message rejected by provider policy"}), 400

    body = request.get_json(silent=True) or {}
    missing = [f for f in ("channel", "to", "subject", "body")
               if not isinstance(body.get(f), str) or not body.get(f).strip()]
    if missing:
        return jsonify({"error": "missing fields: %s" % ", ".join(missing)}), 400

    record = {
        "id": "msg_" + uuid.uuid4().hex[:16],
        "received_at": datetime.now(timezone.utc).isoformat(),
        "channel": body["channel"],
        "to": body["to"],
        "subject": body["subject"],
        "body": body["body"],
        "reference": body.get("reference"),
        "status": "queued",
    }
    os.makedirs(DATA_DIR, exist_ok=True)
    with _lock, open(STORE, "a", encoding="utf-8") as fh:
        fh.write(json.dumps(record) + "\n")

    return jsonify({"id": record["id"], "status": "queued"}), 202


@app.route("/v1/messages", methods=["GET"])
def list_messages():
    """List the most recent messages received.

    :return: ``200`` with up to the last 50 messages, newest first.
    :rtype: flask.Response
    """
    if not _key_ok():
        return _unauthorized()
    if not os.path.exists(STORE):
        return jsonify({"count": 0, "messages": []}), 200
    with _lock, open(STORE, encoding="utf-8") as fh:
        rows = [json.loads(line) for line in fh if line.strip()]
    rows = rows[-50:][::-1]
    return jsonify({"count": len(rows), "messages": rows}), 200


@app.route("/v1/mode", methods=["PUT"])
def set_mode():
    """Switch the provider's behaviour for failure demonstrations.

    :return: ``200`` with the new mode, or ``400`` for an unknown one.
    :rtype: flask.Response
    """
    if not _key_ok():
        return _unauthorized()
    mode = (request.get_json(silent=True) or {}).get("mode")
    if mode not in MODES:
        return jsonify({"error": "mode must be one of %s" % ", ".join(MODES)}), 400
    _state["mode"] = mode
    return jsonify({"mode": mode}), 200


if __name__ == "__main__":
    app.run(host=os.environ.get("MOCK_PROVIDER_HOST", "127.0.0.1"),
            port=int(os.environ.get("MOCK_PROVIDER_PORT", "8090")))
