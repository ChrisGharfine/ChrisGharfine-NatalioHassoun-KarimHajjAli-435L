"""Delivery of serious notifications to a third-party email/SMS provider.

Sprint II, professional enhancement 3. Owner: Karim Hajj Ali.
Target service: Notifications (8).

Stored notifications only help an analyst who happens to open the inbox. For
High and Critical alerts that is not enough, so they are also pushed to an
external provider. The flow:

1. When a High or Critical notification is created, :func:`queue_delivery`
   adds a row to ``karim_provider_deliveries`` in the same transaction.
2. The worker calls :func:`deliver_pending`, which posts each row to the
   provider through the circuit breaker.
3. The answer decides the outcome:

   * 2xx: ``sent``, with the provider's message id kept as a receipt.
   * 400, 401, 403, 422: ``failed`` straight away. Retrying a rejected
     credential or a malformed message would only fail again, so it is left
     visible for someone to fix.
   * timeout, connection error, 429, 5xx, open circuit: stays ``pending``
     and is retried with exponential backoff, up to a maximum number of
     attempts, after which it becomes ``failed``.

The API key is read from ``KARIM_PROVIDER_API_KEY`` at send time, never
logged and never stored in the database.

:author: Karim Hajj Ali
"""

from datetime import datetime, timedelta, timezone

import requests

import config
import db
from resilience.circuit_breaker import CircuitOpenError, guarded_request
from serialization import jsonify_rows

#: Answers meaning "this message will never be accepted as sent".
PERMANENT_STATUSES = (400, 401, 403, 422)


def provider_enabled():
    """Whether external delivery is configured at all.

    :return: ``True`` when a provider URL is set.
    :rtype: bool
    """
    return bool(config.PROVIDER_URL)


def recipient_for(user_id):
    """Work out where to send a user's alert.

    Natalio's internal users endpoint does not expose email addresses, so the
    mock provider addresses users by a stable alias. A real deployment would
    look the address up from the Users service instead.

    :param user_id: The recipient's user id.
    :type user_id: int
    :return: An address the provider understands.
    :rtype: str
    """
    return "user-%s@alerts.sirms.local" % user_id


def queue_delivery(cursor, notification):
    """Queue an external delivery for a notification, if it qualifies.

    Called inside the transaction that creates the notification, so the two
    always exist together.

    :param cursor: Open cursor of the notification's transaction.
    :type cursor: psycopg.Cursor
    :param notification: The stored notification.
    :type notification: dict
    :return: The new delivery id, or ``None`` if nothing was queued.
    :rtype: int or NoneType
    """
    if not provider_enabled():
        return None
    if notification.get("severity_level") not in config.PROVIDER_SEVERITIES:
        return None

    cursor.execute(
        "INSERT INTO karim_provider_deliveries "
        "(notification_id, channel, recipient, subject, body) "
        "VALUES (%s, 'email', %s, %s, %s) RETURNING delivery_id",
        (notification["notification_id"],
         recipient_for(notification["user_id"]),
         "[%s] %s" % (notification["severity_level"], notification["title"]),
         notification["message"]))
    return cursor.fetchone()["delivery_id"]


def deliveries_for(notification_id):
    """List every delivery attempt record for one notification.

    :param notification_id: The notification.
    :type notification_id: int
    :return: Delivery rows, oldest first.
    :rtype: list
    """
    return jsonify_rows(db.query_all(
        "SELECT delivery_id, notification_id, channel, recipient, status, "
        "attempts, provider_message_id, last_error, created_at, sent_at "
        "FROM karim_provider_deliveries WHERE notification_id = %s "
        "ORDER BY delivery_id", (notification_id,)))


def counts():
    """Count deliveries by status, for the worker's status output.

    :return: ``{"pending", "sent", "failed"}``.
    :rtype: dict
    """
    row = db.query_one(
        "SELECT "
        " count(*) FILTER (WHERE status = 'pending') AS pending,"
        " count(*) FILTER (WHERE status = 'sent') AS sent,"
        " count(*) FILTER (WHERE status = 'failed') AS failed "
        "FROM karim_provider_deliveries")
    return dict(row)


def _send(row):
    """Post one delivery to the provider and classify the answer.

    :param row: A pending delivery row.
    :type row: dict
    :return: ``(outcome, detail)`` where outcome is ``sent``, ``retry`` or
        ``failed`` and detail is the message id or a safe error summary.
    :rtype: tuple
    """
    try:
        key = config.provider_api_key()
    except RuntimeError:
        return "failed", "provider API key not configured"

    try:
        response = guarded_request(
            "provider", "POST", config.PROVIDER_URL + "/v1/messages",
            json={"channel": row["channel"], "to": row["recipient"],
                  "subject": row["subject"], "body": row["body"],
                  "reference": "sirms-delivery-%s" % row["delivery_id"]},
            headers={"X-Api-Key": key},
            timeout=config.HTTP_TIMEOUT_SECONDS,
            allow_redirects=False)
    except CircuitOpenError:
        return "retry", "circuit open, not attempted"
    except requests.Timeout:
        return "retry", "provider timed out"
    except requests.RequestException:
        return "retry", "provider unreachable"

    if 200 <= response.status_code < 300:
        try:
            message_id = response.json().get("id")
        except ValueError:
            message_id = None
        if not message_id:
            return "retry", "provider accepted without a message id"
        return "sent", str(message_id)

    if response.status_code in PERMANENT_STATUSES:
        # Note the status only. The provider's error body could echo our
        # request back, and it is not needed to diagnose the failure.
        return "failed", "provider rejected the message (HTTP %d)" % \
            response.status_code

    return "retry", "provider answered HTTP %d" % response.status_code


def deliver_pending(limit=None):
    """Send every delivery that is due.

    :param limit: Maximum rows to attempt, defaults to the batch size.
    :type limit: int, optional
    :return: ``{"attempted", "sent", "retry", "failed"}``.
    :rtype: dict
    """
    counters = {"attempted": 0, "sent": 0, "retry": 0, "failed": 0}
    if not provider_enabled():
        return counters

    rows = db.query_all(
        "SELECT * FROM karim_provider_deliveries "
        "WHERE status = 'pending' AND next_attempt_at <= now() "
        "ORDER BY created_at LIMIT %s",
        (limit or config.OUTBOX_BATCH_SIZE,))

    for row in rows:
        counters["attempted"] += 1
        outcome, detail = _send(row)
        attempts = row["attempts"] + 1
        now = datetime.now(timezone.utc)

        if outcome == "sent":
            db.execute(
                "UPDATE karim_provider_deliveries SET status = 'sent', "
                "attempts = %s, provider_message_id = %s, last_error = NULL, "
                "sent_at = %s WHERE delivery_id = %s",
                (attempts, detail, now, row["delivery_id"]))
            counters["sent"] += 1
            continue

        if outcome == "retry" and attempts < config.PROVIDER_MAX_ATTEMPTS:
            delay = min(2 ** attempts, config.OUTBOX_MAX_BACKOFF_SECONDS)
            db.execute(
                "UPDATE karim_provider_deliveries SET attempts = %s, "
                "last_error = %s, next_attempt_at = %s "
                "WHERE delivery_id = %s",
                (attempts, detail[:300], now + timedelta(seconds=delay),
                 row["delivery_id"]))
            counters["retry"] += 1
            continue

        if outcome == "retry":
            detail = "gave up after %d attempts: %s" % (attempts, detail)
        db.execute(
            "UPDATE karim_provider_deliveries SET status = 'failed', "
            "attempts = %s, last_error = %s WHERE delivery_id = %s",
            (attempts, detail[:300], row["delivery_id"]))
        counters["failed"] += 1

    return counters
