"""Rate limiting for the sensitive endpoints of my three services.

Sprint II, professional enhancement 2. Owner: Karim Hajj Ali.
Target services: Incidents (3), Vulnerabilities (7) and Notifications (8).

Some endpoints are worth protecting from bursts: creating records, assigning
incidents (each one sends a notification and an audit event), searching,
and the internal delivery endpoint other services post to. A script or a
misbehaving service hammering any of these would flood the database, the
audit log and the analysts' inboxes.

I used a sliding window: for each caller and rule I keep the timestamps of
recent requests, and a new request is allowed only if fewer than ``limit``
happened in the last ``window`` seconds. Unlike a fixed window it cannot be
gamed by sending a burst right at the edge between two windows.

Limits come from the ``KARIM_RATE_LIMITS`` environment variable, for example::

    KARIM_RATE_LIMITS=incident_create=10/60,incident_assign=5/60

so they can be tuned per environment without touching code. Anything not
listed falls back to the defaults below.

Limitation worth knowing: counters live in the memory of one process. That
is fine for one container per service, but running several instances behind
a load balancer would need a shared store such as Redis.

:author: Karim Hajj Ali
"""

import os
import threading
import time
from collections import deque
from functools import wraps

from flask import g, jsonify

#: Default limits, as (requests, window in seconds).
DEFAULT_RULES = {
    "incident_create": (10, 60),
    "incident_assign": (5, 60),
    "vulnerability_create": (10, 60),
    "search": (30, 60),
    "internal_notification": (60, 60),
}


def _parse_rules(raw):
    """Read rules from a ``name=limit/window`` comma separated string.

    Malformed entries are ignored rather than crashing the service, since a
    typo in an environment variable should not take an API down.

    :param raw: The configured string, possibly empty.
    :type raw: str
    :return: Rule name to ``(limit, window)``.
    :rtype: dict
    """
    rules = dict(DEFAULT_RULES)
    for part in (raw or "").split(","):
        part = part.strip()
        if "=" not in part or "/" not in part:
            continue
        name, _, spec = part.partition("=")
        limit, _, window = spec.partition("/")
        try:
            limit, window = int(limit), float(window)
        except ValueError:
            continue
        if limit > 0 and window > 0:
            rules[name.strip()] = (limit, window)
    return rules


class RateLimiter:
    """Sliding window limiter keyed by rule and caller.

    :param rules: Rule name to ``(limit, window seconds)``.
    :type rules: dict
    :param clock: Time source, swappable in tests.
    :type clock: callable, optional
    """

    def __init__(self, rules, clock=time.monotonic):
        self.rules = rules
        self._clock = clock
        self._hits = {}
        self._lock = threading.Lock()

    def check(self, rule, caller):
        """Record one request and say whether it is allowed.

        :param rule: Rule name from :data:`DEFAULT_RULES` or the config.
        :type rule: str
        :param caller: Who is calling, for example ``"user:5"``.
        :type caller: str
        :return: ``(allowed, limit, remaining, retry_after_seconds)``.
        :rtype: tuple
        """
        limit, window = self.rules.get(rule, (10 ** 9, 1))
        now = self._clock()
        key = (rule, caller)
        with self._lock:
            hits = self._hits.setdefault(key, deque())
            while hits and now - hits[0] >= window:
                hits.popleft()
            if len(hits) >= limit:
                retry_after = window - (now - hits[0])
                return False, limit, 0, max(retry_after, 0.0)
            hits.append(now)
            return True, limit, limit - len(hits), 0.0

    def reset(self):
        """Forget every counter. Used by tests.

        :return: ``None``
        :rtype: NoneType
        """
        with self._lock:
            self._hits.clear()


#: The one limiter each service process uses.
LIMITER = RateLimiter(_parse_rules(os.environ.get("KARIM_RATE_LIMITS", "")))


def too_many_requests(rule, limit, retry_after):
    """Build the 429 response.

    :param rule: Which rule was exceeded.
    :type rule: str
    :param limit: The limit for that rule.
    :type limit: int
    :param retry_after: Seconds until another request will be accepted.
    :type retry_after: float
    :return: A Flask response tuple.
    :rtype: tuple
    """
    seconds = max(int(retry_after) + 1, 1)
    response = jsonify({
        "status": "error",
        "code": "RATE_LIMITED",
        "message": "Too many requests for this operation. Try again in %d "
                   "seconds." % seconds,
    })
    response.status_code = 429
    response.headers["Retry-After"] = str(seconds)
    response.headers["X-RateLimit-Limit"] = str(limit)
    response.headers["X-RateLimit-Remaining"] = "0"
    response.headers["X-RateLimit-Rule"] = rule
    return response


def enforce(rule, caller):
    """Check a limit from inside a view.

    Used where the caller is only known after the view has done its own
    authentication, like the internal endpoint that authenticates services.

    :param rule: Rule name.
    :type rule: str
    :param caller: Who is calling.
    :type caller: str
    :return: A 429 response to return, or ``None`` if allowed.
    :rtype: flask.Response or NoneType
    """
    allowed, limit, remaining, retry_after = LIMITER.check(rule, caller)
    g.rate_limit_headers = {
        "X-RateLimit-Limit": str(limit),
        "X-RateLimit-Remaining": str(remaining),
        "X-RateLimit-Rule": rule,
    }
    if not allowed:
        return too_many_requests(rule, limit, retry_after)
    return None


def rate_limited(rule):
    """Decorator limiting a route per authenticated user.

    Put it *below* ``@require_role`` so authentication runs first and the
    counter is keyed by the real user rather than anything the client sends::

        @incidents_bp.route("/incidents", methods=["POST"])
        @require_role(constants.ROLE_ADMIN, constants.ROLE_EMPLOYEE)
        @rate_limited("incident_create")
        def api_create_incident():
            ...

    :param rule: Rule name.
    :type rule: str
    :return: The decorator.
    :rtype: function
    """

    def decorator(view):

        @wraps(view)
        def wrapper(*args, **kwargs):
            identity = getattr(g, "identity", None)
            caller = "user:%s" % identity["id"] if identity else "anonymous"
            refused = enforce(rule, caller)
            if refused is not None:
                return refused
            return view(*args, **kwargs)

        return wrapper

    return decorator


def add_rate_limit_headers(response):
    """Attach the remaining quota to allowed responses.

    Registered as an ``after_request`` hook so clients, and screenshots, can
    see how many requests are left in the window.

    :param response: The outgoing response.
    :type response: flask.Response
    :return: The same response.
    :rtype: flask.Response
    """
    for name, value in (getattr(g, "rate_limit_headers", None) or {}).items():
        response.headers.setdefault(name, value)
    return response
