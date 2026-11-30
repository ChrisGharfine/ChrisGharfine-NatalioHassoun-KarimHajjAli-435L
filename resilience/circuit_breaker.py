"""Circuit breaker for the HTTP calls my three services make.

Sprint II, professional enhancement 1. Owner: Karim Hajj Ali.
Target services: Incidents (3), Vulnerabilities (7) and Notifications (8).

My services depend on other services over HTTP: Natalio's Users and Logs,
Chris's Assets, and my own Notifications. Before this, if Assets went down,
every vulnerability creation sat waiting for the full timeout before
failing. With a breaker in front of each dependency, a few failures in a row
"open" the circuit and later calls fail straight away with a 503, which
protects my service and gives the broken one room to recover.

The three states:

* CLOSED: normal. Calls go through and consecutive failures are counted.
* OPEN: too many failures. Calls are refused immediately until the reset
  timeout passes.
* HALF_OPEN: the timeout passed. One trial call is let through. If it works
  the circuit closes again, if it fails it opens again.

Only infrastructure problems count as failures: timeouts, refused
connections and 5xx answers. A 404 or a 401 means the other service is
alive and answering, so it counts as a success for the breaker.

:author: Karim Hajj Ali
"""

import logging
import threading
import time
from collections import deque
from datetime import datetime, timezone

import requests

import config

log = logging.getLogger("karim.circuit_breaker")

CLOSED = "closed"
OPEN = "open"
HALF_OPEN = "half_open"


class CircuitOpenError(requests.ConnectionError):
    """Raised when a call is refused because the circuit is open.

    It subclasses ``requests.ConnectionError`` on purpose. All my clients
    already treat a connection error as "dependency unavailable" and return
    503, so an open circuit lands on exactly the same, already tested path.

    :param dependency: Name of the dependency that is open.
    :type dependency: str
    :param retry_after: Seconds until a trial call is allowed.
    :type retry_after: float
    """

    def __init__(self, dependency, retry_after):
        super().__init__("circuit for '%s' is open" % dependency)
        self.dependency = dependency
        self.retry_after = retry_after


class CircuitBreaker:
    """One breaker protecting one downstream dependency.

    :param name: Dependency name, for example ``"assets"``.
    :type name: str
    :param failure_threshold: Consecutive failures that open the circuit.
    :type failure_threshold: int
    :param reset_timeout: Seconds to stay open before trying again.
    :type reset_timeout: float
    :param clock: Time source, swappable in tests, defaults to monotonic.
    :type clock: callable, optional
    """

    def __init__(self, name, failure_threshold, reset_timeout,
                 clock=time.monotonic):
        self.name = name
        self.failure_threshold = failure_threshold
        self.reset_timeout = reset_timeout
        self._clock = clock
        self._lock = threading.Lock()
        self._state = CLOSED
        self._failures = 0
        self._opened_at = None
        self._trial_in_flight = False
        self._total_rejected = 0
        #: Last few state changes, kept for the status endpoint and demos.
        self.history = deque(maxlen=20)

    # -- state handling ----------------------------------------------------

    def _move_to(self, new_state, reason):
        """Change state and remember why. Caller must hold the lock.

        :param new_state: One of ``CLOSED``, ``OPEN``, ``HALF_OPEN``.
        :type new_state: str
        :param reason: Short explanation kept in the history.
        :type reason: str
        :return: ``None``
        :rtype: NoneType
        """
        if new_state == self._state:
            return
        old = self._state
        self._state = new_state
        self.history.append({
            "at": datetime.now(timezone.utc).isoformat(),
            "from": old,
            "to": new_state,
            "reason": reason,
        })
        log.warning("circuit %s: %s -> %s (%s)", self.name, old, new_state,
                    reason)

    @property
    def state(self):
        """Current state, moving OPEN to HALF_OPEN once the timeout passed.

        :return: The current state.
        :rtype: str
        """
        with self._lock:
            self._maybe_half_open()
            return self._state

    def _maybe_half_open(self):
        """Switch OPEN to HALF_OPEN when the reset timeout has passed.

        :return: ``None``
        :rtype: NoneType
        """
        if self._state == OPEN and \
                self._clock() - self._opened_at >= self.reset_timeout:
            self._move_to(HALF_OPEN, "reset timeout of %.0fs passed"
                          % self.reset_timeout)
            self._trial_in_flight = False

    def before_call(self):
        """Decide whether a call may go through.

        :raises CircuitOpenError: If the circuit is open, or half open with a
            trial call already running.
        :return: ``None``
        :rtype: NoneType
        """
        with self._lock:
            self._maybe_half_open()
            if self._state == OPEN:
                self._total_rejected += 1
                remaining = self.reset_timeout - \
                    (self._clock() - self._opened_at)
                raise CircuitOpenError(self.name, max(remaining, 0.0))
            if self._state == HALF_OPEN:
                if self._trial_in_flight:
                    self._total_rejected += 1
                    raise CircuitOpenError(self.name, 0.0)
                self._trial_in_flight = True

    def record_success(self):
        """Note a successful call. Closes a half open circuit.

        :return: ``None``
        :rtype: NoneType
        """
        with self._lock:
            self._failures = 0
            self._trial_in_flight = False
            if self._state == HALF_OPEN:
                self._move_to(CLOSED, "trial call succeeded")

    def record_failure(self, reason):
        """Note a failed call. Opens the circuit when the threshold is hit.

        :param reason: What went wrong, kept in the history.
        :type reason: str
        :return: ``None``
        :rtype: NoneType
        """
        with self._lock:
            self._trial_in_flight = False
            if self._state == HALF_OPEN:
                self._opened_at = self._clock()
                self._move_to(OPEN, "trial call failed: %s" % reason)
                return
            self._failures += 1
            if self._failures >= self.failure_threshold:
                self._opened_at = self._clock()
                self._move_to(OPEN, "%d consecutive failures, last: %s"
                              % (self._failures, reason))

    def release_trial(self):
        """Free the half open trial slot without counting a result.

        :return: ``None``
        :rtype: NoneType
        """
        with self._lock:
            self._trial_in_flight = False

    def snapshot(self):
        """Describe the breaker for the status endpoint.

        :return: State, counters and recent transitions.
        :rtype: dict
        """
        with self._lock:
            self._maybe_half_open()
            retry_in = None
            if self._state == OPEN:
                retry_in = round(max(self.reset_timeout -
                                     (self._clock() - self._opened_at), 0), 1)
            return {
                "dependency": self.name,
                "state": self._state,
                "consecutive_failures": self._failures,
                "failure_threshold": self.failure_threshold,
                "reset_timeout_seconds": self.reset_timeout,
                "retry_in_seconds": retry_in,
                "rejected_calls": self._total_rejected,
                "recent_transitions": list(self.history),
            }

    def reset(self):
        """Force the breaker back to CLOSED. Used by tests.

        :return: ``None``
        :rtype: NoneType
        """
        with self._lock:
            self._state = CLOSED
            self._failures = 0
            self._opened_at = None
            self._trial_in_flight = False
            self._total_rejected = 0
            self.history.clear()


# ---------------------------------------------------------------------------
# One breaker per dependency, shared by every request in the process
# ---------------------------------------------------------------------------

_BREAKERS = {}
_REGISTRY_LOCK = threading.Lock()


def breaker_for(dependency):
    """Return the breaker for a dependency, creating it the first time.

    :param dependency: Name such as ``"users"`` or ``"assets"``.
    :type dependency: str
    :return: The shared breaker.
    :rtype: CircuitBreaker
    """
    with _REGISTRY_LOCK:
        if dependency not in _BREAKERS:
            _BREAKERS[dependency] = CircuitBreaker(
                dependency,
                config.BREAKER_FAILURE_THRESHOLD,
                config.BREAKER_RESET_SECONDS)
        return _BREAKERS[dependency]


def all_snapshots():
    """Describe every breaker created so far.

    :return: One snapshot per dependency.
    :rtype: list
    """
    with _REGISTRY_LOCK:
        breakers = list(_BREAKERS.values())
    return [b.snapshot() for b in sorted(breakers, key=lambda b: b.name)]


def reset_all():
    """Close every breaker. Used by tests.

    :return: ``None``
    :rtype: NoneType
    """
    with _REGISTRY_LOCK:
        breakers = list(_BREAKERS.values())
    for b in breakers:
        b.reset()


def guarded_request(dependency, method, url, **kwargs):
    """Make an HTTP call through the dependency's circuit breaker.

    Drop-in replacement for ``requests.request``. Timeouts, connection
    errors and 5xx answers count as failures. Anything else, including 4xx,
    counts as success because the dependency answered.

    :param dependency: Which breaker to use.
    :type dependency: str
    :param method: HTTP method.
    :type method: str
    :param url: Full URL.
    :type url: str
    :param kwargs: Passed straight to ``requests.request``.
    :type kwargs: object
    :raises CircuitOpenError: If the circuit refuses the call.
    :raises requests.RequestException: If the call itself failed.
    :return: The response.
    :rtype: requests.Response
    """
    breaker = breaker_for(dependency)
    breaker.before_call()
    try:
        response = requests.request(method, url, **kwargs)
    except requests.Timeout:
        breaker.record_failure("timeout")
        raise
    except requests.RequestException as failure:
        breaker.record_failure(type(failure).__name__)
        raise
    except Exception:
        # A bug on my side, not a dependency failure. Free the half open
        # trial slot so the breaker does not get stuck refusing everything.
        breaker.release_trial()
        raise

    if response.status_code >= 500:
        breaker.record_failure("HTTP %d" % response.status_code)
    else:
        breaker.record_success()
    return response
