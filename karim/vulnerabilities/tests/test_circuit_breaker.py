"""Unit tests for the circuit breaker's state machine (enhancement 1).

A fake clock drives time, so the reset timeout can be "waited out" instantly
and the half open state tested without sleeping.

:author: Karim Hajj Ali
"""

import pytest

from resilience.circuit_breaker import (CLOSED, HALF_OPEN, OPEN,
                                        CircuitBreaker, CircuitOpenError)


class FakeClock:
    """A clock that only moves when told to."""

    def __init__(self):
        self.now = 1000.0

    def __call__(self):
        return self.now


@pytest.fixture
def clock():
    return FakeClock()


@pytest.fixture
def breaker(clock):
    return CircuitBreaker("assets", failure_threshold=3, reset_timeout=10,
                          clock=clock)


def fail(breaker, times=1):
    for _ in range(times):
        breaker.before_call()
        breaker.record_failure("connection refused")


def test_starts_closed_and_lets_calls_through(breaker):
    assert breaker.state == CLOSED
    breaker.before_call()


def test_stays_closed_below_the_threshold(breaker):
    fail(breaker, 2)
    assert breaker.state == CLOSED


def test_a_success_resets_the_failure_count(breaker):
    fail(breaker, 2)
    breaker.before_call()
    breaker.record_success()
    fail(breaker, 2)
    assert breaker.state == CLOSED


def test_opens_at_the_threshold_and_refuses_calls(breaker):
    fail(breaker, 3)
    assert breaker.state == OPEN
    with pytest.raises(CircuitOpenError) as caught:
        breaker.before_call()
    assert caught.value.retry_after == pytest.approx(10)


def test_becomes_half_open_after_the_timeout(breaker, clock):
    fail(breaker, 3)
    clock.now += 10
    assert breaker.state == HALF_OPEN


def test_half_open_allows_only_one_trial_call(breaker, clock):
    fail(breaker, 3)
    clock.now += 10
    breaker.before_call()
    with pytest.raises(CircuitOpenError):
        breaker.before_call()


def test_successful_trial_closes_the_circuit(breaker, clock):
    fail(breaker, 3)
    clock.now += 10
    breaker.before_call()
    breaker.record_success()
    assert breaker.state == CLOSED


def test_failed_trial_opens_it_again_with_a_fresh_timeout(breaker, clock):
    fail(breaker, 3)
    clock.now += 10
    fail(breaker, 1)
    assert breaker.state == OPEN
    clock.now += 9
    assert breaker.state == OPEN
    clock.now += 1
    assert breaker.state == HALF_OPEN


def test_history_records_every_transition(breaker, clock):
    fail(breaker, 3)
    clock.now += 10
    breaker.before_call()
    breaker.record_success()
    moves = [(h["from"], h["to"]) for h in breaker.history]
    assert moves == [(CLOSED, OPEN), (OPEN, HALF_OPEN), (HALF_OPEN, CLOSED)]


def test_open_circuit_error_is_a_connection_error():
    """Existing clients already map ConnectionError to 503, so this has to be one."""
    import requests
    assert issubclass(CircuitOpenError, requests.ConnectionError)
