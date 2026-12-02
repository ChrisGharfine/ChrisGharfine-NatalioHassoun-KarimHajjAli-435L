"""Unit tests for the sliding window rate limiter (enhancement 2).

:author: Karim Hajj Ali
"""

import pytest

from resilience.rate_limit import RateLimiter, _parse_rules


class FakeClock:
    def __init__(self):
        self.now = 0.0

    def __call__(self):
        return self.now


@pytest.fixture
def clock():
    return FakeClock()


@pytest.fixture
def limiter(clock):
    return RateLimiter({"assign": (3, 60)}, clock=clock)


def test_allows_up_to_the_limit_then_refuses(limiter):
    results = [limiter.check("assign", "user:1")[0] for _ in range(4)]
    assert results == [True, True, True, False]


def test_remaining_counts_down(limiter):
    remaining = [limiter.check("assign", "user:1")[2] for _ in range(3)]
    assert remaining == [2, 1, 0]


def test_each_caller_has_their_own_quota(limiter):
    for _ in range(3):
        limiter.check("assign", "user:1")
    assert limiter.check("assign", "user:2")[0] is True


def test_window_slides(limiter, clock):
    limiter.check("assign", "user:1")
    clock.now = 30
    limiter.check("assign", "user:1")
    limiter.check("assign", "user:1")
    assert limiter.check("assign", "user:1")[0] is False
    clock.now = 60
    # The first request is now out of the window, so one slot frees up.
    assert limiter.check("assign", "user:1")[0] is True


def test_retry_after_says_when_a_slot_frees(limiter, clock):
    for _ in range(3):
        limiter.check("assign", "user:1")
    clock.now = 45
    allowed, _, _, retry_after = limiter.check("assign", "user:1")
    assert allowed is False
    assert retry_after == pytest.approx(15)


def test_unknown_rule_is_not_limited(limiter):
    assert all(limiter.check("other", "user:1")[0] for _ in range(100))


def test_rules_are_read_from_configuration():
    rules = _parse_rules("incident_assign=2/30, search=100/60")
    assert rules["incident_assign"] == (2, 30.0)
    assert rules["search"] == (100, 60.0)


@pytest.mark.parametrize("bad", ["incident_assign=abc/60", "nonsense",
                                 "search=0/60", "search=5/-1"])
def test_malformed_rules_fall_back_to_defaults(bad):
    from resilience.rate_limit import DEFAULT_RULES
    rules = _parse_rules(bad)
    assert rules["search"] == DEFAULT_RULES["search"]
    assert rules["incident_assign"] == DEFAULT_RULES["incident_assign"]
