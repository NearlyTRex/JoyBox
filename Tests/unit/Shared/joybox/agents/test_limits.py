# Third-party imports
import pytest

# Local imports
from joybox.agents import limits


###########################################################
# Site limits
###########################################################

def test_a_site_is_spaced_out_between_turns(page_load_pauses):
    limiter = limits.SiteLimiter(max_requests = 5)

    limiter.take_turn(["www.youtube.com"])
    assert page_load_pauses == []
    limiter.take_turn(["www.youtube.com"])
    assert len(page_load_pauses) == 1


def test_a_run_has_a_fixed_number_of_requests():
    limiter = limits.SiteLimiter(max_requests = 2)
    limiter.take_turn(["a.example", "b.example"])

    with pytest.raises(limits.LimitReached, match = "used its 2"):
        limiter.take_turn(["c.example"])


def test_a_blocked_site_is_never_given_a_turn():
    limiter = limits.SiteLimiter(max_requests = 2)

    with pytest.raises(limits.LimitReached, match = "legacygames"):
        limiter.take_turn(["www.legacygames.com"])
    assert limiter.requests == 0
