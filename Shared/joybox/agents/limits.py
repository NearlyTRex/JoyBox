# Imports
import dataclasses

# Local imports
from joybox import webpage
from joybox.agents import definitions

# A run that has used up its requests, or asked for a site no agent may use
class LimitReached(RuntimeError):
    pass

# Spaces out and counts the requests a run makes to other sites: one at a time, waiting out
# each site's interval, up to a total for the run
@dataclasses.dataclass
class SiteLimiter:
    max_requests: int
    requests: int = 0

    # Wait for a turn at each site; LimitReached when one is blocked or the run has no requests left
    def take_turn(self, sites):
        for site in sites:
            if definitions.is_blocked_site(site):
                raise LimitReached("agents may not use %s" % site)
            if self.requests >= self.max_requests:
                raise LimitReached("this run has used its %d site requests" % self.max_requests)
            self.requests += 1
            webpage.wait_for_page_load_turn("https://" + site)
