# Third-party imports
import pytest

# Local imports
from joybox import runoptions
from joybox.agents import functions, limits


# What a function runs with, in the local locker the test file's root fixture sets up
@pytest.fixture
def context(root):
    return functions.ToolContext(sites = (), limiter = limits.SiteLimiter(1), flags = runoptions.CallFlags())
