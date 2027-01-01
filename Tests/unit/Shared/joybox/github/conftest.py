# Third-party imports
import pytest


@pytest.fixture(autouse = True)
def logged(caplog):
    caplog.set_level("INFO")
    return caplog
