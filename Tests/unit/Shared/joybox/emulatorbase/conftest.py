# Imports
import os
import sys
import pytest

# Local imports
from joybox import environment
from joybox import platform_info


# The helper modules beside this conftest are imported by name
_here = os.path.dirname(os.path.abspath(__file__))
if _here not in sys.path:
    sys.path.append(_here)


@pytest.fixture
def emulator_root(monkeypatch):
    from emulatorbase_helpers import ROOT
    monkeypatch.setattr(
        environment, "get_emulators_root_dir", lambda: ROOT)
    monkeypatch.setattr(
        platform_info, "get_current_platform", lambda: "linux")
    return ROOT
