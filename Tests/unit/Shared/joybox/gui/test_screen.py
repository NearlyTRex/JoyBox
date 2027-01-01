# Imports
import sys
import types

# Third-party imports
import pytest

# Local imports
from joybox import gui

###########################################################
# Screen resolution
#
# Games open at the primary monitor's size.
###########################################################


def add_monitor(monitors, width, height, is_primary):
    monitors.append(types.SimpleNamespace(width = width, height = height, is_primary = is_primary))


@pytest.fixture
def monitors(monkeypatch):
    found = []
    monkeypatch.setitem(sys.modules, "screeninfo", types.SimpleNamespace(get_monitors = lambda: found))
    return found


def test_the_primary_monitor_gives_the_resolution(monitors):
    add_monitor(monitors, 800, 600, False)
    add_monitor(monitors, 2560, 1440, True)
    assert gui.get_current_screen_resolution() == (2560, 1440)


def test_no_primary_monitor_reads_as_zero(monitors):
    add_monitor(monitors, 800, 600, False)
    assert gui.get_current_screen_resolution() == (0, 0)
