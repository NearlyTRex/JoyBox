# Imports
import os
import sys
import pytest

# Local imports


# The helper modules beside this conftest are imported by name
_here = os.path.dirname(os.path.abspath(__file__))
if _here not in sys.path:
    sys.path.append(_here)


@pytest.fixture
def argv(monkeypatch):
    def set_argv(*values):
        monkeypatch.setattr(sys, "argv", ["script.py"] + list(values))
    set_argv()
    return set_argv
