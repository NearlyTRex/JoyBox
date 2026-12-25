# Imports
import os
import sys

# Third-party imports
import pytest

# Local imports
from joybox import environment
from joybox import fileops
from joybox import release

# Helpers beside this file are imported by name, so this directory has to be
# importable; pytest only loads conftest itself. Appended rather than inserted,
# so this directory's own conftest cannot shadow the suite's top level one.
_here = os.path.dirname(os.path.abspath(__file__))
if _here not in sys.path:
    sys.path.append(_here)


# The stored-release restore, recorded; each test file supplies its own program_paths.
# emulator_helpers is importable only once the path above is set, so it is imported here
@pytest.fixture
def stored(monkeypatch, program_paths):
    from emulator_helpers import Release
    fake = Release()
    monkeypatch.setattr(release, "setup_stored_release", fake)
    return fake


# The config files an emulator writes, recorded; state decides whether each write succeeds
@pytest.fixture
def touched(monkeypatch):
    calls = []
    state = {"ok": True}

    def touch(src, contents, **kwargs):
        calls.append((src, contents, kwargs))
        return state["ok"]

    monkeypatch.setattr(environment, "get_emulators_root_dir", lambda: "/emulators")
    monkeypatch.setattr(fileops, "touch_file", touch)
    return {"calls": calls, "state": state}
