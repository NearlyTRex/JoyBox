# Imports
import os
import sys

# Third-party imports
import pytest

# Local imports
from joybox import manifest
from joybox import storebase

# Helpers beside this file are imported by name, so this directory has to be
# importable; appended so the suite's top level conftest is not shadowed.
_here = os.path.dirname(os.path.abspath(__file__))
if _here not in sys.path:
    sys.path.append(_here)


@pytest.fixture
def no_manifest(monkeypatch):
    monkeypatch.setattr(storebase.store.manifest, "get_manifest_instance", manifest.Manifest)
