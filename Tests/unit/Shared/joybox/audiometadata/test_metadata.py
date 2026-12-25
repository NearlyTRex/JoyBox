# Third-party imports
import pytest

# Local imports
from joybox import audiometadata
from joybox import modules


def test_the_class_needs_every_mutagen_module(monkeypatch):
    monkeypatch.setattr(modules, "import_python_module_package",
        lambda module_path, module_name: None)
    with pytest.raises(ImportError):
        audiometadata.AudioMetadata()
