# Imports
import types

# Third-party imports
import pytest

# Local imports
from file_helpers import write_files
from joybox import config
from joybox.collection import sources

###########################################################
# Source files
###########################################################

GAME = types.SimpleNamespace(get_name = lambda: "A Game", get_platform = lambda: "Computer - Disc")


def test_a_game_without_source_files_quits_with_a_popup(tmp_path, popups):
    write_files(tmp_path / "full", "a.chd")

    sources.require_source_files(GAME, str(tmp_path / "full"), config.LockerType.LOCAL)
    assert popups == []
    with pytest.raises(SystemExit):
        sources.require_source_files(GAME, str(tmp_path / "empty"), config.LockerType.LOCAL)
    assert popups == ["Source files unavailable"]
