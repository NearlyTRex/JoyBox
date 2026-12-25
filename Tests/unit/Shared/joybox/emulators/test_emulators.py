# Imports
import pytest

# Local imports
from joybox import config
from joybox import emulators
from joybox import environment
from joybox import runoptions


###########################################################
# Pretend configure
#
# A pretend run reads and writes nothing, so every emulator that verifies
# locker system files must still report success instead of a hash mismatch.
###########################################################

VERIFYING_EMULATORS = [
    "Ares", "BasiliskII", "Citra", "Dolphin", "DuckStation", "EKA2L1", "FS-UAE",
    "Mame", "Mednafen", "melonDS", "mGBA", "PCSX2", "RetroArch", "RPCS3",
    "Vita3K", "Xemu", "Yuzu",
]


@pytest.mark.parametrize("name", VERIFYING_EMULATORS)
def test_a_pretend_configure_succeeds_and_writes_nothing(name, tmp_path, monkeypatch):
    monkeypatch.setattr(environment, "get_emulators_root_dir", lambda: str(tmp_path / "emulators"))
    monkeypatch.setattr(environment, "get_locker_gaming_emulator_setup_dir",
        lambda emulator_name: str(tmp_path / "locker" / emulator_name))
    emulator = emulators.get_emulator_by_name(name)

    assert emulator.configure(config.SetupParams(flags = runoptions.CallFlags(pretend_run = True))) is True
    assert list(tmp_path.iterdir()) == []


###########################################################
# Lookup
###########################################################

def test_the_map_is_keyed_by_each_emulator_name():
    emulator_map = emulators.get_emulator_map()

    assert emulator_map
    assert {name: emulator.get_name() for name, emulator in emulator_map.items()} == {name: name for name in emulator_map}


def test_an_emulator_is_found_by_its_name():
    emulator = emulators.get_emulator_by_name("Dolphin")

    assert isinstance(emulator, emulators.Dolphin)
    assert emulator.get_name() == "Dolphin"


def test_an_unknown_name_finds_no_emulator():
    assert emulators.get_emulator_by_name("NoSuchEmulator") is None


###########################################################
# Sandboxing
#
# Only Wine runs inside the sandbox, so a program is sandboxed exactly when
# its Linux build is a Windows executable.
###########################################################

@pytest.mark.parametrize("name", sorted(emulators.get_emulator_map()))
def test_only_windows_programs_run_sandboxed_on_linux(name):
    entries = emulators.get_emulator_by_name(name).get_config()
    sandboxing = {program: entry["run_sandboxed"] for program, entry in entries.items()}

    assert sandboxing == {
        program: {"windows": False, "linux": entry["program"]["linux"].endswith(".exe")}
        for program, entry in entries.items()}
