# Local imports
from emulatorbase_helpers import Bare, build


###########################################################
# Defaults
###########################################################

def test_the_base_emulator_is_anonymous():
    assert Bare().get_name() == ""


def test_the_base_emulator_claims_no_platforms():
    assert Bare().get_platforms() == []


def test_the_base_emulator_has_no_config():
    assert Bare().get_config() == {}


###########################################################
# Path resolution
###########################################################

def test_a_config_file_is_resolved_under_the_emulator_root(emulator_root):
    emulator = build({"config_file": {"linux": "TestMulator/config.ini"}})

    assert emulator.get_config_file() == "/emulators/TestMulator/config.ini"


def test_a_setup_dir_is_resolved_under_the_emulator_root(emulator_root):
    emulator = build({"setup_dir": {"linux": "TestMulator/setup"}})

    assert emulator.get_setup_dir() == "/emulators/TestMulator/setup"


def test_a_missing_config_file_entry_resolves_to_nothing(emulator_root):
    assert build({}).get_config_file() is None


def test_a_requested_platform_selects_its_entry(emulator_root):
    emulator = build({"config_file": {
        "linux": "TestMulator/linux.ini",
        "windows": "TestMulator/windows.ini",
    }})

    assert emulator.get_config_file("windows") == "/emulators/TestMulator/windows.ini"
