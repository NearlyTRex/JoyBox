# Third-party imports
import pytest

# Local imports
from joybox import config
from joybox import emulatorbase
from joybox import archive
from joybox import environment
from joybox import filebulk
from joybox import fileops
from joybox import hashutil
from joybox import logger
from joybox import programs
from joybox import programsetup
from joybox import runoptions
from emulatorbase_helpers import Bare, ROOT, build


def test_the_base_emulator_sets_up_by_its_program_data(monkeypatch):
    calls = []
    monkeypatch.setattr(programsetup, "run_setup_steps",
        lambda family, name, offline = False, setup_params = None: calls.append((family, name, offline)) or True)

    base = emulatorbase.EmulatorBase()

    assert (base.setup(), base.setup_offline()) == (True, True)
    assert calls == [("emulators", "", False), ("emulators", "", True)]


def test_the_base_emulator_configure_step_succeeds_as_a_no_op():
    assert Bare().configure() is True


def test_the_base_emulator_installs_addons_successfully():
    # Most emulators have no addons; the default must not report failure.
    assert Bare().install_addons() is True


###########################################################
# System file verification
###########################################################

SYSTEM_FILES = {"bios/a.bin": "aaaa", "bios/b.bin": "bbbb"}


@pytest.fixture
def locker_hashes(monkeypatch):
    hashes = {"/locker/TestMulator/bios/a.bin": "aaaa", "/locker/TestMulator/bios/b.bin": "bbbb"}
    reads = []

    def md5(src, flags = runoptions.CallFlags(), **kwargs):
        reads.append(src)
        return "" if flags.pretend_run else hashes[src]

    monkeypatch.setattr(environment, "get_locker_gaming_emulator_setup_dir",
        lambda name: "/locker/%s" % name)
    monkeypatch.setattr(hashutil, "calculate_file_md5", md5)
    return {"hashes": hashes, "reads": reads}


def test_matching_system_files_verify(locker_hashes):
    assert build({}).verify_system_files(SYSTEM_FILES, config.SetupParams()) is True
    assert locker_hashes["reads"] == list(locker_hashes["hashes"])


def test_a_mismatched_system_file_fails_verification(locker_hashes):
    locker_hashes["hashes"]["/locker/TestMulator/bios/a.bin"] = "ffff"

    assert build({}).verify_system_files(SYSTEM_FILES, config.SetupParams()) is False
    assert locker_hashes["reads"] == ["/locker/TestMulator/bios/a.bin"]


def test_a_pretend_verification_passes_without_real_hashes(locker_hashes):
    params = config.SetupParams(flags = runoptions.CallFlags(pretend_run = True))

    assert build({}).verify_system_files(SYSTEM_FILES, params) is True


###########################################################
# Config files
###########################################################

@pytest.fixture
def touched(monkeypatch, emulator_root):
    calls = []
    state = {"ok": True}

    def touch_file(src, contents, **kwargs):
        calls.append((src, contents))
        return state["ok"]

    monkeypatch.setattr(fileops, "touch_file", touch_file)
    return {"calls": calls, "state": state}


def with_config_files(files):
    emulator = build({})
    emulator.get_config_files = lambda: files
    return emulator


def test_config_files_are_written_stripped_under_the_emulator_root(touched):
    assert with_config_files({"a.ini": " a \n", "b.ini": "b"}).write_config_files() is True
    assert touched["calls"] == [(ROOT + "/a.ini", "a"), (ROOT + "/b.ini", "b")]


def test_a_failed_config_file_stops_and_logs_its_label(touched, monkeypatch):
    errors = []
    monkeypatch.setattr(logger, "log_error", errors.append)
    touched["state"]["ok"] = False

    assert with_config_files({"a.ini": "a", "b.ini": "b"}).write_config_files(label = "Pair") is False
    assert len(touched["calls"]) == 1
    assert errors == ["Could not setup Pair config files"]


###########################################################
# System archives
###########################################################

@pytest.fixture
def system_archive(monkeypatch, tmp_path):
    extracted = []
    state = {"ok": True}

    def extract_archive(archive_file, extract_dir, **kwargs):
        extracted.append((archive_file, extract_dir, kwargs["skip_existing"]))
        return state["ok"]

    monkeypatch.setattr(environment, "get_locker_gaming_emulator_setup_dir", lambda name: str(tmp_path))
    monkeypatch.setattr(programs, "get_emulator_path_config_value",
        lambda name, key, platform = None: "/emu/%s/%s/%s" % (name, key, platform))
    monkeypatch.setattr(archive, "extract_archive", extract_archive)
    return {"root": tmp_path, "extracted": extracted, "state": state}


def test_a_missing_system_archive_is_skipped(system_archive):
    assert build({}).extract_system_archive("linux", "nand", config.SetupParams()) is True
    assert system_archive["extracted"] == []


def test_a_system_archive_unzips_into_the_platform_setup_dir(system_archive):
    archive_file = system_archive["root"] / "nand.zip"
    archive_file.write_text("zip")

    assert build({}).extract_system_archive("linux", "nand", config.SetupParams()) is True
    assert system_archive["extracted"] == [(str(archive_file), "/emu/TestMulator/setup_dir/linux/nand", True)]


def test_a_failed_system_archive_extraction_fails(system_archive):
    (system_archive["root"] / "nand.zip").write_text("zip")
    system_archive["state"]["ok"] = False

    assert build({}).extract_system_archive("linux", "nand", config.SetupParams()) is False


def test_system_archives_unzip_into_each_platform_in_turn(system_archive):
    emulator = build({})
    emulator.SYSTEM_ARCHIVES = ("nand", "sysdata")
    for obj in emulator.SYSTEM_ARCHIVES:
        (system_archive["root"] / (obj + ".zip")).write_text("zip")

    assert emulator.extract_system_archives(config.SetupParams()) is True
    assert [extract_dir for _, extract_dir, _ in system_archive["extracted"]] == [
        "/emu/TestMulator/setup_dir/windows/nand", "/emu/TestMulator/setup_dir/windows/sysdata",
        "/emu/TestMulator/setup_dir/linux/nand", "/emu/TestMulator/setup_dir/linux/sysdata"]


def test_verified_system_files_are_unzipped_instead_of_copied_when_archives_are_named(system_archive, monkeypatch):
    copied = []
    monkeypatch.setattr(filebulk, "smart_copy", lambda **kwargs: copied.append(kwargs) or True)
    emulator = build({})
    emulator.SYSTEM_ARCHIVES = ("nand",)
    emulator.get_system_files = lambda: {}
    (system_archive["root"] / "nand.zip").write_text("zip")

    assert emulator.install_system_files(config.SetupParams()) is True
    assert len(system_archive["extracted"]) == 2
    assert copied == []


def test_system_files_are_copied_into_each_platform_setup_dir(system_archive, monkeypatch):
    copied = []
    monkeypatch.setattr(filebulk, "smart_copy", lambda src, dest, **kwargs: copied.append((src, dest)) or True)
    emulator = build({})
    emulator.get_system_files = lambda: {"bios.bin": "md5"}

    assert emulator.copy_system_files(config.SetupParams()) is True
    assert copied == [
        (str(system_archive["root"] / "bios.bin"), "/emu/TestMulator/setup_dir/windows/bios.bin"),
        (str(system_archive["root"] / "bios.bin"), "/emu/TestMulator/setup_dir/linux/bios.bin")]


def test_a_failed_system_file_copy_stops_and_logs(system_archive, monkeypatch):
    errors = []
    monkeypatch.setattr(filebulk, "smart_copy", lambda **kwargs: False)
    monkeypatch.setattr(logger, "log_error", errors.append)
    emulator = build({})
    emulator.get_system_files = lambda: {"bios.bin": "md5"}

    assert emulator.copy_system_files(config.SetupParams()) is False
    assert errors == ["Could not setup TestMulator system files"]
