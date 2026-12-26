# Imports
import os

# Local imports
from joybox import config
from joybox import runoptions
from joybox import programs as program_paths
from joybox import release
from joybox import sourcebuild
from joybox import filebulk
from joybox import archive
from joybox import emulatorcommon
from joybox import environment
from joybox import fileops
from joybox import gui
from joybox import hashutil
from fakes import flat_options

###########################################################
# Emulator seams
#
# Every emulator module drives the same handful of collaborators: release
# downloads and restores, program paths, config file writes, locker system
# files (verified by md5, then copied or extracted), and the common launcher.
# Seams replaces all of them with recorders so a test can run setup,
# configure and launch end to end and assert on what was asked for.
###########################################################

PLATFORMS = ["windows", "linux"]

RELEASE_FUNCTIONS = [
    "download_github_release",
    "download_general_release",
    "download_webpage_release",
    "setup_stored_release",
]

# The argument that says where each kind of release comes from
RELEASE_SOURCES = {
    "download_github_release": "github_repo",
    "download_general_release": "archive_url",
    "download_webpage_release": "webpage_url",
    "build_appimage_from_source": "release_url",
    "setup_stored_release": "archive_dir",
}

BAD_MD5 = "0" * 32


class Recorder:
    # Records the keyword arguments of each call; the call numbers in
    # failures (counted from 1) report failure.
    def __init__(self):
        self.calls = []
        self.failures = set()

    def __call__(self, **kwargs):
        self.calls.append(kwargs)
        return len(self.calls) not in self.failures

    def tagged(self, tag):
        def record(**kwargs):
            return self(release = tag, **flat_options(kwargs))
        return record

    def values(self, *keys):
        if len(keys) == 1:
            return [call.get(keys[0]) for call in self.calls]
        return [tuple(call.get(key) for key in keys) for call in self.calls]


# A release download or restore that records its call; the calls numbered in failures fail
class Release:
    def __init__(self):
        self.calls = []
        self.failures = set()

    def __call__(self, **kwargs):
        self.calls.append(flat_options(kwargs))
        return len(self.calls) not in self.failures


class PopupQuit(Exception):
    pass


class Seams:
    def __init__(self, monkeypatch, tmp_path, module):
        self.module = module
        self.monkeypatch = monkeypatch
        self.emulator_class = find_emulator_class(module)
        self.name = self.emulator_class().get_name()
        self.wanted = set(PLATFORMS)
        self.locker_root = tmp_path / "locker"
        self.cache_dir = tmp_path / "cache"
        self.cache_dir.mkdir()
        self.hashes = dict(self.emulator_class().get_system_files())
        self.popups = []

        # Releases share one recorder so their order across functions is kept
        self.releases = Recorder()
        for name in RELEASE_FUNCTIONS:
            monkeypatch.setattr(release, name, self.releases.tagged(name))
        monkeypatch.setattr(
            sourcebuild, "build_appimage_from_source", self.releases.tagged("build_appimage_from_source"))

        programs = program_paths
        monkeypatch.setattr(programs, "should_program_be_installed",
            lambda name, platform: platform in self.wanted)
        monkeypatch.setattr(programs, "get_program_install_dir",
            lambda name, platform: "/install/%s/%s" % (name, platform))
        monkeypatch.setattr(programs, "get_program_backup_dir",
            lambda name, platform: "/backup/%s/%s" % (name, platform))
        monkeypatch.setattr(programs, "get_emulator_path_config_value",
            lambda name, key, platform = None: "/emu/%s/%s/%s" % (name, key, platform))
        monkeypatch.setattr(programs, "get_emulator_program", lambda name, platform = None: "/bin/%s" % name)

        monkeypatch.setattr(environment, "get_emulators_root_dir", lambda: "/emulators")
        monkeypatch.setattr(environment, "get_locker_gaming_emulator_setup_dir", self.locker)
        monkeypatch.setattr(hashutil, "calculate_file_md5", self.md5)

        self.touched = Recorder()
        self.copied = Recorder()
        self.extracted = Recorder()
        self.launched = Recorder()
        monkeypatch.setattr(fileops, "touch_file", self.touched)
        monkeypatch.setattr(filebulk, "smart_copy", self.copied)
        monkeypatch.setattr(archive, "extract_archive", self.extracted)
        monkeypatch.setattr(emulatorcommon, "simple_launch", self.launched)
        monkeypatch.setattr(gui, "display_error_popup", self.popup)

    def fake(self, owner, name):
        # Replaces owner.name with a fresh recorder, for collaborators one module uses alone
        recorder = Recorder()
        self.monkeypatch.setattr(owner, name, recorder)
        return recorder

    def locker(self, name):
        return str(self.locker_root / name)

    def add_locker_file(self, relative):
        target = self.locker_root / self.name / relative
        target.parent.mkdir(parents = True, exist_ok = True)
        target.write_bytes(b"")
        return str(target)

    def emulator(self):
        return self.emulator_class()

    def md5(self, src, flags = runoptions.CallFlags(), **kwargs):
        if flags.pretend_run:
            return ""
        relative = os.path.relpath(src, self.locker(self.name))
        return self.hashes[relative]

    def popup(self, title_text, message_text):
        self.popups.append(title_text)
        raise PopupQuit()


def find_emulator_class(module):
    # Each emulator module defines exactly one EmulatorBase subclass
    found = [value for value in vars(module).values()
        if isinstance(value, type) and issubclass(value, module.emulatorbase.EmulatorBase)
        and value.__module__ == module.__name__]
    assert len(found) == 1, module.__name__
    return found[0]


class Game:
    def __init__(self, cache_dir = None, platform = None, save_dir = None):
        self.cache_dir = cache_dir
        self.platform = platform
        self.save_dir = save_dir

    def get_local_cache_dir(self):
        return self.cache_dir

    def get_platform(self):
        return self.platform

    def get_save_dir(self):
        return self.save_dir


def make_packages(root, *names):
    # An add-on dir holding empty files with these names
    root.mkdir()
    for name in names:
        (root / name).write_text("")
    return str(root)


def all_params():
    return config.SetupParams(locker_type = "local", flags = runoptions.CallFlags(verbose = True, pretend_run = True, exit_on_failure = True))


def assert_params_passed(calls, with_locker = False):
    # Every call carries the flags of all_params()
    assert calls
    for call in calls:
        assert (call["flags"].verbose, call["flags"].pretend_run, call["flags"].exit_on_failure) == (True, True, True)
        if with_locker and call["release"] != "setup_stored_release":
            assert call["locker_type"] == "local"


###########################################################
# Setup
#
# setup downloads or builds each wanted platform's program and setup_offline
# restores it from the backup dir; both stop at the first failure.
###########################################################

SETUP_METHODS = ["setup", "setup_offline"]


def run(seams, method, params = None):
    return getattr(seams.emulator(), method)(params)


def check_passes_the_setup_params_through(seams, method):
    assert run(seams, method, all_params()) is True
    assert_params_passed(seams.releases.calls, with_locker = method == "setup")


def check_skips_platforms_that_are_not_wanted(seams, method):
    seams.wanted.clear()

    assert run(seams, method) is True
    assert seams.releases.calls == []


def check_stops_at_the_failed_call(seams, method, failing_call):
    seams.releases.failures.add(failing_call)

    assert run(seams, method) is False
    assert len(seams.releases.calls) == failing_call


def fetched_releases(seams):
    # (release function, where it fetches from, where it installs) per call
    return [(call["release"], call[RELEASE_SOURCES[call["release"]]], call["install_dir"])
        for call in seams.releases.calls]


def stored_releases(seams):
    return seams.releases.values("release", "archive_dir", "install_dir")


def expected_stored(name, platforms = None):
    return [("setup_stored_release", "/backup/%s/%s" % (name, platform), "/install/%s/%s" % (name, platform))
        for platform in (PLATFORMS if platforms is None else platforms)]


###########################################################
# Configure
#
# configure writes every config file under the emulators root, then verifies
# the locker system files by md5 and copies or extracts them into each
# platform's setup dir.
###########################################################

# Configure alone: config files written under /emulators, locker system files
# under /locker/<name>/ checked against the module's system_files hashes
class ConfigureSeams:
    def __init__(self, monkeypatch, module):
        self.touched = []
        self.copied = []
        self.touch_ok = True
        self.copy_ok = True
        self.hashes = dict(find_emulator_class(module)().get_system_files())
        monkeypatch.setattr(environment, "get_emulators_root_dir", lambda: "/emulators")
        monkeypatch.setattr(environment, "get_locker_gaming_emulator_setup_dir",
            lambda name: "/locker/%s" % name)
        monkeypatch.setattr(program_paths, "get_emulator_path_config_value",
            lambda name, key, platform = None: "/emu/%s/%s" % (key, platform))
        monkeypatch.setattr(fileops, "touch_file", self.touch)
        monkeypatch.setattr(filebulk, "smart_copy", self.copy)
        monkeypatch.setattr(hashutil, "calculate_file_md5", self.md5)

    def touch(self, src, contents, **kwargs):
        self.touched.append((src, contents))
        return self.touch_ok

    def copy(self, src, dest, **kwargs):
        self.copied.append((src, dest))
        return self.copy_ok

    def md5(self, src, flags = runoptions.CallFlags(), **kwargs):
        if flags.pretend_run:
            return ""
        return self.hashes[src.split("/", 3)[3]]


def check_writes_every_config_file(seams):
    assert seams.emulator().configure() is True

    assert seams.touched.values("src", "contents") == [
        ("/emulators/%s" % name, contents.strip()) for name, contents in seams.emulator().get_config_files().items()]


def check_stops_when_a_config_file_cannot_be_written(seams):
    seams.touched.failures.add(1)

    assert seams.emulator().configure() is False
    assert len(seams.touched.calls) == 1
    assert seams.copied.calls == seams.extracted.calls == []


def check_configure_passes_the_setup_params_through(seams):
    assert seams.emulator().configure(all_params()) is True
    for recorder in (seams.touched, seams.copied, seams.extracted):
        for call in recorder.calls:
            assert (call["flags"].verbose, call["flags"].pretend_run, call["flags"].exit_on_failure) == (True, True, True)


def check_copies_system_files_to_each_platform(seams):
    assert seams.emulator().configure() is True

    assert seams.copied.values("src", "dest") == [
        (seams.locker(seams.name) + "/" + filename, "/emu/%s/setup_dir/%s/%s" % (seams.name, platform, filename))
        for filename in seams.emulator().get_system_files() for platform in PLATFORMS]


def check_refuses_a_system_file_with_the_wrong_hash(seams):
    seams.hashes[list(seams.hashes)[-1]] = BAD_MD5

    assert seams.emulator().configure() is False
    assert seams.copied.calls == seams.extracted.calls == []


def check_stops_when_a_system_file_cannot_be_copied(seams):
    seams.copied.failures.add(1)

    assert seams.emulator().configure() is False
    assert len(seams.copied.calls) == 1


def check_extracts_present_archives_to_each_platform(seams, objects):
    for obj in objects:
        seams.add_locker_file(obj + ".zip")

    assert seams.emulator().configure() is True

    assert seams.extracted.values("archive_file", "extract_dir") == [
        (seams.locker(seams.name) + "/" + obj + ".zip", "/emu/%s/setup_dir/%s/%s" % (seams.name, platform, obj))
        for platform in PLATFORMS for obj in objects]
    assert all(call["skip_existing"] for call in seams.extracted.calls)


def check_skips_archives_missing_from_the_locker(seams):
    assert seams.emulator().configure() is True
    assert seams.extracted.calls == []


def check_stops_when_an_archive_cannot_be_extracted(seams, objects):
    for obj in objects:
        seams.add_locker_file(obj + ".zip")
    seams.extracted.failures.add(1)

    assert seams.emulator().configure() is False
    assert len(seams.extracted.calls) == 1


###########################################################
# Launch
###########################################################

def launch(seams, game = None, **kwargs):
    game = game or Game(str(seams.cache_dir))
    assert seams.emulator().launch(game, **kwargs) is True
    assert len(seams.launched.calls) == 1
    return seams.launched.calls[0]


def launch_cmd(seams, game = None, **kwargs):
    return launch(seams, game, **kwargs)["launch_cmd"]


def check_launch_passes_the_game_and_options_through(seams, game = None):
    game = game or Game(str(seams.cache_dir))
    launched = launch(seams, game, capture_type = "video", capture_file = "/cap.mp4",
        flags = runoptions.CallFlags(verbose = True, pretend_run = True, exit_on_failure = True))

    assert launched["game_info"] is game
    assert (launched["capture_type"], launched["capture_file"]) == ("video", "/cap.mp4")
    assert (launched["flags"].verbose, launched["flags"].pretend_run, launched["flags"].exit_on_failure) == (True, True, True)
