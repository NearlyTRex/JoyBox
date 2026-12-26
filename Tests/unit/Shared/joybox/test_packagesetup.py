# Imports
import os
import pytest

# Local imports
from joybox import config, setup
from joybox import packagesetup
from joybox import environment
from joybox import release
from joybox import runoptions


###########################################################
# Packages
#
# Packages install in order and stop at the first failure. --clean wipes the
# whole root once; --force wipes only each selected package's own directories.
###########################################################

class Package:
    def __init__(self, name, programs = None, setup_ok = True, configure_ok = True):
        self.name = name
        self.programs = programs if programs is not None else [name]
        self.setup_ok = setup_ok
        self.configure_ok = configure_ok
        self.calls = []

    def get_name(self):
        return self.name

    def get_config(self):
        return {program: {} for program in self.programs}

    def setup(self, setup_params = None):
        self.calls.append(("setup", setup_params))
        return self.setup_ok

    def setup_offline(self, setup_params = None):
        self.calls.append(("setup_offline", setup_params))
        return self.setup_ok

    def configure(self, setup_params = None):
        self.calls.append(("configure", setup_params))
        return self.configure_ok


def actions(package):
    return [action for action, _ in package.calls]


def make_dirs(root, *names):
    for name in names:
        os.makedirs(os.path.join(root, name, "linux"))


def test_packages_are_set_up_in_order(tmp_path):
    first, second = Package("First"), Package("Second")

    assert packagesetup.setup_packages([first, second], "tool", str(tmp_path)) is True
    assert (actions(first), actions(second)) == (["setup"], ["setup"])
    assert isinstance(first.calls[0][1], config.SetupParams)


def test_offline_restores_instead_of_downloading(tmp_path):
    package = Package("Only")

    packagesetup.setup_packages([package], "tool", str(tmp_path), options = packagesetup.InstallOptions(offline = True))

    assert actions(package) == ["setup_offline"]


def test_configure_runs_after_each_setup(tmp_path):
    first, second = Package("First"), Package("Second")
    params = config.SetupParams(flags = runoptions.CallFlags(verbose = True))

    packagesetup.setup_packages([first, second], "tool", str(tmp_path), options = packagesetup.InstallOptions(configure = True), setup_params = params)

    assert actions(first) == actions(second) == ["setup", "configure"]
    assert {passed for package in (first, second) for _, passed in package.calls} == {params}


def test_one_package_is_set_up_then_configured():
    package = Package("Only")

    assert packagesetup.install_package(package, offline = True, configure = True) is True
    assert actions(package) == ["setup_offline", "configure"]


def test_a_package_that_fails_setup_is_not_configured():
    package = Package("Only", setup_ok = False)

    assert packagesetup.install_package(package, configure = True) is False
    assert actions(package) == ["setup"]


def test_failed_backups_are_listed_once_the_run_is_done(tmp_path, monkeypatch):
    warnings = []
    monkeypatch.setattr(setup.logger, "log_warning", lambda message, *a, **k: warnings.append(message))

    class BackupFailing(Package):
        def setup(self, setup_params = None):
            release.failed_backups.append("/locker/tools/Tool.zip")
            return super().setup(setup_params)

    assert packagesetup.setup_packages([BackupFailing("Tool")], "tool", str(tmp_path)) is True
    assert warnings[0] == "1 download(s) could not be backed up to the lockers:"
    assert "  /locker/tools/Tool.zip" in warnings


def test_failed_backups_from_an_earlier_run_are_not_listed_again(tmp_path, monkeypatch):
    warnings = []
    monkeypatch.setattr(setup.logger, "log_warning", lambda message, *a, **k: warnings.append(message))
    release.failed_backups.append("/locker/tools/Old.zip")

    assert packagesetup.setup_packages([Package("Tool")], "tool", str(tmp_path)) is True
    assert warnings == []


def test_a_failed_setup_stops_the_run(tmp_path):
    first, second = Package("First", setup_ok = False), Package("Second")

    assert packagesetup.setup_packages([first, second], "tool", str(tmp_path), options = packagesetup.InstallOptions(configure = True)) is False
    assert (actions(first), actions(second)) == (["setup"], [])


def test_a_failed_configure_stops_the_run(tmp_path):
    first, second = Package("First", configure_ok = False), Package("Second")

    assert packagesetup.setup_packages([first, second], "tool", str(tmp_path), options = packagesetup.InstallOptions(configure = True)) is False
    assert actions(second) == []


def test_only_the_selected_packages_are_set_up(tmp_path):
    first, second = Package("First"), Package("Second")

    assert packagesetup.setup_packages([first, second], "tool", str(tmp_path), options = packagesetup.InstallOptions(packages = ["Second"])) is True
    assert (actions(first), actions(second)) == ([], ["setup"])


def test_clean_wipes_the_whole_root(tmp_path):
    root = tmp_path / "tools"
    make_dirs(str(root), "First", "Other")

    packagesetup.setup_packages([Package("First")], "tool", str(root), options = packagesetup.InstallOptions(clean = True))

    assert not root.exists()


def test_clean_with_no_root_is_harmless(tmp_path):
    package = Package("First")

    assert packagesetup.setup_packages([package], "tool", str(tmp_path / "missing"), options = packagesetup.InstallOptions(clean = True)) is True
    assert actions(package) == ["setup"]


def test_force_wipes_each_program_dir_of_the_selected_package(tmp_path):
    # An emulator package installs its programs under the emulators root, by program name
    make_dirs(str(tmp_path), "DosBoxX", "ScummVM", "Other")
    package = Package("Computer", programs = ["DosBoxX", "ScummVM"])

    assert packagesetup.setup_packages([package], "emulator", str(tmp_path), options = packagesetup.InstallOptions(force = True)) is True
    assert sorted(os.listdir(tmp_path)) == ["Other"]
    assert actions(package) == ["setup"]


def test_force_falls_back_to_the_package_name(tmp_path):
    make_dirs(str(tmp_path), "Plain", "Other")

    packagesetup.setup_packages([Package("Plain", programs = [])], "tool", str(tmp_path), options = packagesetup.InstallOptions(force = True))

    assert sorted(os.listdir(tmp_path)) == ["Other"]


def test_force_spares_unselected_packages(tmp_path):
    make_dirs(str(tmp_path), "First", "Second")

    packagesetup.setup_packages(
        [Package("First"), Package("Second")], "tool", str(tmp_path), options = packagesetup.InstallOptions(force = True, packages = ["First"]))

    assert sorted(os.listdir(tmp_path)) == ["Second"]


def test_force_with_nothing_installed_still_sets_up(tmp_path):
    package = Package("First")

    assert packagesetup.setup_packages([package], "tool", str(tmp_path), options = packagesetup.InstallOptions(force = True)) is True
    assert actions(package) == ["setup"]


@pytest.mark.parametrize("entry,lister,root_getter,package_type", [
    ("setup_tools", ("tools", "get_tool_list"), "get_tools_root_dir", "tool"),
    ("setup_emulators", ("emulators", "get_emulator_list"), "get_emulators_root_dir", "emulator"),
])
def test_tools_and_emulators_use_their_own_list_and_root(monkeypatch, entry, lister, root_getter, package_type):
    received = {}
    package_list = [Package("One")]
    params = config.SetupParams()

    def setup_packages(**kwargs):
        received.update(kwargs)
        return True

    monkeypatch.setattr(getattr(packagesetup, lister[0]), lister[1], lambda: package_list)
    monkeypatch.setattr(environment, root_getter, lambda: "/root/" + package_type)
    monkeypatch.setattr(packagesetup, "setup_packages", setup_packages)

    assert getattr(packagesetup, entry)(
        options = packagesetup.InstallOptions(offline = True, configure = True, clean = True, force = True, packages = ["One"]), setup_params = params) is True
    assert received == {
        "package_list": package_list, "package_type": package_type, "root_dir": "/root/" + package_type,
        "options": packagesetup.InstallOptions(
            offline = True, configure = True, clean = True, force = True, packages = ["One"]),
        "setup_params": params}
