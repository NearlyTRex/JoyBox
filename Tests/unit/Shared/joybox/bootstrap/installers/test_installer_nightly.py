# Imports
import os
import subprocess

# Third-party imports
import pytest

# Local imports
import joybox.bootstrap.constants as constants
import joybox.bootstrap.installers as installers
from fakes import RecordingConnection
from locker_helpers import set_locker


###########################################################
# Nightly jobs
#
# The jobs run while nobody is there, so they must neither ask for anything nor
# pile up: one run at a time, only on the night it was due.
###########################################################

SECTION = "UserData.Nightly"
SERVICE = "joybox-nightly.service"
TIMER = "joybox-nightly.timer"


def unit_path(name):
    return os.path.join(os.path.expanduser("~"), ".config", "systemd", "user", name)


def make(**world):
    connection = RecordingConnection(**world)
    return installers.NightlyJobs(connection), connection


def service_line(name):
    nightly, _ = make()
    service = nightly.build_units(nightly.get_time())[unit_path(SERVICE)]
    line = next(line for line in service.splitlines() if line.startswith(name + "="))
    return line[len(name) + 1:]


# The script of a "bash -c '...'" line as bash gets it, once systemd has unescaped it
def service_script(name):
    prefix = "/bin/bash -c '"
    line = service_line(name)
    assert line.startswith(prefix) and line.endswith("'")
    return line[len(prefix):-1].replace("$$", "$").replace("%%", "%")


def test_only_local_ubuntu_is_supported(isolated_settings):
    assert make()[0].get_supported_environments() == [constants.EnvironmentType.LOCAL_UBUNTU]


###########################################################
# The jobs
###########################################################

def test_every_job_stays_in_the_local_locker(isolated_settings):
    assert make()[0].get_jobs() == [
        ["download_audio_files", "-g", "Story", "-l", "Local"],
        ["download_audio_files", "-g", "ASMR", "-l", "Local"],
        ["scan_game_files", "--skip_purchases", "--no-preview", "-l", "Local"]]


def test_each_kind_of_job_can_be_turned_off(isolated_settings):
    isolated_settings.set_value(SECTION, "nightly_audio_genres", "")
    assert [job[0] for job in make()[0].get_jobs()] == ["scan_game_files"]

    isolated_settings.set_value(SECTION, "nightly_audio_genres", "asmr")
    isolated_settings.set_value(SECTION, "nightly_scan_games", "False")
    assert make()[0].get_jobs() == [["download_audio_files", "-g", "ASMR", "-l", "Local"]]


def test_an_unknown_genre_is_named_and_left_out(isolated_settings, caplog):
    isolated_settings.set_value(SECTION, "nightly_audio_genres", "Polka, Story")

    assert [job[2] for job in make()[0].get_jobs()][0] == "Story"
    assert "Polka" in caplog.text


@pytest.mark.requires_binary("bash")
@pytest.mark.parametrize("failing, code", [("none", 0), ("download_audio_files", 1), ("scan_game_files", 1)])
def test_a_failed_job_fails_the_run_without_stopping_the_rest(isolated_settings, failing, code):
    stubs = "".join(
        '%s() { echo %s; [ "%s" != "%s" ]; }; ' % (name, name, name, failing)
        for name in ["download_audio_files", "scan_game_files"])
    result = subprocess.run(
        ["bash", "-c", stubs + service_script("ExecStart")], capture_output = True, text = True, check = False)

    assert result.returncode == code
    assert result.stdout.split() == ["download_audio_files", "download_audio_files", "scan_game_files"]


###########################################################
# When it runs
###########################################################

def test_a_missed_night_is_not_made_up_for(isolated_settings):
    isolated_settings.set_value(SECTION, "nightly_time", "04:30")
    nightly, _ = make()
    timer = nightly.build_units(nightly.get_time())[unit_path(TIMER)]

    assert "OnCalendar=*-*-* 04:30:00\n" in timer
    assert "Persistent=false\n" in timer


def test_runs_cannot_overlap(isolated_settings):
    # systemd will not start a oneshot service that is still running
    assert service_line("Type") == "oneshot"
    assert service_line("TimeoutStartSec") == "12h"


@pytest.mark.requires_binary("bash")
@pytest.mark.parametrize("late, runs", [(0, True), (899, True), (900, False), (18000, False), (-60, False)])
def test_a_run_set_off_by_waking_up_late_is_skipped(isolated_settings, late, runs):
    fake_date = 'date() { if [ "$1" = -d ]; then echo 100000; else echo %d; fi; }; ' % (100000 + late)
    result = subprocess.run(["bash", "-c", fake_date + service_script("ExecCondition")], check = False)

    assert (result.returncode == 0) is runs


def test_it_never_asks_for_the_vault(isolated_settings):
    assert service_line("Environment") == "JOYBOX_UNATTENDED=1"


def test_a_missing_locker_skips_the_run(isolated_settings):
    set_locker(isolated_settings, "local", mount = {"local_path": "/media/drive/Locker"})

    assert service_line("ConditionPathIsDirectory") == "/media/drive/Locker"


@pytest.mark.parametrize("time", ["", "3am", "24:00", "03:60", "03:00:00", "03:00\nPersistent=true"])
def test_a_bad_time_installs_nothing(isolated_settings, caplog, time):
    isolated_settings.set_value(SECTION, "nightly_time", time)
    nightly, connection = make()

    assert not nightly.install()
    assert not nightly.is_installed()
    assert connection.write_log == []
    assert "nightly_time" in caplog.text


###########################################################
# Installing
###########################################################

def test_install_starts_the_timer_and_not_the_jobs(isolated_settings):
    nightly, connection = make()

    assert nightly.install()
    assert sorted(connection.written_files) == [unit_path(SERVICE), unit_path(TIMER)]
    assert connection.command_strings() == [
        "systemctl --user daemon-reload",
        "systemctl --user enable joybox-nightly.timer",
        "systemctl --user restart joybox-nightly.timer"]


def test_a_changed_setting_makes_it_not_installed(isolated_settings):
    nightly, connection = make()
    assert nightly.get_package_status() == {"installed": [], "missing": ["nightly"]}

    nightly.install()
    connection.existing_paths.update([unit_path(SERVICE), unit_path(TIMER)])
    assert nightly.get_package_status() == {"installed": ["nightly"], "missing": []}

    isolated_settings.set_value(SECTION, "nightly_time", "05:00")
    assert not nightly.is_installed()


def test_an_unwritable_unit_fails_the_install(isolated_settings, monkeypatch):
    nightly, connection = make()
    monkeypatch.setattr(connection, "write_file", lambda *args, **kwargs: False)

    assert not nightly.install()
    assert connection.commands == []


def test_a_timer_that_will_not_start_fails_the_install(isolated_settings, caplog):
    nightly, _ = make(return_codes = {"restart": 1})

    assert not nightly.install()
    assert "systemctl --user restart joybox-nightly.timer" in caplog.text


def test_uninstall_stops_the_timer_and_removes_both_units(isolated_settings):
    nightly, connection = make(existing_paths = [unit_path(SERVICE), unit_path(TIMER)])

    assert nightly.uninstall()
    assert connection.command_strings()[0] == "systemctl --user disable --now joybox-nightly.timer"
    assert connection.removed_paths == [unit_path(TIMER), unit_path(SERVICE)]


def test_uninstall_reports_a_unit_that_stays(isolated_settings, monkeypatch):
    nightly, connection = make(existing_paths = [unit_path(SERVICE)])
    monkeypatch.setattr(connection, "remove_file_or_directory", lambda *args, **kwargs: False)

    assert not nightly.uninstall()
