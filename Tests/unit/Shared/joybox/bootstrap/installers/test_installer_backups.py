# Imports
import os
import subprocess

# Third-party imports
import pytest

# Local imports
import joybox.bootstrap.constants as constants
import joybox.bootstrap.installers as installers
from joybox.bootstrap.installers import installer_dockerapp
from fakes import RecordingConnection


###########################################################
# Server backups
#
# Each deployed app leaves its script in one directory; the timer runs them all.
###########################################################

HOME = "/home/deploy"


def make(**world):
    connection = RecordingConnection(command_output = {"printf": HOME}, **world)
    return installers.ServerBackups(connection), connection


def units():
    backups, _ = make()
    return {os.path.basename(path): contents for path, contents in backups.build_units(backups.get_time()).items()}


def test_only_the_server_backs_itself_up(isolated_settings):
    assert make()[0].get_supported_environments() == [constants.EnvironmentType.REMOTE_UBUNTU]


def test_the_timer_keeps_running_with_nobody_logged_in(isolated_settings):
    backups, connection = make()

    assert backups.install()
    assert [cmd for cmd in connection.command_strings() if not cmd.startswith("printf")] == [
        "loginctl enable-linger",
        "systemctl --user daemon-reload",
        "systemctl --user enable joybox-backup.timer",
        "systemctl --user restart joybox-backup.timer"]
    assert all(path.startswith(HOME + "/.config/systemd/user/") for path in connection.written_files)


def test_nothing_is_installed_when_the_timer_would_stop_at_logout(isolated_settings):
    backups, connection = make(return_codes = {"loginctl": 1})

    assert not backups.install()
    assert connection.written_files == {}


def test_a_missed_night_is_made_up_for(isolated_settings):
    isolated_settings.set_value("UserData.Backup", "backup_time", "01:30")
    timer = units()["joybox-backup.timer"]

    assert "OnCalendar=*-*-* 01:30:00\n" in timer
    assert "Persistent=true\n" in timer


@pytest.mark.requires_binary("bash")
@pytest.mark.parametrize("scripts, code, ran", [
    ({}, 0, []),
    ({"a": 0, "b": 0}, 0, ["a", "b"]),
    ({"a": 1, "b": 0}, 1, ["a", "b"]),
])
def test_a_failed_app_fails_the_run_without_stopping_the_rest(isolated_settings, tmp_path, scripts, code, ran):
    directory = tmp_path / installer_dockerapp.BACKUP_SCRIPTS_DIR
    directory.mkdir(parents = True)
    for name, exit_code in scripts.items():
        (directory / (name + ".sh")).write_text("echo %s; exit %d" % (name, exit_code))
    line = next(line for line in units()["joybox-backup.service"].splitlines() if line.startswith("ExecStart="))
    script = line.split("-c '", 1)[1][:-1].replace("$$", "$").replace("%h", str(tmp_path))

    result = subprocess.run(["bash", "-c", script], capture_output = True, text = True, check = False)

    assert result.returncode == code
    assert result.stdout.split() == ran
