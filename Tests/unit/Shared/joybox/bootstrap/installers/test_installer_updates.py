# Imports
import os

# Local imports
import joybox.bootstrap.constants as constants
import joybox.bootstrap.installers as installers
from joybox import serialization
from joybox import serverupdates
from fakes import RecordingConnection


###########################################################
# Server app updates
#
# A script on the server, which a timer runs with nothing but Python.
###########################################################

HOME = "/home/deploy"
SCRIPT = HOME + "/.local/share/joybox/serverupdates.py"


def make(**world):
    connection = RecordingConnection(command_output = {"printf": HOME}, **world)
    return installers.ServerUpdates(connection), connection


def test_only_the_server_updates_its_apps(isolated_settings):
    assert make()[0].get_supported_environments() == [constants.EnvironmentType.REMOTE_UBUNTU]


def test_the_script_is_installed_beside_the_timer(isolated_settings):
    updates, connection = make()

    assert updates.install()
    assert connection.written_files[SCRIPT] == serialization.read_text_file(serverupdates.__file__)
    assert connection.ran("loginctl enable-linger")
    assert connection.ran("systemctl --user restart joybox-update.timer")


def test_the_updates_run_after_the_backup_and_skip_a_missed_night(isolated_settings):
    isolated_settings.set_value("UserData.Updates", "update_time", "05:30")
    updates, _ = make()
    units = {os.path.basename(path): text for path, text in updates.build_units(updates.get_time()).items()}

    assert "OnCalendar=*-*-* 05:30:00\nPersistent=false\n" in units["joybox-update.timer"]
    assert "After=joybox-backup.service\n" in units["joybox-update.service"]
    assert "ExecStart=/usr/bin/python3 -I %h/.local/share/joybox/serverupdates.py\n" in units["joybox-update.service"]


def test_a_changed_script_is_installed_again(isolated_settings):
    updates, connection = make()
    updates.install()
    connection.existing_paths.update(connection.written_files)
    assert updates.is_installed()

    connection.written_files[SCRIPT] = "an older one"
    assert not updates.is_installed()


def test_the_script_goes_with_the_timer(isolated_settings):
    updates, connection = make(existing_paths = [SCRIPT])

    assert updates.uninstall()
    assert connection.removed_paths == [SCRIPT]
