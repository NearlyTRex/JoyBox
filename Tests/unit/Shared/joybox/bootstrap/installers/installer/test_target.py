# Imports
import os

# Local imports
from joybox.bootstrap.installers import installer
from joybox import runoptions
from joybox import platform_info
from joybox.connection import ConnectionLocal, ConnectionSSH, SshLogin
from fakes import RecordingConnection
from installer_helpers import REMOTE_HOME, build


###########################################################
# Remote home
###########################################################

def test_the_remote_home_is_resolved():
    base, _ = build()
    assert base.get_remote_home() == REMOTE_HOME


def test_the_remote_home_is_resolved_once():
    # Every app directory lookup would otherwise cost a round trip.
    base, connection = build()
    base.get_remote_home()
    base.get_remote_home()

    assert len([c for c in connection.command_strings() if "printf" in c]) == 1


def test_an_unresolvable_home_falls_back():
    connection = RecordingConnection(command_output = {"printf": ""})
    base = installer.Installer(connection, runoptions.RunFlags(verbose = False))

    assert base.get_remote_home() == "$HOME"


###########################################################
# Target locality
###########################################################

def test_a_local_target_is_not_remote():
    local = ConnectionLocal(flags = runoptions.RunFlags(verbose = False))
    assert installer.Installer(local, runoptions.RunFlags(verbose = False)).is_remote_target() is False


def test_an_ssh_target_is_remote():
    ssh = ConnectionSSH(SshLogin(host = "server.example"), flags = runoptions.RunFlags(verbose = False))
    assert installer.Installer(ssh, runoptions.RunFlags(verbose = False)).is_remote_target() is True


def test_windows_resolves_winget_instead_of_apt(isolated_settings, monkeypatch):
    monkeypatch.setattr(platform_info, "is_windows_platform", lambda: True)
    isolated_settings.set_value("Tools.WinGet", "winget_exe", "winget.exe")
    isolated_settings.set_value("Tools.WinGet", "winget_install_dir", "C:/WindowsApps")
    base = installer.Installer(RecordingConnection(), runoptions.RunFlags(verbose = False))

    assert base.winget_tool == os.path.join("C:/WindowsApps", "winget.exe")
    assert not hasattr(base, "aptget_tool")
