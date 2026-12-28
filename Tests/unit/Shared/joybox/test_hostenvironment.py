# Imports
import os
import subprocess
import sys

# Local imports
from joybox import commandprepare
from joybox import hostenvironment


###########################################################
# The user's own home inside an AppImage
#
# An AppImage with a portable .home folder gives everything it starts that
# folder as HOME, which hides JoyBox.ini, Steam and Heroic from the JoyBox
# commands Pegasus launches games with.
###########################################################

def test_the_replaced_variables_are_passed_down():
    assert hostenvironment.get_host_variables({"HOME": "/home/me", "XDG_DATA_HOME": "/data", "PATH": "/bin"}) == {
        "JOYBOX_HOST_HOME": "/home/me",
        "JOYBOX_HOST_XDG_CONFIG_HOME": "",
        "JOYBOX_HOST_XDG_CACHE_HOME": "",
        "JOYBOX_HOST_XDG_DATA_HOME": "/data",
        "JOYBOX_HOST_XDG_STATE_HOME": "",
    }


def test_values_already_passed_down_are_kept():
    assert hostenvironment.get_host_variables({"HOME": "/tool.home", "JOYBOX_HOST_HOME": "/home/me"}) == {}


def test_restoring_puts_back_set_values_and_drops_unset_ones():
    env = {"HOME": "/home/me", "XDG_DATA_HOME": "/data", "PATH": "/bin"}
    inside = {**env, **hostenvironment.get_host_variables(env)}
    inside.update({name: "/tool.home" for name in hostenvironment.REPLACED_VARIABLES})

    hostenvironment.restore_host_variables(inside)

    assert inside == env


def test_an_environment_with_nothing_passed_down_is_left_alone():
    env = {"HOME": "/home/me", "XDG_CONFIG_HOME": "/config"}

    hostenvironment.restore_host_variables(env)

    assert env == {"HOME": "/home/me", "XDG_CONFIG_HOME": "/config"}


def test_an_unknown_home_is_not_dropped():
    env = {"HOME": "/tool.home", "JOYBOX_HOST_HOME": ""}

    hostenvironment.restore_host_variables(env)

    assert env == {"HOME": "/tool.home"}


def test_a_command_started_inside_an_appimage_reads_the_users_own_ini(tmp_path, monkeypatch):
    home = tmp_path / "me"
    home.mkdir()
    (home / "JoyBox.ini").write_text("")
    appimage = tmp_path / "Tool.AppImage"
    appimage.write_text("")
    portable_home = tmp_path / "Tool.AppImage.home"
    portable_home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.delenv("XDG_CONFIG_HOME", raising = False)

    # The AppImage runtime replaces HOME itself
    _, options = commandprepare.setup_appimage_command([str(appimage)])
    env = {**options.get_env(), "HOME": str(portable_home)}
    script = "import os; from joybox import settings; print(settings.get_settings_file(), os.environ.get('XDG_CONFIG_HOME'))"
    result = subprocess.run([sys.executable, "-c", script], env = env, capture_output = True, text = True, check = True)

    assert result.stdout.split() == [os.path.join(str(home), "JoyBox.ini"), "None"]
