# Local imports
from joybox.tools import ddrescue
from tools_helpers import assert_installs_nothing


def test_the_program_is_linux_only(isolated_settings):
    isolated_settings.set_value("Tools.DDRescue", "ddrescue_exe", "ddrescue")
    isolated_settings.set_value("Tools.DDRescue", "ddrescue_install_dir", "/usr/bin")

    tool = ddrescue.DDRescue()

    assert tool.get_name() == "DDRescue"
    assert tool.get_config() == {"DDRescue": {"program": {"windows": None, "linux": "/usr/bin/ddrescue"}}}


def test_variables_in_the_install_dir_are_expanded(isolated_settings, monkeypatch):
    monkeypatch.setenv("JOYBOX_TEST_ROOT", "/srv/rescue")
    isolated_settings.set_value("Tools.DDRescue", "ddrescue_exe", "ddrescue")
    isolated_settings.set_value("Tools.DDRescue", "ddrescue_install_dir", "$JOYBOX_TEST_ROOT/bin")

    assert ddrescue.DDRescue().get_config()["DDRescue"]["program"]["linux"] == "/srv/rescue/bin/ddrescue"


def test_setup_installs_nothing(steps):
    assert_installs_nothing(steps, ddrescue.DDRescue())
