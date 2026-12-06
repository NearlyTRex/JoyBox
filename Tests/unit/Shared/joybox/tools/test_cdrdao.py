# Local imports
from joybox.tools import cdrdao
from tools_helpers import assert_installs_nothing


def set_programs(settings, cdrdao_dir, toc2cue_dir):
    settings.set_value("Tools.Cdrdao", "cdrdao_exe", "cdrdao")
    settings.set_value("Tools.Cdrdao", "toc2cue_exe", "toc2cue")
    settings.set_value("Tools.Cdrdao", "cdrdao_install_dir", cdrdao_dir)
    settings.set_value("Tools.Cdrdao", "toc2cue_install_dir", toc2cue_dir)


def test_both_programs_are_linux_only(isolated_settings):
    set_programs(isolated_settings, "/usr/bin", "/usr/local/bin")

    tool = cdrdao.Cdrdao()

    assert tool.get_name() == "Cdrdao"
    assert tool.get_config() == {
        "Cdrdao": {"program": {"windows": None, "linux": "/usr/bin/cdrdao"}},
        "Toc2Cue": {"program": {"windows": None, "linux": "/usr/local/bin/toc2cue"}},
    }


def test_variables_in_the_install_dirs_are_expanded(isolated_settings, monkeypatch):
    monkeypatch.setenv("JOYBOX_TEST_ROOT", "/srv/cd")
    set_programs(isolated_settings, "$JOYBOX_TEST_ROOT/read", "$JOYBOX_TEST_ROOT/sheet")

    config = cdrdao.Cdrdao().get_config()

    assert config["Cdrdao"]["program"]["linux"] == "/srv/cd/read/cdrdao"
    assert config["Toc2Cue"]["program"]["linux"] == "/srv/cd/sheet/toc2cue"


def test_setup_installs_nothing(steps):
    assert_installs_nothing(steps, cdrdao.Cdrdao())
