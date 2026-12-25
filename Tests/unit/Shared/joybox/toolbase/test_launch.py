# Third-party imports
import pytest

# Local imports
from joybox import command
from joybox import commandpaths
from joybox import programs
from joybox import toolbase


###########################################################
# Launching
###########################################################

PROGRAM = "/tools/Thing/thing"


class Named(toolbase.ToolBase):
    NAME = "Thing"


def test_launch_values_are_filled_in(monkeypatch):
    monkeypatch.setattr(commandpaths, "get_command_path", lambda name: "/venv/bin/" + name)

    options = Named().get_launch_options(PROGRAM, {
        "cwd": "{program_dir}", "env": {"RUNNER": "{command_path:run_thing}", "MODE": "plain"}})

    assert options.get_cwd() == "/tools/Thing"
    assert (options.get_env()["RUNNER"], options.get_env()["MODE"]) == ("/venv/bin/run_thing", "plain")


def test_a_tool_that_is_not_installed_quits(monkeypatch):
    monkeypatch.setattr(programs, "is_tool_installed", lambda name: False)

    with pytest.raises(SystemExit):
        Named().launch()


def test_a_failed_launch_quits(monkeypatch):
    monkeypatch.setattr(command, "run_returncode_command", lambda **kwargs: 3)

    with pytest.raises(SystemExit):
        Named().run_launch_command([PROGRAM])
