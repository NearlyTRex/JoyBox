# Third-party imports
import pytest

# Local imports
from cli_helpers import CommandHarness, assert_entry_points
from joybox.cli import password_tool


###########################################################
# Printing new passwords
###########################################################

@pytest.fixture
def tool(monkeypatch):
    return CommandHarness(monkeypatch, password_tool)


def test_passwords_are_printed_and_never_logged(tool, capsys, caplog):
    tool.run("-t", "Pin", "-l", "6", "-n", "3")

    lines = capsys.readouterr().out.splitlines()
    assert [len(line) for line in lines] == [6, 6, 6]
    assert not any(line in caplog.text for line in lines)


def test_a_length_the_profile_refuses_fails(tool, capsys):
    with pytest.raises(SystemExit) as stopped:
        tool.run("-t", "Hetzner", "-l", "8")

    assert stopped.value.code == 1


def test_the_entry_points_run_main(monkeypatch):
    assert_entry_points(monkeypatch, password_tool)
