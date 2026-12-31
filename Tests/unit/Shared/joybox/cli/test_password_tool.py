# Third-party imports
import pytest

# Local imports
from cli_helpers import CommandHarness, assert_entry_points
from joybox.cli import password_tool


###########################################################
# Copying a new password
###########################################################

@pytest.fixture
def tool(monkeypatch):
    harness = CommandHarness(monkeypatch, password_tool)
    harness.copied = []
    harness.can_copy = True
    monkeypatch.setattr(password_tool.clipboard, "copy_text", lambda text: harness.copied.append(text) or harness.can_copy)
    return harness


def test_a_password_is_copied_and_never_shown(tool, capsys, caplog):
    tool.run("-t", "Hetzner")

    assert [len(text) for text in tool.copied] == [40]
    assert tool.copied[0] not in capsys.readouterr().out + caplog.text


def test_a_length_the_profile_refuses_fails(tool):
    assert tool.exit_code("-t", "Hetzner", "-l", "8") == 1
    assert tool.copied == []


def test_a_password_that_was_not_copied_fails(tool):
    tool.can_copy = False

    assert tool.exit_code() == 1


@pytest.mark.parametrize("forgets, message", [(True, "Forgot the kept secrets"), (False, "Unable to forget")])
def test_kept_secrets_are_forgotten_without_making_a_password(tool, monkeypatch, caplog, forgets, message):
    caplog.set_level("INFO")
    monkeypatch.setattr(password_tool.secretcache, "forget_secrets", lambda: forgets)

    assert tool.main("-f") is forgets
    assert message in caplog.text
    assert tool.copied == []


def test_the_entry_points_run_main(monkeypatch):
    assert_entry_points(monkeypatch, password_tool)
